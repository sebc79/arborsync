use std::collections::{BTreeSet, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use filetime::FileTime;
use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, FileNode};
use crate::meta::{
    self, EntryKind, FileMetadata, Observation, VerifiedMetadata, hash_bytes, hash_file,
};
use crate::path::{
    CanonicalPath, EntryName, RESERVED_TMP, confine_host, conflict_sidecar_path,
    conflict_sidecar_path_raw, is_reserved_root_entry, join_central,
};
use crate::protocol::{BulkEncoding, BulkHeader, TransferId};
use crate::storage::{CheckoutId, MutationId, RedbStorage, RedbStoreError};

/// Subdirectory inside `{root}/.arborsync-tmp/` holding crash-recoverable
/// displaced entries alongside their durable `.record` metadata files.
const DISPLACED_SUBDIR: &str = "displaced";
const DISPLACED_RECORD_VERSION_V1: u8 = 1;
const DISPLACED_RECORD_VERSION: u8 = 2;

/// Maximum symlink target size staged inline in RAM to avoid writing/fsyncing/re-reading
/// a throwaway temp file during bulk verification.
pub(crate) const MAX_INLINE_SYMLINK: u64 = 8 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum RollbackError {
    #[error(
        "rollback aborted for {target}: concurrent writer modified target (displaced retained at {retained_displaced:?})"
    )]
    TargetChanged {
        target: PathBuf,
        retained_displaced: Option<PathBuf>,
    },
    #[error("rollback failed for {path}: {source} (displaced retained at {retained_displaced:?})")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
        retained_displaced: Option<PathBuf>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("staged bytes do not hash to the announced content hash")]
    ContentMismatch,
    #[error("staged byte length {got} does not match announced size {want}")]
    SizeMismatch { got: u64, want: u64 },
    #[error("path leaves the checkout root")]
    EscapesRoot,
    #[error("index: {0}")]
    Index(#[from] RedbStoreError),
    #[error(transparent)]
    Rollback(#[from] RollbackError),
}

fn host_in_root(root: &Path, path: &CanonicalPath) -> Result<PathBuf, ApplyError> {
    confine_host(root, path).map_err(|_| ApplyError::EscapesRoot)
}

fn at(path: &Path) -> impl Fn(io::Error) -> ApplyError + '_ {
    move |source| ApplyError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn check_size(got: u64, want: u64) -> Result<(), ApplyError> {
    if got != want {
        return Err(ApplyError::SizeMismatch { got, want });
    }
    Ok(())
}

/// Work that can run without the state mutex: stream or patch into tmp, then BLAKE3.
pub enum ApplyBulkPlan<K, R> {
    Done(R),
    Reconstruct(ApplyBulkJob<K>),
}

struct TempFile(PathBuf);

impl TempFile {
    fn path(&self) -> &Path {
        &self.0
    }

    fn disarm(&mut self) {
        self.0.clear();
    }

    fn take(&mut self) -> Self {
        Self(std::mem::take(&mut self.0))
    }

    fn into_path(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// Open a regular file read-only without following symlinks and without
/// blocking on FIFOs. Verifies via `fstat` that the opened fd is a regular file.
pub(crate) fn open_nofollow_nonblock(path: &Path) -> io::Result<File> {
    meta::open_regular_nofollow(path).map(|(file, _)| file)
}

#[derive(Default)]
pub(crate) struct DirSyncBatch {
    dirs: BTreeSet<PathBuf>,
}

impl DirSyncBatch {
    fn record(&mut self, dir: &Path) {
        if !dir.as_os_str().is_empty() {
            self.dirs.insert(dir.to_path_buf());
        }
    }

    pub(crate) fn sync_all(&mut self) -> Result<(), ApplyError> {
        for dir in std::mem::take(&mut self.dirs) {
            match sync_dir(&dir, None) {
                Ok(()) => {}
                Err(ApplyError::Io { source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

fn sync_dir(dir: &Path, defer: Option<&mut DirSyncBatch>) -> Result<(), ApplyError> {
    if let Some(batch) = defer {
        batch.record(dir);
        return Ok(());
    }
    let ignored_open = |e: &io::Error| {
        matches!(
            e.raw_os_error(),
            Some(libc::EINVAL | libc::EBADF | libc::EACCES | libc::EPERM)
        )
    };
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir)
    {
        Ok(file) => file,
        Err(err) if ignored_open(&err) => return Ok(()),
        Err(err) => return Err(at(dir)(err)),
    };
    match file.sync_all() {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EBADF | libc::EROFS)
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(at(dir)(err)),
    }
}

fn sync_parent(path: &Path, defer: Option<&mut DirSyncBatch>) -> Result<(), ApplyError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent, defer),
        _ => Ok(()),
    }
}

pub struct ApplyBulkJob<K> {
    key: K,
    transfer_id: TransferId,
    checkout_id: String,
    path: CanonicalPath,
    kind: EntryKind,
    encoding: BulkEncoding,
    stage_root: PathBuf,
    /// Streamed copy of the live basis for a delta. Not the file bytes.
    basis_tmp: Option<TempFile>,
    want_hash: ContentHash,
}

pub enum ApplyBulkOutcome<K> {
    Ready {
        key: K,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        verified: VerifiedContent,
        want_hash: ContentHash,
    },
    Failed {
        key: K,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
}

impl<K> ApplyBulkJob<K> {
    pub(crate) fn prepare(
        key: K,
        header: &BulkHeader,
        kind: EntryKind,
        stage_root: PathBuf,
        host: &Path,
        kind_changed: bool,
    ) -> Result<Self, ApplyError> {
        let basis_tmp = if header.encoding == BulkEncoding::Whole
            || kind == EntryKind::Symlink
            || kind_changed
            || header.size > crate::transfer::MAX_DELTA_BYTES
        {
            None
        } else {
            snapshot_basis(host, &stage_root)?.map(TempFile)
        };
        Ok(Self {
            key,
            transfer_id: header.transfer_id,
            checkout_id: header.checkout_id.clone(),
            path: header.path.clone(),
            kind,
            encoding: header.encoding,
            stage_root,
            basis_tmp,
            want_hash: header.want_hash,
        })
    }

    pub fn is_delta(&self) -> bool {
        self.encoding == BulkEncoding::Delta
    }

    pub(crate) fn is_symlink(&self) -> bool {
        self.kind == EntryKind::Symlink
    }

    pub fn open_stage(&self) -> Result<BulkStage, ApplyError> {
        BulkStage::open(&self.stage_root, !self.is_delta())
    }

    pub fn complete_whole(self, stage: BulkStage) -> ApplyBulkOutcome<K> {
        let want = self.want_hash;
        self.outcome_from(stage.finish(want))
    }

    pub(crate) fn complete_inline(self, bytes: Vec<u8>) -> ApplyBulkOutcome<K> {
        let hash = hash_bytes(&bytes);
        let staged = if hash != self.want_hash {
            Err(ApplyError::ContentMismatch)
        } else {
            Ok(VerifiedContent {
                len: bytes.len() as u64,
                backing: VerifiedBacking::Bytes(bytes),
                hash,
            })
        };
        self.outcome_from(staged)
    }

    pub fn complete_delta(self, body: &[u8]) -> ApplyBulkOutcome<K> {
        let staged = stage_delta(
            &self.stage_root,
            self.basis_tmp.as_ref().map(TempFile::path),
            body,
            self.want_hash,
        );
        self.outcome_from(staged)
    }

    pub fn complete_delta_stage(self, mut delta_stage: BulkStage) -> ApplyBulkOutcome<K> {
        let staged = delta_stage.close_nosync().and_then(|()| {
            stage_delta_file(
                &self.stage_root,
                self.basis_tmp.as_ref().map(TempFile::path),
                delta_stage.path(),
                self.want_hash,
            )
        });
        drop(delta_stage);
        self.outcome_from(staged)
    }

    pub(crate) fn run_slice(self, body: &[u8]) -> Result<ApplyBulkOutcome<K>, ApplyError> {
        if self.is_delta() {
            Ok(self.complete_delta(body))
        } else if self.is_symlink() && (body.len() as u64) <= MAX_INLINE_SYMLINK {
            Ok(self.complete_inline(body.to_vec()))
        } else {
            let mut stage = self.open_stage()?;
            stage.write_all(body).map_err(at(stage.path()))?;
            Ok(self.complete_whole(stage))
        }
    }

    fn outcome_from(self, staged: Result<VerifiedContent, ApplyError>) -> ApplyBulkOutcome<K> {
        let want_hash = self.want_hash;
        match staged {
            Ok(verified) => ApplyBulkOutcome::Ready {
                key: self.key,
                transfer_id: self.transfer_id,
                checkout_id: self.checkout_id,
                path: self.path,
                verified,
                want_hash,
            },
            Err(_) => ApplyBulkOutcome::Failed {
                key: self.key,
                transfer_id: self.transfer_id,
                checkout_id: self.checkout_id,
                path: self.path,
                want_hash,
            },
        }
    }
}

enum VerifiedBacking {
    File(TempFile),
    Bytes(Vec<u8>),
}

/// Bytes whose BLAKE3 matched the announced hash. Only [`BulkStage::finish`]
/// or inline symlink verification produces one, so unhashed bytes cannot reach
/// the live tree.
#[must_use]
pub struct VerifiedContent {
    backing: VerifiedBacking,
    len: u64,
    hash: ContentHash,
}

/// Chunk writer for `{root}/.arborsync-tmp`. Drop closes the file handle and
/// removes the temp file unless [`BulkStage::finish`] transfers ownership.
pub struct BulkStage {
    // Field order matters: `file` must drop before `tmp` removes the path.
    file: Option<File>,
    tmp: TempFile,
    hasher: Option<blake3::Hasher>,
    written: u64,
}

impl Write for BulkStage {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file is closed"))?
            .write(buf)?;
        self.record_hashed_bytes(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file is closed"))?
            .flush()
    }
}

impl BulkStage {
    pub fn create(root: &Path) -> Result<Self, ApplyError> {
        Self::open(root, true)
    }

    fn open(root: &Path, hash: bool) -> Result<Self, ApplyError> {
        let tmp = tmp_path(root, "")?;
        let file = open_new_nofollow(&tmp)?;
        Ok(Self {
            file: Some(file),
            tmp: TempFile(tmp),
            hasher: hash.then(blake3::Hasher::new),
            written: 0,
        })
    }

    pub fn path(&self) -> &Path {
        self.tmp.path()
    }

    pub(crate) fn take_file(&mut self) -> Option<File> {
        self.file.take()
    }

    pub(crate) fn put_file(&mut self, file: File) {
        self.file = Some(file);
    }

    pub(crate) fn record_hashed_bytes(&mut self, bytes: &[u8]) {
        if let Some(hasher) = &mut self.hasher {
            hasher.update(bytes);
        }
        self.written += bytes.len() as u64;
    }

    fn close_nosync(&mut self) -> Result<(), ApplyError> {
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(at(self.tmp.path()))?;
        }
        Ok(())
    }

    fn sync(&mut self) -> Result<(), ApplyError> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(at(self.tmp.path()))?;
        }
        Ok(())
    }

    pub fn finish(mut self, want: ContentHash) -> Result<VerifiedContent, ApplyError> {
        let hasher = self.hasher.take().expect("BulkStage::finish requires hashed stage");
        let hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
        if hash != want {
            return Err(ApplyError::ContentMismatch);
        }
        self.sync()?;
        Ok(VerifiedContent {
            backing: VerifiedBacking::File(self.tmp.take()),
            len: self.written,
            hash,
        })
    }
}

impl VerifiedContent {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn read_bytes(&self) -> Result<Vec<u8>, ApplyError> {
        match &self.backing {
            VerifiedBacking::File(tmp) => fs::read(tmp.path()).map_err(at(tmp.path())),
            VerifiedBacking::Bytes(bytes) => Ok(bytes.clone()),
        }
    }

    fn into_bytes(self) -> Result<Vec<u8>, ApplyError> {
        match self.backing {
            VerifiedBacking::File(tmp) => fs::read(tmp.path()).map_err(at(tmp.path())),
            VerifiedBacking::Bytes(bytes) => Ok(bytes),
        }
    }
}

struct WidenParentGuard {
    dir_fd: OwnedFd,
    orig_mode: u32,
}

impl WidenParentGuard {
    fn widen_if_needed(dir: &Path) -> Result<Option<Self>, ApplyError> {
        let md = match fs::symlink_metadata(dir) {
            Ok(md) if md.file_type().is_dir() => md,
            Ok(_) => return Ok(None),
            Err(err) if meta::is_absent_err(&err) => return Ok(None),
            Err(err) => return Err(at(dir)(err)),
        };
        if (md.mode() & 0o700) == 0o700 {
            return Ok(None);
        }
        let orig_mode = make_dir_owner_rwx(dir)?;
        let dir_fd = open_dir_nofollow(dir)?;
        Ok(Some(Self { dir_fd, orig_mode }))
    }
}

impl Drop for WidenParentGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::fchmod(self.dir_fd.as_raw_fd(), self.orig_mode as libc::mode_t) };
    }
}

fn widen_parent(path: &Path) -> Result<Option<WidenParentGuard>, ApplyError> {
    path.parent()
        .map(WidenParentGuard::widen_if_needed)
        .transpose()
        .map(Option::flatten)
}

fn set_symlink_mtime(path: &Path, mtime_ns: i64) -> Result<(), ApplyError> {
    let mtime = file_time(mtime_ns);
    filetime::set_symlink_file_times(path, mtime, mtime).map_err(at(path))
}

/// Snapshot a regular file into `.arborsync-tmp` for delta reconstruction,
/// preferring an O(1) hard link (safe because live updates always publish via
/// atomic rename rather than in-place mutation) with a buffered copy fallback.
/// Never fsyncs because this is a transient local basis snapshot.
/// Returns `None` when the path is missing or not a regular file.
pub fn snapshot_basis(host: &Path, stage_root: &Path) -> Result<Option<PathBuf>, ApplyError> {
    let mut src = match open_nofollow_nonblock(host) {
        Ok(file) => file,
        Err(err) if meta::is_missing_or_non_regular(&err) => return Ok(None),
        Err(err) => return Err(at(host)(err)),
    };
    let src_md = src.metadata().map_err(at(host))?;
    let link_tmp = TempFile(tmp_path(stage_root, "")?);
    if fs::hard_link(host, link_tmp.path()).is_ok() {
        let same_inode = fs::symlink_metadata(link_tmp.path()).is_ok_and(|md| {
            md.file_type().is_file() && md.dev() == src_md.dev() && md.ino() == src_md.ino()
        });
        if same_inode {
            return Ok(Some(link_tmp.into_path()));
        }
    }
    drop(link_tmp);
    let mut stage = BulkStage::open(stage_root, false)?;
    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
    stage.close_nosync()?;
    Ok(Some(stage.tmp.take().into_path()))
}

fn stage_delta_reader<R: io::Read>(
    stage_root: &Path,
    basis: Option<&Path>,
    delta_len: u64,
    delta_path: &Path,
    reader: R,
    want: ContentHash,
) -> Result<VerifiedContent, ApplyError> {
    if delta_len > crate::transfer::MAX_DELTA_BYTES {
        return Err(ApplyError::Io {
            path: delta_path.to_path_buf(),
            source: io::Error::other(format!(
                "delta size {delta_len} exceeds limit {}",
                crate::transfer::MAX_DELTA_BYTES
            )),
        });
    }
    let mut stage = BulkStage::create(stage_root)?;
    let basis_file = basis
        .map(|p| open_nofollow_nonblock(p).map_err(at(p)))
        .transpose()?;
    crate::transfer::patch_into_reader(basis_file, reader, &mut stage).map_err(|err| {
        ApplyError::Io {
            path: stage.path().to_path_buf(),
            source: io::Error::other(err.to_string()),
        }
    })?;
    stage.finish(want)
}

pub fn stage_delta(
    stage_root: &Path,
    basis: Option<&Path>,
    delta: &[u8],
    want: ContentHash,
) -> Result<VerifiedContent, ApplyError> {
    stage_delta_reader(
        stage_root,
        basis,
        delta.len() as u64,
        stage_root,
        io::Cursor::new(delta),
        want,
    )
}

pub fn stage_delta_file(
    stage_root: &Path,
    basis: Option<&Path>,
    delta_path: &Path,
    want: ContentHash,
) -> Result<VerifiedContent, ApplyError> {
    let delta_file = open_nofollow_nonblock(delta_path).map_err(at(delta_path))?;
    let delta_len = delta_file.metadata().map_err(at(delta_path))?.len();
    stage_delta_reader(
        stage_root,
        basis,
        delta_len,
        delta_path,
        io::BufReader::new(delta_file),
        want,
    )
}

/// Expected on-disk state for a conditional filesystem mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectedEntry {
    /// Regular file or symlink: must match kind, size, mtime, permission bits,
    /// and verified BLAKE3 content hash.
    Exact(FileMetadata),
    /// Exact match against a [`FileNode`] hash.
    #[allow(dead_code)]
    ExactNode(FileNode),
    /// Directory: POSIX mutates a directory's mtime whenever children are added
    /// or removed, so disk validation checks entry kind and permission bits
    /// (plus actual emptiness on destructive removal / type change).
    Dir { mode: u32 },
}

impl ExpectedEntry {
    pub fn from_meta(meta: &FileMetadata) -> Self {
        if meta.is_dir() {
            Self::Dir { mode: meta.mode() }
        } else {
            Self::Exact(meta.clone())
        }
    }

    pub fn expects_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    pub fn matches(&self, observed: &VerifiedMetadata) -> bool {
        match self {
            Self::Exact(want) => match (want, observed.as_meta()) {
                (
                    FileMetadata::File {
                        size: w_size,
                        mtime_ns: w_mtime,
                        mode: w_mode,
                        content_hash: w_hash,
                    },
                    FileMetadata::File {
                        size: o_size,
                        mtime_ns: o_mtime,
                        mode: o_mode,
                        content_hash: o_hash,
                    },
                ) => {
                    w_size == o_size
                        && w_mtime == o_mtime
                        && (w_mode & 0o7777) == (o_mode & 0o7777)
                        && w_hash == o_hash
                }
                (
                    FileMetadata::Symlink {
                        size: w_size,
                        mtime_ns: w_mtime,
                        content_hash: w_hash,
                        ..
                    },
                    FileMetadata::Symlink {
                        size: o_size,
                        mtime_ns: o_mtime,
                        content_hash: o_hash,
                        ..
                    },
                ) => w_size == o_size && w_mtime == o_mtime && w_hash == o_hash,
                (FileMetadata::Dir { mode: w_mode, .. }, FileMetadata::Dir { mode: o_mode, .. }) => {
                    (w_mode & 0o7777) == (o_mode & 0o7777)
                }
                _ => false,
            },
            Self::ExactNode(want) => observed.file_node() == *want,
            Self::Dir { mode } => {
                observed.is_dir() && (observed.mode() & 0o7777) == (*mode & 0o7777)
            }
        }
    }
}

/// Prepared target entry for a filesystem mutation.
pub(crate) enum PreparedEntry<'a> {
    File(LiveSource<'a>, FileMetadata),
    Symlink(LiveSource<'a>, FileMetadata),
    Dir(FileMetadata),
    MetaOnly(FileMetadata),
}

impl<'a> PreparedEntry<'a> {
    pub(crate) fn from_source(meta: FileMetadata, source: LiveSource<'a>) -> Self {
        match meta.kind() {
            EntryKind::File => Self::File(source, meta),
            EntryKind::Symlink => Self::Symlink(source, meta),
            EntryKind::Dir => Self::Dir(meta),
        }
    }

    pub(crate) fn meta(&self) -> &FileMetadata {
        match self {
            Self::File(_, m) | Self::Symlink(_, m) | Self::Dir(m) | Self::MetaOnly(m) => m,
        }
    }
}

/// Conditional or authoritative filesystem mutation executed through
/// [`PreparedMutation`].
pub(crate) enum Mutation<'a> {
    /// Conditional create: succeeds only if nothing exists at `path` on disk
    /// and all ancestors are directories. Uses atomic no-replace primitives.
    Create(PreparedEntry<'a>),
    /// Conditional replace: succeeds only if `path` currently matches `expected`
    /// on disk (and, when replacing a directory with a non-directory, that
    /// directory is empty on disk). Preserves the displaced entry until validated
    /// and committed.
    Replace {
        expected: ExpectedEntry,
        new: PreparedEntry<'a>,
    },
    /// Conditional remove: succeeds only if `path` currently matches `expected`
    /// on disk (and, for directories, is empty via atomic `rmdir`).
    Remove { expected: ExpectedEntry },
    /// Authoritative install (slave apply or master recovery). Displaces any
    /// pre-existing entry into [`ValidatedMutation::displaced`] so callers can
    /// inspect and sidecar the exact displaced entry before committing.
    ForceInstall(PreparedEntry<'a>),
    /// Authoritative remove (slave delete or master recovery delete). Moves any
    /// existing entry into [`ValidatedMutation::displaced`] (or fails with
    /// `Diverged(NonEmptyDir)` when `recursive == false` and the directory is
    /// non-empty).
    ForceRemove { recursive: bool },
}

/// Verified disk state observed when a conditional mutation detects divergence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedEntry {
    Absent,
    Present(VerifiedMetadata),
    NonEmptyDir(VerifiedMetadata),
    NonDirAncestor,
    Unreadable,
}

impl ObservedEntry {
    pub fn from_observation(obs: Observation) -> Self {
        match obs {
            Observation::Absent => Self::Absent,
            Observation::Present(meta) => Self::Present(meta),
            Observation::Unreadable => Self::Unreadable,
        }
    }

    pub fn into_meta(self) -> Option<FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.into_inner()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
    }
}

/// Operational role of a root directory during startup recovery (`prepare_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootRole {
    /// Master central root: restores missing `RestoreIfMissing` targets and
    /// never creates `.arborsync-conflicts/`.
    Master,
    /// Slave checkout root: rescues `PreserveAsConflict` entries into
    /// `.arborsync-conflicts/` before wiping disposable `.arborsync-tmp/` files.
    Slave,
}

/// Crash-recovery disposition recorded durably alongside a displaced entry in
/// `{root}/.arborsync-tmp/displaced/` *before* the live entry is displaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DisplacedDisposition {
    /// Slave steady-state mutation (sidecars enabled): on crash recovery,
    /// rescue into `{root}/.arborsync-conflicts/` using `canonical_path`.
    PreserveAsConflict { canonical_path: CanonicalPath },
    /// Master conditional mutation: on crash recovery before redb commits,
    /// restore back to `target_rel` via `rename_noreplace` if absent.
    RestoreIfMissing,
    /// Explicitly disposable entry (Master recovery, Slave `suppress_sidecar`,
    /// `restore.rs`, etc.): lives in disposable `.arborsync-tmp/` with no
    /// durable `.record`, and may be cleaned up on `Drop` unless rollback failed.
    DisposableTrash,
}

impl DisplacedDisposition {
    fn is_recoverable(&self) -> bool {
        !matches!(self, Self::DisposableTrash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DisplacedRecordV1 {
    version: u8,
    entry_name: String,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    staged_ino: Option<(u64, u64)>,
    disposition: DisplacedDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DisplacedRecord {
    version: u8,
    mutation_id: MutationId,
    entry_name: String,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    /// `(dev, ino)` of the freshly staged replacement before an atomic exchange
    /// (or non-exchange replace). If a crash happens before the swap executes,
    /// `entry_path` still has this `(dev, ino)` and startup recovery knows the
    /// swap never took place.
    staged_ino: Option<(u64, u64)>,
    /// Expected installed metadata of the uncommitted incoming entry. Used on
    /// startup recovery to prove `target` was not modified after a post-swap
    /// crash before swapping the displaced entry back.
    staged_meta: Option<FileMetadata>,
    /// Expected previous entry for conditional Master `Replace` / `Remove`.
    expected_previous: Option<ExpectedEntry>,
    disposition: DisplacedDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedDisplacedRecord {
    mutation_id: Option<MutationId>,
    entry_name: String,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<FileMetadata>,
    #[allow(dead_code)]
    expected_previous: Option<ExpectedEntry>,
    disposition: DisplacedDisposition,
}

fn decode_displaced_record(raw: &[u8]) -> Result<DecodedDisplacedRecord, String> {
    match raw.first().copied() {
        Some(DISPLACED_RECORD_VERSION) => {
            let (rec, consumed): (DisplacedRecord, usize) =
                bincode::serde::decode_from_slice(raw, bincode::config::standard())
                    .map_err(|err| format!("decode v2 displaced record: {err}"))?;
            if rec.version != DISPLACED_RECORD_VERSION || consumed != raw.len() {
                return Err("corrupt v2 displaced record framing".into());
            }
            Ok(DecodedDisplacedRecord {
                mutation_id: Some(rec.mutation_id),
                entry_name: rec.entry_name,
                target_rel: rec.target_rel,
                orig_dir_mode: rec.orig_dir_mode,
                staged_ino: rec.staged_ino,
                staged_meta: rec.staged_meta,
                expected_previous: rec.expected_previous,
                disposition: rec.disposition,
            })
        }
        Some(DISPLACED_RECORD_VERSION_V1) => {
            let (rec, consumed): (DisplacedRecordV1, usize) =
                bincode::serde::decode_from_slice(raw, bincode::config::standard())
                    .map_err(|err| format!("decode v1 displaced record: {err}"))?;
            if rec.version != DISPLACED_RECORD_VERSION_V1 || consumed != raw.len() {
                return Err("corrupt v1 displaced record framing".into());
            }
            Ok(DecodedDisplacedRecord {
                mutation_id: None,
                entry_name: rec.entry_name,
                target_rel: rec.target_rel,
                orig_dir_mode: rec.orig_dir_mode,
                staged_ino: rec.staged_ino,
                staged_meta: None,
                expected_previous: None,
                disposition: rec.disposition,
            })
        }
        Some(other) => Err(format!("unsupported displaced record version {other}")),
        None => Err("empty displaced record".into()),
    }
}

fn kind_from_metadata(md: &fs::Metadata) -> io::Result<EntryKind> {
    let ft = md.file_type();
    if ft.is_symlink() {
        Ok(EntryKind::Symlink)
    } else if ft.is_dir() {
        Ok(EntryKind::Dir)
    } else if ft.is_file() {
        Ok(EntryKind::File)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported entry kind",
        ))
    }
}

/// Captured inode + content/metadata identity of a live entry installed or
/// modified by a mutation. Verified during rollback (after isolating the entry
/// where possible) so neither replacement nor in-place mutation by a concurrent
/// external writer is ever clobbered or discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetIdentity {
    dev: u64,
    ino: u64,
    kind: EntryKind,
    expected: Option<ExpectedEntry>,
}

impl TargetIdentity {
    fn from_metadata_and_expected(
        md: &fs::Metadata,
        expected: Option<ExpectedEntry>,
    ) -> io::Result<Self> {
        Ok(Self {
            dev: md.dev(),
            ino: md.ino(),
            kind: kind_from_metadata(md)?,
            expected,
        })
    }

    fn of_dir(path: &Path) -> io::Result<Self> {
        let md = fs::symlink_metadata(path)?;
        if !md.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected directory for TargetIdentity::of_dir",
            ));
        }
        Ok(Self {
            dev: md.dev(),
            ino: md.ino(),
            kind: EntryKind::Dir,
            expected: Some(ExpectedEntry::Dir { mode: md.mode() }),
        })
    }

    /// Capture `(TargetIdentity, actual_staged_meta)` for a freshly staged
    /// entry. For files and symlinks, reads the actual kernel-stored `mtime_ns`
    /// and `mode` while reusing the already-verified `content_hash`. For
    /// directories, `actual_staged_meta` carries the intended target metadata
    /// while `TargetIdentity.expected` starts at the staged directory's mode
    /// (updated after `apply_mode_and_mtime` in `finish_applied`).
    fn for_staged(path: &Path, meta: &FileMetadata) -> io::Result<(Self, FileMetadata)> {
        let md = fs::symlink_metadata(path)?;
        let kind = kind_from_metadata(&md)?;
        let (expected, actual_meta) = match meta {
            FileMetadata::File { content_hash, .. } => {
                let actual = FileMetadata::file(
                    md.len(),
                    mtime_ns_from_md(&md),
                    md.mode(),
                    *content_hash,
                );
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Symlink {
                size, content_hash, ..
            } => {
                let actual = FileMetadata::symlink(
                    *size,
                    mtime_ns_from_md(&md),
                    meta::SYMLINK_MODE,
                    *content_hash,
                );
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Dir { .. } => (ExpectedEntry::Dir { mode: md.mode() }, meta.clone()),
        };
        Ok((
            Self {
                dev: md.dev(),
                ino: md.ino(),
                kind,
                expected: Some(expected),
            },
            actual_meta,
        ))
    }

    fn of_path_verified(path: &Path) -> io::Result<Self> {
        let md = fs::symlink_metadata(path)?;
        let kind = kind_from_metadata(&md)?;
        let expected = if kind == EntryKind::Dir {
            Some(ExpectedEntry::Dir { mode: md.mode() })
        } else {
            match observe_path_once_stable(path)? {
                StableObservation::Present(v) => Some(ExpectedEntry::from_meta(v.as_meta())),
                StableObservation::Absent
                | StableObservation::Unreadable
                | StableObservation::ConcurrentlyMutated => None,
            }
        };
        Ok(Self {
            dev: md.dev(),
            ino: md.ino(),
            kind,
            expected,
        })
    }

    fn refresh_dir_mode(&mut self, path: &Path) {
        if self.kind != EntryKind::Dir {
            return;
        }
        if let Ok(md) = fs::symlink_metadata(path) {
            if md.dev() == self.dev && md.ino() == self.ino && md.file_type().is_dir() {
                self.expected = Some(ExpectedEntry::Dir { mode: md.mode() });
            }
        }
    }

    fn refresh_after_meta_update(
        &mut self,
        path: &Path,
        new_meta: &FileMetadata,
    ) -> io::Result<()> {
        let md = fs::symlink_metadata(path)?;
        if !self.matches_inode(&md) {
            return Ok(());
        }
        self.expected = Some(match new_meta {
            FileMetadata::Dir { .. } => ExpectedEntry::Dir { mode: md.mode() },
            FileMetadata::File { content_hash, .. } => ExpectedEntry::Exact(FileMetadata::file(
                md.len(),
                mtime_ns_from_md(&md),
                md.mode(),
                *content_hash,
            )),
            FileMetadata::Symlink {
                size, content_hash, ..
            } => ExpectedEntry::Exact(FileMetadata::symlink(
                *size,
                mtime_ns_from_md(&md),
                meta::SYMLINK_MODE,
                *content_hash,
            )),
        });
        Ok(())
    }

    fn matches_inode(&self, md: &fs::Metadata) -> bool {
        md.dev() == self.dev
            && md.ino() == self.ino
            && kind_from_metadata(md).ok() == Some(self.kind)
    }

    fn matches_path_verified(
        &self,
        path: &Path,
        orig_dir_mode: Option<u32>,
        require_empty_dir: bool,
    ) -> io::Result<bool> {
        let md = match fs::symlink_metadata(path) {
            Ok(md) => md,
            Err(err) if meta::is_absent_err(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
        if !self.matches_inode(&md) {
            return Ok(false);
        }
        if self.kind == EntryKind::Dir {
            if require_empty_dir {
                match dir_is_empty(path) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(err) => return Err(apply_err_into_io(err)),
                }
            }
            if let Some(expected) = &self.expected {
                let effective_mode = orig_dir_mode.unwrap_or_else(|| md.mode());
                let verified = VerifiedMetadata::from_disk(FileMetadata::directory(
                    mtime_ns_from_md(&md),
                    effective_mode,
                ));
                return Ok(expected.matches(&verified));
            }
            return Ok(true);
        }
        let Some(expected) = &self.expected else {
            return Ok(true);
        };
        if self.kind == EntryKind::File && (md.mode() & 0o400) == 0 {
            let orig_mode = md.mode();
            let widened = (orig_mode & 0o7777) | 0o400;
            fs::set_permissions(path, Permissions::from_mode(widened))?;
            let obs_res = observe_path_once_stable(path);
            let _ = fs::set_permissions(path, Permissions::from_mode(orig_mode & 0o7777));
            return Ok(match obs_res? {
                StableObservation::Present(v) => match v.as_meta() {
                    FileMetadata::File {
                        size,
                        mtime_ns,
                        content_hash,
                        ..
                    } => {
                        let restored = VerifiedMetadata::from_disk(FileMetadata::file(
                            *size,
                            *mtime_ns,
                            orig_mode,
                            *content_hash,
                        ));
                        expected.matches(&restored)
                    }
                    _ => false,
                },
                StableObservation::Absent
                | StableObservation::Unreadable
                | StableObservation::ConcurrentlyMutated => false,
            });
        }
        Ok(match observe_path_once_stable(path)? {
            StableObservation::Present(v) => expected.matches(&v),
            StableObservation::Absent
            | StableObservation::Unreadable
            | StableObservation::ConcurrentlyMutated => false,
        })
    }
}

/// An entry that was atomically displaced out of the live namespace.
///
/// Recoverable dispositions (`PreserveAsConflict`, `RestoreIfMissing`) live in
/// `{root}/.arborsync-tmp/displaced/{id}.entry` paired with a durable
/// `{id}.record` written and fsynced *before* displacement. They are NEVER
/// deleted on [`Drop`]: only [`CommittedMutation::reclaim`],
/// [`CommittedMutation::into_trash_path`], or a successful rollback may dispose
/// of them. Dropping without commit/rollback logs a warning and leaves both
/// files intact on disk for startup recovery.
pub struct DisplacedEntry {
    root: PathBuf,
    entry_path: PathBuf,
    record_path: Option<PathBuf>,
    record: Option<Box<DisplacedRecord>>,
    /// Original mode bits if a read-only/unreadable directory was widened to
    /// allow moving or swapping it out of the live tree.
    orig_dir_mode: Option<u32>,
    disposition: DisplacedDisposition,
    retained: bool,
    /// Set when rollback fails so even a `DisposableTrash` entry is preserved
    /// on disk rather than deleted by `Drop`.
    preserve_on_drop: bool,
}

impl DisplacedEntry {
    fn new(
        root: &Path,
        entry_path: PathBuf,
        record_path: Option<PathBuf>,
        record: Option<DisplacedRecord>,
        orig_dir_mode: Option<u32>,
        disposition: DisplacedDisposition,
    ) -> Self {
        Self {
            root: root.to_path_buf(),
            entry_path,
            record_path,
            record: record.map(Box::new),
            orig_dir_mode,
            disposition,
            retained: true,
            preserve_on_drop: false,
        }
    }

    pub fn entry_path(&self) -> &Path {
        &self.entry_path
    }

    pub(crate) fn mutation_id(&self) -> Option<MutationId> {
        self.record.as_ref().map(|r| r.mutation_id)
    }

    fn is_dir(&self) -> bool {
        fs::symlink_metadata(&self.entry_path).is_ok_and(|md| md.file_type().is_dir())
    }

    /// Restore this displaced entry back to an absent `target` via atomic
    /// `rename_noreplace`. On `EEXIST` or I/O error, retains the displaced entry
    /// on disk and returns a descriptive [`RollbackError`].
    fn restore_noreplace_or_retain(&mut self, target: &Path) -> Result<(), RollbackError> {
        let is_dir = self.is_dir();
        match rename_noreplace_with_dir_widen(&self.entry_path, target, is_dir) {
            Ok(_) => {
                if let Some(orig_mode) = self.orig_dir_mode {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig_mode & 0o7777));
                }
                self.mark_restored();
                Ok(())
            }
            Err(err) if is_exists_err(&err) => {
                let retained = self.retain_on_disk();
                Err(rollback_target_changed(target.to_path_buf(), Some(retained)))
            }
            Err(err) => {
                let retained = self.retain_on_disk();
                Err(rollback_io(target.to_path_buf(), err, Some(retained)))
            }
        }
    }

    fn update_record_orig_dir_mode(&mut self, mode: u32) {
        self.orig_dir_mode = Some(mode);
        let (Some(record_path), Some(record)) = (&self.record_path, &mut self.record) else {
            return;
        };
        let Some(displaced_dir) = record_path.parent() else {
            return;
        };
        record.orig_dir_mode = Some(mode);
        if let Err(err) = write_displaced_record(displaced_dir, record_path, record) {
            log::warn!(
                "failed to update displaced record {}: {err}",
                record_path.display()
            );
        }
    }

    /// Fully observe the displaced entry on disk without reusing cached hashes,
    /// retrying briefly if an external open fd / hard link mutates a regular
    /// file mid-read. If the displaced directory had to be widened during
    /// displacement, its original mode bits are reported.
    pub fn observe(&self) -> io::Result<Observation> {
        let obs = observe_path_stable(&self.entry_path, 3)?;
        Ok(self.apply_orig_dir_mode(obs))
    }

    /// Single-pass verified observation for conditional `Replace`/`Remove`
    /// validation. Detects concurrent mutation via an external open fd or hard
    /// link (`nlink > 1`) across the BLAKE3 hash read.
    fn observe_for_validation(&self) -> io::Result<StableObservation> {
        let obs = observe_path_once_stable(&self.entry_path)?;
        Ok(match obs {
            StableObservation::Present(meta) => {
                match self.apply_orig_dir_mode(Observation::Present(meta)) {
                    Observation::Present(restored) => StableObservation::Present(restored),
                    Observation::Absent => StableObservation::Absent,
                    Observation::Unreadable => StableObservation::Unreadable,
                }
            }
            other => other,
        })
    }

    fn apply_orig_dir_mode(&self, obs: Observation) -> Observation {
        match (obs, self.orig_dir_mode) {
            (Observation::Present(meta), Some(orig_mode)) if meta.is_dir() => {
                let restored_mode = (meta.mode() & !0o7777) | (orig_mode & 0o7777);
                Observation::Present(VerifiedMetadata::from_disk(FileMetadata::directory(
                    meta.as_meta().mtime_ns(),
                    restored_mode,
                )))
            }
            (other, _) => other,
        }
    }

    fn retain_on_disk(&mut self) -> PathBuf {
        self.preserve_on_drop = true;
        self.entry_path.clone()
    }

    fn clear_record_file(&mut self, sync_dir_now: bool) -> Result<(), ApplyError> {
        let Some(record_path) = self.record_path.take() else {
            return Ok(());
        };
        match fs::remove_file(&record_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                self.record_path = Some(record_path.clone());
                return Err(at(&record_path)(err));
            }
        }
        if sync_dir_now {
            if let Some(dir) = record_path.parent() {
                sync_dir(dir, None)?;
            }
        }
        Ok(())
    }

    fn mark_restored(&mut self) {
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        if let Err(err) = self.clear_record_file(false) {
            log::warn!("failed to remove restored displaced record: {err}");
        }
        if let Some(dir) = displaced_dir {
            let _ = fs::remove_dir(dir);
        }
        self.retained = false;
        self.entry_path.clear();
    }

    /// Remove `entry_path`, delete and fsync the durable `.record`, and prune
    /// an empty `displaced/` directory. Callable ONLY from
    /// [`CommittedMutation::reclaim`] (or rollback of our own verified
    /// replacement) after durable completion.
    fn commit_reclaim(mut self) -> Result<(), ApplyError> {
        let has_record = self.record_path.is_some();
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let path = std::mem::take(&mut self.entry_path);
        if !path.as_os_str().is_empty() {
            if let Err(err) = remove_path_tree(&path, false, true) {
                self.entry_path = path;
                return Err(err);
            }
        }
        self.retained = false;
        self.clear_record_file(has_record)?;
        if let Some(dir) = displaced_dir {
            let _ = fs::remove_dir(dir);
        }
        Ok(())
    }

    /// Authorize background trash reclamation after redb has committed: deletes
    /// the `.record`, syncs `displaced/`, and moves `entry_path` into
    /// disposable `.arborsync-tmp/trash-*` so a subsequent crash-restart wipes
    /// it without resurrecting the deleted path.
    fn into_committed_trash(mut self) -> Result<PathBuf, ApplyError> {
        if self.record_path.is_some() {
            let displaced_dir = self
                .record_path
                .as_ref()
                .and_then(|p| p.parent().map(Path::to_path_buf));
            let trash_dst = tmp_path(&self.root, "trash-")?;
            rename_with_dir_widen(&self.entry_path, &trash_dst)?;
            self.clear_record_file(true)?;
            if let Some(dir) = displaced_dir {
                let _ = fs::remove_dir(dir);
            }
            self.retained = false;
            self.entry_path.clear();
            Ok(trash_dst)
        } else {
            self.retained = false;
            Ok(std::mem::take(&mut self.entry_path))
        }
    }
}

impl Drop for DisplacedEntry {
    fn drop(&mut self) {
        if !self.retained || self.entry_path.as_os_str().is_empty() {
            return;
        }
        if self.disposition.is_recoverable() || self.preserve_on_drop {
            log::warn!(
                "displaced entry retained on disk without commit or rollback: {}",
                self.entry_path.display()
            );
            return;
        }
        if let Some(record) = self.record_path.take() {
            let _ = fs::remove_file(record);
        }
        let _ = remove_path_tree(&self.entry_path, false, true);
    }
}

fn displaced_dir_for(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join(DISPLACED_SUBDIR)
}

fn write_displaced_record(
    displaced_dir: &Path,
    record_path: &Path,
    record: &DisplacedRecord,
) -> Result<(), ApplyError> {
    let encoded = bincode::serde::encode_to_vec(record, bincode::config::standard()).map_err(
        |err| ApplyError::Io {
            path: record_path.to_path_buf(),
            source: io::Error::other(format!("encode displaced record: {err}")),
        },
    )?;
    let tmp_name = format!(
        ".{}.tmp",
        record_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record")
    );
    let mut tmp = TempFile(displaced_dir.join(tmp_name));
    let mut file = open_new_nofollow(tmp.path())?;
    file.write_all(&encoded).map_err(at(tmp.path()))?;
    file.sync_all().map_err(at(tmp.path()))?;
    drop(file);
    fs::rename(tmp.path(), record_path).map_err(at(record_path))?;
    tmp.disarm();
    sync_dir(displaced_dir, None)
}

fn mtime_ns_from_md(md: &fs::Metadata) -> i64 {
    let total = i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec());
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn hash_open_file_counted(file: &mut File) -> io::Result<(ContentHash, u64)> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((ContentHash::from_bytes(*hasher.finalize().as_bytes()), total))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StableObservation {
    Absent,
    Unreadable,
    Present(VerifiedMetadata),
    /// An external writer holding an open fd or hard link mutated the entry
    /// concurrently during observation.
    ConcurrentlyMutated,
}

fn observe_path_once_stable(path: &Path) -> io::Result<StableObservation> {
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    let ft = md.file_type();
    if ft.is_symlink() {
        let link_mtime_ns = mtime_ns_from_md(&md);
        return match fs::read_link(path) {
            Ok(target) => {
                let bytes = target.as_os_str().as_bytes();
                Ok(StableObservation::Present(VerifiedMetadata::from_disk(
                    FileMetadata::symlink(
                        bytes.len() as u64,
                        link_mtime_ns,
                        meta::SYMLINK_MODE,
                        hash_bytes(bytes),
                    ),
                )))
            }
            Err(err) if meta::is_absent_err(&err) => Ok(StableObservation::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                Ok(StableObservation::Unreadable)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(StableObservation::ConcurrentlyMutated)
            }
            Err(err) => Err(err),
        };
    }
    if ft.is_dir() {
        return Ok(StableObservation::Present(VerifiedMetadata::from_disk(
            FileMetadata::directory(mtime_ns_from_md(&md), md.mode()),
        )));
    }
    if !ft.is_file() {
        return Ok(StableObservation::Unreadable);
    }

    let (mut file, before) = match meta::open_regular_nofollow(path) {
        Ok(pair) => pair,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableObservation::Unreadable);
        }
        Err(err)
            if err.kind() == io::ErrorKind::InvalidInput
                || matches!(
                    err.raw_os_error(),
                    Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                ) =>
        {
            return Ok(StableObservation::ConcurrentlyMutated);
        }
        Err(err) => return Err(err),
    };
    let (hash, read_len) = match hash_open_file_counted(&mut file) {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    let after = file.metadata()?;
    let mutated = read_len != before.len()
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
        || after.mode() != before.mode();
    if mutated {
        log::warn!(
            "regular file {} (nlink={}) mutated via external open fd or hard link during verification",
            path.display(),
            after.nlink()
        );
        return Ok(StableObservation::ConcurrentlyMutated);
    }
    Ok(StableObservation::Present(VerifiedMetadata::from_disk(
        FileMetadata::file(before.len(), mtime_ns_from_md(&before), before.mode(), hash),
    )))
}

fn observe_path_stable(path: &Path, max_retries: usize) -> io::Result<Observation> {
    for _ in 0..=max_retries {
        match observe_path_once_stable(path)? {
            StableObservation::Absent => return Ok(Observation::Absent),
            StableObservation::Unreadable => return Ok(Observation::Unreadable),
            StableObservation::Present(meta) => return Ok(Observation::Present(meta)),
            StableObservation::ConcurrentlyMutated => continue,
        }
    }
    Ok(Observation::Unreadable)
}

enum RollbackPlan {
    None,
    RemoveCreated {
        root: PathBuf,
        target: PathBuf,
        installed: TargetIdentity,
        created_parents: Vec<PathBuf>,
    },
    RestoreDisplaced {
        target: PathBuf,
        /// `Some(id)` when `target` was replaced by a new entry; `None` when
        /// `target` was removed (so `target` must still be absent).
        installed: Option<TargetIdentity>,
    },
    RestoreRootChildren {
        root: PathBuf,
    },
    RecreateEmptyDir {
        target: PathBuf,
        orig: FileMetadata,
    },
    RestoreMeta {
        target: PathBuf,
        installed: TargetIdentity,
        orig: FileMetadata,
    },
    UndoRename {
        from: PathBuf,
        to: PathBuf,
        installed_to: TargetIdentity,
        orig_from: Option<FileMetadata>,
        created_parents: Vec<PathBuf>,
    },
}

fn rollback_io(
    path: PathBuf,
    source: io::Error,
    retained_displaced: Option<PathBuf>,
) -> RollbackError {
    log::warn!(
        "rollback I/O failure at {}: {source} (retained displaced: {retained_displaced:?})",
        path.display()
    );
    RollbackError::Io {
        path,
        source,
        retained_displaced,
    }
}

fn rollback_target_changed(
    target: PathBuf,
    retained_displaced: Option<PathBuf>,
) -> RollbackError {
    log::warn!(
        "rollback aborted at {}: concurrent writer changed target (retained displaced: {retained_displaced:?})",
        target.display()
    );
    RollbackError::TargetChanged {
        target,
        retained_displaced,
    }
}

fn retain_isolated_in_displaced(root: &Path, isolated: &Path) -> PathBuf {
    let dir = displaced_dir_for(root);
    if fs::create_dir_all(&dir).is_ok() {
        let kept = dir.join(format!("{}.entry", unique_tmp_name("rb-retained-")));
        if rename_with_dir_widen(isolated, &kept).is_ok() {
            let _ = sync_dir(&dir, None);
            return kept;
        }
    }
    isolated.to_path_buf()
}

fn execute_rollback(
    plan: RollbackPlan,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    match plan {
        RollbackPlan::None => Ok(()),
        RollbackPlan::RemoveCreated {
            root,
            target,
            installed,
            created_parents,
        } => rollback_remove_created(root, target, installed, created_parents),
        RollbackPlan::RestoreDisplaced { target, installed } => {
            let Some(d) = displaced.take() else {
                return Ok(());
            };
            rollback_restore_displaced(target, installed, d)
        }
        RollbackPlan::RestoreRootChildren { root } => {
            let Some(d) = displaced.take() else {
                return Ok(());
            };
            rollback_restore_root_children(root, d)
        }
        RollbackPlan::RecreateEmptyDir { target, orig } => {
            let _widen = widen_parent(&target).ok().flatten();
            match fs::create_dir(&target) {
                Ok(()) => {
                    let _ = apply_mode_and_mtime(&target, &orig);
                    Ok(())
                }
                Err(err) if is_exists_err(&err) => Err(rollback_target_changed(target, None)),
                Err(err) => Err(rollback_io(target, err, None)),
            }
        }
        RollbackPlan::RestoreMeta {
            target,
            installed,
            orig,
        } => {
            match installed.matches_path_verified(&target, None, false) {
                Ok(true) => {}
                Ok(false) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, err, None)),
            }
            restore_entry_meta(&target, &orig)
                .map_err(|err| rollback_io(target, apply_err_into_io(err), None))
        }
        RollbackPlan::UndoRename {
            from,
            to,
            installed_to,
            orig_from,
            created_parents,
        } => rollback_undo_rename(from, to, installed_to, orig_from, created_parents, displaced),
    }
}

fn rollback_remove_created(
    root: PathBuf,
    target: PathBuf,
    installed: TargetIdentity,
    created_parents: Vec<PathBuf>,
) -> Result<(), RollbackError> {
    if installed.kind == EntryKind::Dir {
        match fs::symlink_metadata(&target) {
            Err(err) if meta::is_absent_err(&err) => {
                cleanup_empty_parents(&created_parents);
                return Ok(());
            }
            Err(err) => return Err(rollback_io(target, err, None)),
            Ok(md) => {
                if !installed.matches_inode(&md) {
                    return Err(rollback_target_changed(target, None));
                }
                if let Some(expected) = &installed.expected {
                    let verified = VerifiedMetadata::from_disk(FileMetadata::directory(
                        mtime_ns_from_md(&md),
                        md.mode(),
                    ));
                    if !expected.matches(&verified) {
                        return Err(rollback_target_changed(target, None));
                    }
                }
            }
        }
        let _widen = widen_parent(&target).ok().flatten();
        match fs::remove_dir(&target) {
            Ok(()) => {}
            Err(err) if meta::is_absent_err(&err) => {}
            Err(err) if is_not_empty_err(&err) => {
                return Err(rollback_target_changed(target, None));
            }
            Err(err) => return Err(rollback_io(target, err, None)),
        }
        cleanup_empty_parents(&created_parents);
        return Ok(());
    }

    // Fast pre-check so we do not flicker an already-replaced inode.
    match fs::symlink_metadata(&target) {
        Err(err) if meta::is_absent_err(&err) => {
            cleanup_empty_parents(&created_parents);
            return Ok(());
        }
        Err(err) => return Err(rollback_io(target, err, None)),
        Ok(md) => {
            if !installed.matches_inode(&md) {
                return Err(rollback_target_changed(target, None));
            }
        }
    }

    // Isolate-first, validate-second: move `target` out of the live namespace
    // before verifying its inode, metadata, and BLAKE3 content hash so a
    // concurrent in-place write or replacement can never be discarded.
    let _widen = widen_parent(&target).ok().flatten();
    let isolated = match tmp_path(&root, "rb-check-") {
        Ok(p) => p,
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    };
    match rename_with_dir_widen(&target, &isolated) {
        Ok(_) => {}
        Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {
            cleanup_empty_parents(&created_parents);
            return Ok(());
        }
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    }

    match installed.matches_path_verified(&isolated, None, false) {
        Ok(true) => {
            let _ = remove_path_tree(&isolated, false, true);
            cleanup_empty_parents(&created_parents);
            Ok(())
        }
        Ok(false) => {
            let isolated_is_dir =
                fs::symlink_metadata(&isolated).is_ok_and(|md| md.file_type().is_dir());
            match rename_noreplace_with_dir_widen(&isolated, &target, isolated_is_dir) {
                Ok(_) => Err(rollback_target_changed(target, None)),
                Err(err) if is_exists_err(&err) => {
                    let kept = retain_isolated_in_displaced(&root, &isolated);
                    Err(rollback_target_changed(target, Some(kept)))
                }
                Err(err) => {
                    let kept = retain_isolated_in_displaced(&root, &isolated);
                    Err(rollback_io(target, err, Some(kept)))
                }
            }
        }
        Err(err) => {
            let isolated_is_dir =
                fs::symlink_metadata(&isolated).is_ok_and(|md| md.file_type().is_dir());
            let kept = match rename_noreplace_with_dir_widen(&isolated, &target, isolated_is_dir) {
                Ok(_) => None,
                Err(_) => Some(retain_isolated_in_displaced(&root, &isolated)),
            };
            Err(rollback_io(target, err, kept))
        }
    }
}

fn rollback_restore_displaced(
    target: PathBuf,
    installed: Option<TargetIdentity>,
    mut d: DisplacedEntry,
) -> Result<(), RollbackError> {
    let _widen = widen_parent(&target).ok().flatten();
    let Some(expected_id) = installed else {
        return d.restore_noreplace_or_retain(&target);
    };
    // Fast pre-check so we do not flicker an already-replaced inode.
    match fs::symlink_metadata(&target) {
        Ok(md) if expected_id.matches_inode(&md) => {}
        Ok(_) => {
            let retained = d.retain_on_disk();
            return Err(rollback_target_changed(target, Some(retained)));
        }
        Err(err) if meta::is_absent_err(&err) => {
            let retained = d.retain_on_disk();
            return Err(rollback_target_changed(target, Some(retained)));
        }
        Err(err) => {
            let retained = d.retain_on_disk();
            return Err(rollback_io(target, err, Some(retained)));
        }
    }

    // Isolate-first, validate-second: atomically swap `d.entry_path` <-> `target`
    // and validate the now-isolated ex-target against `expected_id` (inode +
    // content hash + metadata + emptiness for dirs) before discarding it.
    match exchange_with_dir_widen(&d.entry_path, &target) {
        Ok((true, swapped_orig_mode)) => {
            match expected_id.matches_path_verified(&d.entry_path, swapped_orig_mode, true) {
                Ok(true) => {
                    if let Some(orig_mode) = d.orig_dir_mode {
                        let _ = fs::set_permissions(
                            &target,
                            Permissions::from_mode(orig_mode & 0o7777),
                        );
                    }
                    // `d.entry_path` now holds our verified, unmodified replacement; reclaim it.
                    if let Err(err) = d.commit_reclaim() {
                        log::warn!(
                            "rollback restored {} but failed to clean discarded replacement: {err}",
                            target.display()
                        );
                    }
                    Ok(())
                }
                Ok(false) => {
                    // External writer modified `target` in place (or raced) — swap right back
                    // so BOTH the live modification and the displaced original are preserved!
                    match exchange_with_dir_widen(&d.entry_path, &target) {
                        Ok((true, _)) => {
                            if let Some(orig_mode) = swapped_orig_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            let retained = d.retain_on_disk();
                            Err(rollback_target_changed(target, Some(retained)))
                        }
                        Ok((false, _)) => {
                            let retained = d.retain_on_disk();
                            Err(rollback_target_changed(target, Some(retained)))
                        }
                        Err(swap_err) => {
                            let retained = d.retain_on_disk();
                            Err(rollback_io(
                                target,
                                apply_err_into_io(swap_err),
                                Some(retained),
                            ))
                        }
                    }
                }
                Err(err) => {
                    if let Ok((true, _)) = exchange_with_dir_widen(&d.entry_path, &target) {
                        if let Some(orig_mode) = swapped_orig_mode {
                            let _ = fs::set_permissions(
                                &target,
                                Permissions::from_mode(orig_mode & 0o7777),
                            );
                        }
                    }
                    let retained = d.retain_on_disk();
                    Err(rollback_io(target, err, Some(retained)))
                }
            }
        }
        Ok((false, _)) => {
            // Non-exchange fallback: isolate `target` in a temp path first,
            // validate it, and only restore `d` + discard `parked` when verified.
            let parked = match tmp_path(&d.root, "rollback-check-") {
                Ok(p) => p,
                Err(err) => {
                    let retained = d.retain_on_disk();
                    return Err(rollback_io(target, apply_err_into_io(err), Some(retained)));
                }
            };
            let parked_orig_mode = match rename_with_dir_widen(&target, &parked) {
                Ok(orig) => orig,
                Err(err) => {
                    let retained = d.retain_on_disk();
                    return Err(rollback_io(target, apply_err_into_io(err), Some(retained)));
                }
            };
            match expected_id.matches_path_verified(&parked, parked_orig_mode, true) {
                Ok(true) => match d.restore_noreplace_or_retain(&target) {
                    Ok(()) => {
                        let _ = remove_path_tree(&parked, false, true);
                        Ok(())
                    }
                    Err(rb_err) => {
                        let parked_is_dir =
                            fs::symlink_metadata(&parked).is_ok_and(|md| md.file_type().is_dir());
                        if rename_noreplace_with_dir_widen(&parked, &target, parked_is_dir).is_ok()
                        {
                            if let Some(orig) = parked_orig_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig & 0o7777),
                                );
                            }
                        } else {
                            let _ = retain_isolated_in_displaced(&d.root, &parked);
                        }
                        Err(rb_err)
                    }
                },
                Ok(false) => {
                    let parked_is_dir =
                        fs::symlink_metadata(&parked).is_ok_and(|md| md.file_type().is_dir());
                    if rename_noreplace_with_dir_widen(&parked, &target, parked_is_dir).is_ok() {
                        if let Some(orig) = parked_orig_mode {
                            let _ = fs::set_permissions(
                                &target,
                                Permissions::from_mode(orig & 0o7777),
                            );
                        }
                    } else {
                        let _ = retain_isolated_in_displaced(&d.root, &parked);
                    }
                    let retained = d.retain_on_disk();
                    Err(rollback_target_changed(target, Some(retained)))
                }
                Err(err) => {
                    let parked_is_dir =
                        fs::symlink_metadata(&parked).is_ok_and(|md| md.file_type().is_dir());
                    if rename_noreplace_with_dir_widen(&parked, &target, parked_is_dir).is_ok() {
                        if let Some(orig) = parked_orig_mode {
                            let _ = fs::set_permissions(
                                &target,
                                Permissions::from_mode(orig & 0o7777),
                            );
                        }
                    } else {
                        let _ = retain_isolated_in_displaced(&d.root, &parked);
                    }
                    let retained = d.retain_on_disk();
                    Err(rollback_io(target, err, Some(retained)))
                }
            }
        }
        Err(err) => {
            let retained = d.retain_on_disk();
            Err(rollback_io(target, apply_err_into_io(err), Some(retained)))
        }
    }
}

fn rollback_restore_root_children(root: PathBuf, mut d: DisplacedEntry) -> Result<(), RollbackError> {
    let _widen = WidenParentGuard::widen_if_needed(&root).ok().flatten();
    let dir_fd = match open_dir_nofollow(d.entry_path()) {
        Ok(fd) => fd,
        Err(err) => {
            let retained = d.retain_on_disk();
            return Err(rollback_io(
                d.entry_path().to_path_buf(),
                apply_err_into_io(err),
                Some(retained),
            ));
        }
    };
    let names = match read_dir_names_fd(dir_fd.as_raw_fd(), d.entry_path()) {
        Ok(names) => names,
        Err(err) => {
            let retained = d.retain_on_disk();
            return Err(rollback_io(
                d.entry_path().to_path_buf(),
                apply_err_into_io(err),
                Some(retained),
            ));
        }
    };
    drop(dir_fd);
    let mut first_err: Option<RollbackError> = None;
    for c_name in names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src = d.entry_path().join(name);
        let dst = root.join(name);
        let is_dir = fs::symlink_metadata(&src).is_ok_and(|m| m.file_type().is_dir());
        if let Err(err) = rename_noreplace_with_dir_widen(&src, &dst, is_dir) {
            if first_err.is_none() {
                let retained = d.retain_on_disk();
                first_err = Some(if is_exists_err(&err) {
                    rollback_target_changed(dst, Some(retained))
                } else {
                    rollback_io(dst, err, Some(retained))
                });
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    let _ = d.commit_reclaim();
    Ok(())
}

fn rollback_undo_rename(
    from: PathBuf,
    to: PathBuf,
    installed_to: TargetIdentity,
    orig_from: Option<FileMetadata>,
    created_parents: Vec<PathBuf>,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    let retain_if_any =
        |d: &mut Option<DisplacedEntry>| d.as_mut().map(DisplacedEntry::retain_on_disk);
    match installed_to.matches_path_verified(&to, None, false) {
        Ok(true) => {}
        Ok(false) => {
            let retained = retain_if_any(&mut displaced);
            return Err(rollback_target_changed(to, retained));
        }
        Err(err) => {
            let retained = retain_if_any(&mut displaced);
            return Err(rollback_io(to, err, retained));
        }
    }
    let _widen_to = widen_parent(&to).ok().flatten();
    let _widen_from = widen_parent(&from).ok().flatten();
    let is_dir = installed_to.kind == EntryKind::Dir;
    let moved_orig_mode = match rename_noreplace_with_dir_widen(&to, &from, is_dir) {
        Ok(orig) => orig,
        Err(err) => {
            let retained = retain_if_any(&mut displaced);
            return if is_exists_err(&err) {
                Err(rollback_target_changed(from, retained))
            } else {
                Err(rollback_io(from, err, retained))
            };
        }
    };
    // Re-verify after moving back to `from` to catch any in-place write that
    // raced between the pre-check and `rename_noreplace`.
    if !is_dir && installed_to.expected.is_some() {
        match installed_to.matches_path_verified(&from, None, false) {
            Ok(true) => {}
            Ok(false) => {
                let _ = rename_noreplace_with_dir_widen(&from, &to, false);
                let retained = retain_if_any(&mut displaced);
                return Err(rollback_target_changed(to, retained));
            }
            Err(err) => {
                let _ = rename_noreplace_with_dir_widen(&from, &to, false);
                let retained = retain_if_any(&mut displaced);
                return Err(rollback_io(from, err, retained));
            }
        }
    }
    if let Some(orig) = &orig_from {
        let _ = restore_entry_meta(&from, orig);
    } else if let Some(orig_mode) = moved_orig_mode {
        let _ = fs::set_permissions(&from, Permissions::from_mode(orig_mode & 0o7777));
    }
    if let Some(mut d) = displaced.take() {
        d.restore_noreplace_or_retain(&to)?;
    }
    cleanup_empty_parents(&created_parents);
    Ok(())
}

fn apply_err_into_io(err: ApplyError) -> io::Error {
    match err {
        ApplyError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    }
}

/// Linear outcome of a single-path transaction stage (`prepare`, `apply`, or `validate`).
pub(crate) enum TxOutcome<T> {
    Ready(T),
    Diverged(ObservedEntry),
}

/// Linear outcome of a rename transaction stage (`prepare`, `apply`, or `validate`).
pub(crate) enum RenameOutcome<T> {
    Ready(T),
    DivergedFrom(ObservedEntry),
    DivergedTo(ObservedEntry),
}

enum PreparedAction {
    CreateDir {
        meta: FileMetadata,
    },
    CreateLeaf {
        staged: StagedEntry,
        staged_id: TargetIdentity,
    },
    MetaInPlace {
        meta: FileMetadata,
        expected: Option<ExpectedEntry>,
    },
    Replace {
        expected: ExpectedEntry,
        staged: StagedEntry,
        new_meta: FileMetadata,
        pre_verified: VerifiedMetadata,
    },
    Remove {
        expected: ExpectedEntry,
        pre_verified: VerifiedMetadata,
    },
    ForceRootDir {
        meta: FileMetadata,
    },
    ForceInstallDir {
        meta: FileMetadata,
    },
    ForceInstallLeaf {
        staged: StagedEntry,
        staged_id: TargetIdentity,
        staged_meta: FileMetadata,
    },
    ForceRemoveRoot,
    ForceRemove {
        recursive: bool,
    },
}

/// Stage 1 of a single-path filesystem mutation: validated against root
/// confinement, pre-checked against conditional expectations, and staged into
/// disposable `.arborsync-tmp/` without touching the live tree.
#[must_use]
pub(crate) struct PreparedMutation {
    root: PathBuf,
    target_rel: CanonicalPath,
    target: PathBuf,
    disposition: DisplacedDisposition,
    action: PreparedAction,
}

enum PostApplyCheck {
    None,
    DisplacedExpected { expected: ExpectedEntry },
}

/// Stage 2 of a single-path filesystem mutation: the disk change has been
/// applied, capturing the installed [`TargetIdentity`], any durably retained
/// [`DisplacedEntry`], and rollback plan. Must transition via [`Self::validate`]
/// or [`Self::rollback`].
#[must_use]
pub(crate) struct AppliedMutation {
    displaced: Option<DisplacedEntry>,
    rollback: RollbackPlan,
    check: PostApplyCheck,
}

/// Stage 3 of a filesystem mutation: post-apply validation succeeded. Exposes
/// [`Self::displaced`] for conflict preservation before committing the index,
/// [`Self::rollback`] on sidecar/index failure, and [`Self::commit`] once all
/// durable steps have succeeded.
#[must_use]
pub(crate) struct ValidatedMutation {
    displaced: Option<DisplacedEntry>,
    rollback: RollbackPlan,
}

/// Stage 4 of a filesystem mutation: produced ONLY by [`ValidatedMutation::commit`]
/// after validation, conflict preservation, and redb commitment all succeeded.
/// Only this stage authorizes reclaiming or detaching the displaced entry.
#[must_use]
pub(crate) struct CommittedMutation {
    displaced: Option<DisplacedEntry>,
}

impl CommittedMutation {
    /// Delete the displaced entry and its durable `.record` now.
    pub(crate) fn reclaim(self) -> Result<(), ApplyError> {
        self.reclaim_inner(None)
    }

    /// Delete the displaced entry and its durable `.record` now, then prune
    /// its `MutationId` from `COMMITTED_MUTATIONS` (best-effort).
    pub(crate) fn reclaim_with_store(self, store: &RedbStorage) -> Result<(), ApplyError> {
        self.reclaim_inner(Some(store))
    }

    fn reclaim_inner(mut self, store: Option<&RedbStorage>) -> Result<(), ApplyError> {
        if let Some(displaced) = self.displaced.take() {
            let mid = displaced.mutation_id();
            displaced.commit_reclaim()?;
            if let (Some(id), Some(s)) = (mid, store) {
                let _ = s.delete_committed_mutation(id);
            }
        }
        Ok(())
    }

    /// Authorize background trash reclamation (`MasterStep::ReclaimTrash`):
    /// moves the entry into disposable `.arborsync-tmp/trash-*`, deletes and
    /// fsyncs the durable `.record`, and prunes its `MutationId` from
    /// `COMMITTED_MUTATIONS`.
    #[cfg(test)]
    pub(crate) fn into_trash_path(mut self) -> Result<Option<PathBuf>, ApplyError> {
        self.displaced
            .take()
            .map(DisplacedEntry::into_committed_trash)
            .transpose()
    }

    pub(crate) fn into_trash_path_with_store(
        mut self,
        store: &RedbStorage,
    ) -> Result<Option<PathBuf>, ApplyError> {
        let Some(displaced) = self.displaced.take() else {
            return Ok(None);
        };
        let mid = displaced.mutation_id();
        let trash = displaced.into_committed_trash()?;
        if let Some(id) = mid {
            let _ = store.delete_committed_mutation(id);
        }
        Ok(Some(trash))
    }
}

impl ValidatedMutation {
    pub(crate) fn displaced(&self) -> Option<&DisplacedEntry> {
        self.displaced.as_ref()
    }

    /// Durable [`MutationId`] written into the displaced `.record` (if this
    /// mutation created a recoverable displacement). Must be persisted inside
    /// the SAME `redb` write transaction that commits the index update.
    pub(crate) fn mutation_id(&self) -> Option<MutationId> {
        self.displaced.as_ref().and_then(DisplacedEntry::mutation_id)
    }

    /// Roll back the filesystem mutation after verifying that no external
    /// writer replaced `target` in the meantime. Never deletes `displaced` on
    /// rollback failure.
    pub(crate) fn rollback(mut self) -> Result<(), RollbackError> {
        let plan = std::mem::replace(&mut self.rollback, RollbackPlan::None);
        execute_rollback(plan, self.displaced.take())
    }

    /// Finalize the transaction once conflict preservation and the redb index
    /// commit have succeeded, authorizing reclamation of any displaced entry.
    pub(crate) fn commit(mut self) -> CommittedMutation {
        self.rollback = RollbackPlan::None;
        CommittedMutation {
            displaced: self.displaced.take(),
        }
    }
}

impl AppliedMutation {
    fn refresh_installed_dir_mode(&mut self, target: &Path) {
        match &mut self.rollback {
            RollbackPlan::RemoveCreated { installed, .. }
            | RollbackPlan::RestoreDisplaced {
                installed: Some(installed),
                ..
            } => installed.refresh_dir_mode(target),
            _ => {}
        }
    }

    pub(crate) fn rollback(mut self) -> Result<(), RollbackError> {
        let plan = std::mem::replace(&mut self.rollback, RollbackPlan::None);
        execute_rollback(plan, self.displaced.take())
    }

    /// Validate any conditional post-apply expectation against the isolated
    /// displaced entry (detecting concurrent open-fd/hard-link writes). On
    /// divergence, rolls back safely and returns [`TxOutcome::Diverged`].
    pub(crate) fn validate(mut self) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
        let check = std::mem::replace(&mut self.check, PostApplyCheck::None);
        match check {
            PostApplyCheck::None => Ok(TxOutcome::Ready(ValidatedMutation {
                displaced: self.displaced.take(),
                rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
            })),
            PostApplyCheck::DisplacedExpected { expected } => {
                let Some(displaced) = self.displaced.as_ref() else {
                    return Ok(TxOutcome::Ready(ValidatedMutation {
                        displaced: None,
                        rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
                    }));
                };
                let obs = match displaced.observe_for_validation() {
                    Ok(obs) => obs,
                    Err(err) => {
                        let path = displaced.entry_path().to_path_buf();
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after displaced observe error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let (valid, observed_on_diverge) = match obs {
                    StableObservation::Present(verified) if expected.matches(&verified) => {
                        if expected.expects_dir() {
                            match dir_is_empty(displaced.entry_path()) {
                                Ok(true) => (true, ObservedEntry::Present(verified)),
                                Ok(false) => (false, ObservedEntry::NonEmptyDir(verified)),
                                Err(err) => {
                                    if let Err(rb_err) = self.rollback() {
                                        log::error!(
                                            "rollback failed after dir_is_empty error ({err}): {rb_err}"
                                        );
                                    }
                                    return Err(err);
                                }
                            }
                        } else {
                            (true, ObservedEntry::Present(verified))
                        }
                    }
                    StableObservation::Present(verified) => {
                        (false, ObservedEntry::Present(verified))
                    }
                    StableObservation::Absent => (false, ObservedEntry::Absent),
                    StableObservation::Unreadable | StableObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !valid {
                    self.rollback()?;
                    return Ok(TxOutcome::Diverged(observed_on_diverge));
                }
                Ok(TxOutcome::Ready(ValidatedMutation {
                    displaced: self.displaced.take(),
                    rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
                }))
            }
        }
    }
}

struct StagedEntry(PathBuf);

impl StagedEntry {
    fn path(&self) -> &Path {
        &self.0
    }

    fn disarm(&mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for StagedEntry {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = remove_path_tree(&self.0, false, true);
        }
    }
}

fn cleanup_empty_parents(created_parents: &[PathBuf]) {
    for dir in created_parents.iter().rev() {
        let _widen = widen_parent(dir).ok().flatten();
        let _ = fs::remove_dir(dir);
    }
}

fn restore_entry_meta(target: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    match *meta {
        FileMetadata::Symlink { mtime_ns, .. } => set_symlink_mtime(target, mtime_ns),
        FileMetadata::File { .. } | FileMetadata::Dir { .. } => apply_mode_and_mtime(target, meta),
    }
}

fn is_not_empty_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
}

fn is_exists_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
        || matches!(err.raw_os_error(), Some(libc::EEXIST | libc::EISDIR))
}

fn is_not_dir_err(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENOTDIR)
}

#[cfg(target_os = "macos")]
fn try_rename_noreplace_os(from: &Path, to: &Path) -> io::Result<bool> {
    let c_from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    if unsafe { libc::renamex_np(c_from.as_ptr(), c_to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
    ) {
        return Ok(false);
    }
    Err(err)
}

#[cfg(target_os = "linux")]
fn try_rename_noreplace_os(from: &Path, to: &Path) -> io::Result<bool> {
    let c_from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_from.as_ptr(),
            libc::AT_FDCWD,
            c_to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
    ) {
        return Ok(false);
    }
    Err(err)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn try_rename_noreplace_os(_from: &Path, _to: &Path) -> io::Result<bool> {
    Ok(false)
}

fn rename_noreplace(from: &Path, to: &Path, is_dir: bool) -> io::Result<()> {
    rename_noreplace_with_os(from, to, is_dir, try_rename_noreplace_os)
}

/// Atomic no-replace rename. For non-directories when the OS lacks
/// `RENAME_EXCL`/`RENAME_NOREPLACE`, falls back to kernel-atomic
/// `linkat(..., 0)` + `unlink`. For directories, NEVER falls back to a racy
/// `lstat` + `rename`, returning `io::ErrorKind::Unsupported` instead.
fn rename_noreplace_with_os(
    from: &Path,
    to: &Path,
    is_dir: bool,
    os_noreplace: impl FnOnce(&Path, &Path) -> io::Result<bool>,
) -> io::Result<()> {
    if os_noreplace(from, to)? {
        return Ok(());
    }
    if !is_dir {
        let c_from = CString::new(from.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
        let c_to = CString::new(to.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                c_from.as_ptr(),
                libc::AT_FDCWD,
                c_to.as_ptr(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = fs::remove_file(from);
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace directory rename unsupported on this filesystem",
    ))
}

#[cfg(target_os = "macos")]
fn try_rename_exchange_os(a: &Path, b: &Path) -> io::Result<bool> {
    let c_a = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_b = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    if unsafe { libc::renamex_np(c_a.as_ptr(), c_b.as_ptr(), libc::RENAME_SWAP) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
    ) {
        return Ok(false);
    }
    Err(err)
}

#[cfg(target_os = "linux")]
fn try_rename_exchange_os(a: &Path, b: &Path) -> io::Result<bool> {
    let c_a = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_b = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_a.as_ptr(),
            libc::AT_FDCWD,
            c_b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
    ) {
        return Ok(false);
    }
    Err(err)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn try_rename_exchange_os(_a: &Path, _b: &Path) -> io::Result<bool> {
    Ok(false)
}

fn exchange_with_dir_widen(
    staged: &Path,
    target: &Path,
) -> Result<(bool, Option<u32>), ApplyError> {
    match try_rename_exchange_os(staged, target) {
        Ok(swapped) => Ok((swapped, None)),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = fs::symlink_metadata(target).map_err(at(target))?;
            if !md.file_type().is_dir() {
                return Err(at(target)(err));
            }
            let orig_mode = make_dir_owner_rwx(target)?;
            match try_rename_exchange_os(staged, target) {
                Ok(swapped) => {
                    if !swapped {
                        let _ = fs::set_permissions(
                            target,
                            Permissions::from_mode(orig_mode & 0o7777),
                        );
                        return Ok((false, None));
                    }
                    Ok((true, Some(orig_mode)))
                }
                Err(retry_err) => {
                    let _ = fs::set_permissions(
                        target,
                        Permissions::from_mode(orig_mode & 0o7777),
                    );
                    Err(at(target)(retry_err))
                }
            }
        }
        Err(err) => Err(at(target)(err)),
    }
}

fn rename_with_dir_widen(from: &Path, to: &Path) -> Result<Option<u32>, ApplyError> {
    match fs::rename(from, to) {
        Ok(()) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = fs::symlink_metadata(from).map_err(at(from))?;
            if !md.file_type().is_dir() {
                return Err(at(from)(err));
            }
            let orig_mode = make_dir_owner_rwx(from)?;
            match fs::rename(from, to) {
                Ok(()) => Ok(Some(orig_mode)),
                Err(retry_err) => {
                    let _ = fs::set_permissions(from, Permissions::from_mode(orig_mode & 0o7777));
                    Err(at(from)(retry_err))
                }
            }
        }
        Err(err) => Err(at(from)(err)),
    }
}

fn rename_noreplace_with_dir_widen(
    from: &Path,
    to: &Path,
    is_dir: bool,
) -> Result<Option<u32>, io::Error> {
    match rename_noreplace(from, to, is_dir) {
        Ok(()) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied && is_dir => {
            let orig_mode = make_dir_owner_rwx(from).map_err(apply_err_into_io)?;
            match rename_noreplace(from, to, is_dir) {
                Ok(()) => Ok(Some(orig_mode)),
                Err(retry_err) => {
                    let _ = fs::set_permissions(from, Permissions::from_mode(orig_mode & 0o7777));
                    Err(retry_err)
                }
            }
        }
        Err(err) => Err(err),
    }
}

enum SwapOutcome {
    Swapped {
        displaced: DisplacedEntry,
        installed: TargetIdentity,
    },
    Unsupported(StagedEntry, TargetIdentity),
    Failed {
        err: ApplyError,
        staged: StagedEntry,
    },
}

fn cleanup_unused_swap_slot(
    root: &Path,
    mut slot_staged: StagedEntry,
    record_path: Option<PathBuf>,
    displaced_dir: Option<PathBuf>,
) -> StagedEntry {
    if let Some(rec) = record_path {
        let _ = fs::remove_file(rec);
    }
    if let Some(dir) = displaced_dir {
        if let Ok(disposable) = tmp_path(root, "stage-") {
            if fs::rename(slot_staged.path(), &disposable).is_ok() {
                slot_staged.disarm();
                slot_staged = StagedEntry(disposable);
            }
        }
        let _ = fs::remove_dir(dir);
    }
    slot_staged
}

/// Atomically exchange `staged` with `target`. When `disposition` is
/// recoverable, moves `staged` into `{root}/.arborsync-tmp/displaced/{id}.entry`
/// and writes + fsyncs `{id}.record` (v2, with `mutation_id`, `staged_ino`,
/// `staged_meta`, and `expected_previous`) *before* executing the swap so a
/// crash at any point is cleanly distinguishable and recoverable.
#[allow(clippy::too_many_arguments)]
fn try_swap_with_record(
    mut staged: StagedEntry,
    staged_meta: &FileMetadata,
    expected_previous: Option<&ExpectedEntry>,
    target: &Path,
    root: &Path,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
) -> Result<SwapOutcome, ApplyError> {
    let (mut slot_staged, record_path, record_opt, displaced_dir, staged_id) =
        if disposition.is_recoverable() {
            let dir = displaced_dir_for(root);
            fs::create_dir_all(&dir).map_err(at(&dir))?;
            let id = unique_tmp_name("disp-");
            let entry_name = format!("{id}.entry");
            let entry_path = dir.join(&entry_name);
            let rec_path = dir.join(format!("{id}.record"));
            fs::rename(staged.path(), &entry_path).map_err(at(&entry_path))?;
            staged.disarm();
            let slot = StagedEntry(entry_path);
            let (staged_id, actual_staged_meta) =
                TargetIdentity::for_staged(slot.path(), staged_meta).map_err(at(slot.path()))?;
            let record = DisplacedRecord {
                version: DISPLACED_RECORD_VERSION,
                mutation_id: MutationId::random(),
                entry_name,
                target_rel: target_rel.clone(),
                orig_dir_mode: None,
                staged_ino: Some((staged_id.dev, staged_id.ino)),
                staged_meta: Some(actual_staged_meta),
                expected_previous: expected_previous.cloned(),
                disposition: disposition.clone(),
            };
            write_displaced_record(&dir, &rec_path, &record)?;
            (slot, Some(rec_path), Some(record), Some(dir), staged_id)
        } else {
            let (staged_id, _) = TargetIdentity::for_staged(staged.path(), staged_meta)
                .map_err(at(staged.path()))?;
            (staged, None, None, None, staged_id)
        };

    match exchange_with_dir_widen(slot_staged.path(), target) {
        Ok((true, orig_dir_mode)) => {
            let entry_path = slot_staged.disarm();
            let mut displaced = DisplacedEntry::new(
                root,
                entry_path,
                record_path,
                record_opt,
                orig_dir_mode,
                disposition.clone(),
            );
            if let Some(mode) = orig_dir_mode {
                displaced.update_record_orig_dir_mode(mode);
            }
            Ok(SwapOutcome::Swapped {
                displaced,
                installed: staged_id,
            })
        }
        Ok((false, _)) => Ok(SwapOutcome::Unsupported(
            cleanup_unused_swap_slot(root, slot_staged, record_path, displaced_dir),
            staged_id,
        )),
        Err(err) => Ok(SwapOutcome::Failed {
            err,
            staged: cleanup_unused_swap_slot(root, slot_staged, record_path, displaced_dir),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn move_to_displaced_with_record(
    target: &Path,
    root: &Path,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
    expected_previous: Option<&ExpectedEntry>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<&FileMetadata>,
) -> Result<Option<DisplacedEntry>, ApplyError> {
    let (dst, record_path, record_opt, displaced_dir) = if disposition.is_recoverable() {
        let dir = displaced_dir_for(root);
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        let id = unique_tmp_name("disp-");
        let entry_name = format!("{id}.entry");
        let entry_path = dir.join(&entry_name);
        let rec_path = dir.join(format!("{id}.record"));
        let record = DisplacedRecord {
            version: DISPLACED_RECORD_VERSION,
            mutation_id: MutationId::random(),
            entry_name,
            target_rel: target_rel.clone(),
            orig_dir_mode: None,
            staged_ino,
            staged_meta: staged_meta.cloned(),
            expected_previous: expected_previous.cloned(),
            disposition: disposition.clone(),
        };
        write_displaced_record(&dir, &rec_path, &record)?;
        (entry_path, Some(rec_path), Some(record), Some(dir))
    } else {
        (tmp_path(root, "trash-")?, None, None, None)
    };

    let cleanup_unused = |rec: Option<&Path>, dir: Option<&Path>| {
        if let Some(rec) = rec {
            let _ = fs::remove_file(rec);
        }
        if let Some(dir) = dir {
            let _ = fs::remove_dir(dir);
        }
    };

    let _widen_parent = match widen_parent(target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Err(err);
        }
    };
    let orig_dir_mode = match fs::rename(target, &dst) {
        Ok(()) => None,
        Err(err) if meta::is_absent_err(&err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Ok(None);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(meta_err) if meta::is_absent_err(&meta_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Ok(None);
                }
                Err(meta_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(at(target)(meta_err));
                }
            };
            if !md.file_type().is_dir() {
                cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                return Err(at(target)(err));
            }
            let orig = match make_dir_owner_rwx(target) {
                Ok(orig) => orig,
                Err(widen_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(widen_err);
                }
            };
            match fs::rename(target, &dst) {
                Ok(()) => Some(orig),
                Err(retry_err) if meta::is_absent_err(&retry_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Ok(None);
                }
                Err(retry_err) => {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig & 0o7777));
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(at(target)(retry_err));
                }
            }
        }
        Err(err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Err(at(target)(err));
        }
    };
    let mut displaced = DisplacedEntry::new(
        root,
        dst,
        record_path,
        record_opt,
        orig_dir_mode,
        disposition.clone(),
    );
    if let Some(mode) = orig_dir_mode {
        displaced.update_record_orig_dir_mode(mode);
    }
    Ok(Some(displaced))
}

fn move_root_children_to_displaced(
    root: &Path,
    disposition: &DisplacedDisposition,
) -> Result<Option<DisplacedEntry>, ApplyError> {
    let _widen_root = WidenParentGuard::widen_if_needed(root)?;
    let dir_fd = open_dir_nofollow(root)?;
    let names = read_dir_names_fd(dir_fd.as_raw_fd(), root)?;
    drop(dir_fd);

    let non_reserved: Vec<_> = names
        .into_iter()
        .filter(|c_name| {
            !OsStr::from_bytes(c_name.as_bytes())
                .to_str()
                .is_some_and(is_reserved_root_entry)
        })
        .collect();
    if non_reserved.is_empty() {
        return Ok(None);
    }

    let (trash_root, record_path, record_opt) = if disposition.is_recoverable() {
        let dir = displaced_dir_for(root);
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        let id = unique_tmp_name("disp-root-");
        let entry_name = format!("{id}.entry");
        let entry_path = dir.join(&entry_name);
        let rec_path = dir.join(format!("{id}.record"));
        fs::create_dir(&entry_path).map_err(at(&entry_path))?;
        let record = DisplacedRecord {
            version: DISPLACED_RECORD_VERSION,
            mutation_id: MutationId::random(),
            entry_name,
            target_rel: CanonicalPath::root(),
            orig_dir_mode: None,
            staged_ino: None,
            staged_meta: None,
            expected_previous: None,
            disposition: disposition.clone(),
        };
        if let Err(err) = write_displaced_record(&dir, &rec_path, &record) {
            let _ = fs::remove_dir(&entry_path);
            let _ = fs::remove_dir(&dir);
            return Err(err);
        }
        (entry_path, Some(rec_path), Some(record))
    } else {
        let path = tmp_path(root, "trash-root-")?;
        fs::create_dir(&path).map_err(at(&path))?;
        (path, None, None)
    };

    let displaced = DisplacedEntry::new(
        root,
        trash_root.clone(),
        record_path,
        record_opt,
        None,
        disposition.clone(),
    );
    for c_name in non_reserved {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src = root.join(name);
        let dst = trash_root.join(name);
        match rename_with_dir_widen(&src, &dst) {
            Ok(_) => {}
            Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {}
            Err(err) => {
                let rollback = RollbackPlan::RestoreRootChildren {
                    root: root.to_path_buf(),
                };
                if let Err(rb_err) = execute_rollback(rollback, Some(displaced)) {
                    log::error!(
                        "rollback failed after root child displacement error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
    }
    Ok(Some(displaced))
}

pub(crate) fn dir_is_empty(dir: &Path) -> Result<bool, ApplyError> {
    let Some((dir_fd, orig_mode)) = open_dir_or_widen(
        || open_dir_nofollow(dir),
        || make_dir_owner_rwx(dir),
    )?
    else {
        return Ok(true);
    };
    let names = read_dir_names_fd(dir_fd.as_raw_fd(), dir);
    if let Some(mode) = orig_mode {
        let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
    }
    Ok(names?.is_empty())
}

fn ensure_parents_for_mutation(
    dir: &Path,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<Result<Vec<PathBuf>, ()>, ApplyError> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if missing.is_empty() && md.file_type().is_symlink() {
                    return Err(ApplyError::EscapesRoot);
                }
                if !md.file_type().is_symlink() && !md.file_type().is_dir() {
                    return Ok(Err(()));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(parent) if parent != cur => cur = parent.to_path_buf(),
                    _ => break,
                }
            }
            Err(err) if is_not_dir_err(&err) => return Ok(Err(())),
            Err(err) => return Err(at(&cur)(err)),
        }
    }
    if missing.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    let _widen_existing = missing
        .last()
        .map(|first| widen_parent(first))
        .transpose()?
        .flatten();
    let mut created_dirs = Vec::new();
    for created in missing.iter().rev() {
        match fs::create_dir(created) {
            Ok(()) => {
                fs::set_permissions(created, Permissions::from_mode(0o755))
                    .map_err(at(created))?;
                sync_parent(created, defer.as_deref_mut())?;
                created_dirs.push(created.clone());
            }
            Err(err) if is_exists_err(&err) => {
                let md = fs::symlink_metadata(created).map_err(at(created))?;
                if md.file_type().is_symlink() {
                    cleanup_empty_parents(&created_dirs);
                    return Err(ApplyError::EscapesRoot);
                }
                if !md.file_type().is_dir() {
                    cleanup_empty_parents(&created_dirs);
                    return Ok(Err(()));
                }
            }
            Err(err) => {
                cleanup_empty_parents(&created_dirs);
                return Err(at(created)(err));
            }
        }
    }
    Ok(Ok(created_dirs))
}

fn stage_prepared(root: &Path, entry: PreparedEntry<'_>) -> Result<StagedEntry, ApplyError> {
    match entry {
        PreparedEntry::File(source, meta) => {
            let FileMetadata::File {
                size,
                content_hash,
                mode,
                mtime_ns,
            } = meta
            else {
                return Err(at(root)(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "PreparedEntry::File requires FileMetadata::File",
                )));
            };
            let tmp = match source {
                LiveSource::Bytes(bytes) => {
                    check_size(bytes.len() as u64, size)?;
                    let mut stage = BulkStage::create(root)?;
                    stage.write_all(bytes).map_err(at(stage.path()))?;
                    let mut verified = stage.finish(content_hash)?;
                    match &mut verified.backing {
                        VerifiedBacking::File(tmp) => tmp.take(),
                        VerifiedBacking::Bytes(_) => unreachable!(),
                    }
                }
                LiveSource::Verified(mut verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    match &mut verified.backing {
                        VerifiedBacking::File(tmp) => tmp.take(),
                        VerifiedBacking::Bytes(bytes) => {
                            let mut stage = BulkStage::open(root, false)?;
                            stage.write_all(bytes).map_err(at(stage.path()))?;
                            stage.sync()?;
                            stage.tmp.take()
                        }
                    }
                }
                LiveSource::HostFile(src_host) => {
                    let mut src = open_nofollow_nonblock(src_host).map_err(at(src_host))?;
                    let mut stage = BulkStage::open(root, false)?;
                    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
                    stage.sync()?;
                    stage.tmp.take()
                }
                LiveSource::SymlinkTarget(_) => {
                    return Err(at(root)(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mismatched live source for regular file",
                    )));
                }
            };
            fs::set_permissions(tmp.path(), Permissions::from_mode(mode & 0o7777))
                .map_err(at(tmp.path()))?;
            filetime::set_file_mtime(tmp.path(), file_time(mtime_ns)).map_err(at(tmp.path()))?;
            Ok(StagedEntry(tmp.into_path()))
        }
        PreparedEntry::Symlink(source, meta) => {
            let FileMetadata::Symlink {
                size,
                content_hash,
                mtime_ns,
                ..
            } = meta
            else {
                return Err(at(root)(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "PreparedEntry::Symlink requires FileMetadata::Symlink",
                )));
            };
            let target_bytes: Vec<u8> = match source {
                LiveSource::Bytes(bytes) => {
                    verify_size_and_hash(bytes.len() as u64, hash_bytes(bytes), size, content_hash)?;
                    bytes.to_vec()
                }
                LiveSource::Verified(verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    verified.into_bytes()?
                }
                LiveSource::SymlinkTarget(link_target) => link_target.as_bytes().to_vec(),
                LiveSource::HostFile(_) => {
                    return Err(at(root)(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mismatched live source for symlink",
                    )));
                }
            };
            let tmp = StagedEntry(tmp_path(root, "sym-")?);
            std::os::unix::fs::symlink(OsStr::from_bytes(&target_bytes), tmp.path())
                .map_err(at(tmp.path()))?;
            set_symlink_mtime(tmp.path(), mtime_ns)?;
            Ok(tmp)
        }
        PreparedEntry::Dir(_) => {
            // Stage with 0o700 so moving across parents (updating `..`) succeeds even
            // if the target directory mode is 0o555 or 0o000; final mode/mtime are
            // applied at `target` right after installation.
            let tmp = StagedEntry(tmp_path(root, "dir-")?);
            fs::create_dir(tmp.path()).map_err(at(tmp.path()))?;
            fs::set_permissions(tmp.path(), Permissions::from_mode(0o700))
                .map_err(at(tmp.path()))?;
            Ok(tmp)
        }
        PreparedEntry::MetaOnly(_) => Err(at(root)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot stage MetaOnly entry",
        ))),
    }
}

fn observe_for_divergence(target: &Path) -> Result<ObservedEntry, ApplyError> {
    let obs = meta::observe_path(target).map_err(at(target))?;
    Ok(ObservedEntry::from_observation(obs))
}

fn finish_applied(
    target: &Path,
    new_dir_meta: Option<&FileMetadata>,
    defer: Option<&mut DirSyncBatch>,
    mut applied: AppliedMutation,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if let Some(meta) = new_dir_meta {
        if let Err(err) = apply_mode_and_mtime(target, meta) {
            if let Err(rb_err) = applied.rollback() {
                log::error!("rollback failed after apply_mode_and_mtime error ({err}): {rb_err}");
            }
            return Err(err);
        }
        applied.refresh_installed_dir_mode(target);
    }
    if let Err(err) = sync_parent(target, defer) {
        if let Err(rb_err) = applied.rollback() {
            log::error!("rollback failed after sync_parent error ({err}): {rb_err}");
        }
        return Err(err);
    }
    Ok(TxOutcome::Ready(applied))
}

fn apply_meta_in_place(
    target: &Path,
    new: &FileMetadata,
    expected: Option<&ExpectedEntry>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    match *new {
        FileMetadata::Dir { .. } => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(obs)));
            };
            if !verified.is_dir() {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
            if let Some(exp) = expected {
                if !exp.matches(&verified) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            apply_mode_and_mtime(target, new)?;
            let after_md = fs::symlink_metadata(target).unwrap_or(md);
            let installed = TargetIdentity::from_metadata_and_expected(
                &after_md,
                Some(ExpectedEntry::Dir {
                    mode: after_md.mode(),
                }),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
        FileMetadata::File {
            size,
            mode,
            mtime_ns,
            content_hash,
        } => {
            let (mut file, before) = match meta::open_regular_nofollow(target) {
                Ok(pair) => pair,
                Err(err) if meta::is_missing_or_non_regular(&err) => {
                    return Ok(TxOutcome::Diverged(observe_for_divergence(target)?));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let (actual_hash, read_len) = hash_open_file_counted(&mut file).map_err(at(target))?;
            let after = file.metadata().map_err(at(target))?;
            if read_len != before.len()
                || after.len() != before.len()
                || after.mtime() != before.mtime()
                || after.mtime_nsec() != before.mtime_nsec()
                || after.ctime() != before.ctime()
                || after.ctime_nsec() != before.ctime_nsec()
                || after.mode() != before.mode()
            {
                return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
            }
            let observed = VerifiedMetadata::from_disk(FileMetadata::file(
                before.len(),
                mtime_ns_from_md(&before),
                before.mode(),
                actual_hash,
            ));
            if let Some(exp) = expected {
                if !exp.matches(&observed) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
                }
            }
            if before.len() != size || actual_hash != content_hash {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
            }
            file.set_permissions(Permissions::from_mode(mode & 0o7777))
                .map_err(at(target))?;
            filetime::set_file_handle_times(&file, None, Some(file_time(mtime_ns)))
                .map_err(at(target))?;
            let post = file.metadata().map_err(at(target))?;
            let installed = TargetIdentity::from_metadata_and_expected(
                &post,
                Some(ExpectedEntry::Exact(FileMetadata::file(
                    post.len(),
                    mtime_ns_from_md(&post),
                    post.mode(),
                    actual_hash,
                ))),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    target: target.to_path_buf(),
                    installed,
                    orig: observed.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
        FileMetadata::Symlink {
            size,
            mtime_ns,
            content_hash,
            ..
        } => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(obs)));
            };
            if let Some(exp) = expected {
                if !exp.matches(&verified) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            if !verified.as_meta().is_symlink() || verified.content() != Some((size, content_hash)) {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
            set_symlink_mtime(target, mtime_ns)?;
            let post = fs::symlink_metadata(target).unwrap_or(md);
            let installed = TargetIdentity::from_metadata_and_expected(
                &post,
                Some(ExpectedEntry::Exact(FileMetadata::symlink(
                    size,
                    mtime_ns_from_md(&post),
                    meta::SYMLINK_MODE,
                    content_hash,
                ))),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
    }
}

impl PreparedMutation {
    /// Prepare a conditional or authoritative filesystem mutation at `path`
    /// under `root`, pre-checking conditional expectations and staging leaf
    /// content into disposable `.arborsync-tmp/` without mutating the live tree.
    pub(crate) fn prepare(
        root: &Path,
        path: &CanonicalPath,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
    ) -> Result<TxOutcome<Self>, ApplyError> {
        let target = host_in_root(root, path)?;
        let action = match mutation {
            Mutation::Create(entry) => {
                if matches!(entry, PreparedEntry::MetaOnly(_)) {
                    return Err(at(&target)(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot Create with MetaOnly",
                    )));
                }
                if path.as_str() == "/" {
                    return Ok(TxOutcome::Diverged(observe_for_divergence(&target)?));
                }
                match entry {
                    PreparedEntry::Dir(meta) => PreparedAction::CreateDir { meta },
                    PreparedEntry::File(..) | PreparedEntry::Symlink(..) => {
                        let new_meta = entry.meta().clone();
                        let staged = stage_prepared(root, entry)?;
                        let (staged_id, _) = TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
                        PreparedAction::CreateLeaf { staged, staged_id }
                    }
                    PreparedEntry::MetaOnly(_) => unreachable!(),
                }
            }
            Mutation::Replace { expected, new } => {
                if let PreparedEntry::MetaOnly(meta) = new {
                    PreparedAction::MetaInPlace {
                        meta,
                        expected: Some(expected),
                    }
                } else if path.as_str() == "/" {
                    match new {
                        PreparedEntry::Dir(meta) => PreparedAction::MetaInPlace {
                            meta,
                            expected: Some(expected),
                        },
                        _ => return Err(ApplyError::EscapesRoot),
                    }
                } else if expected.expects_dir() && matches!(new, PreparedEntry::Dir(_)) {
                    let PreparedEntry::Dir(meta) = new else {
                        unreachable!()
                    };
                    PreparedAction::MetaInPlace {
                        meta,
                        expected: Some(expected),
                    }
                } else {
                    // Pre-check disk state before staging or displacing so ordinary
                    // conflicts return `Diverged` without touching the live tree.
                    let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
                    let Observation::Present(pre_verified) = pre_obs else {
                        return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(pre_obs)));
                    };
                    if !expected.matches(&pre_verified) {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Present(pre_verified)));
                    }
                    if expected.expects_dir() && !dir_is_empty(&target)? {
                        return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(
                            pre_verified,
                        )));
                    }
                    let new_meta = new.meta().clone();
                    let staged = stage_prepared(root, new)?;
                    PreparedAction::Replace {
                        expected,
                        staged,
                        new_meta,
                        pre_verified,
                    }
                }
            }
            Mutation::Remove { expected } => {
                if path.as_str() == "/" {
                    return Err(ApplyError::EscapesRoot);
                }
                let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
                let Observation::Present(pre_verified) = pre_obs else {
                    return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(pre_obs)));
                };
                if !expected.matches(&pre_verified) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(pre_verified)));
                }
                PreparedAction::Remove {
                    expected,
                    pre_verified,
                }
            }
            Mutation::ForceInstall(entry) => match entry {
                PreparedEntry::MetaOnly(meta) => PreparedAction::MetaInPlace {
                    meta,
                    expected: None,
                },
                PreparedEntry::Dir(meta) if path.as_str() == "/" => {
                    PreparedAction::ForceRootDir { meta }
                }
                _ if path.as_str() == "/" => return Err(ApplyError::EscapesRoot),
                PreparedEntry::Dir(meta) => PreparedAction::ForceInstallDir { meta },
                PreparedEntry::File(..) | PreparedEntry::Symlink(..) => {
                    let new_meta = entry.meta().clone();
                    let staged = stage_prepared(root, entry)?;
                    let (staged_id, staged_meta) =
                        TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
                    PreparedAction::ForceInstallLeaf {
                        staged,
                        staged_id,
                        staged_meta,
                    }
                }
            },
            Mutation::ForceRemove { recursive } => {
                if path.as_str() == "/" {
                    if !recursive {
                        return Err(ApplyError::EscapesRoot);
                    }
                    PreparedAction::ForceRemoveRoot
                } else {
                    PreparedAction::ForceRemove { recursive }
                }
            }
        };

        Ok(TxOutcome::Ready(Self {
            root: root.to_path_buf(),
            target_rel: path.clone(),
            target,
            disposition,
            action,
        }))
    }

    /// Execute the prepared mutation against the filesystem, returning an
    /// [`AppliedMutation`] ready for post-apply validation or rollback.
    pub(crate) fn apply(
        self,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
        let Self {
            root,
            target_rel,
            target,
            disposition,
            action,
        } = self;
        match action {
            PreparedAction::CreateDir { meta } => apply_create_dir(&root, target, meta, defer),
            PreparedAction::CreateLeaf { staged, staged_id } => {
                apply_create_leaf(&root, target, staged, staged_id, defer)
            }
            PreparedAction::MetaInPlace { meta, expected } => {
                apply_meta_in_place(&target, &meta, expected.as_ref())
            }
            PreparedAction::Replace {
                expected,
                staged,
                new_meta,
                pre_verified,
            } => apply_replace(
                &root,
                &target_rel,
                target,
                expected,
                staged,
                new_meta,
                pre_verified,
                &disposition,
                defer,
            ),
            PreparedAction::Remove {
                expected,
                pre_verified,
            } => apply_remove(
                &root,
                &target_rel,
                target,
                expected,
                pre_verified,
                &disposition,
                defer,
            ),
            PreparedAction::ForceRootDir { meta } => {
                create_dir_all_with_mode(&target, meta.mode() & 0o7777, defer)?;
                apply_mode_and_mtime(&target, &meta)?;
                Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                }))
            }
            PreparedAction::ForceInstallDir { meta } => {
                apply_force_install_dir(&root, &target_rel, target, meta, &disposition, defer)
            }
            PreparedAction::ForceInstallLeaf {
                staged,
                staged_id,
                staged_meta,
            } => apply_force_install_leaf(
                &root,
                &target_rel,
                target,
                staged,
                staged_id,
                &staged_meta,
                &disposition,
                defer,
            ),
            PreparedAction::ForceRemoveRoot => {
                let displaced = move_root_children_to_displaced(&root, &disposition)?;
                let applied = AppliedMutation {
                    rollback: if displaced.is_some() {
                        RollbackPlan::RestoreRootChildren { root: root.clone() }
                    } else {
                        RollbackPlan::None
                    },
                    displaced,
                    check: PostApplyCheck::None,
                };
                if let Err(err) = sync_dir(&root, defer) {
                    if let Err(rb_err) = applied.rollback() {
                        log::error!("rollback failed after root sync_dir error ({err}): {rb_err}");
                    }
                    return Err(err);
                }
                Ok(TxOutcome::Ready(applied))
            }
            PreparedAction::ForceRemove { recursive } => {
                apply_force_remove(&root, &target_rel, target, recursive, &disposition, defer)
            }
        }
    }

    /// Convenience pipeline: `prepare` -> `apply` -> `validate`.
    pub(crate) fn execute(
        root: &Path,
        path: &CanonicalPath,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
        let prepared = match Self::prepare(root, path, mutation, disposition)? {
            TxOutcome::Ready(p) => p,
            TxOutcome::Diverged(obs) => return Ok(TxOutcome::Diverged(obs)),
        };
        let applied = match prepared.apply(defer)? {
            TxOutcome::Ready(a) => a,
            TxOutcome::Diverged(obs) => return Ok(TxOutcome::Diverged(obs)),
        };
        applied.validate()
    }
}

fn ensure_mutation_parents(
    target: &Path,
    defer: Option<&mut DirSyncBatch>,
    error_on_non_dir: bool,
) -> Result<Result<Vec<PathBuf>, ()>, ApplyError> {
    let Some(parent) = target.parent() else {
        return Ok(Ok(Vec::new()));
    };
    match ensure_parents_for_mutation(parent, defer)? {
        Ok(dirs) => Ok(Ok(dirs)),
        Err(()) if error_on_non_dir => Err(at(parent)(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "not a directory",
        ))),
        Err(()) => Ok(Err(())),
    }
}

fn apply_create_dir(
    root: &Path,
    target: PathBuf,
    meta: FileMetadata,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), false)? {
        Ok(dirs) => dirs,
        Err(()) => return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor)),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    match fs::create_dir(&target) {
        Ok(()) => {
            let installed = TargetIdentity::of_dir(&target).map_err(at(&target))?;
            let applied = AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RemoveCreated {
                    root: root.to_path_buf(),
                    target: target.clone(),
                    installed,
                    created_parents,
                },
                check: PostApplyCheck::None,
            };
            finish_applied(&target, Some(&meta), defer, applied)
        }
        Err(err) if is_exists_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
        }
        Err(err) if is_not_dir_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        }
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            Err(at(&target)(err))
        }
    }
}

fn apply_create_leaf(
    root: &Path,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), false)? {
        Ok(dirs) => dirs,
        Err(()) => return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor)),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    match rename_noreplace(staged.path(), &target, false) {
        Ok(()) => {
            staged.disarm();
            let applied = AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RemoveCreated {
                    root: root.to_path_buf(),
                    target: target.clone(),
                    installed: staged_id,
                    created_parents,
                },
                check: PostApplyCheck::None,
            };
            finish_applied(&target, None, defer, applied)
        }
        Err(err) if is_exists_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
        }
        Err(err) if is_not_dir_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        }
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            Err(at(&target)(err))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_replace(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    expected: ExpectedEntry,
    staged: StagedEntry,
    new_meta: FileMetadata,
    pre_verified: VerifiedMetadata,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let new_is_dir = new_meta.is_dir();
    let dir_meta = new_is_dir.then_some(&new_meta);
    let _widen = widen_parent(&target)?;

    match try_swap_with_record(
        staged,
        &new_meta,
        Some(&expected),
        &target,
        root,
        target_rel,
        disposition,
    )? {
        SwapOutcome::Swapped {
            displaced,
            installed,
        } => {
            let applied = AppliedMutation {
                displaced: Some(displaced),
                rollback: RollbackPlan::RestoreDisplaced {
                    target: target.clone(),
                    installed: Some(installed),
                },
                check: PostApplyCheck::DisplacedExpected { expected },
            };
            finish_applied(&target, dir_meta, defer, applied)
        }
        SwapOutcome::Unsupported(mut staged, staged_id) => {
            // Fallback when OS/filesystem lacks atomic rename exchange.
            if expected.expects_dir() {
                match fs::remove_dir(&target) {
                    Ok(()) => {}
                    Err(err) if is_not_empty_err(&err) => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)));
                    }
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                    Err(err) => return Err(at(&target)(err)),
                }
                match rename_noreplace(staged.path(), &target, new_is_dir) {
                    Ok(()) => {
                        staged.disarm();
                        let applied = AppliedMutation {
                            displaced: None,
                            rollback: RollbackPlan::RecreateEmptyDir {
                                target: target.clone(),
                                orig: pre_verified.into_inner(),
                            },
                            check: PostApplyCheck::None,
                        };
                        finish_applied(&target, dir_meta, defer, applied)
                    }
                    Err(err) if is_exists_err(&err) => {
                        Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
                    }
                    Err(err) => {
                        let _ = fs::create_dir(&target).and_then(|()| {
                            apply_mode_and_mtime(&target, pre_verified.as_meta())
                                .map_err(apply_err_into_io)
                        });
                        Err(at(&target)(err))
                    }
                }
            } else {
                let (_, actual_staged_meta) =
                    TargetIdentity::for_staged(staged.path(), &new_meta)
                        .map_err(at(staged.path()))?;
                let Some(mut displaced) = move_to_displaced_with_record(
                    &target,
                    root,
                    target_rel,
                    disposition,
                    Some(&expected),
                    Some((staged_id.dev, staged_id.ino)),
                    Some(&actual_staged_meta),
                )?
                else {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                };
                match rename_noreplace(staged.path(), &target, new_is_dir) {
                    Ok(()) => {
                        staged.disarm();
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            rollback: RollbackPlan::RestoreDisplaced {
                                target: target.clone(),
                                installed: Some(staged_id),
                            },
                            check: PostApplyCheck::DisplacedExpected { expected },
                        };
                        finish_applied(&target, dir_meta, defer, applied)
                    }
                    Err(err) if is_exists_err(&err) => {
                        displaced.retain_on_disk();
                        Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
                    }
                    Err(err) => {
                        let _ = displaced.restore_noreplace_or_retain(&target);
                        Err(at(&target)(err))
                    }
                }
            }
        }
        SwapOutcome::Failed {
            err: ApplyError::Io { source, .. },
            ..
        } if meta::is_absent_err(&source) => Ok(TxOutcome::Diverged(ObservedEntry::Absent)),
        SwapOutcome::Failed { err, .. } => Err(err),
    }
}

fn apply_remove(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    expected: ExpectedEntry,
    pre_verified: VerifiedMetadata,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if expected.expects_dir() {
        let _widen = widen_parent(&target)?;
        return match fs::remove_dir(&target) {
            Ok(()) => {
                let applied = AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RecreateEmptyDir {
                        target: target.clone(),
                        orig: pre_verified.into_inner(),
                    },
                    check: PostApplyCheck::None,
                };
                finish_applied(&target, None, defer, applied)
            }
            Err(err) if is_not_empty_err(&err) => {
                Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)))
            }
            Err(err) if meta::is_absent_err(&err) => Ok(TxOutcome::Diverged(ObservedEntry::Absent)),
            Err(err) if is_not_dir_err(&err) => {
                Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
            }
            Err(err) => Err(at(&target)(err)),
        };
    }

    let Some(displaced) = move_to_displaced_with_record(
        &target,
        root,
        target_rel,
        disposition,
        Some(&expected),
        None,
        None,
    )?
    else {
        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
    };
    let applied = AppliedMutation {
        displaced: Some(displaced),
        rollback: RollbackPlan::RestoreDisplaced {
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::DisplacedExpected { expected },
    };
    finish_applied(&target, None, defer, applied)
}

#[allow(clippy::too_many_arguments)]
fn install_over_moved_displaced(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    dir_meta: Option<&FileMetadata>,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let displaced = move_to_displaced_with_record(
        &target,
        root,
        target_rel,
        disposition,
        None,
        Some((staged_id.dev, staged_id.ino)),
        Some(staged_meta),
    )?;
    match fs::rename(staged.path(), &target) {
        Ok(()) => {
            staged.disarm();
            let applied = AppliedMutation {
                displaced,
                rollback: RollbackPlan::RestoreDisplaced {
                    target: target.clone(),
                    installed: Some(staged_id),
                },
                check: PostApplyCheck::None,
            };
            finish_applied(&target, dir_meta, defer, applied)
        }
        Err(err) => {
            if let Some(mut d) = displaced {
                let _ = d.restore_noreplace_or_retain(&target);
            }
            Err(at(&target)(err))
        }
    }
}

fn apply_force_install_dir(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    meta: FileMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), true)? {
        Ok(dirs) => dirs,
        Err(()) => unreachable!("error_on_non_dir=true"),
    };
    for attempt in 0..4 {
        match fs::symlink_metadata(&target) {
            Ok(md) if md.file_type().is_dir() => {
                let orig = FileMetadata::directory(mtime_ns_from_md(&md), md.mode());
                apply_mode_and_mtime(&target, &meta)?;
                let post_md = fs::symlink_metadata(&target).unwrap_or(md);
                let installed = TargetIdentity::from_metadata_and_expected(
                    &post_md,
                    Some(ExpectedEntry::Dir {
                        mode: post_md.mode(),
                    }),
                )
                .map_err(at(&target))?;
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RestoreMeta {
                        target,
                        installed,
                        orig,
                    },
                    check: PostApplyCheck::None,
                }));
            }
            Ok(_) => {
                let staged = stage_prepared(root, PreparedEntry::Dir(meta.clone()))?;
                let _widen = widen_parent(&target)?;
                match try_swap_with_record(
                    staged,
                    &meta,
                    None,
                    &target,
                    root,
                    target_rel,
                    disposition,
                )? {
                    SwapOutcome::Swapped {
                        displaced,
                        installed,
                    } => {
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            rollback: RollbackPlan::RestoreDisplaced {
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, Some(&meta), defer, applied);
                    }
                    SwapOutcome::Unsupported(staged, staged_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
                            target,
                            staged,
                            staged_id,
                            &meta,
                            Some(&meta),
                            disposition,
                            defer,
                        );
                    }
                    SwapOutcome::Failed {
                        err: ApplyError::Io { source, .. },
                        ..
                    } if meta::is_absent_err(&source) && attempt < 3 => continue,
                    SwapOutcome::Failed { err, .. } => return Err(err),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let _widen = match widen_parent(&target) {
                    Ok(w) => w,
                    Err(widen_err) => {
                        cleanup_empty_parents(&created_parents);
                        return Err(widen_err);
                    }
                };
                match fs::create_dir(&target) {
                    Ok(()) => {
                        let installed = TargetIdentity::of_dir(&target).map_err(at(&target))?;
                        let applied = AppliedMutation {
                            displaced: None,
                            rollback: RollbackPlan::RemoveCreated {
                                root: root.to_path_buf(),
                                target: target.clone(),
                                installed,
                                created_parents,
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, Some(&meta), defer, applied);
                    }
                    Err(create_err) if is_exists_err(&create_err) && attempt < 3 => continue,
                    Err(create_err) => {
                        cleanup_empty_parents(&created_parents);
                        return Err(at(&target)(create_err));
                    }
                }
            }
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(at(&target)(err));
            }
        }
    }
    cleanup_empty_parents(&created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall(Dir)",
    )))
}

#[allow(clippy::too_many_arguments)]
fn apply_force_install_leaf(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), true)? {
        Ok(dirs) => dirs,
        Err(()) => unreachable!("error_on_non_dir=true"),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    for attempt in 0..4 {
        match rename_noreplace(staged.path(), &target, false) {
            Ok(()) => {
                staged.disarm();
                let applied = AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RemoveCreated {
                        root: root.to_path_buf(),
                        target: target.clone(),
                        installed: staged_id,
                        created_parents,
                    },
                    check: PostApplyCheck::None,
                };
                return finish_applied(&target, None, defer, applied);
            }
            Err(err) if is_exists_err(&err) => {
                match try_swap_with_record(
                    staged,
                    staged_meta,
                    None,
                    &target,
                    root,
                    target_rel,
                    disposition,
                )? {
                    SwapOutcome::Swapped {
                        displaced,
                        installed,
                    } => {
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            rollback: RollbackPlan::RestoreDisplaced {
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, None, defer, applied);
                    }
                    SwapOutcome::Unsupported(recovered, recovered_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
                            target,
                            recovered,
                            recovered_id,
                            staged_meta,
                            None,
                            disposition,
                            defer,
                        );
                    }
                    SwapOutcome::Failed {
                        err: ApplyError::Io { source, .. },
                        staged: recovered,
                    } if meta::is_absent_err(&source) && attempt < 3 => {
                        staged = recovered;
                        continue;
                    }
                    SwapOutcome::Failed { err, .. } => {
                        cleanup_empty_parents(&created_parents);
                        return Err(err);
                    }
                }
            }
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(at(&target)(err));
            }
        }
    }
    cleanup_empty_parents(&created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall",
    )))
}

fn apply_force_remove(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    recursive: bool,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if !recursive {
        let md = match fs::symlink_metadata(&target) {
            Ok(md) => md,
            Err(err) if meta::is_absent_err(&err) => {
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                }));
            }
            Err(err) => return Err(at(&target)(err)),
        };
        if md.file_type().is_dir() {
            let orig = FileMetadata::directory(mtime_ns_from_md(&md), md.mode());
            let _widen = widen_parent(&target)?;
            return match fs::remove_dir(&target) {
                Ok(()) => {
                    let applied = AppliedMutation {
                        displaced: None,
                        rollback: RollbackPlan::RecreateEmptyDir {
                            target: target.clone(),
                            orig,
                        },
                        check: PostApplyCheck::None,
                    };
                    finish_applied(&target, None, defer, applied)
                }
                Err(err) if is_not_empty_err(&err) => Ok(TxOutcome::Diverged(
                    ObservedEntry::NonEmptyDir(VerifiedMetadata::from_disk(orig)),
                )),
                Err(err) if meta::is_absent_err(&err) => Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                })),
                Err(err) => Err(at(&target)(err)),
            };
        }
    }

    let Some(displaced) =
        move_to_displaced_with_record(&target, root, target_rel, disposition, None, None, None)?
    else {
        return Ok(TxOutcome::Ready(AppliedMutation {
            displaced: None,
            rollback: RollbackPlan::None,
            check: PostApplyCheck::None,
        }));
    };
    let applied = AppliedMutation {
        displaced: Some(displaced),
        rollback: RollbackPlan::RestoreDisplaced {
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::None,
    };
    finish_applied(&target, None, defer, applied)
}

/// Stage 1 of a rename transaction (`from` -> `to`), supporting both
/// conditional master renames (`overwrite_to = false`) and authoritative slave
/// renames (`overwrite_to = true`, displacing any existing `to` durably).
#[must_use]
pub(crate) struct PreparedRename {
    root: PathBuf,
    from_host: PathBuf,
    to_rel: CanonicalPath,
    to_host: PathBuf,
    expected_from: Option<ExpectedEntry>,
    orig_from: Option<FileMetadata>,
    to_new: FileMetadata,
    overwrite_to: bool,
    disposition: DisplacedDisposition,
}

/// Stage 2 of a rename transaction: `from` has been moved to `to` (with any
/// displaced `to` durably recorded). Transitions via [`Self::validate`] into
/// [`ValidatedMutation`] or via [`Self::rollback`].
#[must_use]
pub(crate) struct AppliedRename {
    inner: AppliedMutation,
    to_host: PathBuf,
    expected_from: Option<ExpectedEntry>,
    to_new: FileMetadata,
    is_dir: bool,
    widened_dir_mode: Option<u32>,
    from_host: PathBuf,
}

impl AppliedRename {
    pub(crate) fn rollback(self) -> Result<(), RollbackError> {
        self.inner.rollback()
    }

    pub(crate) fn validate(mut self) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        if let Some(expected) = &self.expected_from {
            if !self.is_dir {
                let obs = match observe_path_once_stable(&self.to_host) {
                    Ok(obs) => obs,
                    Err(err) => {
                        let path = self.to_host.clone();
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after rename observe error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let (matched, diverged_obs) = match obs {
                    StableObservation::Present(v) if expected.matches(&v) => {
                        (true, ObservedEntry::Present(v))
                    }
                    StableObservation::Present(v) => (false, ObservedEntry::Present(v)),
                    StableObservation::Absent => (false, ObservedEntry::Absent),
                    StableObservation::Unreadable | StableObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !matched {
                    self.rollback()?;
                    return Ok(RenameOutcome::DivergedFrom(diverged_obs));
                }
            }
        }

        if let Err(err) = restore_entry_meta(&self.to_host, &self.to_new) {
            let widened = self.widened_dir_mode;
            let from_host = self.from_host.clone();
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename meta restore error ({err}): {rb_err}");
            } else if let Some(orig) = widened {
                let _ = fs::set_permissions(&from_host, Permissions::from_mode(orig & 0o7777));
            }
            return Err(err);
        }
        if let RollbackPlan::UndoRename { installed_to, .. } = &mut self.inner.rollback {
            let _ = installed_to.refresh_after_meta_update(&self.to_host, &self.to_new);
        }
        if let Err(err) = sync_parent(&self.to_host, None) {
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename sync_parent(to) error ({err}): {rb_err}");
            }
            return Err(err);
        }
        if self.from_host.parent() != self.to_host.parent() {
            if let Err(err) = sync_parent(&self.from_host, None) {
                if let Err(rb_err) = self.rollback() {
                    log::error!(
                        "rollback failed after rename sync_parent(from) error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
        Ok(RenameOutcome::Ready(ValidatedMutation {
            displaced: self.inner.displaced,
            rollback: self.inner.rollback,
        }))
    }
}

impl PreparedRename {
    pub(crate) fn prepare_conditional(
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: ExpectedEntry,
        to_new: &FileMetadata,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        Self::prepare_inner(
            root,
            from,
            to,
            Some(expected_from),
            to_new,
            false,
            DisplacedDisposition::RestoreIfMissing,
        )
    }

    pub(crate) fn prepare_force(
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<&ExpectedEntry>,
        to_new: &FileMetadata,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        Self::prepare_inner(
            root,
            from,
            to,
            expected_from.cloned(),
            to_new,
            true,
            disposition,
        )
    }

    fn prepare_inner(
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<ExpectedEntry>,
        to_new: &FileMetadata,
        overwrite_to: bool,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        let from_host = host_in_root(root, from)?;
        let to_host = host_in_root(root, to)?;

        let orig_from = if let Some(expected) = &expected_from {
            let pre_obs = meta::observe_path(&from_host).map_err(at(&from_host))?;
            let Observation::Present(pre_verified) = pre_obs else {
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::from_observation(
                    pre_obs,
                )));
            };
            if !expected.matches(&pre_verified) {
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Present(
                    pre_verified,
                )));
            }
            Some(pre_verified.into_inner())
        } else {
            None
        };

        Ok(RenameOutcome::Ready(Self {
            root: root.to_path_buf(),
            from_host,
            to_rel: to.clone(),
            to_host,
            expected_from,
            orig_from,
            to_new: to_new.clone(),
            overwrite_to,
            disposition,
        }))
    }

    pub(crate) fn apply(self) -> Result<RenameOutcome<AppliedRename>, ApplyError> {
        let Self {
            root,
            from_host,
            to_rel,
            to_host,
            expected_from,
            orig_from,
            to_new,
            overwrite_to,
            disposition,
        } = self;

        let created_parents = match ensure_mutation_parents(&to_host, None, overwrite_to)? {
            Ok(dirs) => dirs,
            Err(()) => return Ok(RenameOutcome::DivergedTo(ObservedEntry::NonDirAncestor)),
        };
        let _widen_from = match widen_parent(&from_host) {
            Ok(w) => w,
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(err);
            }
        };
        let _widen_to = match widen_parent(&to_host) {
            Ok(w) => w,
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(err);
            }
        };

        let is_dir = expected_from
            .as_ref()
            .map(ExpectedEntry::expects_dir)
            .unwrap_or_else(|| to_new.is_dir());

        let mut displaced: Option<DisplacedEntry> = None;
        let moved = match rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir) {
            Ok(widened) => Ok(widened),
            Err(err) if is_exists_err(&err) && overwrite_to => {
                displaced = move_to_displaced_with_record(
                    &to_host,
                    &root,
                    &to_rel,
                    &disposition,
                    None,
                    None,
                    None,
                )?;
                rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir)
            }
            Err(err) => Err(err),
        };

        let widened_dir_mode = match moved {
            Ok(widened) => widened,
            Err(err) => {
                if let Some(mut d) = displaced {
                    let _ = d.restore_noreplace_or_retain(&to_host);
                }
                cleanup_empty_parents(&created_parents);
                if !overwrite_to && is_exists_err(&err) {
                    return Ok(RenameOutcome::DivergedTo(observe_for_divergence(&to_host)?));
                }
                if meta::is_absent_err(&err) {
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
                }
                if !overwrite_to && is_not_dir_err(&err) {
                    return Ok(RenameOutcome::DivergedTo(ObservedEntry::NonDirAncestor));
                }
                return Err(at(&to_host)(err));
            }
        };

        let installed_to = TargetIdentity::of_path_verified(&to_host).map_err(at(&to_host))?;
        let inner = AppliedMutation {
            displaced,
            rollback: RollbackPlan::UndoRename {
                from: from_host.clone(),
                to: to_host.clone(),
                installed_to,
                orig_from,
                created_parents,
            },
            check: PostApplyCheck::None,
        };
        Ok(RenameOutcome::Ready(AppliedRename {
            inner,
            to_host,
            expected_from,
            to_new,
            is_dir,
            widened_dir_mode,
            from_host,
        }))
    }

    pub(crate) fn execute_conditional(
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: ExpectedEntry,
        to_new: &FileMetadata,
    ) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        let prepared = match Self::prepare_conditional(root, from, to, expected_from, to_new)? {
            RenameOutcome::Ready(p) => p,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        let applied = match prepared.apply()? {
            RenameOutcome::Ready(a) => a,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        applied.validate()
    }

    pub(crate) fn execute_force(
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<&ExpectedEntry>,
        to_new: &FileMetadata,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        let prepared =
            match Self::prepare_force(root, from, to, expected_from, to_new, disposition)? {
                RenameOutcome::Ready(p) => p,
                RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
                RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
            };
        let applied = match prepared.apply()? {
            RenameOutcome::Ready(a) => a,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        applied.validate()
    }
}

pub(crate) enum LiveSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
    HostFile(&'a Path),
    SymlinkTarget(&'a OsStr),
}

fn verify_size_and_hash(
    got_len: u64,
    got_hash: ContentHash,
    want_size: u64,
    want_hash: ContentHash,
) -> Result<(), ApplyError> {
    check_size(got_len, want_size)?;
    if got_hash != want_hash {
        return Err(ApplyError::ContentMismatch);
    }
    Ok(())
}

/// True when the live file or symlink target hashes to `want`, without
/// reading a regular file into one buffer.
pub fn content_matches(host: &Path, want: ContentHash) -> io::Result<bool> {
    match fs::symlink_metadata(host) {
        Err(err) if meta::is_absent_err(&err) => Ok(false),
        Err(err) => Err(err),
        Ok(md) if md.file_type().is_symlink() => {
            Ok(hash_bytes(fs::read_link(host)?.as_os_str().as_bytes()) == want)
        }
        Ok(md) if md.file_type().is_file() => Ok(hash_file(host)? == want),
        Ok(_) => Ok(false),
    }
}

/// Create `dir` and any missing intermediate parents: intermediate parents are
/// created with `0o755` (never with a restrictive leaf mode like `0o555`), and
/// `dir` itself receives `mode` so umask does not win over an announced mode.
fn create_dir_all_with_mode(
    dir: &Path,
    mode: u32,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if missing.is_empty() && md.file_type().is_symlink() {
                    return Err(ApplyError::EscapesRoot);
                }
                if !md.file_type().is_symlink() && !md.file_type().is_dir() {
                    return Err(at(&cur)(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "not a directory",
                    )));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(parent) if parent != cur => cur = parent.to_path_buf(),
                    _ => break,
                }
            }
            Err(err) => return Err(at(&cur)(err)),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let last_idx = missing.len() - 1;
    let _widen_existing = missing
        .last()
        .map(|first| widen_parent(first))
        .transpose()?
        .flatten();
    for (i, created) in missing.iter().rev().enumerate() {
        match fs::create_dir(created) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(created)
                    .map_err(at(created))?
                    .file_type()
                    .is_dir()
                {
                    return Err(at(created)(err));
                }
                continue;
            }
            Err(err) => return Err(at(created)(err)),
        }
        let dir_mode = if i == last_idx { mode } else { 0o755 };
        fs::set_permissions(created, Permissions::from_mode(dir_mode)).map_err(at(created))?;
        sync_parent(created, defer.as_deref_mut())?;
    }
    Ok(())
}

/// Recursively remove an isolated trash path detached from [`DisplacedEntry`].
pub fn remove_trash(trash: &Path) -> Result<(), ApplyError> {
    remove_path_tree(trash, false, true)
}

fn is_permission_denied(err: &ApplyError) -> bool {
    matches!(err, ApplyError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied)
}

fn map_dir_open_err(path: &Path, err: io::Error) -> ApplyError {
    if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
        ApplyError::EscapesRoot
    } else {
        at(path)(err)
    }
}

fn clear_errno() {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

/// Read all entry names (excluding `.` and `..`) directly from an already-open
/// `O_NOFOLLOW | O_DIRECTORY` descriptor via `dup` + `fdopendir` + `readdir`,
/// eliminating any path-re-resolution TOCTOU window.
fn read_dir_names_fd(dir_fd: RawFd, display_path: &Path) -> Result<Vec<CString>, ApplyError> {
    let dup_fd = unsafe { libc::dup(dir_fd) };
    if dup_fd < 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(at(display_path)(err));
    }
    let stream = DirStream(dir_ptr);
    let mut names = Vec::new();
    loop {
        clear_errno();
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(at(display_path)(err));
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if !matches!(c_name.to_bytes(), b"." | b"..") {
            names.push(c_name.to_owned());
        }
    }
    Ok(names)
}

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, ApplyError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map(OwnedFd::from)
        .map_err(|err| map_dir_open_err(path, err))
}

fn open_child_dir_nofollow(
    parent_fd: RawFd,
    name: &CStr,
    display_path: &Path,
) -> Result<OwnedFd, ApplyError> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(map_dir_open_err(display_path, io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fchmod_owner_rwx(fd: RawFd, display_path: &Path) -> Result<u32, ApplyError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    let orig = (st.st_mode as u32) & 0o7777;
    if unsafe { libc::fchmod(fd, (orig | 0o700) as libc::mode_t) } != 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    Ok(orig)
}

fn fchmodat_nofollow(
    parent_fd: RawFd,
    name: &CStr,
    mode: libc::mode_t,
    display_path: &Path,
) -> Result<(), ApplyError> {
    if unsafe { libc::fchmodat(parent_fd, name.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ELOOP) {
        return Err(ApplyError::EscapesRoot);
    }
    Err(at(display_path)(err))
}

fn make_dir_owner_rwx(dir: &Path) -> Result<u32, ApplyError> {
    match open_dir_nofollow(dir) {
        Ok(fd) => fchmod_owner_rwx(fd.as_raw_fd(), dir),
        Err(err) if is_permission_denied(&err) => {
            if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) {
                if !parent.as_os_str().is_empty() {
                    let c_name =
                        CString::new(name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
                    match open_dir_nofollow(parent) {
                        Ok(parent_fd) => {
                            return make_child_dir_owner_rwx(parent_fd.as_raw_fd(), &c_name, dir);
                        }
                        Err(parent_err) if is_permission_denied(&parent_err) => {}
                        Err(parent_err) => return Err(parent_err),
                    }
                }
            }
            let c_path = CString::new(dir.as_os_str().as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            make_child_dir_owner_rwx(libc::AT_FDCWD, &c_path, dir)
        }
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn make_child_dir_owner_rwx(
    parent_fd: RawFd,
    name: &CStr,
    display_path: &Path,
) -> Result<u32, ApplyError> {
    // Open with O_PATH | O_NOFOLLOW | O_DIRECTORY so this succeeds on 0o000
    // directories while atomically rejecting symlinks and non-directories.
    let raw_fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(map_dir_open_err(display_path, io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(ApplyError::EscapesRoot);
    }
    let orig = (st.st_mode as u32) & 0o7777;
    let new_mode = (orig | 0o700) as libc::mode_t;

    // Chmod the already-pinned O_PATH inode through /proc/self/fd (zero TOCTOU).
    let proc_path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .expect("numeric fd path contains no NUL bytes");
    if unsafe { libc::chmod(proc_path.as_ptr(), new_mode) } == 0 {
        return Ok(orig);
    }
    let proc_err = io::Error::last_os_error();
    if matches!(
        proc_err.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES)
    ) {
        // Fallback when /proc is absent: never pass flags 0 (which follows symlinks).
        fchmodat_nofollow(parent_fd, name, new_mode, display_path)?;
        return Ok(orig);
    }
    Err(at(display_path)(proc_err))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn make_child_dir_owner_rwx(
    parent_fd: RawFd,
    name: &CStr,
    display_path: &Path,
) -> Result<u32, ApplyError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(parent_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(ApplyError::EscapesRoot);
    }
    let orig = (st.st_mode as u32) & 0o7777;
    // Pass AT_SYMLINK_NOFOLLOW so even if `name` is swapped to a symlink between
    // `fstatat` and `fchmodat`, the symlink target is never chmodded, and the
    // following `openat(..., O_NOFOLLOW | O_DIRECTORY)` rejects it with ELOOP.
    fchmodat_nofollow(parent_fd, name, (orig | 0o700) as libc::mode_t, display_path)?;
    Ok(orig)
}

fn open_new_nofollow(path: &Path) -> Result<File, ApplyError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(at(path))
}

fn open_dir_or_widen(
    open: impl Fn() -> Result<OwnedFd, ApplyError>,
    widen: impl FnOnce() -> Result<u32, ApplyError>,
) -> Result<Option<(OwnedFd, Option<u32>)>, ApplyError> {
    match open() {
        Ok(fd) => Ok(Some((fd, None))),
        Err(err) if is_permission_denied(&err) => {
            let orig = widen()?;
            Ok(Some((open()?, Some(orig))))
        }
        Err(ApplyError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn remove_dir_contents_fd(
    dir_fd: RawFd,
    display_path: &Path,
    skip_reserved: bool,
    orig_mode: &mut Option<u32>,
) -> Result<(), ApplyError> {
    for c_name in read_dir_names_fd(dir_fd, display_path)? {
        let name_os = OsStr::from_bytes(c_name.as_bytes());
        if skip_reserved && name_os.to_str().is_some_and(is_reserved_root_entry) {
            continue;
        }
        let child_display = display_path.join(name_os);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                continue;
            }
            return Err(at(&child_display)(err));
        }

        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if is_dir {
            let Some((child_fd, mut child_orig)) = open_dir_or_widen(
                || open_child_dir_nofollow(dir_fd, &c_name, &child_display),
                || make_child_dir_owner_rwx(dir_fd, &c_name, &child_display),
            )?
            else {
                continue;
            };
            let res = remove_dir_contents_fd(
                child_fd.as_raw_fd(),
                &child_display,
                false,
                &mut child_orig,
            );
            if res.is_err() {
                if let Some(mode) = child_orig {
                    let _ = unsafe { libc::fchmod(child_fd.as_raw_fd(), mode as libc::mode_t) };
                }
                return res;
            }
            drop(child_fd);
        }

        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), flags) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                continue;
            }
            if err.kind() == io::ErrorKind::PermissionDenied && orig_mode.is_none() {
                *orig_mode = Some(fchmod_owner_rwx(dir_fd, display_path)?);
                if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), flags) } != 0 {
                    let retry_err = io::Error::last_os_error();
                    if retry_err.kind() != io::ErrorKind::NotFound {
                        return Err(at(&child_display)(retry_err));
                    }
                }
            } else {
                return Err(at(&child_display)(err));
            }
        }
    }
    Ok(())
}

pub(crate) fn remove_path_tree(
    path: &Path,
    skip_reserved: bool,
    remove_self: bool,
) -> Result<(), ApplyError> {
    let md = match fs::symlink_metadata(path) {
        Err(err) if meta::is_absent_err(&err) => return Ok(()),
        Err(err) => return Err(at(path)(err)),
        Ok(md) => md,
    };
    if md.file_type().is_symlink() || !md.file_type().is_dir() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if meta::is_absent_err(&err) => Ok(()),
            Err(err) => Err(at(path)(err)),
        };
    }

    let Some((dir_fd, mut orig_mode)) = open_dir_or_widen(
        || open_dir_nofollow(path),
        || make_dir_owner_rwx(path),
    )?
    else {
        return Ok(());
    };

    let loop_res = remove_dir_contents_fd(dir_fd.as_raw_fd(), path, skip_reserved, &mut orig_mode);
    if let Some(mode) = orig_mode {
        if !remove_self || loop_res.is_err() {
            let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
        }
    }
    drop(dir_fd);
    loop_res?;

    if remove_self {
        match fs::remove_dir(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(at(path)(err)),
        }
    }
    Ok(())
}

/// Copy `live` into a temp file under the sidecar's parent directory, hashing
/// the exact bytes written while streaming (so an external writer holding an
/// open fd or hard link cannot cause a filename/content hash mismatch), fsync,
/// and atomically rename to `sidecar_for_hash(&actual_hash)`.
pub(crate) fn write_sidecar_hashed(
    live: &Path,
    kind: EntryKind,
    sidecar_for_hash: impl Fn(&ContentHash) -> PathBuf,
) -> Result<(PathBuf, ContentHash), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok((sidecar_for_hash(&ContentHash::ZERO), ContentHash::ZERO));
    }
    let probe = sidecar_for_hash(&ContentHash::ZERO);
    let parent = probe.parent();
    if let Some(parent) = parent {
        create_dir_all_with_mode(parent, 0o755, None)?;
    }
    let tmp_dir = parent.unwrap_or_else(|| Path::new("."));
    let mut tmp = TempFile(tmp_dir.join(unique_tmp_name(".sidecar-tmp-")));
    let mut dst = open_new_nofollow(tmp.path())?;
    let mut hasher = blake3::Hasher::new();
    match kind {
        EntryKind::Symlink => {
            let target = fs::read_link(live).map_err(at(live))?;
            let bytes = target.as_os_str().as_bytes();
            hasher.update(bytes);
            dst.write_all(bytes).map_err(at(tmp.path()))?;
        }
        EntryKind::File => {
            let mut src = open_nofollow_nonblock(live).map_err(at(live))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = src.read(&mut buf).map_err(at(live))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                dst.write_all(&buf[..n]).map_err(at(tmp.path()))?;
            }
        }
        EntryKind::Dir => unreachable!(),
    }
    dst.sync_all().map_err(at(tmp.path()))?;
    drop(dst);
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    let sidecar = sidecar_for_hash(&actual_hash);
    fs::rename(tmp.path(), &sidecar).map_err(at(&sidecar))?;
    tmp.disarm();
    sync_parent(&sidecar, None)?;
    Ok((sidecar, actual_hash))
}

#[cfg(test)]
fn write_sidecar(live: &Path, sidecar: &Path, kind: EntryKind) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let target = sidecar.to_path_buf();
    write_sidecar_hashed(live, kind, |_| target.clone())?;
    Ok(())
}

/// Walk `host_dir` using raw OS-byte directory entries via `O_NOFOLLOW | O_DIRECTORY`
/// file descriptors, preserving non-UTF-8 filenames and descending into non-UTF-8
/// subdirectories.
///
/// `visit(canonical_opt, rel_raw_segments, child_host)` returns `Ok(true)` to
/// descend into a directory child.
pub(crate) fn walk_raw_dir_tree<E>(
    host_dir: &Path,
    base_canonical: &CanonicalPath,
    at_checkout_root: bool,
    widen_unreadable_dirs: bool,
    on_io: impl Fn(&Path, io::Error) -> E,
    mut visit: impl FnMut(Option<&CanonicalPath>, &[Vec<u8>], &Path) -> Result<bool, E>,
) -> Result<(), E> {
    struct Frame {
        host: PathBuf,
        canonical: Option<CanonicalPath>,
        rel_raw: Vec<Vec<u8>>,
        depth: usize,
    }

    let mut pending = vec![Frame {
        host: host_dir.to_path_buf(),
        canonical: Some(base_canonical.clone()),
        rel_raw: Vec::new(),
        depth: 0,
    }];
    // Keep widened directories accessible for the full traversal, restoring
    // original modes in reverse order when exiting.
    let mut widen_guards: Vec<WidenParentGuard> = Vec::new();

    let res = (|| -> Result<(), E> {
        while let Some(frame) = pending.pop() {
            let opened: Option<(OwnedFd, Option<u32>)> = if widen_unreadable_dirs {
                match open_dir_or_widen(
                    || open_dir_nofollow(&frame.host),
                    || make_dir_owner_rwx(&frame.host),
                ) {
                    Ok(pair) => pair,
                    Err(err) => return Err(on_io(&frame.host, apply_err_into_io(err))),
                }
            } else {
                match open_dir_nofollow(&frame.host) {
                    Ok(fd) => Some((fd, None)),
                    Err(ApplyError::Io { source, .. })
                        if matches!(
                            source.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        None
                    }
                    Err(err) => return Err(on_io(&frame.host, apply_err_into_io(err))),
                }
            };
            let Some((dir_fd, orig_mode)) = opened else {
                continue;
            };
            let names = match read_dir_names_fd(dir_fd.as_raw_fd(), &frame.host) {
                Ok(names) => names,
                Err(err) => {
                    if let Some(mode) = orig_mode {
                        let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
                    }
                    return Err(on_io(&frame.host, apply_err_into_io(err)));
                }
            };
            if let Some(mode) = orig_mode {
                widen_guards.push(WidenParentGuard {
                    dir_fd,
                    orig_mode: mode,
                });
            } else {
                drop(dir_fd);
            }

            for c_name in names {
                let raw_bytes = c_name.as_bytes();
                let name_os = OsStr::from_bytes(raw_bytes);
                if at_checkout_root
                    && frame.depth == 0
                    && name_os.to_str().is_some_and(is_reserved_root_entry)
                {
                    continue;
                }
                let child_host = frame.host.join(name_os);
                let mut child_rel = frame.rel_raw.clone();
                child_rel.push(raw_bytes.to_vec());
                let child_canonical = frame.canonical.as_ref().and_then(|parent_canon| {
                    std::str::from_utf8(raw_bytes)
                        .ok()
                        .and_then(|s| join_central(parent_canon, s).ok())
                });
                if visit(child_canonical.as_ref(), &child_rel, &child_host)? {
                    pending.push(Frame {
                        host: child_host,
                        canonical: child_canonical,
                        rel_raw: child_rel,
                        depth: frame.depth + 1,
                    });
                }
            }
        }
        Ok(())
    })();

    while let Some(guard) = widen_guards.pop() {
        drop(guard);
    }
    res
}

fn rescue_entry_to_conflicts(
    root: &Path,
    canonical_path: &CanonicalPath,
    entry_path: &Path,
) -> Result<(), ApplyError> {
    let md = fs::symlink_metadata(entry_path).map_err(at(entry_path))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        write_sidecar_hashed(entry_path, EntryKind::Symlink, |hash| {
            conflict_sidecar_path(root, canonical_path, hash)
        })?;
        return Ok(());
    }
    if ft.is_file() {
        write_sidecar_hashed(entry_path, EntryKind::File, |hash| {
            conflict_sidecar_path(root, canonical_path, hash)
        })?;
        return Ok(());
    }
    if ft.is_dir() {
        return walk_raw_dir_tree(
            entry_path,
            canonical_path,
            false,
            true,
            |p, err| at(p)(err),
            |canon_opt, rel_raw, child_host| {
                let child_md = match fs::symlink_metadata(child_host) {
                    Ok(md) => md,
                    Err(err) if meta::is_absent_err(&err) => return Ok(false),
                    Err(err) => return Err(at(child_host)(err)),
                };
                let cft = child_md.file_type();
                if cft.is_dir() {
                    return Ok(true);
                }
                let kind = if cft.is_symlink() {
                    EntryKind::Symlink
                } else if cft.is_file() {
                    EntryKind::File
                } else {
                    log::warn!(
                        "skipping special file {} during displaced conflict rescue",
                        child_host.display()
                    );
                    return Ok(false);
                };
                if let Some(child_canon) = canon_opt {
                    write_sidecar_hashed(child_host, kind, |hash| {
                        conflict_sidecar_path(root, child_canon, hash)
                    })?;
                } else {
                    let segs: Vec<&[u8]> = rel_raw.iter().map(Vec::as_slice).collect();
                    write_sidecar_hashed(child_host, kind, |hash| {
                        conflict_sidecar_path_raw(root, canonical_path, &segs, hash)
                    })?;
                }
                Ok(false)
            },
        );
    }
    log::warn!(
        "skipping special displaced entry {} during conflict rescue",
        entry_path.display()
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordRecoveryOutcome {
    Resolved,
    Retained,
}

fn staged_matches_isolated(
    path: &Path,
    staged_ino: (u64, u64),
    staged_meta: &FileMetadata,
    swapped_orig_mode: Option<u32>,
) -> io::Result<bool> {
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    if (md.dev(), md.ino()) != staged_ino {
        return Ok(false);
    }
    let Ok(kind) = kind_from_metadata(&md) else {
        return Ok(false);
    };
    if kind != staged_meta.kind() {
        return Ok(false);
    }
    if staged_meta.is_dir() {
        match dir_is_empty(path) {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(err) => return Err(apply_err_into_io(err)),
        }
        let eff_mode = swapped_orig_mode.unwrap_or_else(|| md.mode()) & 0o7777;
        return Ok(eff_mode == (staged_meta.mode() & 0o7777) || eff_mode == 0o700);
    }
    let id = TargetIdentity {
        dev: staged_ino.0,
        ino: staged_ino.1,
        kind,
        expected: Some(ExpectedEntry::from_meta(staged_meta)),
    };
    id.matches_path_verified(path, None, false)
}

fn recover_displaced_record(
    root: &Path,
    displaced_dir: &Path,
    record_path: &Path,
    record: DecodedDisplacedRecord,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<RecordRecoveryOutcome, ApplyError> {
    let entry_path = displaced_dir.join(&record.entry_name);

    // State 2: v2 record whose `MutationId` is durably recorded in `COMMITTED_MUTATIONS`.
    // The index update (and on Slave, conflict preservation) already committed.
    // Reclaim `.entry` and `.record` without resurrecting deletions or writing spurious sidecars.
    if let (Some(mid), Some(s)) = (record.mutation_id, store) {
        if s.has_committed_mutation(mid)? {
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            let _ = s.delete_committed_mutation(mid);
            return Ok(RecordRecoveryOutcome::Resolved);
        }
    }

    // State 4 (missing `.entry` for an uncommitted `.record`): retain `.record`
    // and warn rather than silently erasing crash evidence.
    let md = match fs::symlink_metadata(&entry_path) {
        Ok(md) => md,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            log::warn!(
                "displaced record {} references missing entry {}; retaining record for inspection",
                record_path.display(),
                entry_path.display()
            );
            return Ok(RecordRecoveryOutcome::Retained);
        }
        Err(err) => return Err(at(&entry_path)(err)),
    };

    // State 1: prepared, displacement never happened (`entry_path` still holds
    // our unswapped staging inode, not displaced user data).
    if record.staged_ino == Some((md.dev(), md.ino())) {
        remove_path_tree(&entry_path, false, true)?;
        fs::remove_file(record_path).map_err(at(record_path))?;
        sync_dir(displaced_dir, None)?;
        return Ok(RecordRecoveryOutcome::Resolved);
    }

    // State 3: displaced, index transaction uncommitted.
    match record.disposition {
        DisplacedDisposition::PreserveAsConflict { canonical_path } => {
            if role == RootRole::Master {
                log::warn!(
                    "retaining unexpected PreserveAsConflict record {} on Master root",
                    record_path.display()
                );
                return Ok(RecordRecoveryOutcome::Retained);
            }
            rescue_entry_to_conflicts(root, &canonical_path, &entry_path)?;
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            Ok(RecordRecoveryOutcome::Resolved)
        }
        DisplacedDisposition::RestoreIfMissing => {
            if role == RootRole::Slave {
                log::warn!(
                    "retaining unexpected RestoreIfMissing record {} on Slave root",
                    record_path.display()
                );
                return Ok(RecordRecoveryOutcome::Retained);
            }
            let target = host_in_root(root, &record.target_rel)?;
            match fs::symlink_metadata(&target) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Case 3a: `target` is absent on disk.
                    if record.mutation_id.is_none() {
                        if record.staged_ino.is_none() {
                            // Legacy v1 delete record: consult Master's index to avoid
                            // resurrecting a deletion that already committed to redb.
                            if let Some(s) = store {
                                if s.get_meta(&CheckoutId::master(), &record.target_rel)?
                                    .is_none()
                                {
                                    remove_path_tree(&entry_path, false, true)?;
                                    fs::remove_file(record_path).map_err(at(record_path))?;
                                    sync_dir(displaced_dir, None)?;
                                    return Ok(RecordRecoveryOutcome::Resolved);
                                }
                            }
                        } else {
                            // Legacy v1 swap record whose target is now absent: outcome is
                            // ambiguous without `mutation_id`, so retain `.entry` safely.
                            log::warn!(
                                "retaining legacy v1 swap displaced entry {} for absent target {}",
                                entry_path.display(),
                                target.display()
                            );
                            return Ok(RecordRecoveryOutcome::Retained);
                        }
                    }
                    if let Some(parent) = target.parent() {
                        if !parent.as_os_str().is_empty() && !parent.exists() {
                            create_dir_all_with_mode(parent, 0o755, None)?;
                        }
                    }
                    let _widen = widen_parent(&target)?;
                    let is_dir = md.file_type().is_dir();
                    match rename_noreplace_with_dir_widen(&entry_path, &target, is_dir) {
                        Ok(_) => {
                            if let Some(orig_mode) = record.orig_dir_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            sync_parent(&target, None)?;
                            fs::remove_file(record_path).map_err(at(record_path))?;
                            sync_dir(displaced_dir, None)?;
                            Ok(RecordRecoveryOutcome::Resolved)
                        }
                        Err(err) if is_exists_err(&err) => {
                            log::warn!(
                                "target {} appeared while restoring displaced entry {}; retaining both versions",
                                target.display(),
                                entry_path.display()
                            );
                            Ok(RecordRecoveryOutcome::Retained)
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                Ok(target_md) => {
                    // Case 3b: `target` exists on disk (uncommitted post-swap or concurrent write).
                    // NEVER discard unvalidated `.entry` just because `target` exists!
                    // Only swap `.entry` back into `target` and discard the ex-target when we can
                    // prove (via v2 `mutation_id`, `staged_ino`, and `staged_meta`) that `target`
                    // still holds our exact unmodified uncommitted staged entry.
                    if record.mutation_id.is_some() {
                        if let (Some(staged_ino), Some(staged_meta)) =
                            (record.staged_ino, record.staged_meta.as_ref())
                        {
                            if (target_md.dev(), target_md.ino()) == staged_ino {
                                let _widen = widen_parent(&target)?;
                                match exchange_with_dir_widen(&entry_path, &target) {
                                    Ok((true, swapped_orig_mode)) => {
                                        let matches = staged_matches_isolated(
                                            &entry_path,
                                            staged_ino,
                                            staged_meta,
                                            swapped_orig_mode,
                                        )
                                        .unwrap_or(false);
                                        if matches {
                                            if let Some(orig_mode) = record.orig_dir_mode {
                                                let _ = fs::set_permissions(
                                                    &target,
                                                    Permissions::from_mode(orig_mode & 0o7777),
                                                );
                                            }
                                            sync_parent(&target, None)?;
                                            remove_path_tree(&entry_path, false, true)?;
                                            fs::remove_file(record_path)
                                                .map_err(at(record_path))?;
                                            sync_dir(displaced_dir, None)?;
                                            return Ok(RecordRecoveryOutcome::Resolved);
                                        }
                                        // Target was modified in place (or raced) after crash:
                                        // swap back immediately and retain BOTH versions!
                                        if let Ok((true, _)) =
                                            exchange_with_dir_widen(&entry_path, &target)
                                        {
                                            if let Some(orig_mode) = swapped_orig_mode {
                                                let _ = fs::set_permissions(
                                                    &target,
                                                    Permissions::from_mode(orig_mode & 0o7777),
                                                );
                                            }
                                        }
                                        log::warn!(
                                            "uncommitted displaced entry {} could not replace {} because target was modified after crash; retaining both versions",
                                            entry_path.display(),
                                            target.display()
                                        );
                                        return Ok(RecordRecoveryOutcome::Retained);
                                    }
                                    Ok((false, _)) | Err(_) => {
                                        log::warn!(
                                            "failed to atomically swap uncommitted displaced entry {} back into {}; retaining both versions",
                                            entry_path.display(),
                                            target.display()
                                        );
                                        return Ok(RecordRecoveryOutcome::Retained);
                                    }
                                }
                            }
                        }
                    }
                    log::warn!(
                        "retaining uncommitted displaced entry {} for {} because target exists with unverified state",
                        entry_path.display(),
                        target.display()
                    );
                    Ok(RecordRecoveryOutcome::Retained)
                }
                Err(err) => Err(at(&target)(err)),
            }
        }
        DisplacedDisposition::DisposableTrash => {
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            Ok(RecordRecoveryOutcome::Resolved)
        }
    }
}

/// Recover all records in `displaced_dir`. Returns `Ok(true)` if `displaced_dir`
/// is absent or was emptied and removed cleanly, or `Ok(false)` if one or more
/// ambiguous/retained/orphaned files remain inside `displaced_dir` (which MUST
/// NOT be wiped).
fn recover_displaced_dir(
    root: &Path,
    displaced_dir: &Path,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<bool, ApplyError> {
    let md = match fs::symlink_metadata(displaced_dir) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(true),
        Err(err) => return Err(at(displaced_dir)(err)),
    };
    if !md.file_type().is_dir() {
        log::warn!(
            "retaining unexpected non-directory at displaced path {}",
            displaced_dir.display()
        );
        return Ok(false);
    }

    let d_fd = open_dir_nofollow(displaced_dir)?;
    let names = read_dir_names_fd(d_fd.as_raw_fd(), displaced_dir)?;
    drop(d_fd);

    let mut record_paths: Vec<PathBuf> = names
        .into_iter()
        .filter_map(|c_name| {
            let s = c_name.to_str().ok()?;
            s.ends_with(".record").then(|| displaced_dir.join(s))
        })
        .collect();
    record_paths.sort();

    let mut retained_any = false;
    let mut accounted_retained: HashSet<OsString> = HashSet::new();

    for rec in &record_paths {
        let raw = match fs::read(rec) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(at(rec)(err)),
        };
        let record = match decode_displaced_record(&raw) {
            Ok(rec) => rec,
            Err(msg) => {
                log::warn!("retaining corrupt displaced record {}: {msg}", rec.display());
                retained_any = true;
                if let Some(name) = rec.file_name() {
                    accounted_retained.insert(name.to_os_string());
                }
                continue;
            }
        };
        if let Err(err) = EntryName::parse(&record.entry_name) {
            log::warn!(
                "retaining displaced record {} with invalid entry name {:?}: {err}",
                rec.display(),
                record.entry_name
            );
            retained_any = true;
            if let Some(name) = rec.file_name() {
                accounted_retained.insert(name.to_os_string());
            }
            continue;
        }
        let entry_name = OsString::from(&record.entry_name);
        match recover_displaced_record(root, displaced_dir, rec, record, role, store)? {
            RecordRecoveryOutcome::Resolved => {}
            RecordRecoveryOutcome::Retained => {
                retained_any = true;
                accounted_retained.insert(entry_name);
                if let Some(name) = rec.file_name() {
                    accounted_retained.insert(name.to_os_string());
                }
            }
        }
    }

    // Re-inspect `displaced_dir`: remove only interrupted `.record.tmp` files;
    // NEVER delete orphaned `.entry` files or any retained records!
    let d_fd = open_dir_nofollow(displaced_dir)?;
    let remaining = read_dir_names_fd(d_fd.as_raw_fd(), displaced_dir)?;
    drop(d_fd);
    for c_name in remaining {
        let name = OsStr::from_bytes(c_name.as_bytes());
        if name
            .to_str()
            .is_some_and(|s| s.starts_with('.') && s.ends_with(".tmp"))
        {
            let _ = fs::remove_file(displaced_dir.join(name));
            continue;
        }
        if !accounted_retained.contains(name) {
            log::warn!(
                "retaining orphaned entry in displaced directory: {}",
                displaced_dir.join(name).display()
            );
        }
        retained_any = true;
    }

    if retained_any {
        return Ok(false);
    }

    match fs::remove_dir(displaced_dir) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) if is_not_empty_err(&err) => {
            log::warn!(
                "displaced directory {} not empty after recovery; retaining",
                displaced_dir.display()
            );
            Ok(false)
        }
        Err(err) => Err(at(displaced_dir)(err)),
    }
}

/// Recover any un-reclaimed displaced entries in `{root}/.arborsync-tmp/displaced/`
/// (consulting `store` for committed `MutationId`s) BEFORE wiping disposable
/// staging files in `{root}/.arborsync-tmp/`.
///
/// If recovering any displaced record fails with an I/O error or encounters an
/// ambiguous state, those entries are left intact in `displaced/` (NEVER wiped).
fn recover_and_wipe_tmp_inner(
    root: &Path,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<(), ApplyError> {
    let tmp_dir = root.join(RESERVED_TMP);
    let md = match fs::symlink_metadata(&tmp_dir) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(()),
        Err(err) => return Err(at(&tmp_dir)(err)),
    };
    if !md.file_type().is_dir() {
        return remove_path_tree(&tmp_dir, false, true);
    }

    // 1. Recover every record in `.arborsync-tmp/displaced/` FIRST, before wiping tmp.
    let displaced_clean =
        recover_displaced_dir(root, &tmp_dir.join(DISPLACED_SUBDIR), role, store)?;

    // 2. Wipe all disposable staging entries in `.arborsync-tmp/` outside `displaced/`.
    let dir_fd = open_dir_nofollow(&tmp_dir)?;
    let top_names = read_dir_names_fd(dir_fd.as_raw_fd(), &tmp_dir)?;
    drop(dir_fd);
    for c_name in top_names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        if name == OsStr::new(DISPLACED_SUBDIR) {
            continue;
        }
        remove_path_tree(&tmp_dir.join(name), false, true)?;
    }

    // 3. Remove `.arborsync-tmp` itself ONLY when `displaced/` is completely clean.
    if displaced_clean {
        match fs::remove_dir(&tmp_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) if is_not_empty_err(&err) => {}
            Err(err) => return Err(at(&tmp_dir)(err)),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn recover_and_wipe_tmp(root: &Path, role: RootRole) -> Result<(), ApplyError> {
    recover_and_wipe_tmp_inner(root, role, None)
}

pub(crate) fn recover_and_wipe_tmp_with_store(
    root: &Path,
    role: RootRole,
    store: &RedbStorage,
) -> Result<(), ApplyError> {
    recover_and_wipe_tmp_inner(root, role, Some(store))
}

#[cfg(test)]
pub(crate) fn prepare_root(configured: &Path, role: RootRole) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    recover_and_wipe_tmp(&root, role)?;
    Ok(root)
}

pub(crate) fn prepare_root_with_store(
    configured: &Path,
    role: RootRole,
    store: &RedbStorage,
) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    recover_and_wipe_tmp_with_store(&root, role, store)?;
    Ok(root)
}

#[cfg(test)]
pub(crate) fn prepare_slave_root(configured: &Path) -> Result<PathBuf, ApplyError> {
    prepare_root(configured, RootRole::Slave)
}

pub(crate) fn prepare_slave_root_with_store(
    configured: &Path,
    store: &RedbStorage,
) -> Result<PathBuf, ApplyError> {
    prepare_root_with_store(configured, RootRole::Slave, store)
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_test_displaced_record_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: MutationId,
    entry_name: &str,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<FileMetadata>,
    expected_previous: Option<ExpectedEntry>,
    disposition: DisplacedDisposition,
) -> Result<PathBuf, ApplyError> {
    let dir = displaced_dir_for(root);
    fs::create_dir_all(&dir).map_err(at(&dir))?;
    let record_path = dir.join(format!("{record_stem}.record"));
    let record = DisplacedRecord {
        version: DISPLACED_RECORD_VERSION,
        mutation_id,
        entry_name: entry_name.to_string(),
        target_rel,
        orig_dir_mode,
        staged_ino,
        staged_meta,
        expected_previous,
        disposition,
    };
    write_displaced_record(&dir, &record_path, &record)?;
    Ok(record_path)
}

fn apply_mode_and_mtime(path: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    if fs::symlink_metadata(path)
        .map_err(at(path))?
        .file_type()
        .is_symlink()
    {
        return Err(ApplyError::EscapesRoot);
    }
    for (what, res) in [
        (
            "mode",
            fs::set_permissions(path, Permissions::from_mode(meta.mode() & 0o7777)),
        ),
        (
            "mtime",
            filetime::set_file_mtime(path, file_time(meta.mtime_ns())),
        ),
    ] {
        if let Err(err) = res {
            if err.kind() == io::ErrorKind::PermissionDenied {
                log::warn!("skipping {what} on {}: permission denied", path.display());
            } else {
                return Err(at(path)(err));
            }
        }
    }
    Ok(())
}

pub(crate) fn file_time(mtime_ns: i64) -> FileTime {
    FileTime::from_unix_time(
        mtime_ns.div_euclid(1_000_000_000),
        mtime_ns.rem_euclid(1_000_000_000) as u32,
    )
}

fn unique_tmp_name(prefix: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!(
        "{prefix}{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn tmp_path(root: &Path, prefix: &str) -> Result<PathBuf, ApplyError> {
    let dir = root.join(RESERVED_TMP);
    fs::create_dir_all(&dir).map_err(at(&dir))?;
    Ok(dir.join(unique_tmp_name(prefix)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn with_umask<T>(mask: libc::mode_t, f: impl FnOnce() -> T) -> T {
        let old = unsafe { libc::umask(mask) };
        let out = f();
        unsafe { libc::umask(old) };
        out
    }

    fn atomic_put(
        root: &Path,
        path: &CanonicalPath,
        meta: &FileMetadata,
        bytes: &[u8],
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceInstall(PreparedEntry::from_source(
                meta.clone(),
                LiveSource::Bytes(bytes),
            )),
            DisplacedDisposition::DisposableTrash,
            None,
        )?
        else {
            unreachable!();
        };
        validated.commit().reclaim()
    }

    fn replace_live(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        body: &[u8],
        _previous: Option<&FileMetadata>,
    ) -> Result<(), ApplyError> {
        atomic_put(root, path, new, body)
    }

    fn install_verified(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        _previous: Option<&FileMetadata>,
        verified: VerifiedContent,
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceInstall(PreparedEntry::from_source(
                new.clone(),
                LiveSource::Verified(verified),
            )),
            DisplacedDisposition::DisposableTrash,
            None,
        )?
        else {
            unreachable!();
        };
        validated.commit().reclaim()
    }

    fn mkdir_live(
        root: &Path,
        path: &CanonicalPath,
        meta: &FileMetadata,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceInstall(PreparedEntry::Dir(meta.clone())),
            DisplacedDisposition::DisposableTrash,
            defer,
        )?
        else {
            unreachable!();
        };
        validated.commit().reclaim()
    }

    fn remove_live(
        root: &Path,
        path: &CanonicalPath,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            defer,
        )?
        else {
            unreachable!();
        };
        validated.commit().reclaim()
    }

    fn trash_live(root: &Path, path: &CanonicalPath) -> Result<Option<PathBuf>, ApplyError> {
        if path.as_str() == "/" {
            return Err(ApplyError::EscapesRoot);
        }
        match PreparedMutation::execute(
            root,
            path,
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )? {
            TxOutcome::Ready(validated) => validated.commit().into_trash_path(),
            TxOutcome::Diverged(_) => unreachable!(),
        }
    }

    #[test]
    fn atomic_put_does_not_write_through_a_symlink_that_leaves_the_root() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("escape")).unwrap();
        let bytes = b"pwned";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));
        let result = atomic_put(&root, &CanonicalPath::parse("/escape/pwned").unwrap(), &meta, bytes);
        assert!(!outside.join("pwned").exists(), "wrote outside the checkout root");
        assert!(matches!(result, Err(ApplyError::EscapesRoot)));
    }

    #[test]
    fn atomic_put_and_remove_do_not_follow_an_in_tree_symlink() {
        let base = tempfile::tempdir().unwrap();
        let root_raw = base.path().join("root");
        fs::create_dir_all(&root_raw).unwrap();
        let root = fs::canonicalize(&root_raw).unwrap();
        let real_dir = root.join("real");
        let conflicts = root.join(crate::path::RESERVED_CONFLICTS);
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&conflicts).unwrap();
        fs::write(real_dir.join("important.txt"), b"precious").unwrap();
        fs::write(conflicts.join("saved"), b"conflict").unwrap();
        symlink(&real_dir, root.join("alias")).unwrap();
        symlink(&conflicts, root.join("c_alias")).unwrap();

        let overwrite = b"clobbered";
        let meta = FileMetadata::file(overwrite.len() as u64, 0, 0o100644, hash_bytes(overwrite));
        assert!(matches!(
            atomic_put(&root, &CanonicalPath::parse("/alias/important.txt").unwrap(), &meta, overwrite),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            remove_live(&root, &CanonicalPath::parse("/alias/important.txt").unwrap(), None),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            remove_live(&root, &CanonicalPath::parse("/c_alias/saved").unwrap(), None),
            Err(ApplyError::EscapesRoot)
        ));
        assert_eq!(fs::read(real_dir.join("important.txt")).unwrap(), b"precious");
        assert_eq!(fs::read(conflicts.join("saved")).unwrap(), b"conflict");

        remove_live(&root, &CanonicalPath::parse("/alias").unwrap(), None).unwrap();
        assert!(!root.join("alias").exists());
        assert_eq!(fs::read(real_dir.join("important.txt")).unwrap(), b"precious");
    }

    #[test]
    fn mkdir_live_uses_announced_mode_not_umask() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let meta = FileMetadata::directory(1_700_000_000_000, 0o40750);
        with_umask(0o077, || {
            mkdir_live(&root, &CanonicalPath::parse("/nested/dir").unwrap(), &meta, None)
        })
        .unwrap();
        assert_eq!(fs::symlink_metadata(root.join("nested/dir")).unwrap().mode() & 0o7777, 0o0750);
        assert_eq!(fs::symlink_metadata(root.join("nested")).unwrap().mode() & 0o7777, 0o0755);
    }

    #[test]
    fn file_parents_are_0755_under_a_restrictive_umask() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let bytes = b"hello";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));
        with_umask(0o077, || {
            atomic_put(&root, &CanonicalPath::parse("/nested/hello.txt").unwrap(), &meta, bytes)
        })
        .unwrap();
        assert_eq!(fs::symlink_metadata(root.join("nested")).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn chunked_stage_publishes_without_a_second_buffer() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let bytes = b"hello-from-chunks";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));

        let mut stage = BulkStage::create(&root).unwrap();
        stage.write_all(&bytes[..5]).unwrap();
        stage.write_all(&bytes[5..]).unwrap();
        let verified = stage.finish(meta.content_hash()).unwrap();
        install_verified(&root, &CanonicalPath::parse("/hello.txt").unwrap(), &meta, None, verified)
            .unwrap();

        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), bytes);
        assert_eq!(fs::read_dir(root.join(RESERVED_TMP)).map(|d| d.count()).unwrap_or(0), 0);
    }

    #[test]
    fn mkdir_live_with_0555_leaf_keeps_intermediate_parents_0755_and_remove_cleans_ro_tree() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"untouched").unwrap();

        let meta = FileMetadata::directory(1_700_000_000_000, 0o40555);
        with_umask(0o077, || {
            mkdir_live(&root, &CanonicalPath::parse("/a/b/leaf").unwrap(), &meta, None)
        })
        .unwrap();

        assert_eq!(
            fs::symlink_metadata(root.join("a")).unwrap().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(root.join("a/b")).unwrap().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(root.join("a/b/leaf")).unwrap().mode() & 0o777,
            0o555
        );

        // Build a nested read-only tree containing a file, subdir, and symlink to outside.
        let ro = root.join("ro");
        let ro_sub = ro.join("sub");
        fs::create_dir_all(&ro_sub).unwrap();
        fs::write(ro_sub.join("file.txt"), b"data").unwrap();
        fs::set_permissions(ro_sub.join("file.txt"), Permissions::from_mode(0o444)).unwrap();
        symlink(&outside, ro.join("escape")).unwrap();
        fs::set_permissions(&ro_sub, Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();

        remove_live(&root, &CanonicalPath::parse("/ro").unwrap(), None).unwrap();
        assert!(!ro.exists());
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"untouched");

        // Also clean up the 0o555 leaf tree created above.
        remove_live(&root, &CanonicalPath::parse("/a").unwrap(), None).unwrap();
        assert!(!root.join("a").exists());
    }

    #[test]
    fn install_live_and_mkdir_live_replace_untracked_final_symlink_without_mutating_target() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, Permissions::from_mode(0o755)).unwrap();
        fs::write(outside.join("keep.txt"), b"outside").unwrap();

        // Untracked final symlink pointing to `outside` at a target directory path.
        let target_dir = root.join("dir_slot");
        symlink(&outside, &target_dir).unwrap();

        let dir_meta = FileMetadata::directory(1_700_000_000_000, 0o40700);
        replace_live(
            &root,
            &CanonicalPath::parse("/dir_slot").unwrap(),
            &dir_meta,
            &[],
            None,
        )
        .unwrap();

        let md = fs::symlink_metadata(&target_dir).unwrap();
        assert!(md.file_type().is_dir(), "symlink must be replaced by a real dir");
        assert!(!md.file_type().is_symlink());
        assert_eq!(md.mode() & 0o777, 0o700);
        // Outside target must not have been chmodded or emptied.
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().mode() & 0o777,
            0o755
        );
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"outside");
    }

    #[test]
    fn fifo_and_symlink_safety_for_read_and_sidecar() {
        let base = tempfile::tempdir().unwrap();
        let fifo = base.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        // Must not hang on FIFO.
        assert!(open_nofollow_nonblock(&fifo).is_err());
        assert_eq!(snapshot_basis(&fifo, base.path()).unwrap(), None);
        let sidecar = base.path().join("conflicts/pipe--0000000000000000");
        assert!(write_sidecar(&fifo, &sidecar, EntryKind::File).is_err());

        // write_sidecar with EntryKind::File must not follow a symlink.
        let secret = base.path().join("secret.txt");
        let link = base.path().join("link.txt");
        fs::write(&secret, b"secret").unwrap();
        symlink(&secret, &link).unwrap();
        let err = write_sidecar(&link, &sidecar, EntryKind::File).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)
        ));

        // Atomic write_sidecar on a regular file succeeds and leaves no temp files behind.
        let sidecar_ok = base.path().join("conflicts/ok--0123456789abcdef");
        write_sidecar(&secret, &sidecar_ok, EntryKind::File).unwrap();
        assert_eq!(fs::read(&sidecar_ok).unwrap(), b"secret");
        let entries: Vec<_> = fs::read_dir(base.path().join("conflicts"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn snapshot_basis_preserves_original_bytes_after_live_file_is_replaced_by_rename() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();

        let v1 = b"original-basis-bytes-v1";
        let v1_meta = FileMetadata::file(v1.len() as u64, 1_700_000_000, 0o100644, hash_bytes(v1));
        let path = CanonicalPath::parse("/doc.txt").unwrap();
        atomic_put(&root, &path, &v1_meta, v1).unwrap();

        let host = root.join("doc.txt");
        let basis_path = snapshot_basis(&host, &root)
            .unwrap()
            .expect("regular file produces a basis snapshot");
        // Verify O(1) hard-link shares inode on same filesystem.
        assert_eq!(
            fs::symlink_metadata(&basis_path).unwrap().ino(),
            fs::symlink_metadata(&host).unwrap().ino()
        );

        // Replace live file atomically via rename (atomic_put).
        let v2 = b"completely-different-replacement-v2";
        let v2_meta = FileMetadata::file(v2.len() as u64, 1_700_000_001, 0o100600, hash_bytes(v2));
        atomic_put(&root, &path, &v2_meta, v2).unwrap();

        // Live path has v2, while basis snapshot still has untouched v1 bytes.
        assert_eq!(fs::read(&host).unwrap(), v2);
        assert_eq!(fs::read(&basis_path).unwrap(), v1);
        fs::remove_file(&basis_path).unwrap();

        // Symlink must not be snapshotted as a basis.
        let link = root.join("sym.txt");
        symlink(&host, &link).unwrap();
        assert_eq!(snapshot_basis(&link, &root).unwrap(), None);
    }

    #[test]
    fn bulk_stage_streaming_hash_matches_blake3_and_rejects_mismatch_cleanly() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();

        let payload: Vec<u8> = (0..(128 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
        let want = ContentHash::from_bytes(*blake3::hash(&payload).as_bytes());

        // Multi-chunk streaming write matches blake3::hash exactly.
        let mut stage = BulkStage::create(&root).unwrap();
        for chunk in payload.chunks(4093) {
            stage.write_all(chunk).unwrap();
        }
        let verified = stage.finish(want).unwrap();
        assert_eq!(verified.len(), payload.len() as u64);
        assert_eq!(verified.read_bytes().unwrap(), payload);
        drop(verified);

        // Mismatch returns ContentMismatch and cleans up the temp file.
        let mut bad = BulkStage::create(&root).unwrap();
        let tmp_path = bad.path().to_path_buf();
        bad.write_all(b"wrong-bytes").unwrap();
        assert!(matches!(bad.finish(want), Err(ApplyError::ContentMismatch)));
        assert!(!tmp_path.exists(), "mismatched stage file must be removed on drop");
        assert_eq!(
            fs::read_dir(root.join(RESERVED_TMP))
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }

    #[test]
    fn symlink_bulk_job_verifies_inline_without_temp_files() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();

        let target = b"../target/file.txt";
        let want = hash_bytes(target);
        let meta = FileMetadata::symlink(target.len() as u64, 1_700_000_000, 0o120777, want);
        let header = BulkHeader {
            transfer_id: TransferId(1),
            path: CanonicalPath::parse("/link").unwrap(),
            checkout_id: "src".into(),
            want_hash: want,
            encoding: BulkEncoding::Whole,
            size: target.len() as u64,
        };
        let job = ApplyBulkJob::prepare(
            "k",
            &header,
            EntryKind::Symlink,
            root.clone(),
            &root.join("link"),
            false,
        )
        .unwrap();
        match job.run_slice(target).unwrap() {
            ApplyBulkOutcome::Ready { verified, .. } => {
                assert!(matches!(verified.backing, VerifiedBacking::Bytes(_)));
                assert!(!root.join(RESERVED_TMP).exists());
                install_verified(
                    &root,
                    &CanonicalPath::parse("/link").unwrap(),
                    &meta,
                    None,
                    verified,
                )
                .unwrap();
            }
            ApplyBulkOutcome::Failed { .. } => panic!("expected Ready"),
        }
        assert_eq!(
            fs::read_link(root.join("link")).unwrap().as_os_str().as_bytes(),
            target
        );
    }

    #[test]
    fn write_replace_and_remove_succeed_inside_readonly_0555_parent_and_restore_mode() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let ro_dir = root.join("ro");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, Permissions::from_mode(0o555)).unwrap();

        let body1 = b"first";
        let meta1 = FileMetadata::file(body1.len() as u64, 1_700_000_000, 0o100644, hash_bytes(body1));
        replace_live(
            &root,
            &CanonicalPath::parse("/ro/a.txt").unwrap(),
            &meta1,
            body1,
            None,
        )
        .unwrap();
        assert_eq!(fs::read(ro_dir.join("a.txt")).unwrap(), body1);
        assert_eq!(fs::symlink_metadata(&ro_dir).unwrap().mode() & 0o777, 0o555);

        let body2 = b"second-bytes";
        let meta2 = FileMetadata::file(body2.len() as u64, 1_700_000_001, 0o100644, hash_bytes(body2));
        replace_live(
            &root,
            &CanonicalPath::parse("/ro/a.txt").unwrap(),
            &meta2,
            body2,
            Some(&meta1),
        )
        .unwrap();
        assert_eq!(fs::read(ro_dir.join("a.txt")).unwrap(), body2);
        assert_eq!(fs::symlink_metadata(&ro_dir).unwrap().mode() & 0o777, 0o555);

        remove_live(&root, &CanonicalPath::parse("/ro/a.txt").unwrap(), None).unwrap();
        assert!(!ro_dir.join("a.txt").exists());
        assert_eq!(fs::symlink_metadata(&ro_dir).unwrap().mode() & 0o777, 0o555);

        fs::set_permissions(&ro_dir, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn trash_live_handles_readonly_dir_in_readonly_parent_and_symlinks() {
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();
        let parent = root.join("ro_parent");
        let child_dir = parent.join("ro_child");
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(child_dir.join("inner.txt"), b"locked").unwrap();
        let target_outside = base.path().join("outside.txt");
        fs::write(&target_outside, b"must-survive").unwrap();
        symlink(&target_outside, parent.join("link")).unwrap();

        fs::set_permissions(&child_dir, Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&parent, Permissions::from_mode(0o555)).unwrap();

        // Trash the symlink without touching its external target.
        let link_trash = trash_live(&root, &CanonicalPath::parse("/ro_parent/link").unwrap())
            .unwrap()
            .expect("symlink trashed");
        assert!(fs::symlink_metadata(parent.join("link")).is_err());
        assert_eq!(fs::symlink_metadata(&parent).unwrap().mode() & 0o777, 0o555);
        remove_trash(&link_trash).unwrap();
        assert_eq!(fs::read(&target_outside).unwrap(), b"must-survive");

        // Trash the read-only directory inside a read-only parent.
        let dir_trash = trash_live(&root, &CanonicalPath::parse("/ro_parent/ro_child").unwrap())
            .unwrap()
            .expect("dir trashed");
        assert!(!child_dir.exists());
        assert_eq!(fs::symlink_metadata(&parent).unwrap().mode() & 0o777, 0o555);
        assert!(dir_trash.join("inner.txt").is_file());
        remove_trash(&dir_trash).unwrap();
        assert!(!dir_trash.exists());

        // Trashing a missing path is an Ok(None) no-op.
        assert!(
            trash_live(&root, &CanonicalPath::parse("/ro_parent/missing").unwrap())
                .unwrap()
                .is_none()
        );

        fs::set_permissions(&parent, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn make_child_dir_owner_rwx_and_make_dir_owner_rwx_never_chmod_symlink_target() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let outside_dir = base.path().join("outside_dir");
        let outside_file = base.path().join("outside.txt");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(&outside_file, b"keep-mode").unwrap();
        fs::set_permissions(&outside_dir, Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&outside_file, Permissions::from_mode(0o400)).unwrap();

        let dir_link = root.join("dir_link");
        let file_link = root.join("file_link");
        symlink(&outside_dir, &dir_link).unwrap();
        symlink(&outside_file, &file_link).unwrap();

        let root_fd = open_dir_nofollow(&root).unwrap();
        let c_dir_link = CString::new("dir_link").unwrap();
        let c_file_link = CString::new("file_link").unwrap();

        assert!(matches!(
            make_child_dir_owner_rwx(root_fd.as_raw_fd(), &c_dir_link, &dir_link),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            make_child_dir_owner_rwx(root_fd.as_raw_fd(), &c_file_link, &file_link),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            make_dir_owner_rwx(&dir_link),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            make_dir_owner_rwx(&file_link),
            Err(ApplyError::EscapesRoot)
        ));

        assert_eq!(
            fs::symlink_metadata(&outside_dir).unwrap().mode() & 0o777,
            0o500,
            "external symlink target directory mode must not be widened"
        );
        assert_eq!(
            fs::symlink_metadata(&outside_file).unwrap().mode() & 0o777,
            0o400,
            "external symlink target file mode must not be widened"
        );

        fs::set_permissions(&outside_dir, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&outside_file, Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn remove_live_cleans_nested_0000_directory_inside_readonly_parent() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();
        let ro_parent = root.join("ro_parent");
        let locked = ro_parent.join("locked");
        let inner = locked.join("inner");
        fs::create_dir_all(&inner).unwrap();
        fs::write(inner.join("leaf.txt"), b"trapped").unwrap();

        // Strip all permissions on both nested directories and make the parent read-only.
        fs::set_permissions(&inner, Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&locked, Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&ro_parent, Permissions::from_mode(0o555)).unwrap();

        remove_live(&root, &CanonicalPath::parse("/ro_parent/locked").unwrap(), None).unwrap();

        assert!(fs::symlink_metadata(&locked).is_err());
        assert_eq!(
            fs::symlink_metadata(&ro_parent).unwrap().mode() & 0o777,
            0o555,
            "readonly parent mode must be restored via fd-pinned fchmod"
        );

        fs::set_permissions(&ro_parent, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn conditional_create_preserves_existing_file_and_dir_atomically() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let existing = root.join("src/x");
        fs::create_dir_all(existing.parent().unwrap()).unwrap();
        fs::write(&existing, b"local").unwrap();

        let incoming = b"incoming";
        let meta = FileMetadata::file(
            incoming.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(incoming),
        );
        let res = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/src/x").unwrap(),
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(incoming), meta)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        match res {
            TxOutcome::Diverged(ObservedEntry::Present(obs)) => {
                assert_eq!(obs.content_hash(), hash_bytes(b"local"));
            }
            _ => panic!("expected Diverged(Present)"),
        }
        assert_eq!(fs::read(&existing).unwrap(), b"local");

        // Creating a file under a regular file ancestor returns Diverged(NonDirAncestor).
        let under_file = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/src/x/child").unwrap(),
            Mutation::Create(PreparedEntry::Dir(FileMetadata::directory(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        assert!(matches!(
            under_file,
            TxOutcome::Diverged(ObservedEntry::NonDirAncestor)
        ));
    }

    #[test]
    fn conditional_replace_validates_same_size_same_mtime_and_supports_rollback() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let v1 = b"abc";
        let m1 = FileMetadata::file(v1.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(v1));
        let path = CanonicalPath::parse("/f.txt").unwrap();
        let TxOutcome::Ready(created) = PreparedMutation::execute(
            &root,
            &path,
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(v1), m1.clone())),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        created.commit().reclaim().unwrap();

        // Silently edit file bytes to "xyz" while preserving size and mtime.
        let host = root.join("f.txt");
        let orig_time = FileTime::from_last_modification_time(&fs::metadata(&host).unwrap());
        fs::write(&host, b"xyz").unwrap();
        filetime::set_file_mtime(&host, orig_time).unwrap();

        // Conditional Replace expecting v1 must diverge and preserve "xyz".
        let v2 = b"new-content";
        let m2 = FileMetadata::file(v2.len() as u64, 1_700_000_000_001, 0o100644, hash_bytes(v2));
        let res = PreparedMutation::execute(
            &root,
            &path,
            Mutation::Replace {
                expected: ExpectedEntry::ExactNode(crate::merkle::file_node(&m1)),
                new: PreparedEntry::File(LiveSource::Bytes(v2), m2.clone()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        match res {
            TxOutcome::Diverged(ObservedEntry::Present(obs)) => {
                assert_eq!(obs.content_hash(), hash_bytes(b"xyz"));
            }
            _ => panic!("expected Diverged(Present)"),
        }
        assert_eq!(fs::read(&host).unwrap(), b"xyz");

        // Now match actual on-disk "xyz", apply Replace, inspect displaced, and roll back.
        let actual = meta::observe_path(&host).unwrap().into_present().unwrap();
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &root,
            &path,
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(actual.as_meta()),
                new: PreparedEntry::File(LiveSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::read(&host).unwrap(), v2);
        assert_eq!(
            fs::read(validated.displaced().unwrap().entry_path()).unwrap(),
            b"xyz"
        );
        validated.rollback().unwrap();
        assert_eq!(fs::read(&host).unwrap(), b"xyz");
    }

    #[test]
    fn conditional_remove_rejects_non_empty_dir_and_rename_refuses_overwrite() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let d_meta = FileMetadata::directory(1_700_000_000_000, 0o040755);
        let d_path = CanonicalPath::parse("/d").unwrap();
        let TxOutcome::Ready(created_d) = PreparedMutation::execute(
            &root,
            &d_path,
            Mutation::Create(PreparedEntry::Dir(d_meta.clone())),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        created_d.commit().reclaim().unwrap();
        fs::write(root.join("d/child"), b"local").unwrap();

        let res = PreparedMutation::execute(
            &root,
            &d_path,
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(&d_meta),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        assert!(matches!(
            res,
            TxOutcome::Diverged(ObservedEntry::NonEmptyDir(_))
        ));
        assert_eq!(fs::read(root.join("d/child")).unwrap(), b"local");

        // Remove the child and verify empty dir removal succeeds and supports rollback.
        fs::remove_file(root.join("d/child")).unwrap();
        let TxOutcome::Ready(validated_rm) = PreparedMutation::execute(
            &root,
            &d_path,
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(&d_meta),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(!root.join("d").exists());
        validated_rm.rollback().unwrap();
        assert!(root.join("d").is_dir());

        // Conditional rename refuses to overwrite an existing destination.
        let a_meta = FileMetadata::file(1, 1_700_000_000_000, 0o100644, hash_bytes(b"a"));
        let b_meta = FileMetadata::file(1, 1_700_000_000_000, 0o100644, hash_bytes(b"b"));
        let TxOutcome::Ready(ca) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/a").unwrap(),
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(b"a"), a_meta.clone())),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        ca.commit().reclaim().unwrap();
        let TxOutcome::Ready(cb) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/b").unwrap(),
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(b"b"), b_meta)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        cb.commit().reclaim().unwrap();
        let ren = PreparedRename::execute_conditional(
            &root,
            &CanonicalPath::parse("/a").unwrap(),
            &CanonicalPath::parse("/b").unwrap(),
            ExpectedEntry::from_meta(&a_meta),
            &a_meta,
        )
        .unwrap();
        assert!(matches!(
            ren,
            RenameOutcome::DivergedTo(ObservedEntry::Present(obs))
                if obs.content_hash() == hash_bytes(b"b")
        ));
        assert_eq!(fs::read(root.join("a")).unwrap(), b"a");
        assert_eq!(fs::read(root.join("b")).unwrap(), b"b");

        // ForceRemove on file returns displaced entry that is reclaimed via CommittedMutation.
        let TxOutcome::Ready(rm) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/b").unwrap(),
            Mutation::ForceRemove { recursive: false },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(rm.displaced().is_some());
        rm.commit().reclaim().unwrap();
        assert!(!root.join("b").exists());
    }

    #[test]
    fn crash_recovery_rescues_uncommitted_slave_displaced_file_and_directory() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // 1. Seed a local file, displace it via Slave ForceInstall (`PreserveAsConflict`),
        //    and drop `ValidatedMutation` WITHOUT committing or rolling back (simulating crash).
        let local_bytes = b"precious-unsynced-file";
        fs::write(root.join("note.txt"), local_bytes).unwrap();
        let remote_bytes = b"incoming-master-file";
        let remote_meta = FileMetadata::file(
            remote_bytes.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(remote_bytes),
        );
        let TxOutcome::Ready(validated_file) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/note.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(
                LiveSource::Bytes(remote_bytes),
                remote_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/note.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_file_path = validated_file.displaced().unwrap().entry_path().to_path_buf();
        drop(validated_file);

        // Drop MUST NOT delete recoverable displaced file or its `.record`.
        assert_eq!(fs::read(root.join("note.txt")).unwrap(), remote_bytes);
        assert!(displaced_file_path.exists());
        assert_eq!(fs::read(&displaced_file_path).unwrap(), local_bytes);
        assert!(displaced_dir_for(&root).exists());

        // 2. Also displace a local directory containing nested files + symlink via ForceInstall(File),
        //    and drop without committing or rolling back.
        fs::create_dir_all(root.join("pkg/sub")).unwrap();
        fs::write(root.join("pkg/a.txt"), b"dir-file-a").unwrap();
        fs::write(root.join("pkg/sub/b.txt"), b"dir-file-b").unwrap();
        symlink("../target", root.join("pkg/link")).unwrap();
        let replacement = b"file-replacing-dir";
        let rep_meta = FileMetadata::file(
            replacement.len() as u64,
            1_700_000_002_000,
            0o100644,
            hash_bytes(replacement),
        );
        let TxOutcome::Ready(validated_dir) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/pkg").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(
                LiveSource::Bytes(replacement),
                rep_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/pkg").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_dir_path = validated_dir.displaced().unwrap().entry_path().to_path_buf();
        drop(validated_dir);

        assert!(displaced_dir_path.is_dir());
        assert_eq!(
            fs::read(displaced_dir_path.join("sub/b.txt")).unwrap(),
            b"dir-file-b"
        );

        // 3. Startup recovery (`prepare_slave_root`) rescues ALL displaced files/symlinks into
        //    `.arborsync-conflicts/` and cleans up `.arborsync-tmp/`.
        prepare_slave_root(&root).unwrap();
        assert!(!root.join(RESERVED_TMP).exists());

        let sc_note = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/note.txt").unwrap(),
            &hash_bytes(local_bytes),
        );
        let sc_a = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/a.txt").unwrap(),
            &hash_bytes(b"dir-file-a"),
        );
        let sc_b = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/sub/b.txt").unwrap(),
            &hash_bytes(b"dir-file-b"),
        );
        let sc_link = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/link").unwrap(),
            &hash_bytes(b"../target"),
        );
        assert_eq!(fs::read(&sc_note).unwrap(), local_bytes);
        assert_eq!(fs::read(&sc_a).unwrap(), b"dir-file-a");
        assert_eq!(fs::read(&sc_b).unwrap(), b"dir-file-b");
        assert_eq!(fs::read(&sc_link).unwrap(), b"../target");
    }

    #[test]
    fn master_crash_recovery_restores_uncommitted_remove_and_does_not_resurrect_committed_trash() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Uncommitted conditional Remove (crash before redb commit): restored on startup.
        let v1 = b"must-not-vanish";
        let host1 = root.join("keep.txt");
        fs::write(&host1, v1).unwrap();
        let obs1 = meta::observe_path(&host1).unwrap().into_present().unwrap();
        let TxOutcome::Ready(uncommitted_rm) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/keep.txt").unwrap(),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(obs1.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(!host1.exists());
        drop(uncommitted_rm);

        prepare_root(&root, RootRole::Master).unwrap();
        assert_eq!(fs::read(&host1).unwrap(), v1);
        assert!(!root.join(RESERVED_TMP).exists());
        assert!(!root.join(crate::path::RESERVED_CONFLICTS).exists());

        // 2. Committed conditional Remove (`into_trash_path` called after redb commit,
        //    crash before off-actor `remove_trash`): must NOT resurrect on startup.
        let host2 = root.join("deleted.txt");
        fs::write(&host2, b"gone-for-good").unwrap();
        let obs2 = meta::observe_path(&host2).unwrap().into_present().unwrap();
        let TxOutcome::Ready(committed_rm) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/deleted.txt").unwrap(),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(obs2.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let trash = committed_rm.commit().into_trash_path().unwrap().unwrap();
        assert!(trash.exists());
        assert!(!host2.exists());

        prepare_root(&root, RootRole::Master).unwrap();
        assert!(!host2.exists());
        assert!(!trash.exists());
        assert!(!root.join(RESERVED_TMP).exists());
    }

    #[test]
    fn rollback_refuses_to_clobber_concurrent_target_and_retains_displaced_entry() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        let v1 = b"original-v1";
        let host = root.join("doc.txt");
        fs::write(&host, v1).unwrap();

        let v2 = b"installed-v2";
        let m2 = FileMetadata::file(v2.len() as u64, 1_700_000_001_000, 0o100644, hash_bytes(v2));
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/doc.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(LiveSource::Bytes(v2), m2)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/doc.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_path = validated.displaced().unwrap().entry_path().to_path_buf();
        assert_eq!(fs::read(&host).unwrap(), v2);

        // Concurrent external writer replaces `doc.txt` with a brand-new inode (`v3`).
        let ext_tmp = root.join(".external-writer-tmp");
        fs::write(&ext_tmp, b"concurrent-v3").unwrap();
        fs::rename(&ext_tmp, &host).unwrap();

        // Rollback MUST detect the inode change, refuse to clobber `v3`, and keep `v1` retained!
        let rb_err = validated
            .rollback()
            .expect_err("rollback must fail when target inode changed");
        assert!(
            matches!(
                rb_err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: Some(ref kept),
                } if target == &host && kept == &displaced_path
            ),
            "unexpected rollback error: {rb_err:?}"
        );
        assert_eq!(fs::read(&host).unwrap(), b"concurrent-v3");
        assert!(displaced_path.exists());
        assert_eq!(fs::read(&displaced_path).unwrap(), v1);

        // Startup recovery rescues `v1` into `.arborsync-conflicts/` while keeping `v3` live!
        prepare_slave_root(&root).unwrap();
        assert_eq!(fs::read(&host).unwrap(), b"concurrent-v3");
        let sc_v1 = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            &hash_bytes(v1),
        );
        assert_eq!(fs::read(&sc_v1).unwrap(), v1);
        assert!(!root.join(RESERVED_TMP).exists());
    }

    #[test]
    fn typed_transaction_pipeline_and_dir_noreplace_unsupported_behavior() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // Explicitly drive `PreparedMutation -> AppliedMutation -> ValidatedMutation -> CommittedMutation::reclaim`.
        let host = root.join("item.txt");
        fs::write(&host, b"old").unwrap();
        let new_bytes = b"new";
        let new_meta = FileMetadata::file(
            new_bytes.len() as u64,
            1_700_000_010_000,
            0o100644,
            hash_bytes(new_bytes),
        );
        let TxOutcome::Ready(prepared) = PreparedMutation::prepare(
            &root,
            &CanonicalPath::parse("/item.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(
                LiveSource::Bytes(new_bytes),
                new_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/item.txt").unwrap(),
            },
        )
        .unwrap() else {
            panic!("expected Prepared");
        };
        let TxOutcome::Ready(applied) = prepared.apply(None).unwrap() else {
            panic!("expected Applied");
        };
        let TxOutcome::Ready(validated) = applied.validate().unwrap() else {
            panic!("expected Validated");
        };
        let displaced_path = validated.displaced().unwrap().entry_path().to_path_buf();
        assert!(displaced_path.exists());
        let committed = validated.commit();
        committed.reclaim().unwrap();
        assert!(!displaced_path.exists());
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&host).unwrap(), new_bytes);

        // Verify `rename_noreplace_with_os` refuses racy fallback for directories.
        let src_dir = root.join("src_dir");
        let dst_dir = root.join("dst_dir");
        fs::create_dir(&src_dir).unwrap();
        let err = rename_noreplace_with_os(&src_dir, &dst_dir, true, |_, _| Ok(false))
            .expect_err("directory no-replace must not use racy fallback");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(src_dir.is_dir());
        assert!(!dst_dir.exists());

        // Non-directory fallback (`linkat` + `unlink`) remains atomic no-replace.
        let src_file = root.join("src_file");
        let dst_file = root.join("dst_file");
        fs::write(&src_file, b"atomic-link").unwrap();
        rename_noreplace_with_os(&src_file, &dst_file, false, |_, _| Ok(false)).unwrap();
        assert!(!src_file.exists());
        assert_eq!(fs::read(&dst_file).unwrap(), b"atomic-link");

        // Verify `write_sidecar_hashed` names the sidecar from the exact streamed bytes.
        let live_f = root.join("streamed.txt");
        fs::write(&live_f, b"streamed-content").unwrap();
        let (sc_path, sc_hash) = write_sidecar_hashed(&live_f, EntryKind::File, |hash| {
            conflict_sidecar_path(
                &root,
                &CanonicalPath::parse("/src/streamed.txt").unwrap(),
                hash,
            )
        })
        .unwrap();
        assert_eq!(sc_hash, hash_bytes(b"streamed-content"));
        assert_eq!(fs::read(&sc_path).unwrap(), b"streamed-content");

        // Verify `PreparedRename -> AppliedRename::rollback` restores the source entry cleanly.
        let r_from = CanonicalPath::parse("/streamed.txt").unwrap();
        let r_to = CanonicalPath::parse("/streamed_moved.txt").unwrap();
        let r_obs = meta::observe_path(&live_f).unwrap().into_present().unwrap();
        let RenameOutcome::Ready(prep_ren) = PreparedRename::prepare_conditional(
            &root,
            &r_from,
            &r_to,
            ExpectedEntry::from_meta(r_obs.as_meta()),
            r_obs.as_meta(),
        )
        .unwrap() else {
            panic!("expected PreparedRename");
        };
        let RenameOutcome::Ready(app_ren) = prep_ren.apply().unwrap() else {
            panic!("expected AppliedRename");
        };
        assert!(!live_f.exists() && root.join("streamed_moved.txt").exists());
        app_ren.rollback().unwrap();
        assert_eq!(fs::read(&live_f).unwrap(), b"streamed-content");
        assert!(!root.join("streamed_moved.txt").exists());
    }

    #[test]
    fn failed_crash_rescue_preserves_displaced_record_and_entry_intact() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        let local_bytes = b"locked-user-data";
        let host = root.join("locked.txt");
        fs::write(&host, local_bytes).unwrap();
        let incoming = b"incoming";
        let meta = FileMetadata::file(
            incoming.len() as u64,
            1_700_000_020_000,
            0o100644,
            hash_bytes(incoming),
        );
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/locked.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(LiveSource::Bytes(incoming), meta)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/locked.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_path = validated.displaced().unwrap().entry_path().to_path_buf();
        drop(validated);

        // Make the displaced file unreadable so rescuing into `.arborsync-conflicts/` fails.
        fs::set_permissions(&displaced_path, Permissions::from_mode(0o000)).unwrap();
        let err = prepare_slave_root(&root)
            .expect_err("unreadable displaced file must cause prepare_slave_root to fail");
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied
        ));
        // Both the displaced entry AND its `.record` MUST remain intact (never wiped!).
        assert!(displaced_path.exists());
        let records: Vec<_> = fs::read_dir(displaced_dir_for(&root))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".record")))
            .collect();
        assert_eq!(records.len(), 1);

        // Once readable again, startup recovery rescues it cleanly and removes `.arborsync-tmp/`.
        fs::set_permissions(&displaced_path, Permissions::from_mode(0o644)).unwrap();
        prepare_slave_root(&root).unwrap();
        assert!(!root.join(RESERVED_TMP).exists());
        let sidecar = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/locked.txt").unwrap(),
            &hash_bytes(local_bytes),
        );
        assert_eq!(fs::read(&sidecar).unwrap(), local_bytes);
    }

    #[test]
    fn rollback_preserves_in_place_modification_to_same_inode() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Conditional Replace: external writer overwrites the installed file IN PLACE
        //    (preserving exact `(dev, ino)`). Rollback MUST detect the content/meta change,
        //    keep the in-place modification live at `target`, and retain the displaced original!
        let f_path = CanonicalPath::parse("/doc.txt").unwrap();
        let f_host = root.join("doc.txt");
        let v1 = b"original-v1";
        let m1 = FileMetadata::file(v1.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(v1));
        let TxOutcome::Ready(seed) = PreparedMutation::execute(
            &root,
            &f_path,
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(v1), m1.clone())),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed.commit().reclaim().unwrap();

        let v2 = b"installed-v2";
        let m2 = FileMetadata::file(v2.len() as u64, 1_700_000_001_000, 0o100644, hash_bytes(v2));
        let TxOutcome::Ready(validated_replace) = PreparedMutation::execute(
            &root,
            &f_path,
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(&m1),
                new: PreparedEntry::File(LiveSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_path = validated_replace
            .displaced()
            .unwrap()
            .entry_path()
            .to_path_buf();
        let md_before = fs::symlink_metadata(&f_host).unwrap();
        let in_place = b"in-place-edit-same-size-or-diff";
        {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&f_host)
                .unwrap();
            file.write_all(in_place).unwrap();
            file.sync_all().unwrap();
        }
        let md_after = fs::symlink_metadata(&f_host).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_after.dev(), md_after.ino()),
            "in-place write must keep the exact same (dev, ino)"
        );

        let rb_err = validated_replace
            .rollback()
            .expect_err("rollback must detect in-place modification on same inode");
        assert!(
            matches!(
                rb_err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: Some(ref kept),
                } if target == &f_host && kept == &displaced_path
            ),
            "unexpected rollback error: {rb_err:?}"
        );
        assert_eq!(fs::read(&f_host).unwrap(), in_place);
        assert!(displaced_path.exists());
        assert_eq!(fs::read(&displaced_path).unwrap(), v1);

        // 2. Conditional Create: external writer overwrites newly created file IN PLACE
        //    (same `(dev, ino)`, even matching size & mtime!). Rollback MUST preserve it!
        let c_path = CanonicalPath::parse("/created.txt").unwrap();
        let c_host = root.join("created.txt");
        let c_bytes = b"created-abc";
        let c_meta = FileMetadata::file(
            c_bytes.len() as u64,
            1_700_000_002_000,
            0o100644,
            hash_bytes(c_bytes),
        );
        let TxOutcome::Ready(validated_create) = PreparedMutation::execute(
            &root,
            &c_path,
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(c_bytes), c_meta)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let c_md_before = fs::symlink_metadata(&c_host).unwrap();
        let c_mtime = FileTime::from_last_modification_time(&c_md_before);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&c_host)
                .unwrap();
            file.write_all(b"created-xyz").unwrap();
            file.sync_all().unwrap();
        }
        filetime::set_file_mtime(&c_host, c_mtime).unwrap();
        let c_md_after = fs::symlink_metadata(&c_host).unwrap();
        assert_eq!(
            (c_md_before.dev(), c_md_before.ino()),
            (c_md_after.dev(), c_md_after.ino())
        );

        let create_rb_err = validated_create
            .rollback()
            .expect_err("create rollback must preserve in-place same-size/same-mtime edit");
        assert!(
            matches!(create_rb_err, RollbackError::TargetChanged { ref target, .. } if target == &c_host),
            "unexpected create rollback error: {create_rb_err:?}"
        );
        assert_eq!(fs::read(&c_host).unwrap(), b"created-xyz");

        // 3. Conditional Rename: external writer modifies `to` IN PLACE before rollback.
        let r_from = CanonicalPath::parse("/r_from.txt").unwrap();
        let r_to = CanonicalPath::parse("/r_to.txt").unwrap();
        let r_bytes = b"rename-orig";
        let r_meta = FileMetadata::file(
            r_bytes.len() as u64,
            1_700_000_003_000,
            0o100644,
            hash_bytes(r_bytes),
        );
        let TxOutcome::Ready(seed_r) = PreparedMutation::execute(
            &root,
            &r_from,
            Mutation::Create(PreparedEntry::File(LiveSource::Bytes(r_bytes), r_meta.clone())),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed_r.commit().reclaim().unwrap();

        let RenameOutcome::Ready(validated_rename) = PreparedRename::execute_conditional(
            &root,
            &r_from,
            &r_to,
            ExpectedEntry::from_meta(&r_meta),
            &r_meta,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let to_host = root.join("r_to.txt");
        let r_md_before = fs::symlink_metadata(&to_host).unwrap();
        {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&to_host)
                .unwrap();
            file.write_all(b"rename-in-place-edit").unwrap();
            file.sync_all().unwrap();
        }
        let r_md_after = fs::symlink_metadata(&to_host).unwrap();
        assert_eq!(
            (r_md_before.dev(), r_md_before.ino()),
            (r_md_after.dev(), r_md_after.ino())
        );

        let ren_rb_err = validated_rename
            .rollback()
            .expect_err("rename rollback must detect in-place edit to destination");
        assert!(
            matches!(ren_rb_err, RollbackError::TargetChanged { ref target, .. } if target == &to_host),
            "unexpected rename rollback error: {ren_rb_err:?}"
        );
        assert_eq!(fs::read(&to_host).unwrap(), b"rename-in-place-edit");
        assert!(!root.join("r_from.txt").exists());
    }

    #[test]
    fn ambiguous_displaced_states_are_never_deleted() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();
        let store = RedbStorage::in_memory().unwrap();

        let displaced = displaced_dir_for(&root);
        fs::create_dir_all(&displaced).unwrap();

        // 1. Corrupt `.record` alongside its `.entry`.
        let corrupt_rec = displaced.join("disp-corrupt.record");
        let corrupt_entry = displaced.join("disp-corrupt.entry");
        fs::write(&corrupt_rec, b"\xff\xfe\xfdnot-valid-bincode").unwrap();
        fs::write(&corrupt_entry, b"corrupt-record-data").unwrap();

        // 2. Uncommitted v2 `.record` whose `.entry` is missing.
        let missing_entry_rec = write_test_displaced_record_v2(
            &root,
            "disp-missing",
            MutationId::random(),
            "disp-missing.entry",
            CanonicalPath::parse("/src/missing").unwrap(),
            None,
            None,
            None,
            None,
            DisplacedDisposition::RestoreIfMissing,
        )
        .unwrap();

        // 3. Orphaned `.entry` with no `.record` at all.
        let orphan_entry = displaced.join("disp-orphan.entry");
        fs::write(&orphan_entry, b"orphan-user-bytes").unwrap();

        // 4. Disposable staging file outside `displaced/` (SHOULD be wiped).
        let disposable = root.join(RESERVED_TMP).join("stage-disposable");
        fs::write(&disposable, b"junk").unwrap();

        recover_and_wipe_tmp_with_store(&root, RootRole::Master, &store).unwrap();

        assert!(!disposable.exists(), "disposable staging outside displaced/ must be wiped");
        assert!(corrupt_rec.exists(), "corrupt .record must be retained");
        assert_eq!(fs::read(&corrupt_entry).unwrap(), b"corrupt-record-data");
        assert!(missing_entry_rec.exists(), "uncommitted .record with missing .entry must be retained");
        assert_eq!(fs::read(&orphan_entry).unwrap(), b"orphan-user-bytes");
    }
}
