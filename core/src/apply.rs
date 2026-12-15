use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use filetime::FileTime;

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind, FileMetadata, hash_bytes, hash_file};
use crate::path::{CanonicalPath, RESERVED_TMP, confine_host, is_reserved_root_entry};
use crate::protocol::{BulkEncoding, BulkHeader};

/// Maximum symlink target size staged inline in RAM to avoid writing/fsyncing/re-reading
/// a throwaway temp file during bulk verification.
pub(crate) const MAX_INLINE_SYMLINK: u64 = 8 * 1024;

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
        verified: VerifiedContent,
        want_hash: ContentHash,
    },
    Failed {
        key: K,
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
                verified,
                want_hash,
            },
            Err(_) => ApplyBulkOutcome::Failed {
                key: self.key,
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

    fn publish(
        mut self,
        target: &Path,
        meta: &FileMetadata,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<(), ApplyError> {
        match &mut self.backing {
            VerifiedBacking::File(tmp) => {
                publish_tmp_file(tmp.path(), target, meta, defer)?;
                tmp.disarm();
                Ok(())
            }
            VerifiedBacking::Bytes(bytes) => {
                let root = target.parent().unwrap_or_else(|| Path::new("."));
                stage_unhashed_publish(root, target, meta, defer, |w| w.write_all(bytes))
            }
        }
    }
}

fn stage_unhashed_publish(
    root: &Path,
    target: &Path,
    meta: &FileMetadata,
    defer: Option<&mut DirSyncBatch>,
    write: impl FnOnce(&mut BulkStage) -> io::Result<()>,
) -> Result<(), ApplyError> {
    let mut stage = BulkStage::open(root, false)?;
    write(&mut stage).map_err(at(stage.path()))?;
    stage.sync()?;
    publish_tmp_file(stage.path(), target, meta, defer)?;
    stage.tmp.disarm();
    Ok(())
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

fn rename_staged(
    tmp: &Path,
    target: &Path,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    if let Some(parent) = target.parent() {
        create_dir_all_with_mode(parent, 0o755, defer.as_deref_mut())?;
    }
    let _widen = widen_parent(target)?;
    fs::rename(tmp, target).map_err(at(target))?;
    sync_parent(target, defer)
}

fn publish_tmp_file(
    tmp: &Path,
    target: &Path,
    meta: &FileMetadata,
    defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    fs::set_permissions(tmp, Permissions::from_mode(meta.mode() & 0o7777)).map_err(at(tmp))?;
    filetime::set_file_mtime(tmp, file_time(meta.mtime_ns())).map_err(at(tmp))?;
    rename_staged(tmp, target, defer)
}

fn set_symlink_mtime(path: &Path, mtime_ns: i64) -> Result<(), ApplyError> {
    let mtime = file_time(mtime_ns);
    filetime::set_symlink_file_times(path, mtime, mtime).map_err(at(path))
}

fn stage_symlink_target(
    root: &Path,
    link_target: &OsStr,
    target: &Path,
    meta: &FileMetadata,
    defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    let mut tmp = TempFile(tmp_path(root, "")?);
    std::os::unix::fs::symlink(link_target, tmp.path()).map_err(at(tmp.path()))?;
    set_symlink_mtime(tmp.path(), meta.mtime_ns())?;
    rename_staged(tmp.path(), target, defer)?;
    tmp.disarm();
    Ok(())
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

pub(crate) fn install_live(
    root: &Path,
    path: &CanonicalPath,
    new: &FileMetadata,
    previous: Option<&FileMetadata>,
    source: LiveSource<'_>,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    let target = host_in_root(root, path)?;
    if previous.is_some_and(|prev| prev.kind() != new.kind()) {
        remove_live(root, path, defer.as_deref_mut())?;
    }
    match (new, source) {
        (FileMetadata::Dir { .. }, _) => mkdir_live(root, path, new, defer),
        (&FileMetadata::File { size, content_hash, .. }, LiveSource::Bytes(bytes)) => {
            check_size(bytes.len() as u64, size)?;
            let mut stage = BulkStage::create(root)?;
            stage.write_all(bytes).map_err(at(stage.path()))?;
            stage.finish(content_hash)?.publish(&target, new, defer)
        }
        (&FileMetadata::File { size, content_hash, .. }, LiveSource::Verified(verified)) => {
            verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
            verified.publish(&target, new, defer)
        }
        (FileMetadata::File { .. }, LiveSource::HostFile(src_host)) => {
            let mut src = open_nofollow_nonblock(src_host).map_err(at(src_host))?;
            stage_unhashed_publish(root, &target, new, defer, |stage| {
                io::copy(&mut src, stage).map(|_| ())
            })
        }
        (&FileMetadata::Symlink { size, content_hash, .. }, LiveSource::Bytes(bytes)) => {
            verify_size_and_hash(bytes.len() as u64, hash_bytes(bytes), size, content_hash)?;
            stage_symlink_target(root, OsStr::from_bytes(bytes), &target, new, defer)
        }
        (&FileMetadata::Symlink { size, content_hash, .. }, LiveSource::Verified(verified)) => {
            verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
            let body = verified.into_bytes()?;
            stage_symlink_target(root, OsStr::from_bytes(&body), &target, new, defer)
        }
        (FileMetadata::Symlink { .. }, LiveSource::SymlinkTarget(link_target)) => {
            stage_symlink_target(root, link_target, &target, new, defer)
        }
        _ => Err(at(&target)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mismatched live source for entry kind",
        ))),
    }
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

pub(crate) fn mkdir_live(
    central_root: &Path,
    path: &CanonicalPath,
    meta: &FileMetadata,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    let dir = host_in_root(central_root, path)?;
    match fs::symlink_metadata(&dir) {
        Ok(md) if md.file_type().is_dir() => {}
        Ok(md) if md.file_type().is_symlink() => {
            if path.as_str() == "/" {
                return Err(ApplyError::EscapesRoot);
            }
            let _widen = widen_parent(&dir)?;
            fs::remove_file(&dir).map_err(at(&dir))?;
            sync_parent(&dir, defer.as_deref_mut())?;
        }
        Ok(_) => {
            return Err(at(&dir)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "non-directory exists at target directory path",
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(at(&dir)(err)),
    }
    create_dir_all_with_mode(&dir, meta.mode() & 0o7777, defer)?;
    apply_mode_and_mtime(&dir, meta)
}

/// Update metadata (mode & mtime) in place without copying or re-hashing file bytes.
/// Regular files are opened with `O_NOFOLLOW | O_NONBLOCK`, verified via `fstat`,
/// and updated via `fchmod` + `futimens`. Symlinks update link times without following.
pub fn apply_meta_live(
    root: &Path,
    path: &CanonicalPath,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    match *meta {
        FileMetadata::Dir { .. } => mkdir_live(root, path, meta, None),
        FileMetadata::File { mode, mtime_ns, .. } => {
            let target = host_in_root(root, path)?;
            let file = open_nofollow_nonblock(&target).map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    ApplyError::EscapesRoot
                } else {
                    at(&target)(err)
                }
            })?;
            file.set_permissions(Permissions::from_mode(mode & 0o7777))
                .map_err(at(&target))?;
            filetime::set_file_handle_times(&file, None, Some(file_time(mtime_ns)))
                .map_err(at(&target))
        }
        FileMetadata::Symlink { mtime_ns, .. } => {
            let target = host_in_root(root, path)?;
            if !fs::symlink_metadata(&target)
                .map_err(at(&target))?
                .file_type()
                .is_symlink()
            {
                return Err(at(&target)(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a symlink",
                )));
            }
            set_symlink_mtime(&target, mtime_ns)
        }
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

pub fn rename_live(
    root: &Path,
    from: &CanonicalPath,
    to: &CanonicalPath,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let from_host = host_in_root(root, from)?;
    let to_host = host_in_root(root, to)?;
    if let Some(parent) = to_host.parent() {
        create_dir_all_with_mode(parent, 0o755, None)?;
    }
    fs::rename(&from_host, &to_host).map_err(at(&to_host))?;
    sync_parent(&to_host, None)?;
    if from_host.parent() != to_host.parent() {
        sync_parent(&from_host, None)?;
    }
    match *meta {
        FileMetadata::Symlink { mtime_ns, .. } => set_symlink_mtime(&to_host, mtime_ns),
        FileMetadata::File { .. } | FileMetadata::Dir { .. } => {
            apply_mode_and_mtime(&to_host, meta)
        }
    }
}

/// Atomically move `path` out of the live namespace into `root/.arborsync-tmp/`
/// and fsync its parent directory so the deletion is crash-durable before any
/// index commit or `CasAccept`. Returns `Ok(None)` when `path` is already
/// absent on disk, or `Ok(Some(trash_path))` for background reclamation via
/// [`remove_trash`].
pub fn trash_live(root: &Path, path: &CanonicalPath) -> Result<Option<PathBuf>, ApplyError> {
    if path.as_str() == "/" {
        return Err(ApplyError::EscapesRoot);
    }
    let host = host_in_root(root, path)?;
    let trash = tmp_path(root, "trash-")?;
    let _widen_parent = widen_parent(&host)?;
    match fs::rename(&host, &trash) {
        Ok(()) => {}
        Err(err) if meta::is_absent_err(&err) => return Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = match fs::symlink_metadata(&host) {
                Ok(md) => md,
                Err(meta_err) if meta::is_absent_err(&meta_err) => return Ok(None),
                Err(meta_err) => return Err(at(&host)(meta_err)),
            };
            if !md.file_type().is_dir() {
                return Err(at(&host)(err));
            }
            let _ = make_dir_owner_rwx(&host)?;
            match fs::rename(&host, &trash) {
                Ok(()) => {}
                Err(retry_err) if meta::is_absent_err(&retry_err) => return Ok(None),
                Err(retry_err) => return Err(at(&host)(retry_err)),
            }
        }
        Err(err) => return Err(at(&host)(err)),
    }
    sync_parent(&host, None)?;
    Ok(Some(trash))
}

/// Recursively remove an isolated trash path created by [`trash_live`].
pub fn remove_trash(trash: &Path) -> Result<(), ApplyError> {
    remove_path_tree(trash, false, true)
}

/// Best-effort rollback of a [`trash_live`] move when the subsequent index commit fails.
pub(crate) fn restore_trash(root: &Path, path: &CanonicalPath, trash: &Path) {
    if let Ok(host) = host_in_root(root, path) {
        let _widen = widen_parent(&host).ok().flatten();
        let _ = fs::rename(trash, &host);
    }
}

pub(crate) fn remove_live(
    central_root: &Path,
    path: &CanonicalPath,
    defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    if path.as_str() == "/" {
        remove_path_tree(central_root, true, false)?;
        return sync_dir(central_root, defer);
    }
    let host = host_in_root(central_root, path)?;
    if matches!(fs::symlink_metadata(&host), Err(ref err) if meta::is_absent_err(err)) {
        return Ok(());
    }
    let _widen_parent = widen_parent(&host)?;
    remove_path_tree(&host, false, true)?;
    sync_parent(&host, defer)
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

pub fn sidecar_if_content_differs(
    live: &Path,
    sidecar: &Path,
    previous: &FileMetadata,
    incoming: ContentHash,
) -> Result<(), ApplyError> {
    if previous.is_dir() || previous.content_hash() == incoming {
        return Ok(());
    }
    write_sidecar(live, sidecar, previous.kind())
}

pub fn write_sidecar(live: &Path, sidecar: &Path, kind: EntryKind) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let parent = sidecar.parent();
    if let Some(parent) = parent {
        create_dir_all_with_mode(parent, 0o755, None)?;
    }
    let tmp_dir = parent.unwrap_or_else(|| Path::new("."));
    let mut tmp = TempFile(tmp_dir.join(unique_tmp_name(".sidecar-tmp-")));
    let mut dst = open_new_nofollow(tmp.path())?;
    match kind {
        EntryKind::Symlink => {
            let target = fs::read_link(live).map_err(at(live))?;
            dst.write_all(target.as_os_str().as_bytes())
                .map_err(at(tmp.path()))?;
        }
        EntryKind::File => {
            let mut src = open_nofollow_nonblock(live).map_err(at(live))?;
            io::copy(&mut src, &mut dst).map_err(at(tmp.path()))?;
        }
        EntryKind::Dir => unreachable!(),
    }
    dst.sync_all().map_err(at(tmp.path()))?;
    drop(dst);
    fs::rename(tmp.path(), sidecar).map_err(at(sidecar))?;
    tmp.disarm();
    sync_parent(sidecar, None)
}

pub(crate) fn prepare_root(configured: &Path) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    wipe_tmp(&root)?;
    Ok(root)
}

pub fn wipe_tmp(central_root: &Path) -> Result<(), ApplyError> {
    remove_path_tree(&central_root.join(RESERVED_TMP), false, true)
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
        install_live(root, path, meta, None, LiveSource::Bytes(bytes), None)
    }

    fn replace_live(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        body: &[u8],
        previous: Option<&FileMetadata>,
    ) -> Result<(), ApplyError> {
        install_live(root, path, new, previous, LiveSource::Bytes(body), None)
    }

    fn install_verified(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        previous: Option<&FileMetadata>,
        verified: VerifiedContent,
    ) -> Result<(), ApplyError> {
        install_live(
            root,
            path,
            new,
            previous,
            LiveSource::Verified(verified),
            None,
        )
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
        let root = prepare_root(&base.path().join("root")).unwrap();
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
        let root = prepare_root(&base.path().join("root")).unwrap();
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
}
