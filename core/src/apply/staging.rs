use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::hash::ContentHash;
use crate::meta::{self, DirMetadata, EntryKind, RegularFileMetadata, SymlinkMetadata, hash_bytes};
use crate::path::{CanonicalPath, RESERVED_TMP};
use crate::protocol::{BulkEncoding, BulkHeader, TransferId};

use super::filesystem::{
    apply_mode_and_mtime_at, apply_mode_and_mtime_fd, chmod_child_nofollow, open_new_at_nofollow,
    open_new_nofollow, open_nofollow_nonblock, open_tmp_dir_fd, remove_child_tree_at,
    set_symlink_mtime_at, tmp_path, unique_tmp_name,
};
use super::{ApplyError, FileSource, SymlinkSource, at};

/// Maximum symlink target size staged inline in RAM to avoid writing/fsyncing/re-reading
/// a throwaway temp file during bulk verification.
pub(crate) const MAX_INLINE_SYMLINK: u64 = 8 * 1024;

/// Work that can run without the state mutex: stream or patch into tmp, then BLAKE3.
pub enum ApplyBulkPlan<K, R> {
    Done(R),
    Reconstruct(ApplyBulkJob<K>),
}

pub(super) struct TempFile(pub(super) PathBuf);

impl TempFile {
    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    pub(super) fn disarm(&mut self) {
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

/// Opaque per-job identifier tracking a single in-flight bulk reconstruction
/// stream inside [`crate::bulk_tracker::BulkApplyTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BulkJobId(u64);

impl BulkJobId {
    pub(crate) const UNASSIGNED: Self = Self(0);

    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[cfg(test)]
    pub(crate) const fn raw(self) -> u64 {
        self.0
    }

    pub(crate) const fn is_assigned(self) -> bool {
        self.0 != 0
    }

    pub(crate) const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Monotonic generation identifying a specific pending transfer entry inside
/// `BulkApplyTracker`, separating reused `TransferId`s across disconnects,
/// reconnects, or superseded announcements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PendingGen(u64);

impl PendingGen {
    pub(crate) const NONE: Self = Self(0);

    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[cfg(test)]
    pub(crate) const fn raw(self) -> u64 {
        self.0
    }

    pub(crate) const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// RAII registration guard owned by an [`ApplyBulkJob`] and transferred into
/// its [`ApplyBulkOutcome`]. Dropping the job or outcome (on early `?` error,
/// cancellation, or panic) immediately releases its `Arc<()>` liveness token
/// so `BulkApplyTracker` never leaks an active-job registration.
#[derive(Debug)]
pub(crate) struct ActiveJobGuard {
    id: BulkJobId,
    entry_gen: PendingGen,
    _live: Arc<()>,
}

impl ActiveJobGuard {
    pub(crate) fn new(id: BulkJobId, entry_gen: PendingGen, live: Arc<()>) -> Self {
        debug_assert!(id.is_assigned(), "BulkJobId must be non-zero");
        debug_assert!(!entry_gen.is_none(), "PendingGen must be non-zero");
        Self {
            id,
            entry_gen,
            _live: live,
        }
    }

    pub(crate) fn id(&self) -> BulkJobId {
        self.id
    }

    pub(crate) fn entry_gen(&self) -> PendingGen {
        self.entry_gen
    }
}

pub struct ApplyBulkJob<K> {
    key: K,
    registration: Option<ActiveJobGuard>,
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

pub(crate) enum ApplyBulkOutcomeKind<K> {
    Ready {
        key: K,
        registration: Option<ActiveJobGuard>,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        verified: VerifiedContent,
        want_hash: ContentHash,
    },
    Failed {
        key: K,
        registration: Option<ActiveJobGuard>,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
}

pub struct ApplyBulkOutcome<K> {
    pub(crate) kind: ApplyBulkOutcomeKind<K>,
}

impl<K> ApplyBulkOutcome<K> {
    pub fn job_id(&self) -> BulkJobId {
        self.registration()
            .map_or(BulkJobId::UNASSIGNED, ActiveJobGuard::id)
    }

    pub(crate) fn entry_gen(&self) -> PendingGen {
        self.registration()
            .map_or(PendingGen::NONE, ActiveJobGuard::entry_gen)
    }

    fn registration(&self) -> Option<&ActiveJobGuard> {
        match &self.kind {
            ApplyBulkOutcomeKind::Ready { registration, .. }
            | ApplyBulkOutcomeKind::Failed { registration, .. } => registration.as_ref(),
        }
    }

    pub(crate) fn key(&self) -> &K {
        match &self.kind {
            ApplyBulkOutcomeKind::Ready { key, .. }
            | ApplyBulkOutcomeKind::Failed { key, .. } => key,
        }
    }

    pub(crate) fn transfer_id(&self) -> TransferId {
        match &self.kind {
            ApplyBulkOutcomeKind::Ready { transfer_id, .. }
            | ApplyBulkOutcomeKind::Failed { transfer_id, .. } => *transfer_id,
        }
    }

    pub(crate) fn checkout_id(&self) -> &str {
        match &self.kind {
            ApplyBulkOutcomeKind::Ready { checkout_id, .. }
            | ApplyBulkOutcomeKind::Failed { checkout_id, .. } => checkout_id,
        }
    }

    pub(crate) fn path(&self) -> &CanonicalPath {
        match &self.kind {
            ApplyBulkOutcomeKind::Ready { path, .. }
            | ApplyBulkOutcomeKind::Failed { path, .. } => path,
        }
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn into_parts(
        self,
    ) -> (
        K,
        Option<ActiveJobGuard>,
        TransferId,
        String,
        CanonicalPath,
        ContentHash,
        Option<VerifiedContent>,
    ) {
        match self.kind {
            ApplyBulkOutcomeKind::Ready {
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                verified,
                want_hash,
            } => (
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                Some(verified),
            ),
            ApplyBulkOutcomeKind::Failed {
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } => (
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                None,
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn ready(
        key: K,
        registration: Option<ActiveJobGuard>,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        verified: VerifiedContent,
        want_hash: ContentHash,
    ) -> Self {
        Self {
            kind: ApplyBulkOutcomeKind::Ready {
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                verified,
                want_hash,
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn failed(
        key: K,
        registration: Option<ActiveJobGuard>,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    ) -> Self {
        Self {
            kind: ApplyBulkOutcomeKind::Failed {
                key,
                registration,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            },
        }
    }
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
            registration: None,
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

    pub(crate) fn with_registration(mut self, guard: ActiveJobGuard) -> Self {
        debug_assert!(guard.id().is_assigned(), "BulkJobId must be non-zero");
        debug_assert!(!guard.entry_gen().is_none(), "PendingGen must be non-zero");
        self.registration = Some(guard);
        self
    }

    pub fn job_id(&self) -> BulkJobId {
        self.registration
            .as_ref()
            .map_or(BulkJobId::UNASSIGNED, ActiveJobGuard::id)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn entry_gen(&self) -> PendingGen {
        self.registration
            .as_ref()
            .map_or(PendingGen::NONE, ActiveJobGuard::entry_gen)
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
        let kind = match staged {
            Ok(verified) => ApplyBulkOutcomeKind::Ready {
                key: self.key,
                registration: self.registration,
                transfer_id: self.transfer_id,
                checkout_id: self.checkout_id,
                path: self.path,
                verified,
                want_hash,
            },
            Err(_) => ApplyBulkOutcomeKind::Failed {
                key: self.key,
                registration: self.registration,
                transfer_id: self.transfer_id,
                checkout_id: self.checkout_id,
                path: self.path,
                want_hash,
            },
        };
        ApplyBulkOutcome { kind }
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

/// Snapshot a regular file into `.arborsync-tmp` for delta reconstruction,
/// preferring an O(1) hard link (safe because live updates always publish via
/// atomic rename rather than in-place mutation) with a buffered copy fallback.
/// Never fsyncs because this is a transient local basis snapshot.
/// Returns `None` when the path is missing or not a regular file.
pub(super) fn snapshot_basis(host: &Path, stage_root: &Path) -> Result<Option<PathBuf>, ApplyError> {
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

fn stage_delta(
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

fn stage_delta_file(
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

pub(super) struct StagedEntry {
    dir_fd: Option<OwnedFd>,
    name: CString,
    path: PathBuf,
}

impl StagedEntry {
    pub(super) fn new(dir_fd: OwnedFd, name: CString, path: PathBuf) -> Self {
        Self {
            dir_fd: Some(dir_fd),
            name,
            path,
        }
    }

    pub(super) fn dir_fd(&self) -> RawFd {
        self.dir_fd
            .as_ref()
            .expect("StagedEntry dir_fd active while armed")
            .as_raw_fd()
    }

    pub(super) fn name(&self) -> &CStr {
        &self.name
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn disarm(&mut self) -> (OwnedFd, CString, PathBuf) {
        let dir_fd = self.dir_fd.take().expect("StagedEntry disarmed once");
        let name = std::mem::take(&mut self.name);
        let path = std::mem::take(&mut self.path);
        (dir_fd, name, path)
    }
}

impl Drop for StagedEntry {
    fn drop(&mut self) {
        if let Some(dir_fd) = self.dir_fd.take() {
            let _ = remove_child_tree_at(dir_fd.as_raw_fd(), &self.name, &self.path);
        }
    }
}

fn check_size(got: u64, want: u64) -> Result<(), ApplyError> {
    if got != want {
        return Err(ApplyError::SizeMismatch { got, want });
    }
    Ok(())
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

pub(super) enum StageableEntry<'a> {
    File(FileSource<'a>, RegularFileMetadata),
    Symlink(SymlinkSource<'a>, SymlinkMetadata),
    Dir(DirMetadata),
}

pub(super) fn stage_prepared(
    root: &meta::RootHandle,
    entry: StageableEntry<'_>,
) -> Result<StagedEntry, ApplyError> {
    let tmp_dir_fd = open_tmp_dir_fd(root)?;
    let tmp_dir_display = root.display_root().join(RESERVED_TMP);
    match entry {
        StageableEntry::File(source, meta) => {
            let size = meta.size();
            let content_hash = meta.content_hash();
            let file_meta = meta.into_file_metadata();
            match source {
                FileSource::Bytes(bytes) => {
                    verify_size_and_hash(bytes.len() as u64, hash_bytes(bytes), size, content_hash)?;
                    let name_str = unique_tmp_name("");
                    let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                        .map_err(|_| ApplyError::EscapesRoot)?;
                    let display = tmp_dir_display.join(&name_str);
                    let mut file = open_new_at_nofollow(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
                    let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
                    file.write_all(bytes).map_err(at(&display))?;
                    file.sync_all().map_err(at(&display))?;
                    apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                    Ok(staged)
                }
                FileSource::Verified(mut verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    match &mut verified.backing {
                        VerifiedBacking::File(tmp) => {
                            let adopted = tmp.path().file_name().and_then(|fname| {
                                let c_name = meta::c_string_from_bytes(fname.as_bytes()).ok()?;
                                let st_at =
                                    meta::fstatat_nofollow(tmp_dir_fd.as_raw_fd(), &c_name).ok()?;
                                let st_tmp = fs::symlink_metadata(tmp.path()).ok()?;
                                if st_at.is_file()
                                    && st_at.dev() == st_tmp.dev()
                                    && st_at.ino() == st_tmp.ino()
                                {
                                    Some((c_name, tmp_dir_display.join(fname)))
                                } else {
                                    None
                                }
                            });
                            if let Some((c_name, display)) = adopted {
                                tmp.disarm();
                                let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
                                apply_mode_and_mtime_at(
                                    staged.dir_fd(),
                                    staged.name(),
                                    &display,
                                    &file_meta,
                                )?;
                                Ok(staged)
                            } else {
                                let mut src =
                                    open_nofollow_nonblock(tmp.path()).map_err(at(tmp.path()))?;
                                let name_str = unique_tmp_name("");
                                let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                                    .map_err(|_| ApplyError::EscapesRoot)?;
                                let display = tmp_dir_display.join(&name_str);
                                let mut file =
                                    open_new_at_nofollow(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
                                let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
                                io::copy(&mut src, &mut file).map_err(at(&display))?;
                                file.sync_all().map_err(at(&display))?;
                                apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                                Ok(staged)
                            }
                        }
                        VerifiedBacking::Bytes(bytes) => {
                            let name_str = unique_tmp_name("");
                            let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                                .map_err(|_| ApplyError::EscapesRoot)?;
                            let display = tmp_dir_display.join(&name_str);
                            let mut file =
                                open_new_at_nofollow(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
                            let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
                            file.write_all(bytes).map_err(at(&display))?;
                            file.sync_all().map_err(at(&display))?;
                            apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                            Ok(staged)
                        }
                    }
                }
                FileSource::HostFile(src_host) => {
                    let mut src = open_nofollow_nonblock(src_host).map_err(at(src_host))?;
                    let name_str = unique_tmp_name("");
                    let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                        .map_err(|_| ApplyError::EscapesRoot)?;
                    let display = tmp_dir_display.join(&name_str);
                    let mut file = open_new_at_nofollow(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
                    let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
                    io::copy(&mut src, &mut file).map_err(at(&display))?;
                    file.sync_all().map_err(at(&display))?;
                    apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                    Ok(staged)
                }
            }
        }
        StageableEntry::Symlink(source, meta) => {
            let size = meta.size();
            let content_hash = meta.content_hash();
            let mtime_ns = meta.mtime_ns();
            let target_bytes: Vec<u8> = match source {
                SymlinkSource::Bytes(bytes) => {
                    verify_size_and_hash(bytes.len() as u64, hash_bytes(bytes), size, content_hash)?;
                    bytes.to_vec()
                }
                SymlinkSource::Verified(verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    verified.into_bytes()?
                }
                SymlinkSource::Target(link_target) => link_target.as_bytes().to_vec(),
            };
            let name_str = unique_tmp_name("sym-");
            let c_name =
                meta::c_string_from_bytes(name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
            let display = tmp_dir_display.join(&name_str);
            let c_target = meta::c_string_from_bytes(&target_bytes).map_err(at(&display))?;
            if unsafe {
                libc::symlinkat(c_target.as_ptr(), tmp_dir_fd.as_raw_fd(), c_name.as_ptr())
            } != 0
            {
                return Err(at(&display)(io::Error::last_os_error()));
            }
            let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
            set_symlink_mtime_at(staged.dir_fd(), staged.name(), &display, mtime_ns)?;
            Ok(staged)
        }
        StageableEntry::Dir(dir) => {
            // Preserve the intended permission bits immediately while ensuring owner
            // `rwx` (`| 0o700`) so moving across parents (updating `..`) succeeds even
            // if the target directory mode is read-only (e.g. 0o555 or 0o000). Normal
            // owner-writable directories thus carry their exact intended mode before
            // swap, while `finish_applied` still sets final mode/mtime right after.
            let name_str = unique_tmp_name("dir-");
            let c_name =
                meta::c_string_from_bytes(name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
            let display = tmp_dir_display.join(&name_str);
            let staged_mode = (dir.mode() & 0o7777) | 0o700;
            if unsafe {
                libc::mkdirat(
                    tmp_dir_fd.as_raw_fd(),
                    c_name.as_ptr(),
                    staged_mode as libc::mode_t,
                )
            } != 0
            {
                return Err(at(&display)(io::Error::last_os_error()));
            }
            let staged = StagedEntry::new(tmp_dir_fd, c_name, display.clone());
            chmod_child_nofollow(staged.dir_fd(), staged.name(), staged_mode, &display)?;
            Ok(staged)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::test_helpers::atomic_put;
    use crate::apply::{
        DisplacedDisposition, LiveSource, Mutation, PreparedEntry, PreparedMutation, TxOutcome,
    };
    use crate::meta::FileMetadata;
    use crate::path::RESERVED_TMP;

    fn install_verified(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        _previous: Option<&FileMetadata>,
        verified: VerifiedContent,
    ) -> Result<(), ApplyError> {
        let handle = meta::RootHandle::open(root).map_err(at(root))?;
        let target = meta::RootedTarget::new(handle, path.clone());
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target,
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
        validated
            .commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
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
        match job.run_slice(target).unwrap().kind {
            ApplyBulkOutcomeKind::Ready { verified, .. } => {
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
            ApplyBulkOutcomeKind::Failed { .. } => panic!("expected Ready"),
        }
        assert_eq!(
            fs::read_link(root.join("link")).unwrap().as_os_str().as_bytes(),
            target
        );
    }

    #[test]
    fn stage_prepared_dir_preserves_intended_mode_with_owner_rwx() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();

        let root_handle = meta::RootHandle::open(&root).unwrap();
        for (target_mode, expected_staged) in [
            (0o040755u32, 0o755u32),
            (0o040750, 0o750),
            (0o040700, 0o700),
            (0o040555, 0o755),
            (0o040500, 0o700),
            (0o040000, 0o700),
        ] {
            let staged =
                stage_prepared(&root_handle, StageableEntry::Dir(DirMetadata::new(0, target_mode)))
                    .unwrap();
            let md = fs::symlink_metadata(staged.path()).unwrap();
            assert!(md.file_type().is_dir());
            assert_eq!(
                md.mode() & 0o777,
                expected_staged,
                "target mode {target_mode:#o} should stage as {expected_staged:#o}"
            );
            drop(staged);
        }
        assert_eq!(
            fs::read_dir(root.join(RESERVED_TMP))
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }
}
