use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::hash::ContentHash;
use crate::meta::{
    self, DirMetadata, EntryKind, FileMetadata, RegularFileMetadata, SymlinkMetadata, hash_bytes,
};
use crate::path::{CanonicalPath, RESERVED_TMP};
use crate::protocol::{BulkEncoding, BulkHeader, TransferId};

use super::filesystem::{
    apply_mode_and_mtime_fd, chmod_child_nofollow, exchange_at_with_dir_widen,
    hash_open_file_counted, is_exists_err, open_child_dir_nofollow, open_new_at_nofollow,
    open_new_at_nofollow_rdwr, open_tmp_dir_fd, remove_child_tree_at, rename_noreplace_at,
    renameat_fd, set_symlink_mtime_at, unique_tmp_name,
};
use super::{ApplyError, FileSource, SymlinkSource, at, verify_live_root};

/// Maximum symlink target size staged inline in RAM to avoid writing/fsyncing/re-reading
/// a throwaway temp file during bulk verification.
pub(crate) const MAX_INLINE_SYMLINK: u64 = 8 * 1024;

/// Work that can run without the state mutex: stream or patch into tmp, then BLAKE3.
pub enum ApplyBulkPlan<K, R> {
    Done(R),
    Reconstruct(ApplyBulkJob<K>),
}

/// Descriptor-anchored, inode-pinned temporary file inside a verified
/// `{root}/.arborsync-tmp` directory. Dropping an armed `RootedTempFile`
/// unlinks via `unlinkat` on the pinned directory descriptor ONLY when the
/// directory slot still refers to its captured `(dev, ino)` — never by
/// mutable host pathname and never deleting a foreign replacement file.
pub(crate) struct RootedTempFile {
    tmp_dir_fd: Arc<OwnedFd>,
    dir_dev: u64,
    dir_ino: u64,
    name: CString,
    display_path: PathBuf,
    dev: u64,
    ino: u64,
    armed: bool,
}

impl RootedTempFile {
    pub(crate) fn new(
        tmp_dir_fd: Arc<OwnedFd>,
        dir_dev: u64,
        dir_ino: u64,
        name: CString,
        display_path: PathBuf,
        dev: u64,
        ino: u64,
    ) -> Self {
        Self {
            tmp_dir_fd,
            dir_dev,
            dir_ino,
            name,
            display_path,
            dev,
            ino,
            armed: true,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.display_path
    }

    pub(crate) fn tmp_dir_fd(&self) -> &Arc<OwnedFd> {
        &self.tmp_dir_fd
    }

    pub(crate) fn dir_dev(&self) -> u64 {
        self.dir_dev
    }

    pub(crate) fn dir_ino(&self) -> u64 {
        self.dir_ino
    }

    pub(crate) fn dev(&self) -> u64 {
        self.dev
    }

    pub(crate) fn ino(&self) -> u64 {
        self.ino
    }

    pub(crate) fn name(&self) -> &CStr {
        &self.name
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    fn disarm_into_entry(mut self) -> (CString, PathBuf) {
        self.disarm();
        let name = std::mem::take(&mut self.name);
        let display_path = std::mem::take(&mut self.display_path);
        (name, display_path)
    }
}

/// Atomically isolate `(dir_fd, name)` inside a fresh private `0o700`
/// subdirectory via `mkdirat` + `rename_noreplace_at`, re-verify `(dev, ino)`
/// inside the private directory, and remove ONLY if it still matches
/// `(expected_dev, expected_ino)`.
///
/// - If a concurrent replacement slipped in between the pre-check and
///   `rename_noreplace_at`, restores the foreign occupant back into
///   `(dir_fd, name)` untouched rather than deleting it.
/// - If `rename_noreplace_at` fails (including `io::ErrorKind::Unsupported`),
///   fails SAFE by removing the empty private directory and deferring cleanup
///   to startup `recover_and_wipe_tmp` rather than executing a non-atomic
///   check-then-delete.
fn reclaim_slot_verified(
    dir_fd: RawFd,
    name: &CStr,
    display_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    is_dir: bool,
) {
    reclaim_slot_verified_with(
        dir_fd,
        name,
        display_path,
        expected_dev,
        expected_ino,
        is_dir,
        rename_noreplace_at,
    );
}

fn reclaim_slot_verified_with(
    dir_fd: RawFd,
    name: &CStr,
    display_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    is_dir: bool,
    rename_fn: impl FnOnce(RawFd, &CStr, RawFd, &CStr, bool) -> io::Result<()>,
) {
    let same_inode = meta::fstatat_nofollow(dir_fd, name)
        .is_ok_and(|st| st.dev() == expected_dev && st.ino() == expected_ino);
    if !same_inode {
        return;
    }
    let priv_dir_str = unique_tmp_name(".reclaim-");
    let Ok(priv_dir_c) = meta::c_string_from_bytes(priv_dir_str.as_bytes()) else {
        return;
    };
    let priv_display = display_path
        .parent()
        .map(|p| p.join(&priv_dir_str))
        .unwrap_or_else(|| PathBuf::from(&priv_dir_str));
    if unsafe { libc::mkdirat(dir_fd, priv_dir_c.as_ptr(), 0o700) } != 0 {
        return;
    }
    let Ok(priv_fd) = open_child_dir_nofollow(dir_fd, &priv_dir_c, &priv_display) else {
        let _ = unsafe { libc::unlinkat(dir_fd, priv_dir_c.as_ptr(), libc::AT_REMOVEDIR) };
        return;
    };
    let entry_c = c"entry";
    let entry_display = priv_display.join("entry");
    match rename_fn(dir_fd, name, priv_fd.as_raw_fd(), entry_c, is_dir) {
        Ok(()) => match meta::fstatat_nofollow(priv_fd.as_raw_fd(), entry_c) {
            Ok(st) if st.dev() == expected_dev && st.ino() == expected_ino => {
                let _ = remove_child_tree_at(priv_fd.as_raw_fd(), entry_c, &entry_display);
            }
            Ok(foreign_st) => {
                // Concurrent replacement slipped in between pre-check and
                // rename_noreplace_at: restore the foreign occupant untouched.
                let _ = rename_noreplace_at(
                    priv_fd.as_raw_fd(),
                    entry_c,
                    dir_fd,
                    name,
                    foreign_st.is_dir(),
                );
            }
            Err(_) => {}
        },
        Err(_) => {
            // Fail safe (including on `Unsupported`): never perform a
            // non-atomic check-then-delete; defer cleanup to startup recovery.
        }
    }
    drop(priv_fd);
    let _ = unsafe { libc::unlinkat(dir_fd, priv_dir_c.as_ptr(), libc::AT_REMOVEDIR) };
}

impl Drop for RootedTempFile {
    fn drop(&mut self) {
        if self.armed {
            reclaim_slot_verified(
                self.tmp_dir_fd.as_raw_fd(),
                &self.name,
                &self.display_path,
                self.dev,
                self.ino,
                false,
            );
        }
    }
}

/// Verify that `root` is still the live directory at its configured path, open
/// (or create) `{root}/.arborsync-tmp` anchored on `root.as_raw_fd()`, and
/// return `(Arc<OwnedFd>, dir_dev, dir_ino, tmp_dir_display)` for sharing one
/// directory descriptor across multiple staged files in the same root.
pub(crate) fn open_shared_tmp_dir(
    root: &meta::RootHandle,
) -> Result<(Arc<OwnedFd>, u64, u64, PathBuf), ApplyError> {
    verify_live_root(root)?;
    let fd = open_tmp_dir_fd(root)?;
    let display = root.display_root().join(RESERVED_TMP);
    let st = meta::fstat_fd(fd.as_raw_fd()).map_err(at(&display))?;
    Ok((Arc::new(fd), st.dev(), st.ino(), display))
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

pub(super) struct BasisSnapshot {
    // Field order matters: `tmp` drops while `file` is still open so `(dev, ino)`
    // stays pinned in the kernel during `matches_slot()` + `unlinkat()`.
    tmp: RootedTempFile,
    file: File,
}

pub struct ApplyBulkJob<K> {
    key: K,
    registration: Option<ActiveJobGuard>,
    transfer_id: TransferId,
    checkout_id: String,
    path: CanonicalPath,
    kind: EntryKind,
    encoding: BulkEncoding,
    root: meta::RootHandle,
    /// Descriptor-pinned snapshot of the live basis for a delta.
    basis_tmp: Option<Box<BasisSnapshot>>,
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
        target: meta::RootedTarget,
        kind_changed: bool,
    ) -> Result<Self, ApplyError> {
        verify_live_root(target.root_handle())?;
        let basis_tmp = if header.encoding == BulkEncoding::Whole
            || kind == EntryKind::Symlink
            || kind_changed
            || header.size > crate::transfer::MAX_DELTA_BYTES
        {
            None
        } else {
            snapshot_basis_rooted(&target)?.map(Box::new)
        };
        let root = target.root_handle().clone();
        Ok(Self {
            key,
            registration: None,
            transfer_id: header.transfer_id,
            checkout_id: header.checkout_id.clone(),
            path: header.path.clone(),
            kind,
            encoding: header.encoding,
            root,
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
        verify_live_root(&self.root)?;
        BulkStage::open(&self.root, !self.is_delta())
    }

    pub fn complete_whole(self, stage: BulkStage) -> ApplyBulkOutcome<K> {
        let want = self.want_hash;
        let staged = verify_live_root(&self.root).and_then(|()| stage.finish(want));
        self.outcome_from(staged)
    }

    pub(crate) fn complete_inline(self, bytes: Vec<u8>) -> ApplyBulkOutcome<K> {
        let hash = hash_bytes(&bytes);
        let staged = if hash != self.want_hash {
            Err(ApplyError::ContentMismatch)
        } else {
            Ok(VerifiedContent::from_verified_bytes(bytes, hash))
        };
        self.outcome_from(staged)
    }

    pub fn complete_delta(mut self, body: &[u8]) -> ApplyBulkOutcome<K> {
        let basis_file = self.basis_tmp.take().map(|b| {
            let BasisSnapshot { tmp, file } = *b;
            // Unlink the temporary basis entry while `file` is still open and
            // pinning `(dev, ino)` in the kernel; the open descriptor keeps the
            // inode readable for `stage_delta_reader`.
            drop(tmp);
            file
        });
        let staged = stage_delta_reader(
            &self.root,
            basis_file,
            body.len() as u64,
            self.root.display_root(),
            io::Cursor::new(body),
            self.want_hash,
        );
        self.outcome_from(staged)
    }

    pub fn complete_delta_stage(mut self, mut delta_stage: BulkStage) -> ApplyBulkOutcome<K> {
        let basis_file = self.basis_tmp.take().map(|b| {
            let BasisSnapshot { tmp, file } = *b;
            drop(tmp);
            file
        });
        let staged = (|| -> Result<VerifiedContent, ApplyError> {
            verify_live_root(&self.root)?;
            let delta_path = delta_stage.path().to_path_buf();
            let mut delta_file = delta_stage
                .file
                .take()
                .ok_or_else(|| at(&delta_path)(io::Error::other("staged delta file is closed")))?;
            // Unlink the staged delta entry while `delta_file` is still open
            // and pinning `(dev, ino)` in the kernel.
            drop(delta_stage);
            delta_file.flush().map_err(at(&delta_path))?;
            let delta_len = meta::fstat_fd(delta_file.as_raw_fd())
                .map_err(at(&delta_path))?
                .len();
            delta_file
                .seek(SeekFrom::Start(0))
                .map_err(at(&delta_path))?;
            stage_delta_reader(
                &self.root,
                basis_file,
                delta_len,
                &delta_path,
                io::BufReader::new(delta_file),
                self.want_hash,
            )
        })();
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

struct VerifiedTempFile {
    // Field order matters: `tmp` drops while `file` is still open so `(dev, ino)`
    // stays pinned in the kernel during `matches_slot()` + `unlinkat()`.
    tmp: RootedTempFile,
    /// Open descriptor to the exact file whose bytes were hashed and fsynced.
    /// `Some(File)` for all bulk transfers and small restores; may be released
    /// via `release_fd()` for large multi-file restores under tight FD limits,
    /// in which case installation re-verifies BLAKE3 via `openat(tmp_dir_fd, name)`.
    file: Option<File>,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl VerifiedTempFile {
    fn matches_stat(&self, st: &meta::EntryStat) -> bool {
        st.is_file()
            && st.dev() == self.tmp.dev()
            && st.ino() == self.tmp.ino()
            && st.len() == self.size
            && st.mtime() == self.mtime_sec
            && st.mtime_nsec() == self.mtime_nsec
            && st.ctime() == self.ctime_sec
            && st.ctime_nsec() == self.ctime_nsec
    }
}

enum VerifiedBacking {
    File(VerifiedTempFile),
    Bytes(Vec<u8>),
}

/// Bytes whose BLAKE3 matched the announced hash. Only [`BulkStage::finish`],
/// [`VerifiedContent::stage_from_rooted_source`], or inline verification
/// produces one, so unhashed bytes cannot reach the live tree.
#[must_use]
pub struct VerifiedContent {
    backing: VerifiedBacking,
    len: u64,
    hash: ContentHash,
}

/// Chunk writer for `{root}/.arborsync-tmp`. Drop unlinks the temp entry via
/// inode-verified `unlinkat` while the file handle still pins `(dev, ino)`,
/// unless [`BulkStage::finish`] transfers ownership into [`VerifiedContent`].
pub struct BulkStage {
    // Field order matters: `tmp` drops while `file` is still open so `(dev, ino)`
    // stays pinned in the kernel during `matches_slot()` + `unlinkat()`.
    tmp: RootedTempFile,
    file: Option<File>,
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
    pub(crate) fn open_in_dir(
        tmp_dir_fd: Arc<OwnedFd>,
        dir_dev: u64,
        dir_ino: u64,
        tmp_dir_display: &Path,
        hash: bool,
    ) -> Result<Self, ApplyError> {
        let name_str = unique_tmp_name("");
        let c_name = meta::c_string_from_bytes(name_str.as_bytes())
            .map_err(|_| ApplyError::EscapesRoot)?;
        let display = tmp_dir_display.join(&name_str);
        let file = open_new_at_nofollow_rdwr(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
        let st = match meta::fstat_fd(file.as_raw_fd()) {
            Ok(st) => st,
            Err(err) => {
                let _ = unsafe { libc::unlinkat(tmp_dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
                return Err(at(&display)(err));
            }
        };
        let tmp = RootedTempFile::new(
            tmp_dir_fd,
            dir_dev,
            dir_ino,
            c_name,
            display,
            st.dev(),
            st.ino(),
        );
        Ok(Self {
            tmp,
            file: Some(file),
            hasher: hash.then(blake3::Hasher::new),
            written: 0,
        })
    }

    pub fn create(root: &meta::RootHandle) -> Result<Self, ApplyError> {
        Self::open(root, true)
    }

    fn open(root: &meta::RootHandle, hash: bool) -> Result<Self, ApplyError> {
        let (tmp_dir_fd, dir_dev, dir_ino, tmp_dir_display) = open_shared_tmp_dir(root)?;
        Self::open_in_dir(tmp_dir_fd, dir_dev, dir_ino, &tmp_dir_display, hash)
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

    pub fn finish(mut self, want: ContentHash) -> Result<VerifiedContent, ApplyError> {
        let hasher = self
            .hasher
            .take()
            .expect("BulkStage::finish requires hashed stage");
        let hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
        if hash != want {
            return Err(ApplyError::ContentMismatch);
        }
        let st = {
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| at(self.tmp.path())(io::Error::other("staged file is closed")))?;
            file.flush().map_err(at(self.tmp.path()))?;
            file.sync_all().map_err(at(self.tmp.path()))?;
            meta::fstat_fd(file.as_raw_fd()).map_err(at(self.tmp.path()))?
        };
        if !st.is_file() || st.len() != self.written {
            return Err(ApplyError::ContentMismatch);
        }
        debug_assert_eq!((st.dev(), st.ino()), (self.tmp.dev(), self.tmp.ino()));
        Ok(VerifiedContent {
            backing: VerifiedBacking::File(VerifiedTempFile {
                tmp: self.tmp,
                file: self.file,
                size: st.len(),
                mtime_sec: st.mtime(),
                mtime_nsec: st.mtime_nsec(),
                ctime_sec: st.ctime(),
                ctime_nsec: st.ctime_nsec(),
            }),
            len: self.written,
            hash,
        })
    }
}

fn read_all_pread(file: &File, expected_len: u64, display: &Path) -> Result<Vec<u8>, ApplyError> {
    let cap = usize::try_from(expected_len).unwrap_or(0).min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut chunk = [0u8; 64 * 1024];
    let mut offset = 0u64;
    loop {
        let n = file.read_at(&mut chunk, offset).map_err(at(display))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        offset = offset.saturating_add(n as u64);
    }
    Ok(buf)
}

impl VerifiedContent {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn from_verified_bytes(bytes: Vec<u8>, hash: ContentHash) -> Self {
        debug_assert_eq!(hash_bytes(&bytes), hash);
        Self {
            len: bytes.len() as u64,
            backing: VerifiedBacking::Bytes(bytes),
            hash,
        }
    }

    /// Release the pinned open file descriptor while retaining the
    /// descriptor-anchored [`RootedTempFile`] and stat identity. Installation
    /// will re-open via `openat(tmp_dir_fd, name)`, verify `(dev, ino)` + stat
    /// continuity, and re-verify BLAKE3.
    pub(crate) fn release_fd(&mut self) {
        if let VerifiedBacking::File(vtf) = &mut self.backing {
            vtf.file = None;
        }
    }

    /// Stage and hash a regular file or symlink directly from a confined
    /// [`meta::RootedTarget`] into a shared destination temp directory.
    pub(crate) fn stage_from_rooted_source(
        source_target: &meta::RootedTarget,
        dest_tmp_dir: &Arc<OwnedFd>,
        dest_dir_dev: u64,
        dest_dir_ino: u64,
        dest_tmp_display: &Path,
        expected_meta: &FileMetadata,
    ) -> Result<Self, ApplyError> {
        verify_live_root(source_target.root_handle())?;
        let source_display = source_target.display_path();
        match expected_meta {
            FileMetadata::File(f) => {
                let (mut src, _) = source_target
                    .open_regular_nofollow()
                    .map_err(at(&source_display))?;
                let mut stage = BulkStage::open_in_dir(
                    Arc::clone(dest_tmp_dir),
                    dest_dir_dev,
                    dest_dir_ino,
                    dest_tmp_display,
                    true,
                )?;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = src.read(&mut buf).map_err(at(&source_display))?;
                    if n == 0 {
                        break;
                    }
                    stage.write_all(&buf[..n]).map_err(at(stage.path()))?;
                }
                check_size(stage.written, f.size())?;
                stage.finish(f.content_hash())
            }
            FileMetadata::Symlink(s) => {
                let target_bytes = source_target
                    .read_link_confined()
                    .map_err(at(&source_display))?;
                verify_size_and_hash(
                    target_bytes.len() as u64,
                    hash_bytes(&target_bytes),
                    s.size(),
                    s.content_hash(),
                )?;
                Ok(Self::from_verified_bytes(target_bytes, s.content_hash()))
            }
            FileMetadata::Dir(_) => Err(at(&source_display)(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot stage directory as verified content",
            ))),
        }
    }

    pub fn read_bytes(&self) -> Result<Vec<u8>, ApplyError> {
        let buf = match &self.backing {
            VerifiedBacking::File(vtf) => {
                if let Some(file) = vtf.file.as_ref() {
                    read_all_pread(file, self.len, vtf.tmp.path())?
                } else {
                    let (file, st) = match meta::open_regular_at_nofollow(
                        vtf.tmp.tmp_dir_fd().as_raw_fd(),
                        vtf.tmp.name(),
                    ) {
                        Ok(pair) => pair,
                        Err(err) if meta::is_missing_or_non_regular(&err) => {
                            return Err(ApplyError::ContentMismatch);
                        }
                        Err(err) => return Err(at(vtf.tmp.path())(err)),
                    };
                    if st.dev() != vtf.tmp.dev() || st.ino() != vtf.tmp.ino() {
                        return Err(ApplyError::ContentMismatch);
                    }
                    read_all_pread(&file, self.len, vtf.tmp.path())?
                }
            }
            VerifiedBacking::Bytes(bytes) => bytes.clone(),
        };
        if buf.len() as u64 != self.len || hash_bytes(&buf) != self.hash {
            return Err(ApplyError::ContentMismatch);
        }
        Ok(buf)
    }

    fn into_bytes(self) -> Result<Vec<u8>, ApplyError> {
        match self.backing {
            VerifiedBacking::File(_) => self.read_bytes(),
            VerifiedBacking::Bytes(bytes) => {
                if bytes.len() as u64 != self.len || hash_bytes(&bytes) != self.hash {
                    return Err(ApplyError::ContentMismatch);
                }
                Ok(bytes)
            }
        }
    }
}

/// Snapshot a regular file beneath a pinned [`meta::RootHandle`] into
/// `{root}/.arborsync-tmp` for delta reconstruction, preferring an O(1)
/// `linkat` (safe because live updates publish via atomic rename rather than
/// in-place mutation) with a descriptor-anchored buffered copy fallback.
/// Never fsyncs because this is a transient local basis snapshot.
/// Returns `None` when the target is missing or not a regular file.
pub(super) fn snapshot_basis_rooted(
    target: &meta::RootedTarget,
) -> Result<Option<BasisSnapshot>, ApplyError> {
    verify_live_root(target.root_handle())?;
    let display = target.display_path();
    let (parent_fd, leaf) = match target
        .root_handle()
        .open_parent_confined(target.relative())
        .map_err(at(&display))?
    {
        meta::RootedParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        meta::RootedParent::Missing
        | meta::RootedParent::Obstructed(_)
        | meta::RootedParent::Root => return Ok(None),
        meta::RootedParent::Unreadable => {
            return Err(at(&display)(io::Error::from(
                io::ErrorKind::PermissionDenied,
            )));
        }
    };
    let (mut src, src_st) = match meta::open_regular_at_nofollow(parent_fd.as_raw_fd(), &leaf) {
        Ok(pair) => pair,
        Err(err) if meta::is_missing_or_non_regular(&err) => return Ok(None),
        Err(err) => return Err(at(&display)(err)),
    };

    let (tmp_dir_fd, dir_dev, dir_ino, tmp_dir_display) =
        open_shared_tmp_dir(target.root_handle())?;

    let link_name_str = unique_tmp_name("");
    let c_link_name = meta::c_string_from_bytes(link_name_str.as_bytes())
        .map_err(|_| ApplyError::EscapesRoot)?;
    let link_display = tmp_dir_display.join(&link_name_str);
    if unsafe {
        libc::linkat(
            parent_fd.as_raw_fd(),
            leaf.as_ptr(),
            tmp_dir_fd.as_raw_fd(),
            c_link_name.as_ptr(),
            0,
        )
    } == 0
    {
        if let Ok(st) = meta::fstatat_nofollow(tmp_dir_fd.as_raw_fd(), &c_link_name) {
            let link_tmp = RootedTempFile::new(
                Arc::clone(&tmp_dir_fd),
                dir_dev,
                dir_ino,
                c_link_name,
                link_display,
                st.dev(),
                st.ino(),
            );
            if st.is_file() && st.dev() == src_st.dev() && st.ino() == src_st.ino() {
                return Ok(Some(BasisSnapshot {
                    tmp: link_tmp,
                    file: src,
                }));
            }
        }
    }

    let mut stage = BulkStage::open_in_dir(tmp_dir_fd, dir_dev, dir_ino, &tmp_dir_display, false)?;
    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
    stage.flush().map_err(at(stage.path()))?;
    let stage_path = stage.tmp.path();
    {
        let basis_file = stage
            .file
            .as_mut()
            .ok_or_else(|| at(stage_path)(io::Error::other("staged file is closed")))?;
        basis_file
            .seek(SeekFrom::Start(0))
            .map_err(at(stage_path))?;
    }
    let basis_file = stage
        .file
        .take()
        .expect("checked open above");
    Ok(Some(BasisSnapshot {
        tmp: stage.tmp,
        file: basis_file,
    }))
}

fn stage_delta_reader<R: io::Read>(
    root: &meta::RootHandle,
    mut basis: Option<File>,
    delta_len: u64,
    delta_path: &Path,
    reader: R,
    want: ContentHash,
) -> Result<VerifiedContent, ApplyError> {
    verify_live_root(root)?;
    if delta_len > crate::transfer::MAX_DELTA_BYTES {
        return Err(ApplyError::Io {
            path: delta_path.to_path_buf(),
            source: io::Error::other(format!(
                "delta size {delta_len} exceeds limit {}",
                crate::transfer::MAX_DELTA_BYTES
            )),
        });
    }
    if let Some(file) = basis.as_mut() {
        file.seek(SeekFrom::Start(0))
            .map_err(at(root.display_root()))?;
    }
    let mut stage = BulkStage::create(root)?;
    crate::transfer::patch_into_reader(basis, reader, &mut stage).map_err(|err| {
        ApplyError::Io {
            path: stage.path().to_path_buf(),
            source: io::Error::other(err.to_string()),
        }
    })?;
    stage.finish(want)
}

pub(super) enum PublishNoReplaceOutcome {
    Published,
    Exists(StagedEntry),
}

pub(super) enum ExchangeTargetOutcome {
    Exchanged {
        slot_dir_fd: OwnedFd,
        slot_name: CString,
        slot_path: PathBuf,
        orig_dir_mode: Option<u32>,
    },
    Unsupported(StagedEntry),
    Failed {
        err: ApplyError,
        staged: StagedEntry,
    },
}

pub(super) struct StagedEntry {
    // Field order matters: `dir_fd` drops while `_pinned_file` still pins
    // `(dev, ino)` in the kernel during identity-verified Drop cleanup.
    dir_fd: Option<OwnedFd>,
    name: CString,
    path: PathBuf,
    dev: u64,
    ino: u64,
    kind: EntryKind,
    _pinned_file: Option<File>,
}

impl StagedEntry {
    pub(super) fn new(
        dir_fd: OwnedFd,
        name: CString,
        path: PathBuf,
        dev: u64,
        ino: u64,
        kind: EntryKind,
        pinned_file: Option<File>,
    ) -> Self {
        Self {
            dir_fd: Some(dir_fd),
            name,
            path,
            dev,
            ino,
            kind,
            _pinned_file: pinned_file,
        }
    }

    fn with_pinned_file(mut self, file: File) -> Self {
        self._pinned_file = Some(file);
        self
    }

    pub(super) fn dir_fd(&self) -> RawFd {
        self.dir_fd
            .as_ref()
            .expect("StagedEntry dir_fd active while armed")
            .as_raw_fd()
    }

    fn name(&self) -> &CStr {
        &self.name
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn dev(&self) -> u64 {
        self.dev
    }

    pub(super) fn ino(&self) -> u64 {
        self.ino
    }

    pub(super) fn kind(&self) -> EntryKind {
        self.kind
    }

    pub(super) fn verify_identity(&self) -> Result<meta::EntryStat, ApplyError> {
        let st = match meta::fstatat_nofollow(self.dir_fd(), self.name()) {
            Ok(st) => st,
            Err(err) if meta::is_absent_err(&err) => return Err(ApplyError::ContentMismatch),
            Err(err) => return Err(at(&self.path)(err)),
        };
        if st.dev() != self.dev || st.ino() != self.ino || st.kind() != Some(self.kind) {
            return Err(ApplyError::ContentMismatch);
        }
        Ok(st)
    }

    /// Atomically publish this staged entry into an absent destination slot via
    /// `rename_noreplace_at`, verifying `(dev, ino, kind)` centrally first.
    /// Consumes `self` on publish; returns `Exists(self)` if the destination
    /// already exists so the caller retains ownership for fallback or drop.
    pub(super) fn publish_noreplace_into(
        mut self,
        dest_parent_fd: RawFd,
        dest_name: &CStr,
        dest_display: &Path,
    ) -> Result<PublishNoReplaceOutcome, ApplyError> {
        self.verify_identity()?;
        match rename_noreplace_at(
            self.dir_fd(),
            self.name(),
            dest_parent_fd,
            dest_name,
            self.kind == EntryKind::Dir,
        ) {
            Ok(()) => {
                let _ = self.disarm_inner();
                Ok(PublishNoReplaceOutcome::Published)
            }
            Err(err) if is_exists_err(&err) => Ok(PublishNoReplaceOutcome::Exists(self)),
            Err(err) => Err(at(dest_display)(err)),
        }
    }

    /// Atomically publish this staged entry into `(dest_parent_fd, dest_name)`
    /// via `renameat`, verifying `(dev, ino, kind)` centrally first.
    pub(super) fn publish_into(
        mut self,
        dest_parent_fd: RawFd,
        dest_name: &CStr,
        dest_display: &Path,
    ) -> Result<(), ApplyError> {
        self.verify_identity()?;
        renameat_fd(self.dir_fd(), self.name(), dest_parent_fd, dest_name)
            .map_err(at(dest_display))?;
        let _ = self.disarm_inner();
        Ok(())
    }

    /// Atomically relocate this staged entry into `dest_dir_fd` under
    /// `dest_name` via `rename_noreplace_at` (never clobbering an existing
    /// entry in `dest_dir_fd`), verifying `(dev, ino, kind)` first and updating
    /// internal descriptor/name/path state only on success.
    pub(super) fn relocate_into_dir(
        &mut self,
        dest_dir_fd: OwnedFd,
        dest_name: CString,
        dest_path: PathBuf,
    ) -> Result<(), ApplyError> {
        self.verify_identity()?;
        match rename_noreplace_at(
            self.dir_fd(),
            self.name(),
            dest_dir_fd.as_raw_fd(),
            &dest_name,
            self.kind == EntryKind::Dir,
        ) {
            Ok(()) => {}
            Err(err)
                if err.kind() == io::ErrorKind::Unsupported
                    && self.kind == EntryKind::Dir
                    && meta::fstatat_nofollow(dest_dir_fd.as_raw_fd(), &dest_name)
                        .is_err_and(|st_err| st_err.kind() == io::ErrorKind::NotFound) =>
            {
                renameat_fd(
                    self.dir_fd(),
                    self.name(),
                    dest_dir_fd.as_raw_fd(),
                    &dest_name,
                )
                .map_err(at(&dest_path))?;
            }
            Err(err) => return Err(at(&dest_path)(err)),
        }
        self.dir_fd = Some(dest_dir_fd);
        self.name = dest_name;
        self.path = dest_path;
        Ok(())
    }

    /// Atomically exchange this staged entry with `(target_parent_fd, target_name)`,
    /// verifying `(dev, ino, kind)` centrally first and disarming ownership of
    /// the displaced slot on success.
    pub(super) fn exchange_with_target(
        mut self,
        target_parent_fd: RawFd,
        target_name: &CStr,
        target_display: &Path,
    ) -> ExchangeTargetOutcome {
        if let Err(err) = self.verify_identity() {
            return ExchangeTargetOutcome::Failed { err, staged: self };
        }
        match exchange_at_with_dir_widen(
            self.dir_fd(),
            self.name(),
            target_parent_fd,
            target_name,
            target_display,
        ) {
            Ok((true, orig_dir_mode)) => {
                let (slot_dir_fd, slot_name, slot_path) = self.disarm_inner();
                ExchangeTargetOutcome::Exchanged {
                    slot_dir_fd,
                    slot_name,
                    slot_path,
                    orig_dir_mode,
                }
            }
            Ok((false, _)) => ExchangeTargetOutcome::Unsupported(self),
            Err(err) => ExchangeTargetOutcome::Failed { err, staged: self },
        }
    }

    fn disarm_inner(&mut self) -> (OwnedFd, CString, PathBuf) {
        let dir_fd = self.dir_fd.take().expect("StagedEntry disarmed once");
        let name = std::mem::take(&mut self.name);
        let path = std::mem::take(&mut self.path);
        self._pinned_file = None;
        (dir_fd, name, path)
    }

    #[cfg(test)]
    pub(super) fn disarm(&mut self) -> (OwnedFd, CString, PathBuf) {
        self.disarm_inner()
    }
}

impl Drop for StagedEntry {
    fn drop(&mut self) {
        if let Some(dir_fd) = self.dir_fd.take() {
            reclaim_slot_verified(
                dir_fd.as_raw_fd(),
                &self.name,
                &self.path,
                self.dev,
                self.ino,
                self.kind == EntryKind::Dir,
            );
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
    verify_live_root(root)?;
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
                    let st = match meta::fstat_fd(file.as_raw_fd()) {
                        Ok(st) => st,
                        Err(err) => {
                            let _ =
                                unsafe { libc::unlinkat(tmp_dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
                            return Err(at(&display)(err));
                        }
                    };
                    let staged = StagedEntry::new(
                        tmp_dir_fd,
                        c_name,
                        display.clone(),
                        st.dev(),
                        st.ino(),
                        EntryKind::File,
                        None,
                    );
                    file.write_all(bytes).map_err(at(&display))?;
                    file.sync_all().map_err(at(&display))?;
                    apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                    Ok(staged.with_pinned_file(file))
                }
                FileSource::Verified(verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    match verified.backing {
                        VerifiedBacking::File(mut vtf) => {
                            let dest_dir_st = meta::fstat_fd(tmp_dir_fd.as_raw_fd())
                                .map_err(at(&tmp_dir_display))?;
                            let same_dir = dest_dir_st.dev() == vtf.tmp.dir_dev()
                                && dest_dir_st.ino() == vtf.tmp.dir_ino();
                            let same_inode_stat = if same_dir {
                                meta::fstatat_nofollow(tmp_dir_fd.as_raw_fd(), vtf.tmp.name())
                                    .ok()
                                    .filter(|st_at| {
                                        st_at.is_file()
                                            && st_at.dev() == vtf.tmp.dev()
                                            && st_at.ino() == vtf.tmp.ino()
                                    })
                            } else {
                                None
                            };

                            if let Some(st_at) = same_inode_stat {
                                // Same-inode adoption: verify stat continuity and re-hash
                                // the exact file descriptor before adopting it so neither
                                // unlink+replace nor same-tick in-place mutation can slip
                                // through.
                                if !vtf.matches_stat(&st_at) {
                                    return Err(ApplyError::ContentMismatch);
                                }
                                if vtf.file.is_none() {
                                    let (opened, open_st) = match meta::open_regular_at_nofollow(
                                        tmp_dir_fd.as_raw_fd(),
                                        vtf.tmp.name(),
                                    ) {
                                        Ok(pair) => pair,
                                        Err(err) if meta::is_missing_or_non_regular(&err) => {
                                            return Err(ApplyError::ContentMismatch);
                                        }
                                        Err(err) => return Err(at(vtf.tmp.path())(err)),
                                    };
                                    if !vtf.matches_stat(&open_st) {
                                        return Err(ApplyError::ContentMismatch);
                                    }
                                    vtf.file = Some(opened);
                                }
                                let st_after = {
                                    let tmp_path = vtf.tmp.path();
                                    let file = vtf.file.as_mut().expect("opened or pinned above");
                                    file.seek(SeekFrom::Start(0)).map_err(at(tmp_path))?;
                                    let (actual_hash, actual_len) =
                                        hash_open_file_counted(file).map_err(at(tmp_path))?;
                                    if actual_len != verified.len || actual_hash != verified.hash {
                                        return Err(ApplyError::ContentMismatch);
                                    }
                                    meta::fstat_fd(file.as_raw_fd()).map_err(at(tmp_path))?
                                };
                                if !vtf.matches_stat(&st_after) || st_after != st_at {
                                    return Err(ApplyError::ContentMismatch);
                                }
                                let file = vtf.file.as_ref().expect("opened or pinned above");
                                apply_mode_and_mtime_fd(
                                    file.as_raw_fd(),
                                    vtf.tmp.path(),
                                    &file_meta,
                                )?;
                                let file = vtf.file.take().expect("opened or pinned above");
                                let (c_name, display) = vtf.tmp.disarm_into_entry();
                                Ok(StagedEntry::new(
                                    tmp_dir_fd,
                                    c_name,
                                    display,
                                    st_after.dev(),
                                    st_after.ino(),
                                    EntryKind::File,
                                    Some(file),
                                ))
                            } else {
                                let Some(src_file) = vtf.file.as_mut() else {
                                    return Err(ApplyError::ContentMismatch);
                                };
                                src_file
                                    .seek(SeekFrom::Start(0))
                                    .map_err(at(vtf.tmp.path()))?;
                                let name_str = unique_tmp_name("");
                                let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                                    .map_err(|_| ApplyError::EscapesRoot)?;
                                let display = tmp_dir_display.join(&name_str);
                                let mut dst_file = open_new_at_nofollow(
                                    tmp_dir_fd.as_raw_fd(),
                                    &c_name,
                                    &display,
                                )?;
                                let dst_st = match meta::fstat_fd(dst_file.as_raw_fd()) {
                                    Ok(st) => st,
                                    Err(err) => {
                                        let _ = unsafe {
                                            libc::unlinkat(
                                                tmp_dir_fd.as_raw_fd(),
                                                c_name.as_ptr(),
                                                0,
                                            )
                                        };
                                        return Err(at(&display)(err));
                                    }
                                };
                                let staged = StagedEntry::new(
                                    tmp_dir_fd,
                                    c_name,
                                    display.clone(),
                                    dst_st.dev(),
                                    dst_st.ino(),
                                    EntryKind::File,
                                    None,
                                );
                                let mut hasher = blake3::Hasher::new();
                                let mut buf = [0u8; 64 * 1024];
                                let mut copied_len = 0u64;
                                loop {
                                    let n =
                                        src_file.read(&mut buf).map_err(at(vtf.tmp.path()))?;
                                    if n == 0 {
                                        break;
                                    }
                                    dst_file.write_all(&buf[..n]).map_err(at(&display))?;
                                    hasher.update(&buf[..n]);
                                    copied_len += n as u64;
                                }
                                let copied_hash =
                                    ContentHash::from_bytes(*hasher.finalize().as_bytes());
                                if copied_len != verified.len || copied_hash != verified.hash {
                                    return Err(ApplyError::ContentMismatch);
                                }
                                dst_file.sync_all().map_err(at(&display))?;
                                apply_mode_and_mtime_fd(
                                    dst_file.as_raw_fd(),
                                    &display,
                                    &file_meta,
                                )?;
                                Ok(staged.with_pinned_file(dst_file))
                            }
                        }
                        VerifiedBacking::Bytes(bytes) => {
                            let name_str = unique_tmp_name("");
                            let c_name = meta::c_string_from_bytes(name_str.as_bytes())
                                .map_err(|_| ApplyError::EscapesRoot)?;
                            let display = tmp_dir_display.join(&name_str);
                            let mut file =
                                open_new_at_nofollow(tmp_dir_fd.as_raw_fd(), &c_name, &display)?;
                            let st = match meta::fstat_fd(file.as_raw_fd()) {
                                Ok(st) => st,
                                Err(err) => {
                                    let _ = unsafe {
                                        libc::unlinkat(tmp_dir_fd.as_raw_fd(), c_name.as_ptr(), 0)
                                    };
                                    return Err(at(&display)(err));
                                }
                            };
                            let staged = StagedEntry::new(
                                tmp_dir_fd,
                                c_name,
                                display.clone(),
                                st.dev(),
                                st.ino(),
                                EntryKind::File,
                                None,
                            );
                            file.write_all(&bytes).map_err(at(&display))?;
                            file.sync_all().map_err(at(&display))?;
                            apply_mode_and_mtime_fd(file.as_raw_fd(), &display, &file_meta)?;
                            Ok(staged.with_pinned_file(file))
                        }
                    }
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
            let st = match meta::fstatat_nofollow(tmp_dir_fd.as_raw_fd(), &c_name) {
                Ok(st) if st.is_symlink() => st,
                Ok(_) => return Err(ApplyError::ContentMismatch),
                Err(err) => {
                    let _ = unsafe { libc::unlinkat(tmp_dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
                    return Err(at(&display)(err));
                }
            };
            let staged = StagedEntry::new(
                tmp_dir_fd,
                c_name,
                display.clone(),
                st.dev(),
                st.ino(),
                EntryKind::Symlink,
                None,
            );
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
            let st = match meta::fstatat_nofollow(tmp_dir_fd.as_raw_fd(), &c_name) {
                Ok(st) if st.is_dir() => st,
                Ok(_) => return Err(ApplyError::ContentMismatch),
                Err(err) => {
                    let _ = unsafe {
                        libc::unlinkat(
                            tmp_dir_fd.as_raw_fd(),
                            c_name.as_ptr(),
                            libc::AT_REMOVEDIR,
                        )
                    };
                    return Err(at(&display)(err));
                }
            };
            let staged = StagedEntry::new(
                tmp_dir_fd,
                c_name,
                display.clone(),
                st.dev(),
                st.ino(),
                EntryKind::Dir,
                None,
            );
            chmod_child_nofollow(staged.dir_fd(), staged.name(), staged_mode, &display)?;
            Ok(staged)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, symlink};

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
        let handle = meta::RootHandle::open(&root).unwrap();
        let bytes = b"hello-from-chunks";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));

        let mut stage = BulkStage::create(&handle).unwrap();
        stage.write_all(&bytes[..5]).unwrap();
        stage.write_all(&bytes[5..]).unwrap();
        let verified = stage.finish(meta.content_hash()).unwrap();
        install_verified(
            &root,
            &CanonicalPath::parse("/hello.txt").unwrap(),
            &meta,
            None,
            verified,
        )
        .unwrap();

        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), bytes);
        assert_eq!(
            fs::read_dir(root.join(RESERVED_TMP))
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }

    #[test]
    fn snapshot_basis_preserves_original_bytes_after_live_file_is_replaced_by_rename() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let v1 = b"original-basis-bytes-v1";
        let v1_meta = FileMetadata::file(v1.len() as u64, 1_700_000_000, 0o100644, hash_bytes(v1));
        let path = CanonicalPath::parse("/doc.txt").unwrap();
        atomic_put(&root, &path, &v1_meta, v1).unwrap();

        let host = root.join("doc.txt");
        let target = meta::RootedTarget::new(handle.clone(), path.clone());
        let mut basis = snapshot_basis_rooted(&target)
            .unwrap()
            .expect("regular file produces a basis snapshot");
        let basis_path = basis.tmp.path().to_path_buf();
        // Verify O(1) hard-link shares inode on same filesystem.
        assert_eq!(
            fs::symlink_metadata(&basis_path).unwrap().ino(),
            fs::symlink_metadata(&host).unwrap().ino()
        );

        // Replace live file atomically via rename (atomic_put).
        let v2 = b"completely-different-replacement-v2";
        let v2_meta = FileMetadata::file(v2.len() as u64, 1_700_000_001, 0o100600, hash_bytes(v2));
        atomic_put(&root, &path, &v2_meta, v2).unwrap();

        // Live path has v2, while pinned basis FD & snapshot still have untouched v1 bytes.
        assert_eq!(fs::read(&host).unwrap(), v2);
        let mut got_basis = Vec::new();
        basis.file.read_to_end(&mut got_basis).unwrap();
        assert_eq!(got_basis, v1);
        drop(basis);
        assert!(
            !basis_path.exists(),
            "RootedTempFile must unlink basis entry on drop"
        );

        // Symlink must not be snapshotted as a basis.
        let link = root.join("sym.txt");
        symlink(&host, &link).unwrap();
        let sym_target =
            meta::RootedTarget::new(handle, CanonicalPath::parse("/sym.txt").unwrap());
        assert!(snapshot_basis_rooted(&sym_target).unwrap().is_none());
    }

    #[test]
    fn bulk_stage_streaming_hash_matches_blake3_and_rejects_mismatch_cleanly() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let payload: Vec<u8> = (0..(128 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
        let want = ContentHash::from_bytes(*blake3::hash(&payload).as_bytes());

        // Multi-chunk streaming write matches blake3::hash exactly.
        let mut stage = BulkStage::create(&handle).unwrap();
        for chunk in payload.chunks(4093) {
            stage.write_all(chunk).unwrap();
        }
        let verified = stage.finish(want).unwrap();
        assert_eq!(verified.len(), payload.len() as u64);
        assert_eq!(verified.read_bytes().unwrap(), payload);
        drop(verified);

        // Mismatch returns ContentMismatch and cleans up the temp file via unlinkat.
        let mut bad = BulkStage::create(&handle).unwrap();
        let tmp_path = bad.path().to_path_buf();
        bad.write_all(b"wrong-bytes").unwrap();
        assert!(matches!(bad.finish(want), Err(ApplyError::ContentMismatch)));
        assert!(
            !tmp_path.exists(),
            "mismatched stage file must be removed on drop"
        );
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
        let handle = meta::RootHandle::open(&root).unwrap();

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
        let rooted = meta::RootedTarget::new(handle, CanonicalPath::parse("/link").unwrap());
        let job = ApplyBulkJob::prepare("k", &header, EntryKind::Symlink, rooted, false).unwrap();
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
            fs::read_link(root.join("link"))
                .unwrap()
                .as_os_str()
                .as_bytes(),
            target
        );
    }

    #[test]
    fn stage_prepared_defeats_temp_file_unlink_replace_and_in_place_tampering() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let original = b"verified-authentic-payload";
        let evil = b"tampered-malicious-payload";
        assert_eq!(original.len(), evil.len());
        let file_meta =
            FileMetadata::file(original.len() as u64, 1_700_000_000, 0o100644, hash_bytes(original));

        // 1. Unlink + replace temp path while open FD is held: fallback copies from pinned FD,
        //    installing the ORIGINAL verified bytes (never the replacement).
        let mut stage = BulkStage::create(&handle).unwrap();
        let staged_path = stage.path().to_path_buf();
        stage.write_all(original).unwrap();
        let verified = stage.finish(file_meta.content_hash()).unwrap();
        fs::remove_file(&staged_path).unwrap();
        fs::write(&staged_path, evil).unwrap();
        install_verified(
            &root,
            &CanonicalPath::parse("/pinned.txt").unwrap(),
            &file_meta,
            None,
            verified,
        )
        .unwrap();
        assert_eq!(
            fs::read(root.join("pinned.txt")).unwrap(),
            original,
            "pinned open FD must install original verified bytes despite path replacement"
        );
        let _ = fs::remove_file(&staged_path);

        // 2. Unlink + replace temp path after release_fd(): MUST reject with ContentMismatch.
        let mut stage = BulkStage::create(&handle).unwrap();
        let staged_path = stage.path().to_path_buf();
        stage.write_all(original).unwrap();
        let mut verified = stage.finish(file_meta.content_hash()).unwrap();
        verified.release_fd();
        fs::remove_file(&staged_path).unwrap();
        fs::write(&staged_path, evil).unwrap();
        assert!(matches!(
            install_verified(
                &root,
                &CanonicalPath::parse("/released-replaced.txt").unwrap(),
                &file_meta,
                None,
                verified,
            ),
            Err(ApplyError::ContentMismatch)
        ));
        assert!(!root.join("released-replaced.txt").exists());
        let _ = fs::remove_file(&staged_path);

        // 3. Same-inode in-place overwrite (same length): MUST reject with ContentMismatch
        //    both with open FD and after release_fd().
        for release in [false, true] {
            let mut stage = BulkStage::create(&handle).unwrap();
            let staged_path = stage.path().to_path_buf();
            stage.write_all(original).unwrap();
            let mut verified = stage.finish(file_meta.content_hash()).unwrap();
            if release {
                verified.release_fd();
            }
            {
                let mut tamper = OpenOptions::new().write(true).open(&staged_path).unwrap();
                tamper.write_all(evil).unwrap();
                tamper.sync_all().unwrap();
            }
            assert!(matches!(
                install_verified(
                    &root,
                    &CanonicalPath::parse("/in-place-tampered.txt").unwrap(),
                    &file_meta,
                    None,
                    verified,
                ),
                Err(ApplyError::ContentMismatch)
            ));
            assert!(!root.join("in-place-tampered.txt").exists());
        }
    }

    #[test]
    fn apply_bulk_job_rejects_detached_root_without_touching_replacement() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let moved = base.path().join("root-moved");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let body = b"bulk-payload";
        let header = BulkHeader {
            transfer_id: TransferId(9),
            path: CanonicalPath::parse("/f.txt").unwrap(),
            checkout_id: "src".into(),
            want_hash: hash_bytes(body),
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        let rooted = meta::RootedTarget::new(handle, CanonicalPath::parse("/f.txt").unwrap());
        let job = ApplyBulkJob::prepare("k", &header, EntryKind::File, rooted, false).unwrap();

        // Detach original root and substitute a brand-new directory at the same pathname.
        fs::rename(&root, &moved).unwrap();
        fs::create_dir_all(&root).unwrap();

        assert!(
            job.open_stage().is_err(),
            "open_stage must reject detached root via verify_live_root"
        );
        assert!(
            !root.join(RESERVED_TMP).exists(),
            "detached ApplyBulkJob must never create .arborsync-tmp in replacement root"
        );
    }

    #[test]
    fn stage_from_rooted_source_stages_files_and_symlinks_and_rejects_mismatch() {
        let base = tempfile::tempdir().unwrap();
        let src_root = base.path().join("src");
        let dst_root = base.path().join("dst");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&dst_root).unwrap();

        let body = b"rooted-source-file-content";
        fs::write(src_root.join("file.bin"), body).unwrap();
        let link_target = b"../rel/target";
        symlink(
            std::ffi::OsStr::from_bytes(link_target),
            src_root.join("sym"),
        )
        .unwrap();

        let src_handle = meta::RootHandle::open(&src_root).unwrap();
        let dst_handle = meta::RootHandle::open(&dst_root).unwrap();
        let (tmp_dir_fd, dir_dev, dir_ino, tmp_display) = open_shared_tmp_dir(&dst_handle).unwrap();

        let file_meta = FileMetadata::file(body.len() as u64, 0, 0o100644, hash_bytes(body));
        let file_src =
            meta::RootedTarget::new(src_handle.clone(), CanonicalPath::parse("/file.bin").unwrap());
        let verified_file = VerifiedContent::stage_from_rooted_source(
            &file_src,
            &tmp_dir_fd,
            dir_dev,
            dir_ino,
            &tmp_display,
            &file_meta,
        )
        .unwrap();
        assert_eq!(verified_file.read_bytes().unwrap(), body);

        let wrong_hash = FileMetadata::file(body.len() as u64, 0, 0o100644, hash_bytes(b"other"));
        assert!(matches!(
            VerifiedContent::stage_from_rooted_source(
                &file_src,
                &tmp_dir_fd,
                dir_dev,
                dir_ino,
                &tmp_display,
                &wrong_hash,
            ),
            Err(ApplyError::ContentMismatch)
        ));

        let sym_meta =
            FileMetadata::symlink(link_target.len() as u64, 0, 0o120777, hash_bytes(link_target));
        let sym_src =
            meta::RootedTarget::new(src_handle, CanonicalPath::parse("/sym").unwrap());
        let verified_sym = VerifiedContent::stage_from_rooted_source(
            &sym_src,
            &tmp_dir_fd,
            dir_dev,
            dir_ino,
            &tmp_display,
            &sym_meta,
        )
        .unwrap();
        assert_eq!(verified_sym.read_bytes().unwrap(), link_target);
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
            let staged = stage_prepared(
                &root_handle,
                StageableEntry::Dir(DirMetadata::new(0, target_mode)),
            )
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

    #[test]
    fn dropping_verified_content_after_slot_replacement_preserves_foreign_file() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let original = b"verified-bulk-stage-bytes";
        let replacement = b"unrelated-foreign-file";

        // 1. With open FD still held (inode pinned by `VerifiedTempFile.file` while `tmp` drops).
        let mut stage = BulkStage::create(&handle).unwrap();
        let staged_path = stage.path().to_path_buf();
        stage.write_all(original).unwrap();
        let verified = stage.finish(hash_bytes(original)).unwrap();

        let moved_aside = base.path().join("moved-aside-1");
        fs::rename(&staged_path, &moved_aside).unwrap();
        fs::write(&staged_path, replacement).unwrap();
        let repl_md = fs::symlink_metadata(&staged_path).unwrap();

        drop(verified);

        let after_md = fs::symlink_metadata(&staged_path)
            .expect("dropping VerifiedContent must NOT delete unrelated replacement file");
        assert_eq!((after_md.dev(), after_md.ino()), (repl_md.dev(), repl_md.ino()));
        assert_eq!(fs::read(&staged_path).unwrap(), replacement);
        assert_eq!(fs::read(&moved_aside).unwrap(), original);

        // 2. Also after release_fd(): RootedTempFile::drop still checks (dev, ino) via matches_slot().
        let mut stage = BulkStage::create(&handle).unwrap();
        let staged_path2 = stage.path().to_path_buf();
        stage.write_all(original).unwrap();
        let mut verified2 = stage.finish(hash_bytes(original)).unwrap();
        verified2.release_fd();

        let moved_aside2 = base.path().join("moved-aside-2");
        fs::rename(&staged_path2, &moved_aside2).unwrap();
        fs::write(&staged_path2, replacement).unwrap();
        let repl_md2 = fs::symlink_metadata(&staged_path2).unwrap();

        drop(verified2);

        let after_md2 = fs::symlink_metadata(&staged_path2)
            .expect("dropping fd-released VerifiedContent must NOT delete replacement file");
        assert_eq!(
            (after_md2.dev(), after_md2.ino()),
            (repl_md2.dev(), repl_md2.ino())
        );
        assert_eq!(fs::read(&staged_path2).unwrap(), replacement);
    }

    #[test]
    fn staged_entry_rejects_replacement_and_drop_preserves_foreign_occupant() {
        use crate::apply::rollback::TargetIdentity;

        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let original = b"staged-authentic-content";
        let foreign = b"unrelated-replacement-content";
        let reg_meta = RegularFileMetadata::new(
            original.len() as u64,
            1_700_000_000,
            0o100644,
            hash_bytes(original),
        );
        let file_meta = reg_meta.into_file_metadata();

        // 1. Regular file StagedEntry: move aside + replace at staging path.
        let staged = stage_prepared(
            &handle,
            StageableEntry::File(FileSource::Bytes(original), reg_meta),
        )
        .unwrap();
        let staged_path = staged.path().to_path_buf();
        assert!(staged.verify_identity().is_ok());

        let moved_aside = base.path().join("staged-moved-aside");
        fs::rename(&staged_path, &moved_aside).unwrap();
        fs::write(&staged_path, foreign).unwrap();
        let foreign_md = fs::symlink_metadata(&staged_path).unwrap();

        assert!(
            matches!(staged.verify_identity(), Err(ApplyError::ContentMismatch)),
            "verify_identity must reject a replaced StagedEntry slot"
        );
        assert!(
            matches!(
                TargetIdentity::for_staged(&staged, &file_meta),
                Err(ApplyError::ContentMismatch)
            ),
            "TargetIdentity::for_staged must fail closed on a replaced StagedEntry slot"
        );

        drop(staged);

        let after_md = fs::symlink_metadata(&staged_path)
            .expect("dropping StagedEntry must NOT delete unrelated replacement file");
        assert_eq!(
            (after_md.dev(), after_md.ino()),
            (foreign_md.dev(), foreign_md.ino())
        );
        assert_eq!(fs::read(&staged_path).unwrap(), foreign);
        assert_eq!(fs::read(&moved_aside).unwrap(), original);

        // 2. Directory StagedEntry: move aside + replace with a foreign directory.
        let dir_meta = DirMetadata::new(1_700_000_000, 0o040755);
        let dir_file_meta = dir_meta.into_file_metadata();
        let staged_dir = stage_prepared(&handle, StageableEntry::Dir(dir_meta)).unwrap();
        let staged_dir_path = staged_dir.path().to_path_buf();

        let moved_dir = base.path().join("staged-dir-moved");
        fs::rename(&staged_dir_path, &moved_dir).unwrap();
        fs::create_dir(&staged_dir_path).unwrap();
        fs::write(staged_dir_path.join("keep.txt"), b"keep-me").unwrap();
        let foreign_dir_md = fs::symlink_metadata(&staged_dir_path).unwrap();

        assert!(matches!(
            staged_dir.verify_identity(),
            Err(ApplyError::ContentMismatch)
        ));
        assert!(matches!(
            TargetIdentity::for_staged(&staged_dir, &dir_file_meta),
            Err(ApplyError::ContentMismatch)
        ));

        drop(staged_dir);

        let after_dir_md = fs::symlink_metadata(&staged_dir_path)
            .expect("dropping directory StagedEntry must NOT delete foreign replacement directory");
        assert_eq!(
            (after_dir_md.dev(), after_dir_md.ino()),
            (foreign_dir_md.dev(), foreign_dir_md.ino())
        );
        assert_eq!(fs::read(staged_dir_path.join("keep.txt")).unwrap(), b"keep-me");
    }

    #[test]
    fn staged_entry_consuming_publish_relocate_and_verified_reclaim() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();

        let bytes = b"staged-central-publish";
        let reg_meta = RegularFileMetadata::new(
            bytes.len() as u64,
            1_700_000_000,
            0o100644,
            hash_bytes(bytes),
        );

        // 1. publish_noreplace_into returns Exists(self) when occupied, then Published once free.
        let dest = root.join("dest.txt");
        fs::write(&dest, b"existing").unwrap();
        let staged =
            stage_prepared(&handle, StageableEntry::File(FileSource::Bytes(bytes), reg_meta))
                .unwrap();
        let staged_path = staged.path().to_path_buf();
        let PublishNoReplaceOutcome::Exists(staged) =
            staged.publish_noreplace_into(handle.as_raw_fd(), c"dest.txt", &dest).unwrap()
        else {
            panic!("expected Exists when destination is occupied");
        };
        assert_eq!(fs::read(&dest).unwrap(), b"existing");
        assert!(staged_path.exists());

        fs::remove_file(&dest).unwrap();
        assert!(matches!(
            staged
                .publish_noreplace_into(handle.as_raw_fd(), c"dest.txt", &dest)
                .unwrap(),
            PublishNoReplaceOutcome::Published
        ));
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        assert!(!staged_path.exists());

        // 2. publish_noreplace_into rejects a tampered staging slot with ContentMismatch.
        let staged_tampered =
            stage_prepared(&handle, StageableEntry::File(FileSource::Bytes(bytes), reg_meta))
                .unwrap();
        let tampered_path = staged_tampered.path().to_path_buf();
        fs::rename(&tampered_path, base.path().join("moved-tampered")).unwrap();
        fs::write(&tampered_path, b"foreign-slot").unwrap();
        let target2 = root.join("dest2.txt");
        assert!(matches!(
            staged_tampered.publish_noreplace_into(handle.as_raw_fd(), c"dest2.txt", &target2),
            Err(ApplyError::ContentMismatch)
        ));
        assert!(!target2.exists());
        assert_eq!(fs::read(&tampered_path).unwrap(), b"foreign-slot");

        // 3. relocate_into_dir uses rename_noreplace_at (refusing to clobber existing entries)
        //    and moves cleanly into a free slot, then Drop reclaims via atomic displacement.
        let mut staged_reloc =
            stage_prepared(&handle, StageableEntry::File(FileSource::Bytes(bytes), reg_meta))
                .unwrap();
        let dest_dir = root.join(RESERVED_TMP).join("reloc-sub");
        fs::create_dir_all(&dest_dir).unwrap();
        let occupied_in_dest = dest_dir.join("taken");
        fs::write(&occupied_in_dest, b"keep-taken").unwrap();
        let dest_dir_fd =
            super::super::filesystem::open_child_dir_nofollow(open_tmp_dir_fd(&handle).unwrap().as_raw_fd(), c"reloc-sub", &dest_dir)
                .unwrap();
        assert!(
            staged_reloc
                .relocate_into_dir(
                    dest_dir_fd,
                    CString::new("taken").unwrap(),
                    occupied_in_dest.clone()
                )
                .is_err(),
            "relocate_into_dir must never clobber an existing entry"
        );
        assert_eq!(fs::read(&occupied_in_dest).unwrap(), b"keep-taken");

        let free_in_dest = dest_dir.join("free-slot");
        let dest_dir_fd2 = super::super::filesystem::open_child_dir_nofollow(
            open_tmp_dir_fd(&handle).unwrap().as_raw_fd(),
            c"reloc-sub",
            &dest_dir,
        )
        .unwrap();
        staged_reloc
            .relocate_into_dir(
                dest_dir_fd2,
                CString::new("free-slot").unwrap(),
                free_in_dest.clone(),
            )
            .unwrap();
        assert_eq!(fs::read(&free_in_dest).unwrap(), bytes);
        drop(staged_reloc);
        assert!(
            !free_in_dest.exists(),
            "dropping relocated StagedEntry must reclaim it cleanly"
        );
        // Ensure zero `.reclaim-*` leftovers remain.
        let leftovers: Vec<_> = fs::read_dir(&dest_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["taken".to_string()]);
    }

    #[test]
    fn reclaim_slot_verified_fails_safe_on_unsupported_and_restores_raced_foreign_occupant() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let handle = meta::RootHandle::open(&root).unwrap();
        let tmp_fd = open_tmp_dir_fd(&handle).unwrap();
        let tmp_dir = root.join(RESERVED_TMP);

        // 1. When `rename_noreplace_at` returns `Unsupported`, `reclaim_slot_verified_with`
        //    MUST fail safe (defer cleanup without deleting the slot) AND remove the empty
        //    private `.reclaim-*` directory cleanly.
        let slot_path = tmp_dir.join("slot-unsupported");
        fs::write(&slot_path, b"deferred-cleanup").unwrap();
        let slot_md = fs::symlink_metadata(&slot_path).unwrap();
        reclaim_slot_verified_with(
            tmp_fd.as_raw_fd(),
            c"slot-unsupported",
            &slot_path,
            slot_md.dev(),
            slot_md.ino(),
            false,
            |_, _, _, _, _| Err(io::Error::from(io::ErrorKind::Unsupported)),
        );
        assert_eq!(
            fs::read(&slot_path).unwrap(),
            b"deferred-cleanup",
            "Unsupported must defer cleanup rather than performing a non-atomic delete"
        );
        let entries: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["slot-unsupported".to_string()],
            "empty private .reclaim-* directory must be cleaned up on Unsupported"
        );

        // 2. When a concurrent foreign occupant slips into `name` between the pre-check
        //    and `rename_noreplace_at`, it is isolated in the private 0o700 dir, detected
        //    as foreign, restored untouched back to `name`, and the private dir is removed.
        let raced_path = tmp_dir.join("slot-raced");
        fs::write(&raced_path, b"orig-staged").unwrap();
        let orig_md = fs::symlink_metadata(&raced_path).unwrap();
        let moved_orig = base.path().join("orig-moved");
        reclaim_slot_verified_with(
            tmp_fd.as_raw_fd(),
            c"slot-raced",
            &raced_path,
            orig_md.dev(),
            orig_md.ino(),
            false,
            |from_fd, from_name, to_fd, to_name, is_dir| {
                // Verify the private isolation directory has mode 0o700.
                let priv_st = meta::fstat_fd(to_fd).unwrap();
                assert_eq!(priv_st.mode() & 0o777, 0o700);
                // Simulate concurrent swap right before rename_noreplace_at.
                fs::rename(&raced_path, &moved_orig).unwrap();
                fs::write(&raced_path, b"foreign-raced-bytes").unwrap();
                rename_noreplace_at(from_fd, from_name, to_fd, to_name, is_dir)
            },
        );
        assert_eq!(
            fs::read(&raced_path).unwrap(),
            b"foreign-raced-bytes",
            "raced foreign occupant must be restored untouched"
        );
        let mut remaining: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(
            remaining,
            vec!["slot-raced".to_string(), "slot-unsupported".to_string()],
            "no .reclaim-* directory leftovers should remain"
        );
    }
}
