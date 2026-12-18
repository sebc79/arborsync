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
use crate::meta::{
    self, DirMetadata, EntryKind, FileMetadata, Observation, RegularFileMetadata, StatFingerprint,
    SymlinkMetadata, VerifiedMetadata, hash_bytes, hash_file,
};
use crate::path::{
    CanonicalPath, RESERVED_TMP, is_reserved_root_entry, resolve_disk_spelling,
};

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
    resolve_disk_spelling(root, path).map_err(|_| ApplyError::EscapesRoot)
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

/// Open a regular file read-only without following symlinks and without
/// blocking on FIFOs. Verifies via `fstat` that the opened fd is a regular file.
pub(crate) fn open_nofollow_nonblock(path: &Path) -> io::Result<File> {
    meta::open_regular_nofollow(path).map(|(file, _)| file)
}

fn sync_dir(dir: &Path) -> Result<(), ApplyError> {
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

fn sync_parent(path: &Path) -> Result<(), ApplyError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => Ok(()),
    }
}

enum VerifiedBacking {
    File(TempFile),
    Bytes(Vec<u8>),
}

/// Bytes whose BLAKE3 matched the announced hash. Only [`BulkStage::finish`]
/// or [`stage_verified_from_path`] produces one, so unhashed bytes cannot reach
/// the live tree.
#[must_use]
pub struct VerifiedContent {
    backing: VerifiedBacking,
    len: u64,
    hash: ContentHash,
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
        if let Some(hasher) = &mut self.hasher {
            hasher.update(&buf[..n]);
        }
        self.written += n as u64;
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

    fn sync(&mut self) -> Result<(), ApplyError> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(at(self.tmp.path()))?;
        }
        Ok(())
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
        self.sync()?;
        Ok(VerifiedContent {
            backing: VerifiedBacking::File(self.tmp.take()),
            len: self.written,
            hash,
        })
    }
}

/// Stage verified content into `{stage_root}/.arborsync-tmp` from an existing
/// local file (`.arborsync-tmp/blobs/<H>` or a `CONTENT_INDEX` live entry) and
/// verify its BLAKE3 hash against `want`. The source file is never modified.
pub fn stage_verified_from_path(
    stage_root: &Path,
    src_path: &Path,
    target_kind: EntryKind,
    want: ContentHash,
) -> Result<Option<VerifiedContent>, ApplyError> {
    let md = match fs::symlink_metadata(src_path) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(None),
        Err(err) => return Err(at(src_path)(err)),
    };
    if md.file_type().is_symlink() {
        let target = match fs::read_link(src_path) {
            Ok(t) => t,
            Err(err) if meta::is_absent_err(&err) => return Ok(None),
            Err(err) => return Err(at(src_path)(err)),
        };
        let bytes = target.as_os_str().as_bytes().to_vec();
        if hash_bytes(&bytes) != want {
            return Ok(None);
        }
        return if target_kind == EntryKind::Symlink {
            Ok(Some(VerifiedContent {
                len: bytes.len() as u64,
                backing: VerifiedBacking::Bytes(bytes),
                hash: want,
            }))
        } else {
            let mut stage = BulkStage::create(stage_root)?;
            stage.write_all(&bytes).map_err(at(stage.path()))?;
            Ok(Some(stage.finish(want)?))
        };
    }
    if !md.file_type().is_file() {
        return Ok(None);
    }
    if target_kind == EntryKind::Symlink {
        let mut src = match open_nofollow_nonblock(src_path) {
            Ok(f) => f,
            Err(err) if meta::is_missing_or_non_regular(&err) => return Ok(None),
            Err(err) => return Err(at(src_path)(err)),
        };
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut src, &mut bytes).map_err(at(src_path))?;
        if hash_bytes(&bytes) != want {
            return Ok(None);
        }
        return Ok(Some(VerifiedContent {
            len: bytes.len() as u64,
            backing: VerifiedBacking::Bytes(bytes),
            hash: want,
        }));
    }
    // Try best-effort CoW clone first (zero-copy on APFS/Btrfs/XFS), then hash-verify.
    let cow_dst = tmp_path(stage_root, "cow-")?;
    if try_cow_clone_path(src_path, &cow_dst) {
        let tmp = TempFile(cow_dst);
        if let Ok((mut f, fmd)) = meta::open_regular_nofollow(tmp.path()) {
            if let Ok(got) = meta::hash_open_file(&mut f) {
                if got == want {
                    f.sync_all().map_err(at(tmp.path()))?;
                    return Ok(Some(VerifiedContent {
                        backing: VerifiedBacking::File(tmp),
                        len: fmd.len(),
                        hash: want,
                    }));
                }
                return Ok(None);
            }
        }
    }
    let mut src = match open_nofollow_nonblock(src_path) {
        Ok(f) => f,
        Err(err) if meta::is_missing_or_non_regular(&err) => return Ok(None),
        Err(err) => return Err(at(src_path)(err)),
    };
    let mut stage = BulkStage::create(stage_root)?;
    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
    match stage.finish(want) {
        Ok(verified) => Ok(Some(verified)),
        Err(ApplyError::ContentMismatch) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Expected on-disk state for a conditional filesystem mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedEntry {
    /// Entry must match `FileMetadata` (for directories, `DirMetadata::eq`
    /// compares only normalized mode bits, ignoring POSIX directory mtime).
    Exact(FileMetadata),
    /// Entry must match a POSIX [`StatFingerprint`] exactly.
    #[allow(dead_code)]
    Fingerprint(StatFingerprint),
}

impl ExpectedEntry {
    pub fn from_meta(meta: &FileMetadata) -> Self {
        Self::Exact(meta.clone())
    }

    #[allow(dead_code)]
    pub fn from_stat(fp: StatFingerprint) -> Self {
        Self::Fingerprint(fp)
    }

    pub fn expects_dir(&self) -> bool {
        matches!(self, Self::Exact(meta) if meta.is_dir())
    }

    pub fn matches(&self, target: &Path, observed: &VerifiedMetadata) -> bool {
        match self {
            Self::Exact(want) => want == observed.as_meta(),
            Self::Fingerprint(want) => StatFingerprint::from_path(target)
                .ok()
                .flatten()
                .is_some_and(|cur| cur == *want),
        }
    }
}

pub(crate) enum LiveSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
}

/// Prepared target entry for a filesystem mutation.
pub(crate) enum PreparedEntry<'a> {
    File(LiveSource<'a>, RegularFileMetadata),
    Symlink(LiveSource<'a>, SymlinkMetadata),
    Dir(DirMetadata),
    MetaOnly(FileMetadata),
}

impl<'a> PreparedEntry<'a> {
    pub(crate) fn from_source(meta: FileMetadata, source: LiveSource<'a>) -> Self {
        match meta {
            FileMetadata::File(file) => Self::File(source, file),
            FileMetadata::Symlink(sym) => Self::Symlink(source, sym),
            FileMetadata::Dir(dir) => Self::Dir(dir),
        }
    }

    pub(crate) fn meta(&self) -> FileMetadata {
        match self {
            Self::File(_, m) => FileMetadata::File(*m),
            Self::Symlink(_, m) => FileMetadata::Symlink(*m),
            Self::Dir(m) => FileMetadata::Dir(*m),
            Self::MetaOnly(m) => m.clone(),
        }
    }
}

/// Conditional or authoritative filesystem mutation executed through [`mutate`].
pub(crate) enum Mutation<'a> {
    /// Conditional create: succeeds only if nothing exists at `path` on disk
    /// and all ancestors are directories. Uses atomic no-replace primitives.
    Create(PreparedEntry<'a>),
    /// Conditional replace: succeeds only if `path` currently matches `expected`
    /// on disk (and, when replacing a directory with a non-directory, that
    /// directory is empty). Uses atomic exchange (`RENAME_SWAP` / `RENAME_EXCHANGE`).
    Replace {
        expected: ExpectedEntry,
        new: PreparedEntry<'a>,
    },
    /// Conditional remove: succeeds only if `path` currently matches `expected`
    /// on disk (and, for directories, is empty via atomic `rmdir`).
    Remove { expected: ExpectedEntry },
    /// Authoritative install (slave apply or master authoritative write). Atomically
    /// swaps any pre-existing entry into [`Applied::old`] so callers can preserve
    /// unsynced content in `.arborsync-conflicts/` before discarding it.
    ForceInstall(PreparedEntry<'a>),
    /// Authoritative remove (slave delete or master authoritative delete). Moves any
    /// existing entry into [`Applied::old`] (or returns `Diverged(NonEmptyDir)` when
    /// `recursive == false` and the directory is non-empty).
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

    pub fn as_meta(&self) -> Option<&FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.as_meta()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
    }

    pub fn into_meta(self) -> Option<FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.into_inner()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
    }
}

/// The previous entry atomically swapped out to `{root}/.arborsync-tmp/`.
/// Unreachable by external writers while isolated; automatically unlinked on
/// [`Drop`] unless moved or detached via [`Self::into_trash_path`].
pub struct SwappedOut {
    tmp_path: PathBuf,
    orig_dir_mode: Option<u32>,
    armed: bool,
}

impl SwappedOut {
    pub fn tmp_path(&self) -> &Path {
        &self.tmp_path
    }

    /// Fully observe the swapped-out entry on disk without reusing cached hashes.
    pub fn observe(&self) -> io::Result<Observation> {
        let obs = meta::observe_path(&self.tmp_path)?;
        match (obs, self.orig_dir_mode) {
            (Observation::Present(meta), Some(orig_mode)) if meta.is_dir() => {
                let restored_mode = (meta.mode() & !0o7777) | (orig_mode & 0o7777);
                Ok(Observation::Present(VerifiedMetadata::from_disk(
                    FileMetadata::directory(meta.as_meta().mtime_ns(), restored_mode),
                )))
            }
            (other, _) => Ok(other),
        }
    }

    /// Hand ownership of the isolated temp path to background trash reclamation.
    pub fn into_trash_path(mut self) -> PathBuf {
        self.armed = false;
        std::mem::take(&mut self.tmp_path)
    }
}

impl Drop for SwappedOut {
    fn drop(&mut self) {
        if self.armed && !self.tmp_path.as_os_str().is_empty() {
            let _ = remove_path_tree(&self.tmp_path, false, true);
        }
    }
}

/// Result of an idempotent filesystem mutation. Holds any prior entry swapped
/// out to `.arborsync-tmp/` so the caller can move unsynced content into
/// `.arborsync-conflicts/` or let `Drop` clean it up.
pub struct Applied {
    old: Option<SwappedOut>,
}

impl Applied {
    fn none() -> Self {
        Self { old: None }
    }

    fn with_old(old: Option<SwappedOut>) -> Self {
        Self { old }
    }

    pub fn old(&self) -> Option<&SwappedOut> {
        self.old.as_ref()
    }

    pub fn take_old(&mut self) -> Option<SwappedOut> {
        self.old.take()
    }
}

pub enum MutationResult {
    Applied(Applied),
    Diverged(ObservedEntry),
}

pub enum RenameMutationResult {
    Applied(Applied),
    DivergedFrom(ObservedEntry),
    DivergedTo(ObservedEntry),
}

// ---------------------------------------------------------------------------
// Minimal OS primitives: atomic rename (no-replace / swap), CoW clone, chmod
// ---------------------------------------------------------------------------

fn is_not_empty_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
}

fn is_exists_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
        || matches!(err.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY))
}

fn is_not_dir_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotADirectory || err.raw_os_error() == Some(libc::ENOTDIR)
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))
}

#[cfg(target_os = "macos")]
fn try_rename_flags(from: &Path, to: &Path, flags: libc::c_uint) -> io::Result<bool> {
    let c_from = c_path(from)?;
    let c_to = c_path(to)?;
    if unsafe { libc::renamex_np(c_from.as_ptr(), c_to.as_ptr(), flags) } == 0 {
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
fn try_rename_flags(from: &Path, to: &Path, flags: libc::c_uint) -> io::Result<bool> {
    let c_from = c_path(from)?;
    let c_to = c_path(to)?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_from.as_ptr(),
            libc::AT_FDCWD,
            c_to.as_ptr(),
            flags,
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

fn try_rename_noreplace_os(from: &Path, to: &Path) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        try_rename_flags(from, to, libc::RENAME_EXCL)
    }
    #[cfg(target_os = "linux")]
    {
        try_rename_flags(from, to, libc::RENAME_NOREPLACE)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (from, to);
        Ok(false)
    }
}

fn try_rename_exchange_os(a: &Path, b: &Path) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        try_rename_flags(a, b, libc::RENAME_SWAP)
    }
    #[cfg(target_os = "linux")]
    {
        try_rename_flags(a, b, libc::RENAME_EXCHANGE)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (a, b);
        Ok(false)
    }
}

fn rename_noreplace(from: &Path, to: &Path, is_dir: bool) -> io::Result<()> {
    if try_rename_noreplace_os(from, to)? {
        return Ok(());
    }
    if !is_dir {
        let c_from = c_path(from)?;
        let c_to = c_path(to)?;
        if unsafe { libc::linkat(libc::AT_FDCWD, c_from.as_ptr(), libc::AT_FDCWD, c_to.as_ptr(), 0) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        let _ = fs::remove_file(from);
        return Ok(());
    }
    match fs::symlink_metadata(to) {
        Ok(_) => Err(io::Error::from_raw_os_error(libc::EEXIST)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
        Err(err) => Err(err),
    }
}

/// Best-effort copy-on-write clone (`clonefile` on macOS, `FICLONE` on Linux).
/// Returns `true` if `dst` was created as a CoW clone of `src` without following
/// symlinks. Returns `false` on unsupported filesystems or cross-device calls.
fn try_cow_clone_path(src: &Path, dst: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        // `CLONE_NOFOLLOW` in `<sys/clonefile.h>` is 0x0001.
        const CLONE_NOFOLLOW: u32 = 0x0001;
        let (Ok(c_src), Ok(c_dst)) = (c_path(src), c_path(dst)) else {
            return false;
        };
        unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) == 0 }
    }
    #[cfg(target_os = "linux")]
    {
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let Ok(src_f) = open_nofollow_nonblock(src) else {
            return false;
        };
        let Ok(dst_f) = open_new_nofollow(dst) else {
            return false;
        };
        if unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE as _, src_f.as_raw_fd()) } == 0 {
            true
        } else {
            drop(dst_f);
            let _ = fs::remove_file(dst);
            false
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (src, dst);
        false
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
                Ok(true) => Ok((true, Some(orig_mode))),
                Ok(false) => {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig_mode & 0o7777));
                    Ok((false, None))
                }
                Err(retry_err) => {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig_mode & 0o7777));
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
            let orig_mode = make_dir_owner_rwx(from).map_err(|e| match e {
                ApplyError::Io { source, .. } => source,
                _ => io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()),
            })?;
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

fn move_to_tmp(target: &Path, root: &Path, prefix: &str) -> Result<Option<SwappedOut>, ApplyError> {
    let dst = tmp_path(root, prefix)?;
    let _widen_parent = widen_parent(target)?;
    let orig_dir_mode = match fs::rename(target, &dst) {
        Ok(()) => None,
        Err(err) if meta::is_absent_err(&err) => return Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(meta_err) if meta::is_absent_err(&meta_err) => return Ok(None),
                Err(meta_err) => return Err(at(target)(meta_err)),
            };
            if !md.file_type().is_dir() {
                return Err(at(target)(err));
            }
            let orig = make_dir_owner_rwx(target)?;
            match fs::rename(target, &dst) {
                Ok(()) => Some(orig),
                Err(retry_err) if meta::is_absent_err(&retry_err) => return Ok(None),
                Err(retry_err) => {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig & 0o7777));
                    return Err(at(target)(retry_err));
                }
            }
        }
        Err(err) => return Err(at(target)(err)),
    };
    Ok(Some(SwappedOut {
        tmp_path: dst,
        orig_dir_mode,
        armed: true,
    }))
}

fn move_root_children_to_tmp(root: &Path) -> Result<Option<SwappedOut>, ApplyError> {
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

    let trash_root = tmp_path(root, "trash-root-")?;
    fs::create_dir(&trash_root).map_err(at(&trash_root))?;
    let swapped = SwappedOut {
        tmp_path: trash_root.clone(),
        orig_dir_mode: None,
        armed: true,
    };
    for c_name in non_reserved {
        let name = OsStr::from_bytes(c_name.as_bytes());
        match rename_with_dir_widen(&root.join(name), &trash_root.join(name)) {
            Ok(_) => {}
            Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(Some(swapped))
}

// ---------------------------------------------------------------------------
// Staging, parent creation, and metadata helpers
// ---------------------------------------------------------------------------

fn ensure_parents(dir: &Path) -> Result<bool, ApplyError> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if missing.is_empty() && md.file_type().is_symlink() {
                    return Err(ApplyError::EscapesRoot);
                }
                if !md.file_type().is_symlink() && !md.file_type().is_dir() {
                    return Ok(false);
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
            Err(err) if is_not_dir_err(&err) => return Ok(false),
            Err(err) => return Err(at(&cur)(err)),
        }
    }
    if missing.is_empty() {
        return Ok(true);
    }
    let _widen_existing = missing
        .last()
        .map(|first| widen_parent(first))
        .transpose()?
        .flatten();
    for created in missing.iter().rev() {
        match fs::create_dir(created) {
            Ok(()) => {
                fs::set_permissions(created, Permissions::from_mode(0o755)).map_err(at(created))?;
                sync_parent(created)?;
            }
            Err(err) if is_exists_err(&err) => {
                let md = fs::symlink_metadata(created).map_err(at(created))?;
                if md.file_type().is_symlink() {
                    return Err(ApplyError::EscapesRoot);
                }
                if !md.file_type().is_dir() {
                    return Ok(false);
                }
            }
            Err(err) => return Err(at(created)(err)),
        }
    }
    Ok(true)
}

fn create_dir_all_with_mode(dir: &Path, mode: u32) -> Result<(), ApplyError> {
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !ensure_parents(parent)? {
            return Err(at(parent)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "not a directory",
            )));
        }
    }
    let _widen = widen_parent(dir)?;
    match fs::create_dir(dir) {
        Ok(()) => {
            fs::set_permissions(dir, Permissions::from_mode(mode & 0o7777)).map_err(at(dir))?;
            sync_parent(dir)?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let md = fs::symlink_metadata(dir).map_err(at(dir))?;
            if md.file_type().is_symlink() {
                return Err(ApplyError::EscapesRoot);
            }
            if !md.file_type().is_dir() {
                return Err(at(dir)(err));
            }
            Ok(())
        }
        Err(err) => Err(at(dir)(err)),
    }
}

fn set_symlink_mtime(path: &Path, mtime_ns: i64) -> Result<(), ApplyError> {
    let mtime = file_time(mtime_ns);
    filetime::set_symlink_file_times(path, mtime, mtime).map_err(at(path))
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

fn apply_entry_meta(target: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    match meta {
        FileMetadata::Symlink(sym) => set_symlink_mtime(target, sym.mtime_ns()),
        FileMetadata::File(_) | FileMetadata::Dir(_) => apply_mode_and_mtime(target, meta),
    }
}

fn stage_prepared(root: &Path, entry: PreparedEntry<'_>) -> Result<StagedEntry, ApplyError> {
    match entry {
        PreparedEntry::File(source, meta) => {
            let (size, content_hash, mode, mtime_ns) =
                (meta.size(), meta.content_hash(), meta.mode(), meta.mtime_ns());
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
            };
            fs::set_permissions(tmp.path(), Permissions::from_mode(mode & 0o7777))
                .map_err(at(tmp.path()))?;
            filetime::set_file_mtime(tmp.path(), file_time(mtime_ns)).map_err(at(tmp.path()))?;
            Ok(StagedEntry(tmp.into_path()))
        }
        PreparedEntry::Symlink(source, meta) => {
            let (size, content_hash, mtime_ns) =
                (meta.size(), meta.content_hash(), meta.mtime_ns());
            let target_bytes: Vec<u8> = match source {
                LiveSource::Bytes(bytes) => {
                    verify_size_and_hash(bytes.len() as u64, hash_bytes(bytes), size, content_hash)?;
                    bytes.to_vec()
                }
                LiveSource::Verified(verified) => {
                    verify_size_and_hash(verified.len, verified.hash, size, content_hash)?;
                    verified.into_bytes()?
                }
            };
            let tmp = StagedEntry(tmp_path(root, "sym-")?);
            std::os::unix::fs::symlink(OsStr::from_bytes(&target_bytes), tmp.path())
                .map_err(at(tmp.path()))?;
            set_symlink_mtime(tmp.path(), mtime_ns)?;
            Ok(tmp)
        }
        PreparedEntry::Dir(_) => {
            // Stage with 0o700 so moving across parents succeeds even when the
            // target directory mode is 0o555 or 0o000; final mode/mtime are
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

fn apply_meta_verified(
    target: &Path,
    new: &FileMetadata,
    expected: Option<&ExpectedEntry>,
) -> Result<MutationResult, ApplyError> {
    match new {
        FileMetadata::Dir(_) => {
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(MutationResult::Diverged(ObservedEntry::from_observation(obs)));
            };
            if !verified.is_dir() || expected.is_some_and(|e| !e.matches(target, &verified)) {
                return Ok(MutationResult::Diverged(ObservedEntry::Present(verified)));
            }
            apply_mode_and_mtime(target, new)?;
            Ok(MutationResult::Applied(Applied::none()))
        }
        FileMetadata::File(file_meta) => {
            let (mut file, fmd) = match meta::open_regular_nofollow(target) {
                Ok(pair) => pair,
                Err(err) if meta::is_missing_or_non_regular(&err) => {
                    return Ok(MutationResult::Diverged(observe_for_divergence(target)?));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(MutationResult::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let actual_hash = meta::hash_open_file(&mut file).map_err(at(target))?;
            let observed = VerifiedMetadata::from_disk(FileMetadata::file(
                fmd.len(),
                fmd.mtime() * 1_000_000_000 + fmd.mtime_nsec(),
                fmd.mode(),
                actual_hash,
            ));
            if expected.is_some_and(|e| !e.matches(target, &observed))
                || fmd.len() != file_meta.size()
                || actual_hash != file_meta.content_hash()
            {
                return Ok(MutationResult::Diverged(ObservedEntry::Present(observed)));
            }
            file.set_permissions(Permissions::from_mode(file_meta.mode() & 0o7777))
                .map_err(at(target))?;
            filetime::set_file_handle_times(&file, None, Some(file_time(file_meta.mtime_ns())))
                .map_err(at(target))?;
            Ok(MutationResult::Applied(Applied::none()))
        }
        FileMetadata::Symlink(sym_meta) => {
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(MutationResult::Diverged(ObservedEntry::from_observation(obs)));
            };
            if expected.is_some_and(|e| !e.matches(target, &verified))
                || !verified.as_meta().is_symlink()
                || verified.content() != Some((sym_meta.size(), sym_meta.content_hash()))
            {
                return Ok(MutationResult::Diverged(ObservedEntry::Present(verified)));
            }
            set_symlink_mtime(target, sym_meta.mtime_ns())?;
            Ok(MutationResult::Applied(Applied::none()))
        }
    }
}

/// Swap `staged` into `target` atomically via `RENAME_SWAP` / `RENAME_EXCHANGE`,
/// falling back to `move_to_tmp` + `rename` on filesystems without atomic exchange.
fn swap_staged_into(
    root: &Path,
    staged: &mut StagedEntry,
    target: &Path,
) -> Result<Option<SwappedOut>, ApplyError> {
    match exchange_with_dir_widen(staged.path(), target)? {
        (true, orig_dir_mode) => {
            let tmp_path = staged.disarm();
            Ok(Some(SwappedOut {
                tmp_path,
                orig_dir_mode,
                armed: true,
            }))
        }
        (false, _) => {
            let old = move_to_tmp(target, root, "displaced-")?;
            fs::rename(staged.path(), target).map_err(at(target))?;
            staged.disarm();
            Ok(old)
        }
    }
}

// ---------------------------------------------------------------------------
// Idempotent mutate / mutate_rename / mutate_force_rename
// ---------------------------------------------------------------------------

/// Execute a conditional or authoritative idempotent filesystem mutation at
/// `path` under `root`.
pub(crate) fn mutate(
    root: &Path,
    path: &CanonicalPath,
    mutation: Mutation<'_>,
) -> Result<MutationResult, ApplyError> {
    let target = host_in_root(root, path)?;
    match mutation {
        Mutation::Create(entry) => {
            if matches!(entry, PreparedEntry::MetaOnly(_)) {
                return Err(at(&target)(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot Create with MetaOnly",
                )));
            }
            if path.as_str() == "/" {
                return Ok(MutationResult::Diverged(observe_for_divergence(&target)?));
            }
            if let Some(parent) = target.parent() {
                if !ensure_parents(parent)? {
                    return Ok(MutationResult::Diverged(ObservedEntry::NonDirAncestor));
                }
            }
            match entry {
                PreparedEntry::Dir(meta) => {
                    let meta = FileMetadata::from(meta);
                    let _widen = widen_parent(&target)?;
                    match fs::create_dir(&target) {
                        Ok(()) => {
                            apply_mode_and_mtime(&target, &meta)?;
                            sync_parent(&target)?;
                            Ok(MutationResult::Applied(Applied::none()))
                        }
                        Err(err) if is_exists_err(&err) => {
                            Ok(MutationResult::Diverged(observe_for_divergence(&target)?))
                        }
                        Err(err) if is_not_dir_err(&err) => {
                            Ok(MutationResult::Diverged(ObservedEntry::NonDirAncestor))
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                PreparedEntry::File(..) | PreparedEntry::Symlink(..) => {
                    let mut staged = stage_prepared(root, entry)?;
                    let _widen = widen_parent(&target)?;
                    match rename_noreplace(staged.path(), &target, false) {
                        Ok(()) => {
                            staged.disarm();
                            sync_parent(&target)?;
                            Ok(MutationResult::Applied(Applied::none()))
                        }
                        Err(err) if is_exists_err(&err) => {
                            Ok(MutationResult::Diverged(observe_for_divergence(&target)?))
                        }
                        Err(err) if is_not_dir_err(&err) => {
                            Ok(MutationResult::Diverged(ObservedEntry::NonDirAncestor))
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                PreparedEntry::MetaOnly(_) => unreachable!(),
            }
        }

        Mutation::Replace { expected, new } => {
            if let PreparedEntry::MetaOnly(meta) = new {
                return apply_meta_verified(&target, &meta, Some(&expected));
            }
            if path.as_str() == "/" {
                return match new {
                    PreparedEntry::Dir(meta) => {
                        apply_meta_verified(&target, &FileMetadata::from(meta), Some(&expected))
                    }
                    _ => Err(ApplyError::EscapesRoot),
                };
            }
            if expected.expects_dir() && matches!(new, PreparedEntry::Dir(_)) {
                let PreparedEntry::Dir(meta) = new else {
                    unreachable!()
                };
                return apply_meta_verified(&target, &FileMetadata::from(meta), Some(&expected));
            }

            let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
            let Observation::Present(pre_verified) = pre_obs else {
                return Ok(MutationResult::Diverged(ObservedEntry::from_observation(
                    pre_obs,
                )));
            };
            if !expected.matches(&target, &pre_verified) {
                return Ok(MutationResult::Diverged(ObservedEntry::Present(
                    pre_verified,
                )));
            }
            if expected.expects_dir() && !dir_is_empty(&target)? {
                return Ok(MutationResult::Diverged(ObservedEntry::NonEmptyDir(
                    pre_verified,
                )));
            }

            let new_meta = new.meta();
            let new_is_dir = new_meta.is_dir();
            let mut staged = stage_prepared(root, new)?;
            let _widen = widen_parent(&target)?;

            let old = match swap_staged_into(root, &mut staged, &target) {
                Ok(old) => old,
                Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {
                    return Ok(MutationResult::Diverged(ObservedEntry::Absent));
                }
                Err(err) => return Err(err),
            };
            if let Some(old_entry) = &old {
                let old_obs = old_entry.observe().map_err(at(old_entry.tmp_path()))?;
                let still_matches = match &old_obs {
                    Observation::Present(v) if expected.matches(old_entry.tmp_path(), v) => {
                        !expected.expects_dir() || dir_is_empty(old_entry.tmp_path())?
                    }
                    _ => false,
                };
                if !still_matches {
                    // Concurrent modification raced between pre-check and swap: restore once.
                    let _ = exchange_with_dir_widen(old_entry.tmp_path(), &target);
                    return Ok(MutationResult::Diverged(match old_obs {
                        Observation::Present(v) if expected.expects_dir() && v.is_dir() => {
                            ObservedEntry::NonEmptyDir(v)
                        }
                        other => ObservedEntry::from_observation(other),
                    }));
                }
            }
            if new_is_dir {
                apply_mode_and_mtime(&target, &new_meta)?;
            }
            sync_parent(&target)?;
            Ok(MutationResult::Applied(Applied::with_old(old)))
        }

        Mutation::Remove { expected } => {
            if path.as_str() == "/" {
                return Err(ApplyError::EscapesRoot);
            }
            let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
            let Observation::Present(pre_verified) = pre_obs else {
                return Ok(MutationResult::Diverged(ObservedEntry::from_observation(
                    pre_obs,
                )));
            };
            if !expected.matches(&target, &pre_verified) {
                return Ok(MutationResult::Diverged(ObservedEntry::Present(
                    pre_verified,
                )));
            }
            if expected.expects_dir() {
                let _widen = widen_parent(&target)?;
                return match fs::remove_dir(&target) {
                    Ok(()) => {
                        sync_parent(&target)?;
                        Ok(MutationResult::Applied(Applied::none()))
                    }
                    Err(err) if is_not_empty_err(&err) => Ok(MutationResult::Diverged(
                        ObservedEntry::NonEmptyDir(pre_verified),
                    )),
                    Err(err) if meta::is_absent_err(&err) => {
                        Ok(MutationResult::Diverged(ObservedEntry::Absent))
                    }
                    Err(err) if is_not_dir_err(&err) => {
                        Ok(MutationResult::Diverged(observe_for_divergence(&target)?))
                    }
                    Err(err) => Err(at(&target)(err)),
                };
            }
            let Some(mut old) = move_to_tmp(&target, root, "trash-")? else {
                return Ok(MutationResult::Diverged(ObservedEntry::Absent));
            };
            let old_obs = old.observe().map_err(at(old.tmp_path()))?;
            let valid = matches!(
                &old_obs,
                Observation::Present(v) if expected.matches(old.tmp_path(), v)
            );
            if !valid {
                let _widen = widen_parent(&target).ok().flatten();
                let is_dir = matches!(&old_obs, Observation::Present(v) if v.is_dir());
                if rename_noreplace(old.tmp_path(), &target, is_dir).is_ok() {
                    if let Some(orig_mode) = old.orig_dir_mode {
                        let _ =
                            fs::set_permissions(&target, Permissions::from_mode(orig_mode & 0o7777));
                    }
                    old.armed = false;
                }
                return Ok(MutationResult::Diverged(ObservedEntry::from_observation(
                    old_obs,
                )));
            }
            sync_parent(&target)?;
            Ok(MutationResult::Applied(Applied::with_old(Some(old))))
        }

        Mutation::ForceInstall(entry) => {
            if let PreparedEntry::MetaOnly(meta) = entry {
                return apply_meta_verified(&target, &meta, None);
            }
            if path.as_str() == "/" {
                return match entry {
                    PreparedEntry::Dir(meta) => {
                        let meta = FileMetadata::from(meta);
                        create_dir_all_with_mode(&target, meta.mode() & 0o7777)?;
                        apply_mode_and_mtime(&target, &meta)?;
                        Ok(MutationResult::Applied(Applied::none()))
                    }
                    _ => Err(ApplyError::EscapesRoot),
                };
            }
            if let Some(parent) = target.parent() {
                if !ensure_parents(parent)? {
                    return Err(at(parent)(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "not a directory",
                    )));
                }
            }
            if let PreparedEntry::Dir(dir_meta) = entry {
                let meta = FileMetadata::from(dir_meta);
                return match fs::symlink_metadata(&target) {
                    Ok(md) if md.file_type().is_dir() => {
                        apply_mode_and_mtime(&target, &meta)?;
                        Ok(MutationResult::Applied(Applied::none()))
                    }
                    Ok(_) => {
                        let mut staged = stage_prepared(root, PreparedEntry::Dir(dir_meta))?;
                        let _widen = widen_parent(&target)?;
                        let old = swap_staged_into(root, &mut staged, &target)?;
                        apply_mode_and_mtime(&target, &meta)?;
                        sync_parent(&target)?;
                        Ok(MutationResult::Applied(Applied::with_old(old)))
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let _widen = widen_parent(&target)?;
                        fs::create_dir(&target).map_err(at(&target))?;
                        apply_mode_and_mtime(&target, &meta)?;
                        sync_parent(&target)?;
                        Ok(MutationResult::Applied(Applied::none()))
                    }
                    Err(err) => Err(at(&target)(err)),
                };
            }

            // ForceInstall for File or Symlink: stage -> noreplace or atomic swap -> sync parent.
            let mut staged = stage_prepared(root, entry)?;
            let _widen = widen_parent(&target)?;
            for attempt in 0..4 {
                match rename_noreplace(staged.path(), &target, false) {
                    Ok(()) => {
                        staged.disarm();
                        sync_parent(&target)?;
                        return Ok(MutationResult::Applied(Applied::none()));
                    }
                    Err(err) if is_exists_err(&err) => {
                        match swap_staged_into(root, &mut staged, &target) {
                            Ok(old) => {
                                sync_parent(&target)?;
                                return Ok(MutationResult::Applied(Applied::with_old(old)));
                            }
                            Err(ApplyError::Io { source, .. })
                                if meta::is_absent_err(&source) && attempt < 3 =>
                            {
                                continue;
                            }
                            Err(swap_err) => return Err(swap_err),
                        }
                    }
                    Err(err) => return Err(at(&target)(err)),
                }
            }
            Err(at(&target)(io::Error::other(
                "target path changed repeatedly during ForceInstall",
            )))
        }

        Mutation::ForceRemove { recursive } => {
            if path.as_str() == "/" {
                if !recursive {
                    return Err(ApplyError::EscapesRoot);
                }
                let old = move_root_children_to_tmp(root)?;
                sync_dir(root)?;
                return Ok(MutationResult::Applied(Applied::with_old(old)));
            }
            if !recursive {
                let md = match fs::symlink_metadata(&target) {
                    Ok(md) => md,
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(MutationResult::Applied(Applied::none()));
                    }
                    Err(err) => return Err(at(&target)(err)),
                };
                if md.file_type().is_dir() {
                    let orig = FileMetadata::directory(
                        md.mtime() * 1_000_000_000 + md.mtime_nsec(),
                        md.mode(),
                    );
                    let _widen = widen_parent(&target)?;
                    return match fs::remove_dir(&target) {
                        Ok(()) => {
                            sync_parent(&target)?;
                            Ok(MutationResult::Applied(Applied::none()))
                        }
                        Err(err) if is_not_empty_err(&err) => Ok(MutationResult::Diverged(
                            ObservedEntry::NonEmptyDir(VerifiedMetadata::from_disk(orig)),
                        )),
                        Err(err) if meta::is_absent_err(&err) => {
                            Ok(MutationResult::Applied(Applied::none()))
                        }
                        Err(err) => Err(at(&target)(err)),
                    };
                }
            }
            let old = move_to_tmp(&target, root, "trash-")?;
            if old.is_some() {
                sync_parent(&target)?;
            }
            Ok(MutationResult::Applied(Applied::with_old(old)))
        }
    }
}

/// Conditional rename (`from` -> `to`) that verifies `from` matches
/// `expected_from` on disk and fails without overwriting if `to` already exists.
pub(crate) fn mutate_rename(
    root: &Path,
    from: &CanonicalPath,
    to: &CanonicalPath,
    expected_from: ExpectedEntry,
    to_new: &FileMetadata,
) -> Result<RenameMutationResult, ApplyError> {
    let from_host = host_in_root(root, from)?;
    let to_host = host_in_root(root, to)?;

    let pre_obs = meta::observe_path(&from_host).map_err(at(&from_host))?;
    let Observation::Present(pre_verified) = pre_obs else {
        return Ok(RenameMutationResult::DivergedFrom(
            ObservedEntry::from_observation(pre_obs),
        ));
    };
    if !expected_from.matches(&from_host, &pre_verified) {
        return Ok(RenameMutationResult::DivergedFrom(ObservedEntry::Present(
            pre_verified,
        )));
    }
    if let Some(parent) = to_host.parent() {
        if !ensure_parents(parent)? {
            return Ok(RenameMutationResult::DivergedTo(
                ObservedEntry::NonDirAncestor,
            ));
        }
    }
    let _widen_from = widen_parent(&from_host)?;
    let _widen_to = widen_parent(&to_host)?;
    let is_dir = expected_from.expects_dir();
    match rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir) {
        Ok(_) => {
            if !is_dir {
                let post_obs = meta::observe_path(&to_host).map_err(at(&to_host))?;
                let matched = matches!(
                    &post_obs,
                    Observation::Present(v) if expected_from.matches(&to_host, v)
                );
                if !matched {
                    let _ = rename_noreplace(&to_host, &from_host, false);
                    return Ok(RenameMutationResult::DivergedFrom(
                        ObservedEntry::from_observation(post_obs),
                    ));
                }
            }
            apply_entry_meta(&to_host, to_new)?;
            sync_parent(&to_host)?;
            if from_host.parent() != to_host.parent() {
                sync_parent(&from_host)?;
            }
            Ok(RenameMutationResult::Applied(Applied::none()))
        }
        Err(err) if is_exists_err(&err) => Ok(RenameMutationResult::DivergedTo(
            observe_for_divergence(&to_host)?,
        )),
        Err(err) if meta::is_absent_err(&err) => {
            Ok(RenameMutationResult::DivergedFrom(ObservedEntry::Absent))
        }
        Err(err) if is_not_dir_err(&err) => Ok(RenameMutationResult::DivergedTo(
            ObservedEntry::NonDirAncestor,
        )),
        Err(err) => Err(at(&to_host)(err)),
    }
}

/// Authoritative rename (`from` -> `to`) for slave apply: verifies `from`
/// against `expected_from` (if provided) and moves any pre-existing entry at
/// `to` into [`Applied::old`] for conflict preservation.
pub(crate) fn mutate_force_rename(
    root: &Path,
    from: &CanonicalPath,
    to: &CanonicalPath,
    expected_from: Option<&ExpectedEntry>,
    to_new: &FileMetadata,
) -> Result<RenameMutationResult, ApplyError> {
    let from_host = host_in_root(root, from)?;
    let to_host = host_in_root(root, to)?;

    if let Some(expected) = expected_from {
        let pre_obs = meta::observe_path(&from_host).map_err(at(&from_host))?;
        let Observation::Present(pre_verified) = pre_obs else {
            return Ok(RenameMutationResult::DivergedFrom(
                ObservedEntry::from_observation(pre_obs),
            ));
        };
        if !expected.matches(&from_host, &pre_verified) {
            return Ok(RenameMutationResult::DivergedFrom(ObservedEntry::Present(
                pre_verified,
            )));
        }
    }
    if let Some(parent) = to_host.parent() {
        if !ensure_parents(parent)? {
            return Err(at(parent)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "not a directory",
            )));
        }
    }
    let _widen_from = widen_parent(&from_host)?;
    let _widen_to = widen_parent(&to_host)?;
    let is_dir = to_new.is_dir();

    let mut old: Option<SwappedOut> = None;
    let moved = match rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir) {
        Ok(_) => Ok(()),
        Err(err) if is_exists_err(&err) => {
            old = move_to_tmp(&to_host, root, "displaced-")?;
            rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir).map(|_| ())
        }
        Err(err) => Err(err),
    };
    if let Err(err) = moved {
        if meta::is_absent_err(&err) {
            return Ok(RenameMutationResult::DivergedFrom(ObservedEntry::Absent));
        }
        return Err(at(&to_host)(err));
    }

    apply_entry_meta(&to_host, to_new)?;
    sync_parent(&to_host)?;
    if from_host.parent() != to_host.parent() {
        sync_parent(&from_host)?;
    }
    Ok(RenameMutationResult::Applied(Applied::with_old(old)))
}

// ---------------------------------------------------------------------------
// Symlink-safe directory traversal, deletion, sidecars, and utilities
// ---------------------------------------------------------------------------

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

/// Recursively remove an isolated trash path detached from [`SwappedOut`].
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
            let c_p = CString::new(dir.as_os_str().as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
            make_child_dir_owner_rwx(libc::AT_FDCWD, &c_p, dir)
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
    let proc_path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .expect("numeric fd path contains no NUL bytes");
    if unsafe { libc::chmod(proc_path.as_ptr(), new_mode) } == 0 {
        return Ok(orig);
    }
    fchmodat_nofollow(parent_fd, name, new_mode, display_path)?;
    Ok(orig)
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

pub(crate) fn dir_is_empty(dir: &Path) -> Result<bool, ApplyError> {
    let Some((dir_fd, orig_mode)) =
        open_dir_or_widen(|| open_dir_nofollow(dir), || make_dir_owner_rwx(dir))?
    else {
        return Ok(true);
    };
    let names = read_dir_names_fd(dir_fd.as_raw_fd(), dir);
    if let Some(mode) = orig_mode {
        let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
    }
    Ok(names?.is_empty())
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
    let Some((dir_fd, mut orig_mode)) =
        open_dir_or_widen(|| open_dir_nofollow(path), || make_dir_owner_rwx(path))?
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

/// Write an incoming remote entry directly into `.arborsync-conflicts/`
/// (used when a case-insensitive checkout receives a remote name that collides
/// with an existing on-disk entry of a different spelling).
pub(crate) fn write_incoming_sidecar(
    sidecar: &Path,
    new: &FileMetadata,
    source: LiveSource<'_>,
) -> Result<(), ApplyError> {
    if let Some(parent) = sidecar.parent() {
        fs::create_dir_all(parent).map_err(at(parent))?;
    }
    match new.kind() {
        EntryKind::Dir => {
            create_dir_all_with_mode(sidecar, new.mode())?;
            sync_parent(sidecar)?;
            Ok(())
        }
        EntryKind::Symlink => {
            let target_bytes: Vec<u8> = match source {
                LiveSource::Bytes(b) => b.to_vec(),
                LiveSource::Verified(v) => v.into_bytes()?,
            };
            let _ = fs::remove_file(sidecar);
            std::os::unix::fs::symlink(OsStr::from_bytes(&target_bytes), sidecar)
                .map_err(at(sidecar))?;
            sync_parent(sidecar)?;
            Ok(())
        }
        EntryKind::File => {
            match source {
                LiveSource::Verified(verified) => match verified.backing {
                    VerifiedBacking::File(mut tmp) => {
                        let _ =
                            fs::set_permissions(tmp.path(), Permissions::from_mode(new.mode()));
                        if fs::rename(tmp.path(), sidecar).is_ok() {
                            tmp.disarm();
                        } else {
                            fs::copy(tmp.path(), sidecar).map_err(at(sidecar))?;
                        }
                    }
                    VerifiedBacking::Bytes(bytes) => {
                        fs::write(sidecar, &bytes).map_err(at(sidecar))?;
                        let _ = fs::set_permissions(sidecar, Permissions::from_mode(new.mode()));
                    }
                },
                LiveSource::Bytes(bytes) => {
                    fs::write(sidecar, bytes).map_err(at(sidecar))?;
                    let _ = fs::set_permissions(sidecar, Permissions::from_mode(new.mode()));
                }
            }
            sync_parent(sidecar)?;
            Ok(())
        }
    }
}

pub fn write_sidecar(live: &Path, sidecar: &Path, kind: EntryKind) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let parent = sidecar.parent();
    if let Some(parent) = parent {
        create_dir_all_with_mode(parent, 0o755)?;
    }
    let tmp_dir = parent.unwrap_or_else(|| Path::new("."));
    let mut tmp = TempFile(tmp_dir.join(unique_tmp_name(".sidecar-tmp-")));
    match kind {
        EntryKind::Symlink => {
            let mut dst = open_new_nofollow(tmp.path())?;
            let target = fs::read_link(live).map_err(at(live))?;
            dst.write_all(target.as_os_str().as_bytes())
                .map_err(at(tmp.path()))?;
            dst.sync_all().map_err(at(tmp.path()))?;
        }
        EntryKind::File => {
            if !try_cow_clone_path(live, tmp.path()) {
                let mut dst = open_new_nofollow(tmp.path())?;
                let mut src = open_nofollow_nonblock(live).map_err(at(live))?;
                io::copy(&mut src, &mut dst).map_err(at(tmp.path()))?;
                dst.sync_all().map_err(at(tmp.path()))?;
            }
        }
        EntryKind::Dir => unreachable!(),
    }
    fs::rename(tmp.path(), sidecar).map_err(at(sidecar))?;
    tmp.disarm();
    sync_parent(sidecar)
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
    use crate::meta::collect_from_path;
    use crate::path::RESERVED_CONFLICTS;

    const MTIME: i64 = 1_700_000_000_123_456_789;

    fn p(s: &str) -> CanonicalPath {
        CanonicalPath::parse(s).unwrap()
    }

    fn file_meta(bytes: &[u8]) -> FileMetadata {
        FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes))
    }

    #[test]
    fn atomic_create_replace_and_remove_verify_preconditions() {
        let dir = tempfile::tempdir().unwrap();
        let root = prepare_root(dir.path()).unwrap();

        // Create succeeds when absent and diverges if already present.
        let m1 = file_meta(b"aaaa");
        assert!(matches!(
            mutate(
                &root,
                &p("/f.txt"),
                Mutation::Create(PreparedEntry::from_source(
                    m1.clone(),
                    LiveSource::Bytes(b"aaaa"),
                )),
            )
            .unwrap(),
            MutationResult::Applied(_)
        ));
        assert_eq!(fs::read(root.join("f.txt")).unwrap(), b"aaaa");

        let m2 = file_meta(b"bbbb");
        assert!(matches!(
            mutate(
                &root,
                &p("/f.txt"),
                Mutation::Create(PreparedEntry::from_source(
                    m2.clone(),
                    LiveSource::Bytes(b"bbbb"),
                )),
            )
            .unwrap(),
            MutationResult::Diverged(ObservedEntry::Present(_))
        ));

        // Same-size, same-mtime divergence is caught by Replace without mutating live file.
        let wrong_meta = file_meta(b"xxxx");
        assert!(matches!(
            mutate(
                &root,
                &p("/f.txt"),
                Mutation::Replace {
                    expected: ExpectedEntry::from_meta(&wrong_meta),
                    new: PreparedEntry::from_source(m2.clone(), LiveSource::Bytes(b"bbbb")),
                },
            )
            .unwrap(),
            MutationResult::Diverged(ObservedEntry::Present(obs))
                if obs.content_hash() == hash_bytes(b"aaaa")
        ));
        assert_eq!(fs::read(root.join("f.txt")).unwrap(), b"aaaa");

        // Replace with matching precondition atomically swaps new bytes into place.
        let actual_m1 = collect_from_path(&root.join("f.txt")).unwrap().unwrap();
        let MutationResult::Applied(applied) = mutate(
            &root,
            &p("/f.txt"),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(&actual_m1),
                new: PreparedEntry::from_source(m2.clone(), LiveSource::Bytes(b"bbbb")),
            },
        )
        .unwrap()
        else {
            panic!("expected Replace to succeed");
        };
        assert_eq!(fs::read(root.join("f.txt")).unwrap(), b"bbbb");
        let old = applied.old().expect("old entry swapped to tmp");
        assert_eq!(fs::read(old.tmp_path()).unwrap(), b"aaaa");
        let old_tmp = old.tmp_path().to_path_buf();
        drop(applied);
        assert!(!old_tmp.exists(), "SwappedOut auto-cleans on Drop");

        // StatFingerprint precondition catches divergence too.
        let fp = StatFingerprint::from_path(&root.join("f.txt"))
            .unwrap()
            .unwrap();
        let stale_fp = StatFingerprint {
            ctime_ns: fp.ctime_ns - 1,
            ..fp
        };
        assert!(matches!(
            mutate(
                &root,
                &p("/f.txt"),
                Mutation::Replace {
                    expected: ExpectedEntry::from_stat(stale_fp),
                    new: PreparedEntry::from_source(m1.clone(), LiveSource::Bytes(b"aaaa")),
                },
            )
            .unwrap(),
            MutationResult::Diverged(ObservedEntry::Present(_))
        ));
        assert_eq!(fs::read(root.join("f.txt")).unwrap(), b"bbbb");

        // Conditional Remove succeeds when matching.
        let actual_m2 = collect_from_path(&root.join("f.txt")).unwrap().unwrap();
        assert!(matches!(
            mutate(
                &root,
                &p("/f.txt"),
                Mutation::Remove {
                    expected: ExpectedEntry::from_meta(&actual_m2),
                },
            )
            .unwrap(),
            MutationResult::Applied(_)
        ));
        assert!(!root.join("f.txt").exists());
    }

    #[test]
    fn atomic_swap_replaces_target_and_preserves_unsynced_old_in_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let root = prepare_root(dir.path()).unwrap();
        let target = root.join("doc.txt");
        fs::write(&target, b"unsynced local edit").unwrap();

        let incoming = file_meta(b"master authoritative bytes");
        let MutationResult::Applied(applied) = mutate(
            &root,
            &p("/doc.txt"),
            Mutation::ForceInstall(PreparedEntry::from_source(
                incoming,
                LiveSource::Bytes(b"master authoritative bytes"),
            )),
        )
        .unwrap()
        else {
            panic!("ForceInstall must apply");
        };

        assert_eq!(fs::read(&target).unwrap(), b"master authoritative bytes");
        let old = applied.old().expect("old entry must be swapped out");
        assert_eq!(fs::read(old.tmp_path()).unwrap(), b"unsynced local edit");

        let sidecar = root.join(RESERVED_CONFLICTS).join("doc.txt.conflict");
        write_sidecar(old.tmp_path(), &sidecar, EntryKind::File).unwrap();
        assert_eq!(fs::read(&sidecar).unwrap(), b"unsynced local edit");
    }

    #[test]
    fn symlink_ancestor_cannot_escape_root() {
        let outside = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = prepare_root(dir.path()).unwrap();
        symlink(outside.path(), root.join("escape")).unwrap();

        let m = file_meta(b"evil");
        let err = mutate(
            &root,
            &p("/escape/pwned.txt"),
            Mutation::ForceInstall(PreparedEntry::from_source(m, LiveSource::Bytes(b"evil"))),
        );
        assert!(matches!(err, Err(ApplyError::EscapesRoot)));
        assert!(!outside.path().join("pwned.txt").exists());
    }

    #[test]
    fn force_remove_handles_readonly_dirs_without_following_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("keep.txt");
        fs::write(&sentinel, b"precious").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = prepare_root(dir.path()).unwrap();
        let sub = root.join("locked");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("inner.txt"), b"x").unwrap();
        symlink(outside.path(), sub.join("out_link")).unwrap();
        fs::set_permissions(&sub, Permissions::from_mode(0o500)).unwrap();

        let MutationResult::Applied(applied) = mutate(
            &root,
            &p("/locked"),
            Mutation::ForceRemove { recursive: true },
        )
        .unwrap()
        else {
            panic!("ForceRemove must apply");
        };
        drop(applied);

        assert!(!sub.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"precious");
    }

    #[test]
    fn hash_mismatch_rejected_before_install() {
        let dir = tempfile::tempdir().unwrap();
        let root = prepare_root(dir.path()).unwrap();
        let bad_meta = FileMetadata::file(4, MTIME, 0o100644, hash_bytes(b"good"));
        let err = mutate(
            &root,
            &p("/bad.txt"),
            Mutation::Create(PreparedEntry::from_source(
                bad_meta,
                LiveSource::Bytes(b"evil"),
            )),
        );
        assert!(matches!(err, Err(ApplyError::ContentMismatch)));
        assert!(!root.join("bad.txt").exists());
    }
}
