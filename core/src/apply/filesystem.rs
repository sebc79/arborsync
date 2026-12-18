use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use filetime::FileTime;

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind, FileMetadata, Observation, VerifiedMetadata, hash_bytes};
use crate::path::{
    CanonicalPath, RESERVED_TMP, canonical_to_host, is_reserved_root_entry, join_central,
};

use super::displacement::{DISPLACED_SUBDIR, RETAINED_SUBDIR};
use super::{ApplyError, apply_err_into_io, at, verify_live_root};

/// Open a regular file read-only without following symlinks and without
/// blocking on FIFOs. Verifies via `fstat` that the opened fd is a regular file.
pub(crate) fn open_nofollow_nonblock(path: &Path) -> io::Result<File> {
    meta::open_regular_nofollow(path).map(|(file, _)| file)
}

pub(crate) const DEFAULT_MAX_BATCHED_DIR_FDS: usize = 16;

pub(crate) struct DirSyncBatch {
    dirs: BTreeMap<(u64, u64), (OwnedFd, PathBuf)>,
    max_fds: usize,
}

impl Default for DirSyncBatch {
    fn default() -> Self {
        Self::with_max_fds(DEFAULT_MAX_BATCHED_DIR_FDS)
    }
}

fn dup_fd_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn fsync_dir_fd(dir_fd: RawFd, display_path: &Path) -> Result<(), ApplyError> {
    if unsafe { libc::fsync(dir_fd) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::EBADF | libc::EROFS)
    ) {
        return Ok(());
    }
    Err(at(display_path)(err))
}

impl DirSyncBatch {
    pub(crate) fn with_max_fds(max_fds: usize) -> Self {
        Self {
            dirs: BTreeMap::new(),
            max_fds: max_fds.max(1),
        }
    }

    pub(crate) fn record_fd(
        &mut self,
        dir_fd: RawFd,
        display_path: &Path,
    ) -> Result<(), ApplyError> {
        let st = meta::fstat_fd(dir_fd).map_err(at(display_path))?;
        let key = (st.dev(), st.ino());
        if self.dirs.contains_key(&key) {
            return Ok(());
        }
        if self.dirs.len() >= self.max_fds {
            self.sync_all()?;
        }
        match dup_fd_cloexec(dir_fd) {
            Ok(fd) => {
                self.dirs.insert(key, (fd, display_path.to_path_buf()));
                Ok(())
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                if !self.dirs.is_empty() {
                    self.sync_all()?;
                    match dup_fd_cloexec(dir_fd) {
                        Ok(fd) => {
                            self.dirs.insert(key, (fd, display_path.to_path_buf()));
                            return Ok(());
                        }
                        Err(retry_err)
                            if matches!(
                                retry_err.raw_os_error(),
                                Some(libc::EMFILE | libc::ENFILE)
                            ) => {}
                        Err(retry_err) => return Err(at(display_path)(retry_err)),
                    }
                }
                fsync_dir_fd(dir_fd, display_path)
            }
            Err(err) => Err(at(display_path)(err)),
        }
    }

    pub(crate) fn sync_all(&mut self) -> Result<(), ApplyError> {
        for (_, (fd, dir)) in std::mem::take(&mut self.dirs) {
            match fsync_dir_fd(fd.as_raw_fd(), &dir) {
                Ok(()) => {}
                Err(ApplyError::Io { source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

pub(super) fn sync_dir_fd(
    dir_fd: RawFd,
    display_path: &Path,
    defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    if let Some(batch) = defer {
        return batch.record_fd(dir_fd, display_path);
    }
    fsync_dir_fd(dir_fd, display_path)
}

pub(super) fn sync_dir(dir: &Path) -> Result<(), ApplyError> {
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

pub(super) fn sync_parent(path: &Path) -> Result<(), ApplyError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => Ok(()),
    }
}

pub(super) struct WidenParentGuard {
    dir_fd: OwnedFd,
    orig_mode: u32,
}

pub(crate) fn fchmod_fd_or_proc(fd: RawFd, mode: u32) -> io::Result<()> {
    let mode_t = (mode & 0o7777) as libc::mode_t;
    if unsafe { libc::fchmod(fd, mode_t) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if err.raw_os_error() == Some(libc::EBADF) {
        let proc_path = CString::new(format!("/proc/self/fd/{fd}"))
            .expect("numeric fd path contains no NUL bytes");
        if unsafe { libc::chmod(proc_path.as_ptr(), mode_t) } == 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }
    Err(err)
}

impl WidenParentGuard {
    pub(super) fn widen_fd(dir_fd: RawFd, display_path: &Path) -> Result<Option<Self>, ApplyError> {
        let st = meta::fstat_fd(dir_fd).map_err(at(display_path))?;
        if !st.is_dir() {
            return Ok(None);
        }
        let orig_mode = st.mode() & 0o7777;
        if (orig_mode & 0o700) == 0o700 {
            return Ok(None);
        }
        let dup = dup_fd_cloexec(dir_fd).map_err(at(display_path))?;
        fchmod_fd_or_proc(dup.as_raw_fd(), orig_mode | 0o700).map_err(at(display_path))?;
        Ok(Some(Self {
            dir_fd: dup,
            orig_mode,
        }))
    }

    pub(super) fn widen_if_needed(dir: &Path) -> Result<Option<Self>, ApplyError> {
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
        let _ = fchmod_fd_or_proc(self.dir_fd.as_raw_fd(), self.orig_mode);
    }
}

pub(super) fn widen_parent(path: &Path) -> Result<Option<WidenParentGuard>, ApplyError> {
    path.parent()
        .map(WidenParentGuard::widen_if_needed)
        .transpose()
        .map(Option::flatten)
}

/// Widen an existing directory at `dir` beneath the pinned `root` handle to
/// owner `rwx` (`| 0o700`) via descriptor-relative syscalls, returning the
/// pinned directory descriptor and original permission mode ONLY when widening
/// was actually required (returning `Ok(None)` for already-writable directories
/// or absent paths).
pub(crate) fn widen_dir_in_root(
    root: &meta::RootHandle,
    dir: &CanonicalPath,
) -> Result<Option<(OwnedFd, u32)>, ApplyError> {
    verify_live_root(root)?;
    if dir.is_root() {
        let st = meta::fstat_fd(root.as_raw_fd()).map_err(at(root.display_root()))?;
        if !st.is_dir() {
            return Err(at(root.display_root())(io::Error::from_raw_os_error(
                libc::ENOTDIR,
            )));
        }
        let orig_mode = st.mode() & 0o7777;
        if (orig_mode & 0o700) == 0o700 {
            return Ok(None);
        }
        let dup = dup_fd_cloexec(root.as_raw_fd()).map_err(at(root.display_root()))?;
        fchmod_fd_or_proc(dup.as_raw_fd(), orig_mode | 0o700).map_err(at(root.display_root()))?;
        return Ok(Some((dup, orig_mode)));
    }

    let display = canonical_to_host(root.display_root(), dir);
    let (parent_fd, leaf) = match open_parent_for_mutation(root, dir)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing => return Ok(None),
        MutationParent::NonDirAncestor => {
            return Err(at(&display)(io::Error::from_raw_os_error(libc::ENOTDIR)));
        }
    };
    let st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st) => st,
        Err(err) if meta::is_absent_err(&err) => return Ok(None),
        Err(err) => return Err(at(&display)(err)),
    };
    if st.is_symlink() {
        return Err(ApplyError::EscapesRoot);
    }
    if !st.is_dir() {
        return Err(at(&display)(io::Error::from_raw_os_error(libc::ENOTDIR)));
    }
    let orig_mode = st.mode() & 0o7777;
    if (orig_mode & 0o700) == 0o700 {
        return Ok(None);
    }
    let dir_fd = match meta::open_dir_traverse_at(parent_fd.as_raw_fd(), &leaf) {
        Ok(fd) => {
            let opened_st = meta::fstat_fd(fd.as_raw_fd()).map_err(at(&display))?;
            if !opened_st.is_dir() || opened_st.dev() != st.dev() || opened_st.ino() != st.ino() {
                return Err(at(&display)(io::Error::other(
                    "directory changed concurrently before widening",
                )));
            }
            fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode | 0o700).map_err(at(&display))?;
            fd
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            chmod_child_nofollow(parent_fd.as_raw_fd(), &leaf, orig_mode | 0o700, &display)?;
            let fd = meta::open_dir_traverse_at(parent_fd.as_raw_fd(), &leaf)
                .map_err(at(&display))?;
            let opened_st = meta::fstat_fd(fd.as_raw_fd()).map_err(at(&display))?;
            if !opened_st.is_dir() || opened_st.dev() != st.dev() || opened_st.ino() != st.ino() {
                return Err(at(&display)(io::Error::other(
                    "directory changed concurrently while widening",
                )));
            }
            fd
        }
        Err(err) => return Err(map_dir_open_err(&display, err)),
    };
    Ok(Some((dir_fd, orig_mode)))
}

pub(super) fn kind_from_metadata(md: &fs::Metadata) -> io::Result<EntryKind> {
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

pub(super) fn mtime_ns_from_md(md: &fs::Metadata) -> i64 {
    let total = i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec());
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub(super) fn ctime_ns_from_md(md: &fs::Metadata) -> i64 {
    let total = i128::from(md.ctime()) * 1_000_000_000 + i128::from(md.ctime_nsec());
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub(super) fn ctime_ns_from_entry_stat(st: &meta::EntryStat) -> i64 {
    let total = i128::from(st.ctime()) * 1_000_000_000 + i128::from(st.ctime_nsec());
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub(super) fn hash_open_file_counted(file: &mut File) -> io::Result<(ContentHash, u64)> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StatSnapshot {
    pub(crate) kind: EntryKind,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i64,
    pub(crate) ctime_ns: i64,
    pub(crate) mode: u32,
}

impl StatSnapshot {
    pub(crate) fn from_md(kind: EntryKind, md: &fs::Metadata) -> Self {
        Self {
            kind,
            dev: md.dev(),
            ino: md.ino(),
            size: md.len(),
            mtime_ns: mtime_ns_from_md(md),
            ctime_ns: ctime_ns_from_md(md),
            mode: md.mode(),
        }
    }

    pub(crate) fn from_entry_stat(kind: EntryKind, st: &meta::EntryStat) -> Self {
        Self {
            kind,
            dev: st.dev(),
            ino: st.ino(),
            size: st.len(),
            mtime_ns: st.mtime_ns(),
            ctime_ns: ctime_ns_from_entry_stat(st),
            mode: st.mode(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StableStatObservation {
    Absent,
    Unreadable,
    Present(VerifiedMetadata, StatSnapshot),
    /// An external writer holding an open fd or hard link mutated the entry
    /// concurrently during observation.
    ConcurrentlyMutated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StableObservation {
    Absent,
    Unreadable,
    Present(VerifiedMetadata),
    /// An external writer holding an open fd or hard link mutated the entry
    /// concurrently during observation.
    ConcurrentlyMutated,
}

pub(crate) fn observe_path_once_stable_with_stat(path: &Path) -> io::Result<StableStatObservation> {
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableStatObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    let ft = md.file_type();
    if ft.is_symlink() {
        let before = StatSnapshot::from_md(EntryKind::Symlink, &md);
        return match fs::read_link(path) {
            Ok(target) => {
                let after_md = match fs::symlink_metadata(path) {
                    Ok(after_md) => after_md,
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(StableStatObservation::ConcurrentlyMutated);
                    }
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        return Ok(StableStatObservation::Unreadable);
                    }
                    Err(err) => return Err(err),
                };
                if !after_md.file_type().is_symlink()
                    || StatSnapshot::from_md(EntryKind::Symlink, &after_md) != before
                {
                    return Ok(StableStatObservation::ConcurrentlyMutated);
                }
                let bytes = target.as_os_str().as_bytes();
                Ok(StableStatObservation::Present(
                    VerifiedMetadata::from_disk(FileMetadata::symlink(
                        bytes.len() as u64,
                        before.mtime_ns,
                        meta::SYMLINK_MODE,
                        hash_bytes(bytes),
                    )),
                    before,
                ))
            }
            Err(err) if meta::is_absent_err(&err) => Ok(StableStatObservation::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                Ok(StableStatObservation::Unreadable)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(StableStatObservation::ConcurrentlyMutated)
            }
            Err(err) => Err(err),
        };
    }
    if ft.is_dir() {
        let stat = StatSnapshot::from_md(EntryKind::Dir, &md);
        return Ok(StableStatObservation::Present(
            VerifiedMetadata::from_disk(FileMetadata::directory(stat.mtime_ns, stat.mode)),
            stat,
        ));
    }
    if !ft.is_file() {
        return Ok(StableStatObservation::Unreadable);
    }

    let (mut file, before) = match meta::open_regular_nofollow(path) {
        Ok(pair) => pair,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableStatObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err)
            if err.kind() == io::ErrorKind::InvalidInput
                || matches!(
                    err.raw_os_error(),
                    Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                ) =>
        {
            return Ok(StableStatObservation::ConcurrentlyMutated);
        }
        Err(err) => return Err(err),
    };
    if before.dev() != md.dev() || before.ino() != md.ino() {
        return Ok(StableStatObservation::ConcurrentlyMutated);
    }
    let (hash, read_len) = match hash_open_file_counted(&mut file) {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    let after = file.metadata()?;
    let before_stat = StatSnapshot::from_md(EntryKind::File, &before);
    let after_stat = StatSnapshot::from_md(EntryKind::File, &after);
    if read_len != before_stat.size || after_stat != before_stat {
        log::warn!(
            "regular file {} (nlink={}) mutated via external open fd or hard link during verification",
            path.display(),
            after.nlink()
        );
        return Ok(StableStatObservation::ConcurrentlyMutated);
    }
    Ok(StableStatObservation::Present(
        VerifiedMetadata::from_disk(FileMetadata::file(
            before_stat.size,
            before_stat.mtime_ns,
            before_stat.mode,
            hash,
        )),
        before_stat,
    ))
}

pub(super) fn observe_path_once_stable(path: &Path) -> io::Result<StableObservation> {
    Ok(match observe_path_once_stable_with_stat(path)? {
        StableStatObservation::Absent => StableObservation::Absent,
        StableStatObservation::Unreadable => StableObservation::Unreadable,
        StableStatObservation::Present(meta, _) => StableObservation::Present(meta),
        StableStatObservation::ConcurrentlyMutated => StableObservation::ConcurrentlyMutated,
    })
}

pub(super) fn cleanup_empty_parents(created_parents: &[PathBuf]) {
    for dir in created_parents.iter().rev() {
        let _widen = widen_parent(dir).ok().flatten();
        let _ = fs::remove_dir(dir);
    }
}

pub(super) fn is_not_empty_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
}

pub(super) fn is_exists_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
        || matches!(err.raw_os_error(), Some(libc::EEXIST | libc::EISDIR))
}

pub(super) fn is_not_dir_err(err: &io::Error) -> bool {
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

pub(super) fn rename_noreplace(from: &Path, to: &Path, is_dir: bool) -> io::Result<()> {
    rename_noreplace_with_os(from, to, is_dir, try_rename_noreplace_os)
}

/// Atomic no-replace rename. For non-directories when the OS lacks
/// `RENAME_EXCL`/`RENAME_NOREPLACE`, falls back to kernel-atomic
/// `linkat(..., 0)` + `unlink`. For directories, NEVER falls back to a racy
/// `lstat` + `rename`, returning `io::ErrorKind::Unsupported` instead.
pub(super) fn rename_noreplace_with_os(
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

pub(super) fn exchange_with_dir_widen(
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

pub(super) fn rename_with_dir_widen(from: &Path, to: &Path) -> Result<Option<u32>, ApplyError> {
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

pub(super) fn rename_noreplace_with_dir_widen(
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

pub(super) fn dir_is_empty(dir: &Path) -> Result<bool, ApplyError> {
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

/// Recursively remove an isolated trash path detached from [`super::DisplacedEntry`].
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
/// `O_NOFOLLOW | O_DIRECTORY` descriptor via `openat(dir_fd, ".")` +
/// `fdopendir` + `readdir`, giving an independent directory stream offset and
/// eliminating any path-re-resolution TOCTOU window.
pub(super) fn read_dir_names_fd(
    dir_fd: RawFd,
    display_path: &Path,
) -> Result<Vec<CString>, ApplyError> {
    let dup_fd = unsafe {
        libc::openat(
            dir_fd,
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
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

pub(super) fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, ApplyError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map(OwnedFd::from)
        .map_err(|err| map_dir_open_err(path, err))
}

pub(super) fn open_child_dir_nofollow(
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

pub(super) fn make_dir_owner_rwx(dir: &Path) -> Result<u32, ApplyError> {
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
pub(super) fn make_child_dir_owner_rwx(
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
pub(super) fn make_child_dir_owner_rwx(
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

pub(super) fn remove_path_tree(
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

pub(crate) fn file_time(mtime_ns: i64) -> FileTime {
    FileTime::from_unix_time(
        mtime_ns.div_euclid(1_000_000_000),
        mtime_ns.rem_euclid(1_000_000_000) as u32,
    )
}

pub(super) fn unique_tmp_name(prefix: &str) -> String {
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

fn timespec_from_ns(ns: i64) -> libc::timespec {
    libc::timespec {
        tv_sec: ns.div_euclid(1_000_000_000) as libc::time_t,
        tv_nsec: ns.rem_euclid(1_000_000_000) as _,
    }
}

pub(super) fn open_new_at_nofollow(
    dir_fd: RawFd,
    name: &CStr,
    display_path: &Path,
) -> Result<File, ApplyError> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn open_new_at_nofollow_rdwr(
    dir_fd: RawFd,
    name: &CStr,
    display_path: &Path,
) -> Result<File, ApplyError> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn open_or_create_subdir_fd(
    root: &meta::RootHandle,
    components: &[&str],
) -> Result<OwnedFd, ApplyError> {
    let mut cur_fd = root.dup_root_fd().map_err(at(root.display_root()))?;
    let mut cur_display = root.display_root().to_path_buf();
    for comp in components {
        let c_comp = meta::c_string_from_bytes(comp.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let next_display = cur_display.join(comp);
        let fd = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            cur_fd = unsafe { OwnedFd::from_raw_fd(fd) };
            cur_display = next_display;
            continue;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            let _widen = WidenParentGuard::widen_fd(cur_fd.as_raw_fd(), &cur_display)?;
            if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o755) } != 0 {
                let mk_err = io::Error::last_os_error();
                if !is_exists_err(&mk_err) {
                    return Err(at(&next_display)(mk_err));
                }
            }
            let fd2 = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    c_comp.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd2 < 0 {
                let open_err = io::Error::last_os_error();
                if let Ok(st) = meta::fstatat_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                    if st.is_symlink() {
                        return Err(ApplyError::EscapesRoot);
                    }
                }
                return Err(map_dir_open_err(&next_display, open_err));
            }
            cur_fd = unsafe { OwnedFd::from_raw_fd(fd2) };
            cur_display = next_display;
            continue;
        }
        if let Ok(st) = meta::fstatat_nofollow(cur_fd.as_raw_fd(), &c_comp) {
            if st.is_symlink() {
                return Err(ApplyError::EscapesRoot);
            }
        }
        return Err(map_dir_open_err(&next_display, err));
    }
    Ok(cur_fd)
}

pub(super) fn open_tmp_dir_fd(root: &meta::RootHandle) -> Result<OwnedFd, ApplyError> {
    open_or_create_subdir_fd(root, &[RESERVED_TMP])
}

pub(super) fn open_displaced_dir_fd(root: &meta::RootHandle) -> Result<OwnedFd, ApplyError> {
    open_or_create_subdir_fd(root, &[RESERVED_TMP, DISPLACED_SUBDIR])
}

#[allow(dead_code)]
pub(super) fn open_retained_dir_fd(root: &meta::RootHandle) -> Result<OwnedFd, ApplyError> {
    open_or_create_subdir_fd(root, &[RESERVED_TMP, RETAINED_SUBDIR])
}

pub(super) enum MutationParent {
    Entry { parent_fd: OwnedFd, leaf: CString },
    Missing,
    NonDirAncestor,
}

/// Walk every strict ancestor of non-root `rel` starting from `root.as_raw_fd()`
/// via `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`.
///
/// Rejects any symlink ancestor with `Err(ApplyError::EscapesRoot)`, while
/// classifying a non-directory (non-symlink) ancestor as `NonDirAncestor`.
pub(super) fn open_parent_for_mutation(
    root: &meta::RootHandle,
    rel: &CanonicalPath,
) -> Result<MutationParent, ApplyError> {
    if rel.is_root() {
        return Err(ApplyError::EscapesRoot);
    }
    let parts: Vec<&str> = rel
        .as_str()
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    let Some((&leaf_str, ancestors)) = parts.split_last() else {
        return Err(ApplyError::EscapesRoot);
    };
    let leaf = meta::c_string_from_bytes(leaf_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let mut cur_fd = root.dup_root_fd().map_err(at(root.display_root()))?;
    let mut cur_display = root.display_root().to_path_buf();
    for comp in ancestors {
        let c_comp =
            meta::c_string_from_bytes(comp.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let next_display = cur_display.join(comp);
        let err = match meta::open_dir_traverse_at(cur_fd.as_raw_fd(), &c_comp) {
            Ok(owned) => {
                cur_fd = owned;
                cur_display = next_display;
                continue;
            }
            Err(err) => err,
        };
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(MutationParent::Missing);
        }
        if matches!(
            err.raw_os_error(),
            Some(libc::ELOOP | libc::ENOTDIR | libc::EMLINK | libc::EACCES | libc::EPERM)
        ) {
            if let Ok(st) = meta::fstatat_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                if st.is_symlink() {
                    return Err(ApplyError::EscapesRoot);
                }
                if !st.is_dir() {
                    return Ok(MutationParent::NonDirAncestor);
                }
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ApplyError::EscapesRoot);
            }
            if err.raw_os_error() == Some(libc::ENOTDIR) {
                return Ok(MutationParent::NonDirAncestor);
            }
        }
        return Err(at(&next_display)(err));
    }
    Ok(MutationParent::Entry {
        parent_fd: cur_fd,
        leaf,
    })
}

pub(super) enum EnsuredParents {
    Ready {
        parent_fd: OwnedFd,
        leaf: CString,
        created: Vec<CanonicalPath>,
    },
    NonDirAncestor,
}

/// Ensure every strict ancestor of non-root `target_rel` exists as a real
/// directory beneath `root.as_raw_fd()` via `openat` + `mkdirat`, returning
/// `(parent_fd, leaf, created)` without ever traversing the root pathname or
/// following symlink ancestors.
pub(super) fn ensure_parents_for_mutation_at(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<EnsuredParents, ApplyError> {
    if target_rel.is_root() {
        return Err(ApplyError::EscapesRoot);
    }
    let parts: Vec<&str> = target_rel
        .as_str()
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    let Some((&leaf_str, ancestors)) = parts.split_last() else {
        return Err(ApplyError::EscapesRoot);
    };
    let leaf = meta::c_string_from_bytes(leaf_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let mut cur_fd = root.dup_root_fd().map_err(at(root.display_root()))?;
    let mut cur_display = root.display_root().to_path_buf();
    let mut cur_rel = String::new();
    let mut created_dirs: Vec<CanonicalPath> = Vec::new();

    for comp in ancestors {
        cur_rel.push('/');
        cur_rel.push_str(comp);
        let anc_canon =
            CanonicalPath::parse(&cur_rel).expect("prefix of valid CanonicalPath is canonical");
        let c_comp =
            meta::c_string_from_bytes(comp.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let next_display = cur_display.join(comp);

        let err = match meta::open_dir_traverse_at(cur_fd.as_raw_fd(), &c_comp) {
            Ok(owned) => {
                cur_fd = owned;
                cur_display = next_display;
                continue;
            }
            Err(err) => err,
        };
        if err.kind() == io::ErrorKind::NotFound {
            let _widen = match WidenParentGuard::widen_fd(cur_fd.as_raw_fd(), &cur_display) {
                Ok(w) => w,
                Err(widen_err) => {
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Err(widen_err);
                }
            };
            if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o755) } == 0 {
                let opened = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        c_comp.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if opened < 0 {
                    let open_err = io::Error::last_os_error();
                    let _ = unsafe {
                        libc::unlinkat(cur_fd.as_raw_fd(), c_comp.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Err(map_dir_open_err(&next_display, open_err));
                }
                let next_owned = unsafe { OwnedFd::from_raw_fd(opened) };
                if unsafe { libc::fchmod(next_owned.as_raw_fd(), 0o755 as libc::mode_t) } != 0 {
                    let chmod_err = io::Error::last_os_error();
                    drop(next_owned);
                    let _ = unsafe {
                        libc::unlinkat(cur_fd.as_raw_fd(), c_comp.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Err(at(&next_display)(chmod_err));
                }
                if let Err(sync_err) =
                    sync_dir_fd(cur_fd.as_raw_fd(), &cur_display, defer.as_deref_mut())
                {
                    drop(next_owned);
                    let _ = unsafe {
                        libc::unlinkat(cur_fd.as_raw_fd(), c_comp.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Err(sync_err);
                }
                created_dirs.push(anc_canon);
                cur_fd = next_owned;
                cur_display = next_display;
                continue;
            }
            let mk_err = io::Error::last_os_error();
            if is_exists_err(&mk_err) {
                match meta::fstatat_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                    Ok(st) if st.is_symlink() => {
                        cleanup_empty_parents_at(root, &created_dirs);
                        return Err(ApplyError::EscapesRoot);
                    }
                    Ok(st) if !st.is_dir() => {
                        cleanup_empty_parents_at(root, &created_dirs);
                        return Ok(EnsuredParents::NonDirAncestor);
                    }
                    Ok(_) => {
                        let opened = unsafe {
                            libc::openat(
                                cur_fd.as_raw_fd(),
                                c_comp.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_NOFOLLOW
                                    | libc::O_DIRECTORY
                                    | libc::O_CLOEXEC,
                            )
                        };
                        if opened < 0 {
                            let open_err = io::Error::last_os_error();
                            cleanup_empty_parents_at(root, &created_dirs);
                            return Err(map_dir_open_err(&next_display, open_err));
                        }
                        cur_fd = unsafe { OwnedFd::from_raw_fd(opened) };
                        cur_display = next_display;
                        continue;
                    }
                    Err(st_err) => {
                        cleanup_empty_parents_at(root, &created_dirs);
                        return Err(at(&next_display)(st_err));
                    }
                }
            }
            cleanup_empty_parents_at(root, &created_dirs);
            return Err(at(&next_display)(mk_err));
        }
        if matches!(
            err.raw_os_error(),
            Some(libc::ELOOP | libc::ENOTDIR | libc::EMLINK | libc::EACCES | libc::EPERM)
        ) {
            if let Ok(st) = meta::fstatat_nofollow(cur_fd.as_raw_fd(), &c_comp) {
                if st.is_symlink() {
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Err(ApplyError::EscapesRoot);
                }
                if !st.is_dir() {
                    cleanup_empty_parents_at(root, &created_dirs);
                    return Ok(EnsuredParents::NonDirAncestor);
                }
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                cleanup_empty_parents_at(root, &created_dirs);
                return Err(ApplyError::EscapesRoot);
            }
            if err.raw_os_error() == Some(libc::ENOTDIR) {
                cleanup_empty_parents_at(root, &created_dirs);
                return Ok(EnsuredParents::NonDirAncestor);
            }
        }
        cleanup_empty_parents_at(root, &created_dirs);
        return Err(at(&next_display)(err));
    }

    Ok(EnsuredParents::Ready {
        parent_fd: cur_fd,
        leaf,
        created: created_dirs,
    })
}

pub(super) fn cleanup_empty_parents_at(root: &meta::RootHandle, created_parents: &[CanonicalPath]) {
    for dir in created_parents.iter().rev() {
        if let Ok(MutationParent::Entry { parent_fd, leaf }) = open_parent_for_mutation(root, dir) {
            let parent_display = dir
                .parent()
                .map(|p| canonical_to_host(root.display_root(), &p))
                .unwrap_or_else(|| root.display_root().to_path_buf());
            let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), &parent_display)
                .ok()
                .flatten();
            let _ = unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR)
            };
        }
    }
}

pub(super) fn renameat_fd(
    from_dir_fd: RawFd,
    from_name: &CStr,
    to_dir_fd: RawFd,
    to_name: &CStr,
) -> io::Result<()> {
    if unsafe {
        libc::renameat(
            from_dir_fd,
            from_name.as_ptr(),
            to_dir_fd,
            to_name.as_ptr(),
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn try_rename_noreplace_at_os(
    from_dir_fd: RawFd,
    from_name: &CStr,
    to_dir_fd: RawFd,
    to_name: &CStr,
) -> io::Result<bool> {
    if unsafe {
        libc::renameatx_np(
            from_dir_fd,
            from_name.as_ptr(),
            to_dir_fd,
            to_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    } == 0
    {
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
fn try_rename_noreplace_at_os(
    from_dir_fd: RawFd,
    from_name: &CStr,
    to_dir_fd: RawFd,
    to_name: &CStr,
) -> io::Result<bool> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir_fd,
            from_name.as_ptr(),
            to_dir_fd,
            to_name.as_ptr(),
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
fn try_rename_noreplace_at_os(
    _from_dir_fd: RawFd,
    _from_name: &CStr,
    _to_dir_fd: RawFd,
    _to_name: &CStr,
) -> io::Result<bool> {
    Ok(false)
}

pub(super) fn rename_noreplace_at(
    from_dir_fd: RawFd,
    from_name: &CStr,
    to_dir_fd: RawFd,
    to_name: &CStr,
    is_dir: bool,
) -> io::Result<()> {
    if try_rename_noreplace_at_os(from_dir_fd, from_name, to_dir_fd, to_name)? {
        return Ok(());
    }
    if !is_dir {
        let rc = unsafe {
            libc::linkat(
                from_dir_fd,
                from_name.as_ptr(),
                to_dir_fd,
                to_name.as_ptr(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = unsafe { libc::unlinkat(from_dir_fd, from_name.as_ptr(), 0) };
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace directory rename unsupported on this filesystem",
    ))
}

#[cfg(target_os = "macos")]
fn try_rename_exchange_at_os(
    a_dir_fd: RawFd,
    a_name: &CStr,
    b_dir_fd: RawFd,
    b_name: &CStr,
) -> io::Result<bool> {
    if unsafe {
        libc::renameatx_np(
            a_dir_fd,
            a_name.as_ptr(),
            b_dir_fd,
            b_name.as_ptr(),
            libc::RENAME_SWAP,
        )
    } == 0
    {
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
fn try_rename_exchange_at_os(
    a_dir_fd: RawFd,
    a_name: &CStr,
    b_dir_fd: RawFd,
    b_name: &CStr,
) -> io::Result<bool> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            a_dir_fd,
            a_name.as_ptr(),
            b_dir_fd,
            b_name.as_ptr(),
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
fn try_rename_exchange_at_os(
    _a_dir_fd: RawFd,
    _a_name: &CStr,
    _b_dir_fd: RawFd,
    _b_name: &CStr,
) -> io::Result<bool> {
    Ok(false)
}

pub(super) fn chmod_child_nofollow(
    parent_fd: RawFd,
    leaf: &CStr,
    mode: u32,
    display_path: &Path,
) -> Result<(), ApplyError> {
    let mode_t = (mode & 0o7777) as libc::mode_t;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fchmod(owned.as_raw_fd(), mode_t) } != 0 {
            return Err(at(display_path)(io::Error::last_os_error()));
        }
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ELOOP) {
        return Err(ApplyError::EscapesRoot);
    }
    if err.kind() == io::ErrorKind::PermissionDenied {
        let st = meta::fstatat_nofollow(parent_fd, leaf).map_err(at(display_path))?;
        if st.is_symlink() {
            return Err(ApplyError::EscapesRoot);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let path_fd = unsafe {
                libc::openat(
                    parent_fd,
                    leaf.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if path_fd >= 0 {
                let owned = unsafe { OwnedFd::from_raw_fd(path_fd) };
                let proc_path = CString::new(format!("/proc/self/fd/{}", owned.as_raw_fd()))
                    .expect("numeric fd path contains no NUL bytes");
                if unsafe { libc::chmod(proc_path.as_ptr(), mode_t) } == 0 {
                    return Ok(());
                }
            }
        }
        return fchmodat_nofollow(parent_fd, leaf, mode_t, display_path);
    }
    Err(at(display_path)(err))
}

pub(super) fn exchange_at_with_dir_widen(
    staged_dir_fd: RawFd,
    staged_name: &CStr,
    target_dir_fd: RawFd,
    target_name: &CStr,
    target_display: &Path,
) -> Result<(bool, Option<u32>), ApplyError> {
    match try_rename_exchange_at_os(staged_dir_fd, staged_name, target_dir_fd, target_name) {
        Ok(swapped) => Ok((swapped, None)),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let st = meta::fstatat_nofollow(target_dir_fd, target_name).map_err(at(target_display))?;
            if !st.is_dir() {
                return Err(at(target_display)(err));
            }
            let orig_mode = make_child_dir_owner_rwx(target_dir_fd, target_name, target_display)?;
            match try_rename_exchange_at_os(staged_dir_fd, staged_name, target_dir_fd, target_name)
            {
                Ok(swapped) => {
                    if !swapped {
                        let _ = chmod_child_nofollow(
                            target_dir_fd,
                            target_name,
                            orig_mode,
                            target_display,
                        );
                        return Ok((false, None));
                    }
                    Ok((true, Some(orig_mode)))
                }
                Err(retry_err) => {
                    let _ = chmod_child_nofollow(
                        target_dir_fd,
                        target_name,
                        orig_mode,
                        target_display,
                    );
                    Err(at(target_display)(retry_err))
                }
            }
        }
        Err(err) => Err(at(target_display)(err)),
    }
}

pub(super) fn rename_at_with_dir_widen(
    from_dir_fd: RawFd,
    from_name: &CStr,
    from_display: &Path,
    to_dir_fd: RawFd,
    to_name: &CStr,
) -> Result<Option<u32>, ApplyError> {
    match renameat_fd(from_dir_fd, from_name, to_dir_fd, to_name) {
        Ok(()) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let st = meta::fstatat_nofollow(from_dir_fd, from_name).map_err(at(from_display))?;
            if !st.is_dir() {
                return Err(at(from_display)(err));
            }
            let orig_mode = make_child_dir_owner_rwx(from_dir_fd, from_name, from_display)?;
            match renameat_fd(from_dir_fd, from_name, to_dir_fd, to_name) {
                Ok(()) => Ok(Some(orig_mode)),
                Err(retry_err) => {
                    let _ =
                        chmod_child_nofollow(from_dir_fd, from_name, orig_mode, from_display);
                    Err(at(from_display)(retry_err))
                }
            }
        }
        Err(err) => Err(at(from_display)(err)),
    }
}

pub(super) fn rename_noreplace_at_with_dir_widen(
    from_dir_fd: RawFd,
    from_name: &CStr,
    from_display: &Path,
    to_dir_fd: RawFd,
    to_name: &CStr,
    is_dir: bool,
) -> Result<Option<u32>, io::Error> {
    match rename_noreplace_at(from_dir_fd, from_name, to_dir_fd, to_name, is_dir) {
        Ok(()) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied && is_dir => {
            let orig_mode = make_child_dir_owner_rwx(from_dir_fd, from_name, from_display)
                .map_err(apply_err_into_io)?;
            match rename_noreplace_at(from_dir_fd, from_name, to_dir_fd, to_name, is_dir) {
                Ok(()) => Ok(Some(orig_mode)),
                Err(retry_err) => {
                    let _ =
                        chmod_child_nofollow(from_dir_fd, from_name, orig_mode, from_display);
                    Err(retry_err)
                }
            }
        }
        Err(err) => Err(err),
    }
}

pub(super) fn set_symlink_mtime_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
    mtime_ns: i64,
) -> Result<(), ApplyError> {
    let ts = timespec_from_ns(mtime_ns);
    let times = [ts, ts];
    if unsafe {
        libc::utimensat(
            parent_fd,
            leaf.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(at(display_path)(io::Error::last_os_error()));
    }
    Ok(())
}

pub(super) fn apply_mode_and_mtime_fd(
    fd: RawFd,
    display_path: &Path,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let mode_res = if unsafe { libc::fchmod(fd, (meta.mode() & 0o7777) as libc::mode_t) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        timespec_from_ns(meta.mtime_ns()),
    ];
    let mtime_res = if unsafe { libc::futimens(fd, times.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    for (what, res) in [("mode", mode_res), ("mtime", mtime_res)] {
        if let Err(err) = res {
            if err.kind() == io::ErrorKind::PermissionDenied {
                log::warn!(
                    "skipping {what} on {}: permission denied",
                    display_path.display()
                );
            } else {
                return Err(at(display_path)(err));
            }
        }
    }
    Ok(())
}

pub(super) fn apply_mode_and_mtime_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let st = meta::fstatat_nofollow(parent_fd, leaf).map_err(at(display_path))?;
    if st.is_symlink() {
        return Err(ApplyError::EscapesRoot);
    }
    let mode_res = chmod_child_nofollow(parent_fd, leaf, meta.mode(), display_path);
    match mode_res {
        Ok(()) => {}
        Err(ApplyError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!(
                "skipping mode on {}: permission denied",
                display_path.display()
            );
        }
        Err(err) => return Err(err),
    }
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        timespec_from_ns(meta.mtime_ns()),
    ];
    if unsafe {
        libc::utimensat(
            parent_fd,
            leaf.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::PermissionDenied {
            log::warn!(
                "skipping mtime on {}: permission denied",
                display_path.display()
            );
        } else {
            return Err(at(display_path)(err));
        }
    }
    Ok(())
}

pub(super) fn restore_entry_meta_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    match *meta {
        FileMetadata::Symlink(sym) => {
            set_symlink_mtime_at(parent_fd, leaf, display_path, sym.mtime_ns())
        }
        FileMetadata::File(_) | FileMetadata::Dir(_) => {
            apply_mode_and_mtime_at(parent_fd, leaf, display_path, meta)
        }
    }
}

pub(super) fn dir_is_empty_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> Result<bool, ApplyError> {
    let Some((dir_fd, orig_mode)) = open_dir_or_widen(
        || open_child_dir_nofollow(parent_fd, leaf, display_path),
        || make_child_dir_owner_rwx(parent_fd, leaf, display_path),
    )?
    else {
        return Ok(true);
    };
    let names = read_dir_names_fd(dir_fd.as_raw_fd(), display_path);
    if let Some(mode) = orig_mode {
        let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
    }
    Ok(names?.is_empty())
}

pub(super) fn dir_is_empty_ignoring_reserved_fd(
    dir_fd: RawFd,
    display_path: &Path,
) -> Result<bool, ApplyError> {
    let _widen = WidenParentGuard::widen_fd(dir_fd, display_path)?;
    let names = read_dir_names_fd(dir_fd, display_path)?;
    let has_non_reserved = names.into_iter().any(|c_name| {
        !OsStr::from_bytes(c_name.as_bytes())
            .to_str()
            .is_some_and(is_reserved_root_entry)
    });
    Ok(!has_non_reserved)
}

pub(super) fn observe_at_once_stable_with_stat(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> io::Result<StableStatObservation> {
    let st = match meta::fstatat_nofollow(parent_fd, leaf) {
        Ok(st) => st,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableStatObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    if st.is_symlink() {
        let before = StatSnapshot::from_entry_stat(EntryKind::Symlink, &st);
        return match meta::readlinkat_confined(parent_fd, leaf, st.len()) {
            Ok(bytes) => {
                let after = match meta::fstatat_nofollow(parent_fd, leaf) {
                    Ok(after) => after,
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(StableStatObservation::ConcurrentlyMutated);
                    }
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        return Ok(StableStatObservation::Unreadable);
                    }
                    Err(err) => return Err(err),
                };
                if !after.is_symlink()
                    || StatSnapshot::from_entry_stat(EntryKind::Symlink, &after) != before
                {
                    return Ok(StableStatObservation::ConcurrentlyMutated);
                }
                Ok(StableStatObservation::Present(
                    VerifiedMetadata::from_disk(FileMetadata::symlink(
                        bytes.len() as u64,
                        before.mtime_ns,
                        meta::SYMLINK_MODE,
                        hash_bytes(&bytes),
                    )),
                    before,
                ))
            }
            Err(err) if meta::is_absent_err(&err) => Ok(StableStatObservation::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                Ok(StableStatObservation::Unreadable)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(StableStatObservation::ConcurrentlyMutated)
            }
            Err(err) => Err(err),
        };
    }
    if st.is_dir() {
        let stat = StatSnapshot::from_entry_stat(EntryKind::Dir, &st);
        return Ok(StableStatObservation::Present(
            VerifiedMetadata::from_disk(FileMetadata::directory(stat.mtime_ns, stat.mode)),
            stat,
        ));
    }
    if !st.is_file() {
        return Ok(StableStatObservation::Unreadable);
    }

    let (mut file, before) = match meta::open_regular_at_nofollow(parent_fd, leaf) {
        Ok(pair) => pair,
        Err(err) if meta::is_absent_err(&err) => return Ok(StableStatObservation::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err)
            if err.kind() == io::ErrorKind::InvalidInput
                || matches!(
                    err.raw_os_error(),
                    Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                ) =>
        {
            return Ok(StableStatObservation::ConcurrentlyMutated);
        }
        Err(err) => return Err(err),
    };
    if before.dev() != st.dev() || before.ino() != st.ino() {
        return Ok(StableStatObservation::ConcurrentlyMutated);
    }
    let (hash, read_len) = match hash_open_file_counted(&mut file) {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(StableStatObservation::Unreadable);
        }
        Err(err) => return Err(err),
    };
    let after = meta::fstat_fd(file.as_raw_fd())?;
    let before_stat = StatSnapshot::from_entry_stat(EntryKind::File, &before);
    let after_stat = StatSnapshot::from_entry_stat(EntryKind::File, &after);
    if read_len != before_stat.size || after_stat != before_stat {
        log::warn!(
            "regular file {} (nlink={}) mutated via external open fd or hard link during verification",
            display_path.display(),
            after.nlink()
        );
        return Ok(StableStatObservation::ConcurrentlyMutated);
    }
    Ok(StableStatObservation::Present(
        VerifiedMetadata::from_disk(FileMetadata::file(
            before_stat.size,
            before_stat.mtime_ns,
            before_stat.mode,
            hash,
        )),
        before_stat,
    ))
}

pub(super) fn observe_at_once_stable(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> io::Result<StableObservation> {
    Ok(
        match observe_at_once_stable_with_stat(parent_fd, leaf, display_path)? {
            StableStatObservation::Absent => StableObservation::Absent,
            StableStatObservation::Unreadable => StableObservation::Unreadable,
            StableStatObservation::Present(meta, _) => StableObservation::Present(meta),
            StableStatObservation::ConcurrentlyMutated => StableObservation::ConcurrentlyMutated,
        },
    )
}

pub(super) fn observe_at_stable(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
    max_retries: usize,
) -> io::Result<Observation> {
    for _ in 0..=max_retries {
        match observe_at_once_stable(parent_fd, leaf, display_path)? {
            StableObservation::Absent => return Ok(Observation::Absent),
            StableObservation::Unreadable => return Ok(Observation::Unreadable),
            StableObservation::Present(meta) => return Ok(Observation::Present(meta)),
            StableObservation::ConcurrentlyMutated => continue,
        }
    }
    Ok(Observation::Unreadable)
}

pub(super) fn remove_child_tree_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> Result<(), ApplyError> {
    let st = match meta::fstatat_nofollow(parent_fd, leaf) {
        Err(err) if meta::is_absent_err(&err) => return Ok(()),
        Err(err) => return Err(at(display_path)(err)),
        Ok(st) => st,
    };
    if !st.is_dir() {
        if unsafe { libc::unlinkat(parent_fd, leaf.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if !meta::is_absent_err(&err) {
                return Err(at(display_path)(err));
            }
        }
        return Ok(());
    }
    let Some((dir_fd, mut orig_mode)) = open_dir_or_widen(
        || open_child_dir_nofollow(parent_fd, leaf, display_path),
        || make_child_dir_owner_rwx(parent_fd, leaf, display_path),
    )?
    else {
        return Ok(());
    };
    let loop_res = remove_dir_contents_fd(dir_fd.as_raw_fd(), display_path, false, &mut orig_mode);
    if let Some(mode) = orig_mode {
        if loop_res.is_err() {
            let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
        }
    }
    drop(dir_fd);
    loop_res?;
    if unsafe { libc::unlinkat(parent_fd, leaf.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(at(display_path)(err));
        }
    }
    Ok(())
}

/// Descriptor-relative rename inside a verified live root (used by `Slave::undo_rename_disk`).
///
/// Does not widen read-only ancestor or parent directories so permission-denied undo failures
/// preserve the caller's fallback handling (matching plain `fs::create_dir_all` + `fs::rename`,
/// while strictly anchored to `root` without path traversal from the root pathname).
pub(crate) fn rename_in_root(
    root: &meta::RootHandle,
    from_rel: &CanonicalPath,
    to_rel: &CanonicalPath,
) -> Result<(), ApplyError> {
    verify_live_root(root)?;
    if to_rel.is_root() || from_rel.is_root() {
        return Err(ApplyError::EscapesRoot);
    }
    let parts: Vec<&str> = to_rel
        .as_str()
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    let Some((&to_leaf_str, ancestors)) = parts.split_last() else {
        return Err(ApplyError::EscapesRoot);
    };
    let to_leaf =
        meta::c_string_from_bytes(to_leaf_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let mut to_parent_fd = root.dup_root_fd().map_err(at(root.display_root()))?;
    let mut cur_display = root.display_root().to_path_buf();
    let mut cur_rel = String::new();
    let mut created_parents: Vec<CanonicalPath> = Vec::new();
    for comp in ancestors {
        cur_rel.push('/');
        cur_rel.push_str(comp);
        let anc_canon =
            CanonicalPath::parse(&cur_rel).expect("prefix of valid CanonicalPath is canonical");
        let c_comp =
            meta::c_string_from_bytes(comp.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let next_display = cur_display.join(comp);
        match meta::open_dir_traverse_at(to_parent_fd.as_raw_fd(), &c_comp) {
            Ok(owned) => {
                to_parent_fd = owned;
                cur_display = next_display;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let rc = unsafe { libc::mkdirat(to_parent_fd.as_raw_fd(), c_comp.as_ptr(), 0o755) };
                if rc != 0 {
                    let mkdir_err = io::Error::last_os_error();
                    if mkdir_err.kind() != io::ErrorKind::AlreadyExists {
                        cleanup_empty_parents_at(root, &created_parents);
                        return Err(at(&next_display)(mkdir_err));
                    }
                } else {
                    created_parents.push(anc_canon);
                }
                match meta::open_dir_traverse_at(to_parent_fd.as_raw_fd(), &c_comp) {
                    Ok(owned) => {
                        to_parent_fd = owned;
                        cur_display = next_display;
                    }
                    Err(open_err) => {
                        cleanup_empty_parents_at(root, &created_parents);
                        return Err(at(&next_display)(open_err));
                    }
                }
            }
            Err(err) => {
                cleanup_empty_parents_at(root, &created_parents);
                return Err(at(&next_display)(err));
            }
        }
    }
    let (from_parent_fd, from_leaf) = match open_parent_for_mutation(root, from_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            cleanup_empty_parents_at(root, &created_parents);
            let from_display = canonical_to_host(root.display_root(), from_rel);
            return Err(at(&from_display)(io::Error::from(
                io::ErrorKind::NotFound,
            )));
        }
    };
    let to_display = canonical_to_host(root.display_root(), to_rel);
    if let Err(err) = renameat_fd(
        from_parent_fd.as_raw_fd(),
        &from_leaf,
        to_parent_fd.as_raw_fd(),
        &to_leaf,
    ) {
        cleanup_empty_parents_at(root, &created_parents);
        return Err(at(&to_display)(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::test_helpers::{atomic_put, remove_live, replace_live};
    use crate::apply::{
        DisplacedDisposition, Mutation, PreparedEntry, PreparedMutation, RootRole, TxOutcome,
        prepare_root,
    };

    fn with_umask<T>(mask: libc::mode_t, f: impl FnOnce() -> T) -> T {
        let old = unsafe { libc::umask(mask) };
        let out = f();
        unsafe { libc::umask(old) };
        out
    }

    fn mkdir_live(
        root: &Path,
        path: &CanonicalPath,
        meta: &FileMetadata,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<(), ApplyError> {
        let dir_meta = meta.as_dir().expect("mkdir_live requires Dir metadata");
        let handle = meta::RootHandle::open(root).map_err(at(root))?;
        let target = meta::RootedTarget::new(handle, path.clone());
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target,
            Mutation::ForceInstall(PreparedEntry::Dir(dir_meta)),
            DisplacedDisposition::DisposableTrash,
            defer,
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
    fn dir_sync_batch_bounds_fds_and_deduplicates_by_inode_across_rename_recreate() {
        let base = tempfile::tempdir().unwrap();
        let mut batch = DirSyncBatch::with_max_fds(4);

        // 1. Record 110 distinct directories and verify held FD count never exceeds max_fds.
        for i in 0..110 {
            let dir = base.path().join(format!("d{i}"));
            fs::create_dir(&dir).unwrap();
            let fd = open_dir_nofollow(&dir).unwrap();
            batch.record_fd(fd.as_raw_fd(), &dir).unwrap();
            assert!(
                batch.dirs.len() <= 4,
                "DirSyncBatch exceeded max_fds=4 at iteration {i}: {}",
                batch.dirs.len()
            );
            // Recording the same directory again must deduplicate by (dev, ino).
            let before = batch.dirs.len();
            batch.record_fd(fd.as_raw_fd(), &dir).unwrap();
            assert_eq!(batch.dirs.len(), before);
        }
        batch.sync_all().unwrap();
        assert_eq!(batch.dirs.len(), 0);

        // 2. Rename a directory away and recreate a new directory at the same pathname:
        //    both distinct inodes must be tracked separately without colliding on pathname,
        //    while re-recording the renamed original inode at its new path deduplicates.
        let slot = base.path().join("slot");
        let moved = base.path().join("slot_moved");
        fs::create_dir(&slot).unwrap();
        let fd_orig = open_dir_nofollow(&slot).unwrap();
        batch.record_fd(fd_orig.as_raw_fd(), &slot).unwrap();
        assert_eq!(batch.dirs.len(), 1);

        fs::rename(&slot, &moved).unwrap();
        let fd_moved = open_dir_nofollow(&moved).unwrap();
        batch.record_fd(fd_moved.as_raw_fd(), &moved).unwrap();
        assert_eq!(
            batch.dirs.len(),
            1,
            "same inode at a new pathname must deduplicate"
        );

        fs::create_dir(&slot).unwrap();
        let fd_new = open_dir_nofollow(&slot).unwrap();
        batch.record_fd(fd_new.as_raw_fd(), &slot).unwrap();
        assert_eq!(
            batch.dirs.len(),
            2,
            "distinct recreated inode at same pathname must be tracked separately"
        );

        batch.sync_all().unwrap();
        assert_eq!(batch.dirs.len(), 0);
    }
}
