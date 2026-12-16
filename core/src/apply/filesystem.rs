use std::collections::BTreeSet;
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
use crate::path::{CanonicalPath, RESERVED_TMP, is_reserved_root_entry, join_central};

use super::{ApplyError, apply_err_into_io, at};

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

pub(super) fn sync_dir(dir: &Path, defer: Option<&mut DirSyncBatch>) -> Result<(), ApplyError> {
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

pub(super) fn sync_parent(
    path: &Path,
    defer: Option<&mut DirSyncBatch>,
) -> Result<(), ApplyError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent, defer),
        _ => Ok(()),
    }
}

pub(super) struct WidenParentGuard {
    dir_fd: OwnedFd,
    orig_mode: u32,
}

impl WidenParentGuard {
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
        let _ = unsafe { libc::fchmod(self.dir_fd.as_raw_fd(), self.orig_mode as libc::mode_t) };
    }
}

pub(super) fn widen_parent(path: &Path) -> Result<Option<WidenParentGuard>, ApplyError> {
    path.parent()
        .map(WidenParentGuard::widen_if_needed)
        .transpose()
        .map(Option::flatten)
}

pub(super) fn set_symlink_mtime(path: &Path, mtime_ns: i64) -> Result<(), ApplyError> {
    let mtime = file_time(mtime_ns);
    filetime::set_symlink_file_times(path, mtime, mtime).map_err(at(path))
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

pub(super) fn observe_path_stable(path: &Path, max_retries: usize) -> io::Result<Observation> {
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

pub(super) fn cleanup_empty_parents(created_parents: &[PathBuf]) {
    for dir in created_parents.iter().rev() {
        let _widen = widen_parent(dir).ok().flatten();
        let _ = fs::remove_dir(dir);
    }
}

pub(super) fn restore_entry_meta(target: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    match *meta {
        FileMetadata::Symlink(sym) => set_symlink_mtime(target, sym.mtime_ns()),
        FileMetadata::File(_) | FileMetadata::Dir(_) => apply_mode_and_mtime(target, meta),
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

/// Returns `Ok(true)` iff `dir` is an existing real directory (not a symlink or
/// non-directory) containing no children outside `RESERVED_TMP` and
/// `RESERVED_CONFLICTS`.
pub(super) fn dir_is_empty_ignoring_reserved(dir: &Path) -> Result<bool, ApplyError> {
    let opened = match open_dir_or_widen(|| open_dir_nofollow(dir), || make_dir_owner_rwx(dir)) {
        Ok(Some(pair)) => pair,
        Ok(None) | Err(ApplyError::EscapesRoot) => return Ok(false),
        Err(err) => return Err(err),
    };
    let (dir_fd, orig_mode) = opened;
    let names = read_dir_names_fd(dir_fd.as_raw_fd(), dir);
    if let Some(mode) = orig_mode {
        let _ = unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode as libc::mode_t) };
    }
    let has_non_reserved = names?.into_iter().any(|c_name| {
        !OsStr::from_bytes(c_name.as_bytes())
            .to_str()
            .is_some_and(is_reserved_root_entry)
    });
    Ok(!has_non_reserved)
}

pub(super) fn ensure_parents_for_mutation(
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

/// Create `dir` and any missing intermediate parents: intermediate parents are
/// created with `0o755` (never with a restrictive leaf mode like `0o555`), and
/// `dir` itself receives `mode` so umask does not win over an announced mode.
pub(super) fn create_dir_all_with_mode(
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
/// `O_NOFOLLOW | O_DIRECTORY` descriptor via `dup` + `fdopendir` + `readdir`,
/// eliminating any path-re-resolution TOCTOU window.
pub(super) fn read_dir_names_fd(
    dir_fd: RawFd,
    display_path: &Path,
) -> Result<Vec<CString>, ApplyError> {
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

pub(super) fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, ApplyError> {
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

pub(super) fn open_new_nofollow(path: &Path) -> Result<File, ApplyError> {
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

pub(super) fn apply_mode_and_mtime(path: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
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

pub(super) fn tmp_path(root: &Path, prefix: &str) -> Result<PathBuf, ApplyError> {
    let dir = root.join(RESERVED_TMP);
    fs::create_dir_all(&dir).map_err(at(&dir))?;
    Ok(dir.join(unique_tmp_name(prefix)))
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
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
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
}
