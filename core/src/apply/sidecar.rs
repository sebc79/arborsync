use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind};
use crate::path::{
    CanonicalPath, RESERVED_CONFLICTS, conflict_sidecar_path, conflict_sidecar_path_raw,
    join_central,
};

use super::filesystem::{
    fchmod_fd_or_proc, is_not_empty_err, make_child_dir_owner_rwx, open_child_dir_nofollow,
    open_dir_or_widen, open_new_at_nofollow, open_nofollow_nonblock, open_or_create_subdir_fd,
    read_dir_names_fd, renameat_fd, sync_dir_fd, unique_tmp_name,
};
use super::{ApplyError, at, verify_live_root};

/// Outcome of rescuing a displaced entry into `.arborsync-conflicts/` and
/// conditionally reclaiming ONLY verified-rescued entries.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RescueReclaimOutcome {
    /// Every entry in the displaced target was verified rescued into
    /// `.arborsync-conflicts/` and conditionally reclaimed (empty-only
    /// `AT_REMOVEDIR` for directories; verified identity+content unlink for
    /// files/symlinks). Caller may remove the `.record`.
    Complete { sidecar_path: PathBuf },
    /// All encountered entries were rescued, but one or more concurrent
    /// additions or modifications remained unreclaimed and were preserved
    /// untouched in `displaced/`. Caller MUST retain the `.record`.
    Incomplete { sidecar_path: PathBuf },
}

fn stat_exact_eq(a: &meta::EntryStat, b: &meta::EntryStat) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime_ns() == b.mtime_ns()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

fn stat_matches_fast(cur: &meta::EntryStat, expected: &meta::EntryStat) -> bool {
    stat_exact_eq(cur, expected) && !meta::is_ctime_racy(cur.ctime(), cur.ctime_nsec())
}

fn relative_components_under<'a>(root: &Path, path: &'a Path) -> Result<Vec<&'a str>, ApplyError> {
    let rel = path.strip_prefix(root).map_err(|_| ApplyError::EscapesRoot)?;
    let mut comps = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or(ApplyError::EscapesRoot)?;
                comps.push(s);
            }
            Component::CurDir => {}
            _ => return Err(ApplyError::EscapesRoot),
        }
    }
    Ok(comps)
}

struct TempAt<'a> {
    dir_fd: &'a OwnedFd,
    name: Option<CString>,
}

impl Drop for TempAt<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

/// Copy `live` into a temp file under the sidecar's parent directory (strictly
/// anchored on `root`), hashing the exact bytes written while streaming (so an
/// external writer holding an open fd or hard link cannot cause a
/// filename/content hash mismatch), fsync, and atomically `renameat` to
/// `sidecar_for_hash(&actual_hash)`.
pub(crate) fn write_sidecar_hashed(
    root: &meta::RootHandle,
    live: &Path,
    kind: EntryKind,
    sidecar_for_hash: impl Fn(&ContentHash) -> PathBuf,
) -> Result<(PathBuf, ContentHash), ApplyError> {
    verify_live_root(root)?;
    if kind == EntryKind::Dir {
        return Ok((sidecar_for_hash(&ContentHash::ZERO), ContentHash::ZERO));
    }
    let probe = sidecar_for_hash(&ContentHash::ZERO);
    let parent_path = probe.parent().ok_or(ApplyError::EscapesRoot)?;
    let parent_comps = relative_components_under(root.display_root(), parent_path)?;
    let parent_fd = open_or_create_subdir_fd(root, &parent_comps)?;
    let tmp_name_str = unique_tmp_name(".sidecar-tmp-");
    let tmp_name_c =
        meta::c_string_from_bytes(tmp_name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let tmp_display = parent_path.join(&tmp_name_str);
    let mut dst = open_new_at_nofollow(parent_fd.as_raw_fd(), &tmp_name_c, &tmp_display)?;
    let mut tmp_guard = TempAt {
        dir_fd: &parent_fd,
        name: Some(tmp_name_c.clone()),
    };
    let mut hasher = blake3::Hasher::new();
    match kind {
        EntryKind::Symlink => {
            let target = fs::read_link(live).map_err(at(live))?;
            let bytes = target.as_os_str().as_bytes();
            hasher.update(bytes);
            dst.write_all(bytes).map_err(at(&tmp_display))?;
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
                dst.write_all(&buf[..n]).map_err(at(&tmp_display))?;
            }
        }
        EntryKind::Dir => unreachable!(),
    }
    dst.sync_all().map_err(at(&tmp_display))?;
    drop(dst);
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    let sidecar = sidecar_for_hash(&actual_hash);
    if sidecar.parent() != Some(parent_path) {
        return Err(at(&sidecar)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sidecar parent directory changed between hash probe and final path",
        )));
    }
    let final_name = sidecar.file_name().ok_or(ApplyError::EscapesRoot)?;
    let final_name_c =
        meta::c_string_from_bytes(final_name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    renameat_fd(
        parent_fd.as_raw_fd(),
        &tmp_name_c,
        parent_fd.as_raw_fd(),
        &final_name_c,
    )
    .map_err(at(&sidecar))?;
    tmp_guard.name = None;
    sync_dir_fd(parent_fd.as_raw_fd(), parent_path, None)?;
    Ok((sidecar, actual_hash))
}

/// Descriptor-relative counterpart to [`write_sidecar_hashed`]: reads the source
/// entry strictly via `(src_dir_fd, src_name)` without following symlinks or
/// traversing any host pathname, streams and hashes into a temp file under
/// `root.as_raw_fd()`, fsyncs, and atomically `renameat`s to `sidecar_for_hash`.
///
/// Returns `(sidecar_path, actual_hash, rescued_stat, stable_during_read)` so
/// callers can conditionally reclaim the source ONLY if it still matches the
/// exact rescued identity and content.
pub(super) fn write_sidecar_hashed_at(
    root: &meta::RootHandle,
    src_dir_fd: RawFd,
    src_name: &CStr,
    src_display: &Path,
    kind: EntryKind,
    sidecar_for_hash: impl Fn(&ContentHash) -> PathBuf,
) -> Result<(PathBuf, ContentHash, meta::EntryStat, bool), ApplyError> {
    verify_live_root(root)?;
    if kind == EntryKind::Dir {
        let st = meta::fstatat_nofollow(src_dir_fd, src_name).map_err(at(src_display))?;
        return Ok((
            sidecar_for_hash(&ContentHash::ZERO),
            ContentHash::ZERO,
            st,
            true,
        ));
    }
    let probe = sidecar_for_hash(&ContentHash::ZERO);
    let parent_path = probe.parent().ok_or(ApplyError::EscapesRoot)?;
    let parent_comps = relative_components_under(root.display_root(), parent_path)?;
    let parent_fd = open_or_create_subdir_fd(root, &parent_comps)?;
    let tmp_name_str = unique_tmp_name(".sidecar-tmp-");
    let tmp_name_c =
        meta::c_string_from_bytes(tmp_name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let tmp_display = parent_path.join(&tmp_name_str);
    let mut dst = open_new_at_nofollow(parent_fd.as_raw_fd(), &tmp_name_c, &tmp_display)?;
    let mut tmp_guard = TempAt {
        dir_fd: &parent_fd,
        name: Some(tmp_name_c.clone()),
    };
    let mut hasher = blake3::Hasher::new();
    let (rescued_st, stable_during_read) = match kind {
        EntryKind::Symlink => {
            let st_before =
                meta::fstatat_nofollow(src_dir_fd, src_name).map_err(at(src_display))?;
            if !st_before.is_symlink() {
                return Err(at(src_display)(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source entry is not a symlink",
                )));
            }
            let bytes = meta::readlinkat_confined(src_dir_fd, src_name, st_before.len())
                .map_err(at(src_display))?;
            let stable = meta::fstatat_nofollow(src_dir_fd, src_name)
                .is_ok_and(|st_after| st_after.is_symlink() && stat_exact_eq(&st_before, &st_after));
            hasher.update(&bytes);
            dst.write_all(&bytes).map_err(at(&tmp_display))?;
            (st_before, stable)
        }
        EntryKind::File => {
            let (mut src, st_before) =
                meta::open_regular_at_nofollow(src_dir_fd, src_name).map_err(at(src_display))?;
            let mut buf = [0u8; 64 * 1024];
            let mut read_len = 0u64;
            loop {
                let n = src.read(&mut buf).map_err(at(src_display))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                dst.write_all(&buf[..n]).map_err(at(&tmp_display))?;
                read_len += n as u64;
            }
            let st_after = meta::fstat_fd(src.as_raw_fd()).map_err(at(src_display))?;
            drop(src);
            let stable = read_len == st_before.len() && stat_exact_eq(&st_before, &st_after);
            (st_before, stable)
        }
        EntryKind::Dir => unreachable!(),
    };
    dst.sync_all().map_err(at(&tmp_display))?;
    drop(dst);
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    let sidecar = sidecar_for_hash(&actual_hash);
    if sidecar.parent() != Some(parent_path) {
        return Err(at(&sidecar)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sidecar parent directory changed between hash probe and final path",
        )));
    }
    let final_name = sidecar.file_name().ok_or(ApplyError::EscapesRoot)?;
    let final_name_c =
        meta::c_string_from_bytes(final_name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    renameat_fd(
        parent_fd.as_raw_fd(),
        &tmp_name_c,
        parent_fd.as_raw_fd(),
        &final_name_c,
    )
    .map_err(at(&sidecar))?;
    tmp_guard.name = None;
    sync_dir_fd(parent_fd.as_raw_fd(), parent_path, None)?;
    Ok((sidecar, actual_hash, rescued_st, stable_during_read))
}

#[cfg(test)]
fn write_sidecar(
    root: &meta::RootHandle,
    live: &Path,
    sidecar: &Path,
    kind: EntryKind,
) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let target = sidecar.to_path_buf();
    write_sidecar_hashed(root, live, kind, |_| target.clone())?;
    Ok(())
}

/// Conditionally unlink `(parent_fd, name)` ONLY if it still refers to the
/// exact rescued `(dev, ino)`, `expected_kind`, and (when stat changed or ctime
/// is racy) verified `expected_hash`. Returns `Ok(true)` when removed or
/// already absent, or `Ok(false)` when concurrently replaced or modified in
/// place (leaving the live occupant untouched).
fn reclaim_rescued_leaf_at(
    parent_fd: RawFd,
    name: &CStr,
    display: &Path,
    expected_kind: EntryKind,
    expected_st: &meta::EntryStat,
    expected_hash: ContentHash,
    stable_during_read: bool,
) -> Result<bool, ApplyError> {
    let st = match meta::fstatat_nofollow(parent_fd, name) {
        Ok(st) => st,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(err) => return Err(at(display)(err)),
    };
    if st.dev() != expected_st.dev()
        || st.ino() != expected_st.ino()
        || st.kind() != Some(expected_kind)
    {
        return Ok(false);
    }
    match expected_kind {
        EntryKind::File => {
            // Keep the regular file FD open throughout verification and
            // `unlinkat` so the kernel pins `(dev, ino)` against inode reuse.
            let (mut file, open_st) = match meta::open_regular_at_nofollow(parent_fd, name) {
                Ok(pair) => pair,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
                Err(err)
                    if err.kind() == io::ErrorKind::InvalidInput
                        || matches!(
                            err.raw_os_error(),
                            Some(libc::ELOOP | libc::EISDIR | libc::ENXIO | libc::EOPNOTSUPP)
                        ) =>
                {
                    return Ok(false);
                }
                Err(err) => return Err(at(display)(err)),
            };
            if open_st.dev() != expected_st.dev() || open_st.ino() != expected_st.ino() {
                return Ok(false);
            }
            if !stable_during_read || !stat_matches_fast(&open_st, expected_st) {
                let cur_hash = meta::hash_open_file(&mut file).map_err(at(display))?;
                let after_st = meta::fstat_fd(file.as_raw_fd()).map_err(at(display))?;
                if cur_hash != expected_hash || !stat_exact_eq(&open_st, &after_st) {
                    return Ok(false);
                }
            }
            match meta::fstatat_nofollow(parent_fd, name) {
                Ok(cur)
                    if cur.dev() == expected_st.dev()
                        && cur.ino() == expected_st.ino()
                        && cur.is_file() => {}
                Ok(_) => return Ok(false),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
                Err(err) => return Err(at(display)(err)),
            }
            if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Ok(true);
                }
                return Err(at(display)(err));
            }
            drop(file);
            Ok(true)
        }
        EntryKind::Symlink => {
            if !stable_during_read || !stat_matches_fast(&st, expected_st) {
                let bytes = match meta::readlinkat_confined(parent_fd, name, st.len()) {
                    Ok(bytes) => bytes,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
                    Err(err) if err.raw_os_error() == Some(libc::EINVAL) => return Ok(false),
                    Err(err) => return Err(at(display)(err)),
                };
                if meta::hash_bytes(&bytes) != expected_hash {
                    return Ok(false);
                }
                match meta::fstatat_nofollow(parent_fd, name) {
                    Ok(after)
                        if after.dev() == expected_st.dev()
                            && after.ino() == expected_st.ino()
                            && after.is_symlink() => {}
                    Ok(_) => return Ok(false),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
                    Err(err) => return Err(at(display)(err)),
                }
            }
            if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Ok(true);
                }
                return Err(at(display)(err));
            }
            Ok(true)
        }
        EntryKind::Dir => Ok(false),
    }
}

fn reclaim_special_leaf_at(
    parent_fd: RawFd,
    name: &CStr,
    display: &Path,
    expected_st: &meta::EntryStat,
) -> Result<bool, ApplyError> {
    match meta::fstatat_nofollow(parent_fd, name) {
        Ok(cur)
            if cur.dev() == expected_st.dev()
                && cur.ino() == expected_st.ino()
                && cur.kind().is_none() => {}
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(err) => return Err(at(display)(err)),
    }
    if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(true);
        }
        return Err(at(display)(err));
    }
    Ok(true)
}

const MAX_PINNED_WIDEN_FDS: usize = 4;

enum WidenSlot {
    Pinned {
        fd: OwnedFd,
        rel_c: Vec<CString>,
        dev: u64,
        ino: u64,
        orig_mode: u32,
    },
    Spilled {
        rel_c: Vec<CString>,
        dev: u64,
        ino: u64,
        orig_mode: u32,
    },
}

/// Bounded-FD widening stack for displaced directory recovery.
///
/// Caps pinned `OwnedFd`s at [`MAX_PINNED_WIDEN_FDS`] by spilling the oldest
/// pinned ancestor to a relative path + `(dev, ino)` identity. Directories
/// reclaimed via `AT_REMOVEDIR` are disarmed without chmod; any remaining
/// directories (on `ENOTEMPTY` or early error) have their original modes
/// restored deepest-first while all ancestors are still widened.
struct RecoveryWidenStack {
    source_dir_fd: RawFd,
    root_name_c: CString,
    entries: Vec<WidenSlot>,
    pinned_count: usize,
}

impl RecoveryWidenStack {
    fn new(source_dir_fd: RawFd, root_name_c: &CStr) -> Self {
        Self {
            source_dir_fd,
            root_name_c: root_name_c.to_owned(),
            entries: Vec::new(),
            pinned_count: 0,
        }
    }

    fn push_spilled(&mut self, rel_c: Vec<CString>, dev: u64, ino: u64, orig_mode: u32) {
        self.entries.push(WidenSlot::Spilled {
            rel_c,
            dev,
            ino,
            orig_mode,
        });
    }

    fn pin_top(&mut self, fd: OwnedFd) {
        while self.pinned_count >= MAX_PINNED_WIDEN_FDS {
            let Some(oldest) = self
                .entries
                .iter_mut()
                .find(|slot| matches!(slot, WidenSlot::Pinned { .. }))
            else {
                break;
            };
            let placeholder = WidenSlot::Spilled {
                rel_c: Vec::new(),
                dev: 0,
                ino: 0,
                orig_mode: 0,
            };
            let prev = std::mem::replace(oldest, placeholder);
            if let WidenSlot::Pinned {
                fd: old_fd,
                rel_c,
                dev,
                ino,
                orig_mode,
            } = prev
            {
                drop(old_fd);
                *oldest = WidenSlot::Spilled {
                    rel_c,
                    dev,
                    ino,
                    orig_mode,
                };
                self.pinned_count -= 1;
            }
        }
        if let Some(top) = self.entries.last_mut() {
            let placeholder = WidenSlot::Spilled {
                rel_c: Vec::new(),
                dev: 0,
                ino: 0,
                orig_mode: 0,
            };
            let prev = std::mem::replace(top, placeholder);
            match prev {
                WidenSlot::Spilled {
                    rel_c,
                    dev,
                    ino,
                    orig_mode,
                } => {
                    *top = WidenSlot::Pinned {
                        fd,
                        rel_c,
                        dev,
                        ino,
                        orig_mode,
                    };
                    self.pinned_count += 1;
                }
                WidenSlot::Pinned { .. } => {
                    *top = prev;
                    drop(fd);
                }
            }
        } else {
            drop(fd);
        }
    }

    fn disarm_top(&mut self) {
        if let Some(slot) = self.entries.pop() {
            if matches!(slot, WidenSlot::Pinned { .. }) {
                self.pinned_count -= 1;
            }
        }
    }

    fn restore_top(&mut self) {
        if let Some(slot) = self.entries.pop() {
            self.restore_slot(slot);
        }
    }

    fn restore_slot(&mut self, slot: WidenSlot) {
        match slot {
            WidenSlot::Pinned {
                fd,
                dev,
                ino,
                orig_mode,
                ..
            } => {
                self.pinned_count -= 1;
                if meta::fstat_fd(fd.as_raw_fd())
                    .is_ok_and(|st| st.is_dir() && st.dev() == dev && st.ino() == ino)
                {
                    let _ = fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode);
                }
            }
            WidenSlot::Spilled {
                rel_c,
                dev,
                ino,
                orig_mode,
            } => {
                if let Ok(fd) =
                    open_displaced_subdir_traverse(self.source_dir_fd, &self.root_name_c, &rel_c)
                {
                    if meta::fstat_fd(fd.as_raw_fd())
                        .is_ok_and(|st| st.is_dir() && st.dev() == dev && st.ino() == ino)
                    {
                        let _ = fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode);
                    }
                }
            }
        }
    }
}

impl Drop for RecoveryWidenStack {
    fn drop(&mut self) {
        while let Some(slot) = self.entries.pop() {
            self.restore_slot(slot);
        }
    }
}

fn open_displaced_subdir_traverse(
    source_dir_fd: RawFd,
    root_name_c: &CStr,
    rel_c: &[CString],
) -> io::Result<OwnedFd> {
    let mut cur = meta::open_dir_traverse_at(source_dir_fd, root_name_c)?;
    for comp in rel_c {
        cur = meta::open_dir_traverse_at(cur.as_raw_fd(), comp)?;
    }
    Ok(cur)
}

enum DisplacedParent<'a> {
    Borrowed(RawFd, &'a CStr),
    Owned(OwnedFd, &'a CStr),
}

impl<'a> DisplacedParent<'a> {
    fn raw_fd(&self) -> RawFd {
        match self {
            Self::Borrowed(fd, _) => *fd,
            Self::Owned(fd, _) => fd.as_raw_fd(),
        }
    }

    fn leaf(&self) -> &'a CStr {
        match self {
            Self::Borrowed(_, leaf) | Self::Owned(_, leaf) => leaf,
        }
    }
}

fn open_displaced_parent<'a>(
    source_dir_fd: RawFd,
    root_name_c: &'a CStr,
    rel_c: &'a [CString],
    display: &Path,
) -> Result<Option<DisplacedParent<'a>>, ApplyError> {
    let Some((leaf_c, ancestors)) = rel_c.split_last() else {
        return Ok(Some(DisplacedParent::Borrowed(source_dir_fd, root_name_c)));
    };
    match open_displaced_subdir_traverse(source_dir_fd, root_name_c, ancestors) {
        Ok(parent_fd) => Ok(Some(DisplacedParent::Owned(parent_fd, leaf_c.as_c_str()))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            Err(ApplyError::EscapesRoot)
        }
        Err(err) => Err(at(display)(err)),
    }
}

enum RescueFrame {
    EnterDir {
        /// Relative component names from `entry_name` down to this directory
        /// (empty for the displaced root directory itself).
        rel_c: Vec<CString>,
        display: PathBuf,
        canonical: Option<CanonicalPath>,
    },
    LeaveDir {
        rel_c: Vec<CString>,
        display: PathBuf,
        was_widened: bool,
    },
}

/// Descriptor-relative, FD-bounded rescue AND conditional reclamation of a
/// displaced entry `(source_dir_fd, entry_name)` into `{root}/.arborsync-conflicts/`.
///
/// Never performs a blind recursive delete:
/// - Files and symlinks are unlinked ONLY after their exact rescued bytes are
///   durable in `.arborsync-conflicts/` and their `(dev, ino)` + content still
///   match the rescued version.
/// - Directories are traversed lazily (O(1) open FDs regardless of sibling
///   breadth or nesting depth) and removed ONLY via atomic `AT_REMOVEDIR` when
///   genuinely empty. Any concurrently added or modified entry causes
///   [`RescueReclaimOutcome::Incomplete`] while preserving all unrescued data.
pub(super) fn rescue_and_reclaim_displaced_at(
    root: &meta::RootHandle,
    canonical_path: &CanonicalPath,
    source_dir_fd: RawFd,
    entry_name: &CStr,
    entry_display: &Path,
) -> Result<RescueReclaimOutcome, ApplyError> {
    rescue_and_reclaim_displaced_at_inner(
        root,
        canonical_path,
        source_dir_fd,
        entry_name,
        entry_display,
        |_| {},
        |_| {},
    )
}

fn rescue_and_reclaim_displaced_at_inner(
    root: &meta::RootHandle,
    canonical_path: &CanonicalPath,
    source_dir_fd: RawFd,
    entry_name: &CStr,
    entry_display: &Path,
    mut after_enumerate: impl FnMut(&Path),
    mut after_sidecar: impl FnMut(&Path),
) -> Result<RescueReclaimOutcome, ApplyError> {
    verify_live_root(root)?;
    let root_path = root.display_root();
    let st = meta::fstatat_nofollow(source_dir_fd, entry_name).map_err(at(entry_display))?;
    if st.is_symlink() {
        let (sidecar, hash, rescued_st, stable) = write_sidecar_hashed_at(
            root,
            source_dir_fd,
            entry_name,
            entry_display,
            EntryKind::Symlink,
            |hash| conflict_sidecar_path(root_path, canonical_path, hash),
        )?;
        after_sidecar(entry_display);
        let reclaimed = reclaim_rescued_leaf_at(
            source_dir_fd,
            entry_name,
            entry_display,
            EntryKind::Symlink,
            &rescued_st,
            hash,
            stable,
        )?;
        return Ok(if reclaimed {
            RescueReclaimOutcome::Complete {
                sidecar_path: sidecar,
            }
        } else {
            RescueReclaimOutcome::Incomplete {
                sidecar_path: sidecar,
            }
        });
    }
    if st.is_file() {
        let (sidecar, hash, rescued_st, stable) = write_sidecar_hashed_at(
            root,
            source_dir_fd,
            entry_name,
            entry_display,
            EntryKind::File,
            |hash| conflict_sidecar_path(root_path, canonical_path, hash),
        )?;
        after_sidecar(entry_display);
        let reclaimed = reclaim_rescued_leaf_at(
            source_dir_fd,
            entry_name,
            entry_display,
            EntryKind::File,
            &rescued_st,
            hash,
            stable,
        )?;
        return Ok(if reclaimed {
            RescueReclaimOutcome::Complete {
                sidecar_path: sidecar,
            }
        } else {
            RescueReclaimOutcome::Incomplete {
                sidecar_path: sidecar,
            }
        });
    }
    if st.is_dir() {
        let mut widen_stack = RecoveryWidenStack::new(source_dir_fd, entry_name);
        let mut stack = vec![RescueFrame::EnterDir {
            rel_c: Vec::new(),
            display: entry_display.to_path_buf(),
            canonical: Some(canonical_path.clone()),
        }];
        let mut any_incomplete = false;

        while let Some(frame) = stack.pop() {
            match frame {
                RescueFrame::EnterDir {
                    rel_c,
                    display,
                    canonical,
                } => {
                    let parent =
                        match open_displaced_parent(source_dir_fd, entry_name, &rel_c, &display) {
                            Ok(Some(parent)) => parent,
                            Ok(None) => continue,
                            Err(ApplyError::EscapesRoot) => {
                                any_incomplete = true;
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                    let opened = open_dir_or_widen(
                        || open_child_dir_nofollow(parent.raw_fd(), parent.leaf(), &display),
                        || make_child_dir_owner_rwx(parent.raw_fd(), parent.leaf(), &display),
                    );
                    drop(parent);
                    let (dir_fd, open_orig_mode) = match opened {
                        Ok(Some(pair)) => pair,
                        Ok(None) => continue,
                        Err(ApplyError::EscapesRoot) => {
                            any_incomplete = true;
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    let dir_st = meta::fstat_fd(dir_fd.as_raw_fd()).map_err(at(&display))?;
                    let was_widened = if let Some(orig_mode) = open_orig_mode {
                        widen_stack.push_spilled(
                            rel_c.clone(),
                            dir_st.dev(),
                            dir_st.ino(),
                            orig_mode,
                        );
                        true
                    } else {
                        let orig_mode = dir_st.mode() & 0o7777;
                        if (orig_mode & 0o700) != 0o700 {
                            fchmod_fd_or_proc(dir_fd.as_raw_fd(), orig_mode | 0o700)
                                .map_err(at(&display))?;
                            widen_stack.push_spilled(
                                rel_c.clone(),
                                dir_st.dev(),
                                dir_st.ino(),
                                orig_mode,
                            );
                            true
                        } else {
                            false
                        }
                    };

                    let mut names = read_dir_names_fd(dir_fd.as_raw_fd(), &display)?;
                    names.sort();
                    after_enumerate(&display);

                    let mut child_dirs: Vec<RescueFrame> = Vec::new();
                    for c_name in names {
                        let raw_bytes = c_name.as_bytes();
                        let name_os = OsStr::from_bytes(raw_bytes);
                        let child_display = display.join(name_os);
                        let child_st = match meta::fstatat_nofollow(dir_fd.as_raw_fd(), &c_name) {
                            Ok(st) => st,
                            Err(err) if meta::is_absent_err(&err) => continue,
                            Err(err) => return Err(at(&child_display)(err)),
                        };
                        let mut child_rel_c = rel_c.clone();
                        child_rel_c.push(c_name.clone());
                        let child_canonical = canonical.as_ref().and_then(|parent_canon| {
                            std::str::from_utf8(raw_bytes)
                                .ok()
                                .and_then(|s| join_central(parent_canon, s).ok())
                        });
                        if child_st.is_dir() {
                            // Lazy FD: do NOT open child directories here (0 FDs for siblings).
                            child_dirs.push(RescueFrame::EnterDir {
                                rel_c: child_rel_c,
                                display: child_display,
                                canonical: child_canonical,
                            });
                            continue;
                        }
                        let kind = if child_st.is_symlink() {
                            EntryKind::Symlink
                        } else if child_st.is_file() {
                            EntryKind::File
                        } else {
                            log::warn!(
                                "skipping special file {} during displaced conflict rescue",
                                child_display.display()
                            );
                            if !reclaim_special_leaf_at(
                                dir_fd.as_raw_fd(),
                                &c_name,
                                &child_display,
                                &child_st,
                            )? {
                                any_incomplete = true;
                            }
                            continue;
                        };
                        let sidecar_res = if let Some(child_canon) = child_canonical.as_ref() {
                            write_sidecar_hashed_at(
                                root,
                                dir_fd.as_raw_fd(),
                                &c_name,
                                &child_display,
                                kind,
                                |hash| conflict_sidecar_path(root_path, child_canon, hash),
                            )
                        } else {
                            let segs: Vec<&[u8]> =
                                child_rel_c.iter().map(|c| c.as_bytes()).collect();
                            write_sidecar_hashed_at(
                                root,
                                dir_fd.as_raw_fd(),
                                &c_name,
                                &child_display,
                                kind,
                                |hash| {
                                    conflict_sidecar_path_raw(
                                        root_path,
                                        canonical_path,
                                        &segs,
                                        hash,
                                    )
                                },
                            )
                        };
                        let (_, hash, rescued_st, stable) = match sidecar_res {
                            Ok(tuple) => tuple,
                            Err(ApplyError::Io { ref source, .. })
                                if source.kind() == io::ErrorKind::NotFound =>
                            {
                                continue;
                            }
                            Err(ApplyError::Io { ref source, .. })
                                if source.kind() == io::ErrorKind::InvalidInput
                                    || matches!(
                                        source.raw_os_error(),
                                        Some(libc::ELOOP | libc::EISDIR | libc::EINVAL)
                                    ) =>
                            {
                                any_incomplete = true;
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                        after_sidecar(&child_display);
                        if !reclaim_rescued_leaf_at(
                            dir_fd.as_raw_fd(),
                            &c_name,
                            &child_display,
                            kind,
                            &rescued_st,
                            hash,
                            stable,
                        )? {
                            any_incomplete = true;
                        }
                    }

                    // Release working directory FD before descending into children.
                    if was_widened {
                        widen_stack.pin_top(dir_fd);
                    } else {
                        drop(dir_fd);
                    }
                    stack.push(RescueFrame::LeaveDir {
                        rel_c,
                        display,
                        was_widened,
                    });
                    for child in child_dirs.into_iter().rev() {
                        stack.push(child);
                    }
                }
                RescueFrame::LeaveDir {
                    rel_c,
                    display,
                    was_widened,
                } => {
                    let parent =
                        match open_displaced_parent(source_dir_fd, entry_name, &rel_c, &display) {
                            Ok(Some(parent)) => parent,
                            Ok(None) => {
                                if was_widened {
                                    widen_stack.disarm_top();
                                }
                                continue;
                            }
                            Err(ApplyError::EscapesRoot) => {
                                any_incomplete = true;
                                if was_widened {
                                    widen_stack.restore_top();
                                }
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                    let rc = unsafe {
                        libc::unlinkat(
                            parent.raw_fd(),
                            parent.leaf().as_ptr(),
                            libc::AT_REMOVEDIR,
                        )
                    };
                    let rmdir_err = if rc == 0 {
                        None
                    } else {
                        Some(io::Error::last_os_error())
                    };
                    drop(parent);
                    match rmdir_err {
                        None => {
                            if was_widened {
                                widen_stack.disarm_top();
                            }
                        }
                        Some(err) if err.kind() == io::ErrorKind::NotFound => {
                            if was_widened {
                                widen_stack.disarm_top();
                            }
                        }
                        Some(err) if is_not_empty_err(&err) => {
                            any_incomplete = true;
                            if was_widened {
                                widen_stack.restore_top();
                            }
                        }
                        Some(err) => return Err(at(&display)(err)),
                    }
                }
            }
        }

        let sidecar_path = root_path.join(RESERVED_CONFLICTS);
        return Ok(if any_incomplete {
            RescueReclaimOutcome::Incomplete { sidecar_path }
        } else {
            RescueReclaimOutcome::Complete { sidecar_path }
        });
    }
    log::warn!(
        "skipping special displaced entry {} during conflict rescue",
        entry_display.display()
    );
    let reclaimed = reclaim_special_leaf_at(source_dir_fd, entry_name, entry_display, &st)?;
    let sidecar_path = root_path.join(RESERVED_CONFLICTS);
    Ok(if reclaimed {
        RescueReclaimOutcome::Complete { sidecar_path }
    } else {
        RescueReclaimOutcome::Incomplete { sidecar_path }
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::staging::snapshot_basis_rooted;

    #[test]
    fn fifo_and_symlink_safety_for_read_and_sidecar() {
        let base = tempfile::tempdir().unwrap();
        let root = meta::RootHandle::open(base.path()).unwrap();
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
        assert!(
            snapshot_basis_rooted(&meta::RootedTarget::new(
                root.clone(),
                CanonicalPath::parse("/pipe").unwrap(),
            ))
            .unwrap()
            .is_none()
        );
        let sidecar = base.path().join("conflicts/pipe--0000000000000000");
        assert!(write_sidecar(&root, &fifo, &sidecar, EntryKind::File).is_err());

        // write_sidecar with EntryKind::File must not follow a symlink.
        let secret = base.path().join("secret.txt");
        let link = base.path().join("link.txt");
        fs::write(&secret, b"secret").unwrap();
        symlink(&secret, &link).unwrap();
        let err = write_sidecar(&root, &link, &sidecar, EntryKind::File).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)
        ));

        // Atomic write_sidecar on a regular file succeeds and leaves no temp files behind.
        let sidecar_ok = base.path().join("conflicts/ok--0123456789abcdef");
        write_sidecar(&root, &secret, &sidecar_ok, EntryKind::File).unwrap();
        assert_eq!(fs::read(&sidecar_ok).unwrap(), b"secret");
        let entries: Vec<_> = fs::read_dir(base.path().join("conflicts"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    fn count_open_fds() -> Option<usize> {
        for dir in ["/dev/fd", "/proc/self/fd"] {
            if let Ok(rd) = fs::read_dir(dir) {
                return Some(rd.count());
            }
        }
        None
    }

    #[test]
    fn rescue_and_reclaim_preserves_concurrent_addition_and_completes_on_retry() {
        let base = tempfile::tempdir().unwrap();
        let root_path = base.path().join("checkout");
        let displaced_dir = root_path.join(".arborsync-tmp/displaced");
        let displaced_entry = displaced_dir.join("disp-dir.entry");
        fs::create_dir_all(&displaced_entry).unwrap();
        fs::write(displaced_entry.join("initial.txt"), b"initial-bytes").unwrap();

        let root = meta::RootHandle::open(&root_path).unwrap();
        let disp_fd = open_child_dir_nofollow(
            open_child_dir_nofollow(
                root.as_raw_fd(),
                c".arborsync-tmp",
                &root_path.join(".arborsync-tmp"),
            )
            .unwrap()
            .as_raw_fd(),
            c"displaced",
            &displaced_dir,
        )
        .unwrap();

        let late_file = displaced_entry.join("late-arrival.txt");
        let mut injected = false;
        let outcome1 = rescue_and_reclaim_displaced_at_inner(
            &root,
            &CanonicalPath::parse("/src/pkg").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-dir.entry",
            &displaced_entry,
            |dir| {
                if !injected && dir == displaced_entry {
                    injected = true;
                    fs::write(&late_file, b"concurrent-user-file").unwrap();
                }
            },
            |_| {},
        )
        .unwrap();

        assert!(
            matches!(outcome1, RescueReclaimOutcome::Incomplete { .. }),
            "concurrent file added after enumeration must return Incomplete, got {outcome1:?}"
        );
        // `initial.txt` was rescued and reclaimed, while `late-arrival.txt` MUST survive untouched!
        let sc_initial = conflict_sidecar_path(
            &root_path,
            &CanonicalPath::parse("/src/pkg/initial.txt").unwrap(),
            &meta::hash_bytes(b"initial-bytes"),
        );
        assert_eq!(fs::read(&sc_initial).unwrap(), b"initial-bytes");
        assert!(!displaced_entry.join("initial.txt").exists());
        assert_eq!(fs::read(&late_file).unwrap(), b"concurrent-user-file");

        // Second pass rescues `late-arrival.txt` and cleanly removes the now-empty directory.
        let outcome2 = rescue_and_reclaim_displaced_at(
            &root,
            &CanonicalPath::parse("/src/pkg").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-dir.entry",
            &displaced_entry,
        )
        .unwrap();
        assert!(matches!(outcome2, RescueReclaimOutcome::Complete { .. }));
        assert!(!displaced_entry.exists());
        let sc_late = conflict_sidecar_path(
            &root_path,
            &CanonicalPath::parse("/src/pkg/late-arrival.txt").unwrap(),
            &meta::hash_bytes(b"concurrent-user-file"),
        );
        assert_eq!(fs::read(&sc_late).unwrap(), b"concurrent-user-file");
    }

    #[test]
    fn rescue_and_reclaim_preserves_in_place_edited_file_and_completes_on_retry() {
        use std::fs::OpenOptions;

        let base = tempfile::tempdir().unwrap();
        let root_path = base.path().join("checkout");
        let displaced_dir = root_path.join(".arborsync-tmp/displaced");
        fs::create_dir_all(&displaced_dir).unwrap();
        let entry_path = displaced_dir.join("disp-file.entry");
        fs::write(&entry_path, b"version-one").unwrap();

        let root = meta::RootHandle::open(&root_path).unwrap();
        let disp_fd = open_child_dir_nofollow(
            open_child_dir_nofollow(
                root.as_raw_fd(),
                c".arborsync-tmp",
                &root_path.join(".arborsync-tmp"),
            )
            .unwrap()
            .as_raw_fd(),
            c"displaced",
            &displaced_dir,
        )
        .unwrap();

        let outcome1 = rescue_and_reclaim_displaced_at_inner(
            &root,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-file.entry",
            &entry_path,
            |_| {},
            |path| {
                // Same-length in-place overwrite right between sidecar write and reclaim!
                let mut f = OpenOptions::new().write(true).open(path).unwrap();
                f.write_all(b"version-two").unwrap();
                f.sync_all().unwrap();
            },
        )
        .unwrap();
        assert!(matches!(outcome1, RescueReclaimOutcome::Incomplete { .. }));
        assert_eq!(fs::read(&entry_path).unwrap(), b"version-two");
        let sc_v1 = conflict_sidecar_path(
            &root_path,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            &meta::hash_bytes(b"version-one"),
        );
        assert_eq!(fs::read(&sc_v1).unwrap(), b"version-one");

        // Retry rescues version-two and reclaims cleanly.
        let outcome2 = rescue_and_reclaim_displaced_at(
            &root,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-file.entry",
            &entry_path,
        )
        .unwrap();
        assert!(matches!(outcome2, RescueReclaimOutcome::Complete { .. }));
        assert!(!entry_path.exists());
        let sc_v2 = conflict_sidecar_path(
            &root_path,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            &meta::hash_bytes(b"version-two"),
        );
        assert_eq!(fs::read(&sc_v2).unwrap(), b"version-two");
    }

    #[test]
    fn rescue_and_reclaim_handles_110_wide_sibling_subdirs_with_constant_fds_and_spilled_widening()
    {
        use std::fs::Permissions;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let base = tempfile::tempdir().unwrap();
        let root_path = base.path().join("checkout");
        let displaced_dir = root_path.join(".arborsync-tmp/displaced");
        let wide_entry = displaced_dir.join("disp-wide.entry");
        fs::create_dir_all(&wide_entry).unwrap();

        for i in 0..115usize {
            let sub = wide_entry.join(format!("sub-{i:03}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join("f.txt"), format!("payload-{i:03}")).unwrap();
            if i % 5 == 0 {
                fs::set_permissions(&sub, Permissions::from_mode(0o555)).unwrap();
            } else if i % 7 == 0 && unsafe { libc::geteuid() } != 0 {
                fs::set_permissions(&sub, Permissions::from_mode(0o000)).unwrap();
            }
        }

        let root = meta::RootHandle::open(&root_path).unwrap();
        let disp_fd = open_child_dir_nofollow(
            open_child_dir_nofollow(
                root.as_raw_fd(),
                c".arborsync-tmp",
                &root_path.join(".arborsync-tmp"),
            )
            .unwrap()
            .as_raw_fd(),
            c"displaced",
            &displaced_dir,
        )
        .unwrap();

        let baseline_fds = count_open_fds();
        let mut peak_delta = 0usize;
        let outcome = rescue_and_reclaim_displaced_at_inner(
            &root,
            &CanonicalPath::parse("/src/wide").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-wide.entry",
            &wide_entry,
            |_| {
                if let (Some(base_n), Some(cur_n)) = (baseline_fds, count_open_fds()) {
                    peak_delta = peak_delta.max(cur_n.saturating_sub(base_n));
                }
            },
            |_| {},
        )
        .unwrap();
        assert!(matches!(outcome, RescueReclaimOutcome::Complete { .. }));
        assert!(!wide_entry.exists());
        if baseline_fds.is_some() {
            assert!(
                peak_delta <= 16,
                "expected O(1) FD delta while traversing 115 sibling dirs, observed peak delta {peak_delta}"
            );
        }
        for i in [0usize, 5, 7, 57, 114] {
            let body = format!("payload-{i:03}");
            let sc = conflict_sidecar_path(
                &root_path,
                &CanonicalPath::parse(&format!("/src/wide/sub-{i:03}/f.txt")).unwrap(),
                &meta::hash_bytes(body.as_bytes()),
            );
            assert_eq!(fs::read(&sc).unwrap(), body.as_bytes());
        }

        // Also verify deep read-only nesting (> MAX_PINNED_WIDEN_FDS) restores ALL
        // spilled ancestor modes when the deepest dir stays Incomplete.
        let deep_entry = displaced_dir.join("disp-deep.entry");
        let mut cur = deep_entry.clone();
        let mut levels = Vec::new();
        fs::create_dir(&cur).unwrap();
        levels.push(cur.clone());
        for depth in 0..7 {
            cur = cur.join(format!("d{depth}"));
            fs::create_dir(&cur).unwrap();
            levels.push(cur.clone());
        }
        fs::write(cur.join("seed.txt"), b"seed").unwrap();
        for dir in levels.iter().rev() {
            fs::set_permissions(dir, Permissions::from_mode(0o555)).unwrap();
        }
        let mut injected = false;
        let deep_outcome = rescue_and_reclaim_displaced_at_inner(
            &root,
            &CanonicalPath::parse("/src/deep").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-deep.entry",
            &deep_entry,
            |dir| {
                if !injected && dir == cur {
                    injected = true;
                    fs::write(dir.join("late.txt"), b"late-deep").unwrap();
                }
            },
            |_| {},
        )
        .unwrap();
        assert!(matches!(
            deep_outcome,
            RescueReclaimOutcome::Incomplete { .. }
        ));
        // Every single ancestor (including spilled ones) must have mode 0o555 restored.
        for dir in &levels {
            assert_eq!(
                fs::symlink_metadata(dir).unwrap().mode() & 0o777,
                0o555,
                "spilled widened dir {} must have 0o555 restored",
                dir.display()
            );
        }
        // Second pass rescues `late.txt` and cleans up the whole read-only chain.
        let deep_outcome2 = rescue_and_reclaim_displaced_at(
            &root,
            &CanonicalPath::parse("/src/deep").unwrap(),
            disp_fd.as_raw_fd(),
            c"disp-deep.entry",
            &deep_entry,
        )
        .unwrap();
        assert!(matches!(
            deep_outcome2,
            RescueReclaimOutcome::Complete { .. }
        ));
        assert!(!deep_entry.exists());
    }
}
