use std::ffi::{CStr, OsStr};
#[cfg(test)]
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
#[cfg(test)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use crate::meta::{self, EntryKind, FileMetadata, VerifiedMetadata};
use crate::path::{CanonicalPath, canonical_to_host};

use super::displacement::{
    DisplacedDisposition, DisplacedEntry, move_to_displaced_with_record,
};
#[cfg(test)]
use super::filesystem::{dir_is_empty, kind_from_metadata, mtime_ns_from_md, observe_path_once_stable};
use super::filesystem::{
    MutationParent, StableObservation, WidenParentGuard, apply_mode_and_mtime_at,
    apply_mode_and_mtime_fd, chmod_child_nofollow, cleanup_empty_parents_at, dir_is_empty_at,
    exchange_at_with_dir_widen, is_exists_err, is_not_empty_err, observe_at_once_stable,
    open_child_dir_nofollow, open_parent_for_mutation, read_dir_names_fd,
    rename_noreplace_at_with_dir_widen, restore_entry_meta_at, sync_dir_fd,
};
use super::recovery::{TargetSlotStateAt, is_obstructed_ancestor_io, probe_target_slot_at};
use super::staging::StagedEntry;
use super::{ApplyError, ExpectedEntry, RollbackError, apply_err_into_io};

/// Captured inode + content/metadata identity of a live entry installed or
/// modified by a mutation. Verified during commit postcondition checking and
/// rollback (after isolating the entry where possible) so neither replacement
/// nor in-place mutation by a concurrent external writer is ever clobbered or
/// discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetIdentity {
    dev: u64,
    ino: u64,
    kind: EntryKind,
    expected: Option<ExpectedEntry>,
    ctime: Option<(i64, i64)>,
    nlink: Option<u64>,
    ctime_racy: bool,
}

impl TargetIdentity {
    pub(super) fn new(
        dev: u64,
        ino: u64,
        kind: EntryKind,
        expected: Option<ExpectedEntry>,
    ) -> Self {
        Self {
            dev,
            ino,
            kind,
            expected,
            ctime: None,
            nlink: None,
            ctime_racy: true,
        }
    }

    pub(super) fn dev_ino(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    pub(super) fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }

    /// Fast `lstat`-only check used by `ValidatedMutation::verify_postcondition`
    /// and rollback pre-checks: verifies `(dev, ino)` and `EntryKind` for all
    /// entry kinds, `size` / `mtime_ns` / `mode` for regular files,
    /// `size` / `mtime_ns` for symlinks, and permission bits (`mode & 0o7777`)
    /// for directories (while allowing directory `mtime_ns` changes caused by
    /// child entries).
    pub(super) fn matches_live_stat_entry(&self, st: &meta::EntryStat) -> bool {
        if !self.matches_inode_entry(st) {
            return false;
        }
        match (self.kind, &self.expected) {
            (EntryKind::File, Some(ExpectedEntry::Exact(FileMetadata::File(exp)))) => {
                st.len() == exp.size()
                    && st.mtime_ns() == exp.mtime_ns()
                    && (st.mode() & 0o7777) == (exp.mode() & 0o7777)
            }
            (EntryKind::Symlink, Some(ExpectedEntry::Exact(FileMetadata::Symlink(exp)))) => {
                st.len() == exp.size() && st.mtime_ns() == exp.mtime_ns()
            }
            (EntryKind::Dir, Some(ExpectedEntry::Dir { mode })) => {
                (st.mode() & 0o7777) == (*mode & 0o7777)
            }
            (EntryKind::Dir, Some(ExpectedEntry::DirExact { mode, dev, ino })) => {
                st.dev() == *dev && st.ino() == *ino && (st.mode() & 0o7777) == (*mode & 0o7777)
            }
            (_, Some(_)) => false,
            (_, None) => true,
        }
    }

    pub(super) fn verify_live_for_commit_at(
        &self,
        parent_fd: RawFd,
        leaf: &CStr,
        display_path: &Path,
        st: &meta::EntryStat,
    ) -> io::Result<bool> {
        if !self.matches_live_stat_entry(st) {
            return Ok(false);
        }
        if self.kind == EntryKind::Dir {
            return Ok(true);
        }
        let change_indicator_changed = self
            .ctime
            .is_none_or(|c| c != (st.ctime(), st.ctime_nsec()))
            || self.nlink.is_none_or(|n| n != st.nlink());
        let racy_small_file = self.kind == EntryKind::File
            && st.len() <= meta::COARSE_CTIME_REVERIFY_MAX_LEN
            && self.ctime_racy;
        let racy_delayed_large_file = self.kind == EntryKind::File
            && st.len() > meta::COARSE_CTIME_REVERIFY_MAX_LEN
            && self.ctime_racy
            && self
                .ctime
                .is_none_or(|c| meta::coarse_tick_passed(c.0, c.1));
        let racy_symlink = self.kind == EntryKind::Symlink && self.ctime_racy;
        if change_indicator_changed
            || racy_small_file
            || racy_delayed_large_file
            || racy_symlink
        {
            return self.matches_entry_verified_at(parent_fd, leaf, display_path, None, false);
        }
        Ok(true)
    }

    pub(super) fn from_entry_stat_and_expected(
        st: &meta::EntryStat,
        expected: Option<ExpectedEntry>,
    ) -> io::Result<Self> {
        Self::from_entry_stat_and_expected_with_racy(st, expected, false)
    }

    pub(super) fn from_entry_stat_and_expected_with_racy(
        st: &meta::EntryStat,
        expected: Option<ExpectedEntry>,
        before_racy: bool,
    ) -> io::Result<Self> {
        let kind = st
            .kind()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unsupported entry kind"))?;
        let ctime = (st.ctime(), st.ctime_nsec());
        Ok(Self {
            dev: st.dev(),
            ino: st.ino(),
            kind,
            expected,
            ctime: Some(ctime),
            nlink: Some(st.nlink()),
            ctime_racy: before_racy || meta::is_ctime_racy(ctime.0, ctime.1),
        })
    }

    pub(super) fn of_dir_fd(fd: RawFd) -> io::Result<Self> {
        let st = meta::fstat_fd(fd)?;
        if !st.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected directory for TargetIdentity::of_dir_fd",
            ));
        }
        Self::from_entry_stat_and_expected(&st, Some(ExpectedEntry::Dir { mode: st.mode() }))
    }

    pub(super) fn of_dir_at(parent_fd: RawFd, leaf: &CStr) -> io::Result<Self> {
        let st = meta::fstatat_nofollow(parent_fd, leaf)?;
        if !st.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected directory for TargetIdentity::of_dir_at",
            ));
        }
        Self::from_entry_stat_and_expected(&st, Some(ExpectedEntry::Dir { mode: st.mode() }))
    }

    pub(super) fn for_staged(
        staged: &StagedEntry,
        meta: &FileMetadata,
    ) -> Result<(Self, FileMetadata), ApplyError> {
        let st = staged.verify_identity()?;
        debug_assert_eq!((st.dev(), st.ino()), (staged.dev(), staged.ino()));
        let kind = staged.kind();
        let (expected, actual_meta) = match *meta {
            FileMetadata::File(file) => {
                if kind != EntryKind::File || st.len() != file.size() {
                    return Err(ApplyError::ContentMismatch);
                }
                let actual =
                    FileMetadata::file(st.len(), st.mtime_ns(), st.mode(), file.content_hash());
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Symlink(sym) => {
                if kind != EntryKind::Symlink || st.len() != sym.size() {
                    return Err(ApplyError::ContentMismatch);
                }
                let actual = sym.with_mtime(st.mtime_ns()).into_file_metadata();
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Dir(_) => {
                if kind != EntryKind::Dir {
                    return Err(ApplyError::ContentMismatch);
                }
                (ExpectedEntry::Dir { mode: st.mode() }, meta.clone())
            }
        };
        let ctime = (st.ctime(), st.ctime_nsec());
        Ok((
            Self {
                dev: st.dev(),
                ino: st.ino(),
                kind,
                expected: Some(expected),
                ctime: Some(ctime),
                nlink: Some(st.nlink()),
                ctime_racy: meta::is_ctime_racy(ctime.0, ctime.1),
            },
            actual_meta,
        ))
    }

    pub(super) fn of_entry_verified_at(
        parent_fd: RawFd,
        leaf: &CStr,
        display_path: &Path,
    ) -> io::Result<Self> {
        let st = meta::fstatat_nofollow(parent_fd, leaf)?;
        let kind = st
            .kind()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unsupported entry kind"))?;
        let ctime = (st.ctime(), st.ctime_nsec());
        let before_racy = meta::is_ctime_racy(ctime.0, ctime.1);
        let expected = if kind == EntryKind::Dir {
            Some(ExpectedEntry::Dir { mode: st.mode() })
        } else {
            match observe_at_once_stable(parent_fd, leaf, display_path)? {
                StableObservation::Present(v) => Some(ExpectedEntry::from_meta(v.as_meta())),
                StableObservation::Absent
                | StableObservation::Unreadable
                | StableObservation::ConcurrentlyMutated => None,
            }
        };
        Ok(Self {
            dev: st.dev(),
            ino: st.ino(),
            kind,
            expected,
            ctime: Some(ctime),
            nlink: Some(st.nlink()),
            ctime_racy: before_racy,
        })
    }

    pub(super) fn refresh_after_install_at(
        &mut self,
        root: &meta::RootHandle,
        target_rel: &CanonicalPath,
    ) {
        let st = if target_rel.is_root() {
            match meta::fstat_fd(root.as_raw_fd()) {
                Ok(st) => st,
                Err(_) => return,
            }
        } else {
            match root.open_parent_confined(target_rel) {
                Ok(meta::RootedParent::Entry { parent_fd, leaf }) => {
                    match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                        Ok(st) => st,
                        Err(_) => return,
                    }
                }
                _ => return,
            }
        };
        if !self.matches_inode_entry(&st) {
            return;
        }
        if self.kind == EntryKind::Dir {
            self.expected = Some(ExpectedEntry::Dir { mode: st.mode() });
        } else if !self.matches_live_stat_entry(&st) {
            return;
        }
        let ctime = (st.ctime(), st.ctime_nsec());
        self.ctime = Some(ctime);
        self.nlink = Some(st.nlink());
        self.ctime_racy = self.ctime_racy || meta::is_ctime_racy(ctime.0, ctime.1);
    }

    pub(super) fn refresh_after_meta_update_at(
        &mut self,
        root: &meta::RootHandle,
        target_rel: &CanonicalPath,
        new_meta: &FileMetadata,
    ) -> io::Result<()> {
        let st = if target_rel.is_root() {
            meta::fstat_fd(root.as_raw_fd())?
        } else {
            match root.open_parent_confined(target_rel)? {
                meta::RootedParent::Entry { parent_fd, leaf } => {
                    meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf)?
                }
                _ => return Ok(()),
            }
        };
        if !self.matches_inode_entry(&st) {
            return Ok(());
        }
        self.expected = Some(match *new_meta {
            FileMetadata::Dir(_) => ExpectedEntry::Dir { mode: st.mode() },
            FileMetadata::File(file) => ExpectedEntry::Exact(FileMetadata::file(
                file.size(),
                st.mtime_ns(),
                st.mode(),
                file.content_hash(),
            )),
            FileMetadata::Symlink(sym) => {
                ExpectedEntry::Exact(sym.with_mtime(st.mtime_ns()).into_file_metadata())
            }
        });
        let ctime = (st.ctime(), st.ctime_nsec());
        self.ctime = Some(ctime);
        self.nlink = Some(st.nlink());
        self.ctime_racy = self.ctime_racy || meta::is_ctime_racy(ctime.0, ctime.1);
        Ok(())
    }

    fn matches_inode_entry(&self, st: &meta::EntryStat) -> bool {
        st.dev() == self.dev && st.ino() == self.ino && st.kind() == Some(self.kind)
    }

    pub(super) fn matches_entry_verified_at(
        &self,
        parent_fd: RawFd,
        leaf: &CStr,
        display_path: &Path,
        orig_dir_mode: Option<u32>,
        require_empty_dir: bool,
    ) -> io::Result<bool> {
        let st = match meta::fstatat_nofollow(parent_fd, leaf) {
            Ok(st) => st,
            Err(err) if meta::is_absent_err(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
        if !self.matches_inode_entry(&st) {
            return Ok(false);
        }
        if self.kind == EntryKind::Dir {
            if require_empty_dir {
                match dir_is_empty_at(parent_fd, leaf, display_path) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(err) => return Err(apply_err_into_io(err)),
                }
            }
            if let Some(expected) = &self.expected {
                let effective_mode = orig_dir_mode.unwrap_or_else(|| st.mode());
                let verified = VerifiedMetadata::from_disk(FileMetadata::directory(
                    st.mtime_ns(),
                    effective_mode,
                ));
                return Ok(expected.matches_with_identity(
                    &verified,
                    Some(meta::FileIdentity::from_stat(&st)),
                ));
            }
            return Ok(true);
        }
        let Some(expected) = &self.expected else {
            return Ok(true);
        };
        if self.kind == EntryKind::File && (st.mode() & 0o400) == 0 {
            let orig_mode = st.mode();
            let widened = (orig_mode & 0o7777) | 0o400;
            chmod_child_nofollow(parent_fd, leaf, widened, display_path)
                .map_err(apply_err_into_io)?;
            let obs_res = observe_at_once_stable(parent_fd, leaf, display_path);
            let _ = chmod_child_nofollow(parent_fd, leaf, orig_mode, display_path);
            return Ok(match obs_res? {
                StableObservation::Present(v) => match v.as_meta() {
                    FileMetadata::File(file) => {
                        let restored = VerifiedMetadata::from_disk(
                            file.with_mode(orig_mode).into_file_metadata(),
                        );
                        expected.matches(&restored)
                    }
                    _ => false,
                },
                StableObservation::Absent
                | StableObservation::Unreadable
                | StableObservation::ConcurrentlyMutated => false,
            });
        }
        Ok(match observe_at_once_stable(parent_fd, leaf, display_path)? {
            StableObservation::Present(v) => expected.matches(&v),
            StableObservation::Absent
            | StableObservation::Unreadable
            | StableObservation::ConcurrentlyMutated => false,
        })
    }

    #[cfg(test)]
    pub(super) fn matches_live_stat(&self, md: &fs::Metadata) -> bool {
        if !self.matches_inode(md) {
            return false;
        }
        match (self.kind, &self.expected) {
            (EntryKind::File, Some(ExpectedEntry::Exact(FileMetadata::File(exp)))) => {
                md.len() == exp.size()
                    && mtime_ns_from_md(md) == exp.mtime_ns()
                    && (md.mode() & 0o7777) == (exp.mode() & 0o7777)
            }
            (EntryKind::Symlink, Some(ExpectedEntry::Exact(FileMetadata::Symlink(exp)))) => {
                md.len() == exp.size() && mtime_ns_from_md(md) == exp.mtime_ns()
            }
            (EntryKind::Dir, Some(ExpectedEntry::Dir { mode })) => {
                (md.mode() & 0o7777) == (*mode & 0o7777)
            }
            (EntryKind::Dir, Some(ExpectedEntry::DirExact { mode, dev, ino })) => {
                md.dev() == *dev && md.ino() == *ino && (md.mode() & 0o7777) == (*mode & 0o7777)
            }
            (_, Some(_)) => false,
            (_, None) => true,
        }
    }

    /// Commit-time live verification of an installed or modified entry.
    ///
    /// - Directories: `(dev, ino)`, kind, and permission bits are checked via
    ///   [`Self::matches_live_stat`] (ignoring `mtime_ns`/`ctime`/`nlink`
    ///   changes from concurrent child entries).
    /// - Regular files and symlinks: checks [`Self::matches_live_stat`] first,
    ///   then falls back to full content/metadata verification via
    ///   [`Self::matches_path_verified`] whenever `ctime` or `nlink` changed,
    ///   or when a small regular file (`<= COARSE_CTIME_REVERIFY_MAX_LEN`), a
    ///   delayed large regular file (`> COARSE_CTIME_REVERIFY_MAX_LEN` once
    ///   [`meta::coarse_tick_passed`] is true), or a symlink had a racy `ctime`
    ///   at observation/install time.
    #[cfg(test)]
    pub(super) fn verify_live_for_commit(
        &self,
        path: &Path,
        md: &fs::Metadata,
    ) -> io::Result<bool> {
        if !self.matches_live_stat(md) {
            return Ok(false);
        }
        if self.kind == EntryKind::Dir {
            return Ok(true);
        }
        let change_indicator_changed = self
            .ctime
            .is_none_or(|c| c != (md.ctime(), md.ctime_nsec()))
            || self.nlink.is_none_or(|n| n != md.nlink());
        let racy_small_file = self.kind == EntryKind::File
            && md.len() <= meta::COARSE_CTIME_REVERIFY_MAX_LEN
            && self.ctime_racy;
        let racy_delayed_large_file = self.kind == EntryKind::File
            && md.len() > meta::COARSE_CTIME_REVERIFY_MAX_LEN
            && self.ctime_racy
            && self
                .ctime
                .is_none_or(|c| meta::coarse_tick_passed(c.0, c.1));
        let racy_symlink = self.kind == EntryKind::Symlink && self.ctime_racy;
        if change_indicator_changed
            || racy_small_file
            || racy_delayed_large_file
            || racy_symlink
        {
            return self.matches_path_verified(path, None, false);
        }
        Ok(true)
    }

    pub(super) fn expected_file_meta(&self) -> Option<FileMetadata> {
        match self.expected.as_ref()? {
            ExpectedEntry::Exact(meta) => Some(meta.clone()),
            ExpectedEntry::Dir { mode } | ExpectedEntry::DirExact { mode, .. } => {
                Some(FileMetadata::directory(0, *mode))
            }
            ExpectedEntry::ExactNode(_) => None,
        }
    }

    #[cfg(test)]
    pub(super) fn from_metadata_and_expected(
        md: &fs::Metadata,
        expected: Option<ExpectedEntry>,
    ) -> io::Result<Self> {
        Self::from_metadata_and_expected_with_racy(md, expected, false)
    }

    #[cfg(test)]
    pub(super) fn from_metadata_and_expected_with_racy(
        md: &fs::Metadata,
        expected: Option<ExpectedEntry>,
        before_racy: bool,
    ) -> io::Result<Self> {
        let ctime = (md.ctime(), md.ctime_nsec());
        Ok(Self {
            dev: md.dev(),
            ino: md.ino(),
            kind: kind_from_metadata(md)?,
            expected,
            ctime: Some(ctime),
            nlink: Some(md.nlink()),
            ctime_racy: before_racy || meta::is_ctime_racy(ctime.0, ctime.1),
        })
    }

    #[cfg(test)]
    pub(super) fn of_path_verified(path: &Path) -> io::Result<Self> {
        let md = fs::symlink_metadata(path)?;
        let kind = kind_from_metadata(&md)?;
        let ctime = (md.ctime(), md.ctime_nsec());
        let before_racy = meta::is_ctime_racy(ctime.0, ctime.1);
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
            ctime: Some(ctime),
            nlink: Some(md.nlink()),
            ctime_racy: before_racy,
        })
    }

    #[cfg(test)]
    pub(super) fn refresh_after_install(&mut self, target: &Path) {
        let Ok(md) = fs::symlink_metadata(target) else {
            return;
        };
        if !self.matches_inode(&md) {
            return;
        }
        if self.kind == EntryKind::Dir {
            self.expected = Some(ExpectedEntry::Dir { mode: md.mode() });
        } else if !self.matches_live_stat(&md) {
            return;
        }
        let ctime = (md.ctime(), md.ctime_nsec());
        self.ctime = Some(ctime);
        self.nlink = Some(md.nlink());
        self.ctime_racy = self.ctime_racy || meta::is_ctime_racy(ctime.0, ctime.1);
    }

    #[cfg(test)]
    pub(super) fn refresh_after_meta_update(
        &mut self,
        path: &Path,
        new_meta: &FileMetadata,
    ) -> io::Result<()> {
        let md = fs::symlink_metadata(path)?;
        if !self.matches_inode(&md) {
            return Ok(());
        }
        self.expected = Some(match *new_meta {
            FileMetadata::Dir(_) => ExpectedEntry::Dir { mode: md.mode() },
            FileMetadata::File(file) => ExpectedEntry::Exact(FileMetadata::file(
                file.size(),
                mtime_ns_from_md(&md),
                md.mode(),
                file.content_hash(),
            )),
            FileMetadata::Symlink(sym) => {
                ExpectedEntry::Exact(sym.with_mtime(mtime_ns_from_md(&md)).into_file_metadata())
            }
        });
        let ctime = (md.ctime(), md.ctime_nsec());
        self.ctime = Some(ctime);
        self.nlink = Some(md.nlink());
        self.ctime_racy = self.ctime_racy || meta::is_ctime_racy(ctime.0, ctime.1);
        Ok(())
    }

    #[cfg(test)]
    fn matches_inode(&self, md: &fs::Metadata) -> bool {
        md.dev() == self.dev
            && md.ino() == self.ino
            && kind_from_metadata(md).ok() == Some(self.kind)
    }

    #[cfg(test)]
    pub(super) fn matches_path_verified(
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
                return Ok(expected.matches_with_identity(
                    &verified,
                    Some(meta::FileIdentity {
                        dev: md.dev(),
                        ino: md.ino(),
                    }),
                ));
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
                    FileMetadata::File(file) => {
                        let restored = VerifiedMetadata::from_disk(
                            file.with_mode(orig_mode).into_file_metadata(),
                        );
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

pub(super) enum RollbackPlan {
    None,
    RemoveCreated {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        target: PathBuf,
        disposition: DisplacedDisposition,
        installed: TargetIdentity,
        created_parents: Vec<CanonicalPath>,
    },
    RestoreDisplaced {
        target_rel: CanonicalPath,
        target: PathBuf,
        /// `Some(id)` when `target` was replaced by a new entry; `None` when
        /// `target` was removed (so `target` must still be absent).
        installed: Option<TargetIdentity>,
    },
    RestoreRootChildren {
        root: meta::RootHandle,
    },
    RecreateEmptyDir {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        target: PathBuf,
        orig: FileMetadata,
        /// `Some((id, disposition))` when a non-exchange fallback replaced an
        /// empty directory with a new entry; `None` when the empty directory
        /// was simply removed.
        installed: Option<(TargetIdentity, DisplacedDisposition)>,
    },
    RestoreMeta {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        target: PathBuf,
        installed: TargetIdentity,
        orig: FileMetadata,
    },
    UndoRename {
        root: meta::RootHandle,
        from_rel: CanonicalPath,
        to_rel: CanonicalPath,
        from: PathBuf,
        to: PathBuf,
        installed_to: TargetIdentity,
        orig_from: Option<FileMetadata>,
        created_parents: Vec<CanonicalPath>,
    },
}

pub(super) fn rollback_io(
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

pub(super) fn rollback_target_changed(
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

pub(super) fn execute_rollback(
    plan: RollbackPlan,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    match plan {
        RollbackPlan::None => Ok(()),
        RollbackPlan::RemoveCreated {
            root,
            target_rel,
            target,
            disposition,
            installed,
            created_parents,
        } => rollback_remove_created(
            root,
            target_rel,
            target,
            disposition,
            installed,
            created_parents,
        ),
        RollbackPlan::RestoreDisplaced {
            target_rel,
            target,
            installed,
        } => {
            let Some(d) = displaced.take() else {
                return Ok(());
            };
            rollback_restore_displaced(target_rel, target, installed, d)
        }
        RollbackPlan::RestoreRootChildren { root } => {
            let Some(d) = displaced.take() else {
                return Ok(());
            };
            rollback_restore_root_children(root, d)
        }
        RollbackPlan::RecreateEmptyDir {
            root,
            target_rel,
            target,
            orig,
            installed,
        } => {
            if let Some((installed_id, disposition)) = installed {
                match probe_target_slot_at(&root, &target_rel) {
                    Ok(TargetSlotStateAt::Occupied { .. }) => {}
                    Ok(
                        TargetSlotStateAt::Absent { .. }
                        | TargetSlotStateAt::ObstructedAncestor { .. },
                    ) => return Err(rollback_target_changed(target, None)),
                    Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
                }
                rollback_remove_created(
                    root.clone(),
                    target_rel.clone(),
                    target.clone(),
                    disposition,
                    installed_id,
                    Vec::new(),
                )?;
            }
            match probe_target_slot_at(&root, &target_rel) {
                Ok(TargetSlotStateAt::Absent {
                    missing_ancestors: false,
                    ..
                }) => {}
                Ok(
                    TargetSlotStateAt::ObstructedAncestor { .. }
                    | TargetSlotStateAt::Occupied { .. }
                    | TargetSlotStateAt::Absent {
                        missing_ancestors: true,
                        ..
                    },
                ) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
            }
            let (parent_fd, leaf) = match open_parent_for_mutation(&root, &target_rel) {
                Ok(MutationParent::Entry { parent_fd, leaf }) => (parent_fd, leaf),
                Ok(MutationParent::Missing | MutationParent::NonDirAncestor)
                | Err(super::ApplyError::EscapesRoot) => {
                    return Err(rollback_target_changed(target, None));
                }
                Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
            };
            let parent_display = target
                .parent()
                .unwrap_or_else(|| root.display_root());
            let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)
                .ok()
                .flatten();
            if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) } == 0 {
                let _ = apply_mode_and_mtime_at(parent_fd.as_raw_fd(), &leaf, &target, &orig);
                Ok(())
            } else {
                let err = io::Error::last_os_error();
                if is_exists_err(&err)
                    || is_obstructed_ancestor_io(&err)
                    || meta::is_absent_err(&err)
                {
                    Err(rollback_target_changed(target, None))
                } else {
                    Err(rollback_io(target, err, None))
                }
            }
        }
        RollbackPlan::RestoreMeta {
            root,
            target_rel,
            target,
            installed,
            orig,
        } => {
            if target_rel.is_root() {
                let st = match meta::fstat_fd(root.as_raw_fd()) {
                    Ok(st) => st,
                    Err(err) => return Err(rollback_io(target, err, None)),
                };
                if !installed.matches_live_stat_entry(&st) {
                    return Err(rollback_target_changed(target, None));
                }
                return apply_mode_and_mtime_fd(root.as_raw_fd(), &target, &orig)
                    .map_err(|err| rollback_io(target, apply_err_into_io(err), None));
            }
            let (parent_fd, leaf) = match probe_target_slot_at(&root, &target_rel) {
                Ok(TargetSlotStateAt::Occupied {
                    parent_fd, leaf, ..
                }) => (parent_fd, leaf),
                Ok(
                    TargetSlotStateAt::Absent { .. }
                    | TargetSlotStateAt::ObstructedAncestor { .. },
                ) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
            };
            match installed.matches_entry_verified_at(
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
                None,
                false,
            ) {
                Ok(true) => {}
                Ok(false) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, err, None)),
            }
            restore_entry_meta_at(parent_fd.as_raw_fd(), &leaf, &target, &orig)
                .map_err(|err| rollback_io(target, apply_err_into_io(err), None))
        }
        RollbackPlan::UndoRename {
            root,
            from_rel,
            to_rel,
            from,
            to,
            installed_to,
            orig_from,
            created_parents,
        } => rollback_undo_rename(
            root,
            from_rel,
            to_rel,
            from,
            to,
            installed_to,
            orig_from,
            created_parents,
            displaced,
        ),
    }
}

fn rollback_remove_created(
    root: meta::RootHandle,
    target_rel: CanonicalPath,
    target: PathBuf,
    disposition: DisplacedDisposition,
    installed: TargetIdentity,
    created_parents: Vec<CanonicalPath>,
) -> Result<(), RollbackError> {
    let (parent_fd, leaf, st) = match probe_target_slot_at(&root, &target_rel) {
        Ok(TargetSlotStateAt::Absent { .. }) => {
            cleanup_empty_parents_at(&root, &created_parents);
            return Ok(());
        }
        Ok(TargetSlotStateAt::ObstructedAncestor { .. }) => {
            return Err(rollback_target_changed(target, None));
        }
        Ok(TargetSlotStateAt::Occupied {
            parent_fd,
            leaf,
            stat,
            ..
        }) => (parent_fd, leaf, stat),
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    };

    if installed.kind == EntryKind::Dir {
        if !installed.matches_live_stat_entry(&st) {
            return Err(rollback_target_changed(target, None));
        }
        let parent_display = target
            .parent()
            .unwrap_or_else(|| root.display_root());
        let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)
            .ok()
            .flatten();
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) } != 0
        {
            let err = io::Error::last_os_error();
            if !meta::is_absent_err(&err) {
                if is_not_empty_err(&err) {
                    return Err(rollback_target_changed(target, None));
                }
                return Err(rollback_io(target, err, None));
            }
        }
        cleanup_empty_parents_at(&root, &created_parents);
        return Ok(());
    }

    // Fast pre-check so we do not flicker an already-replaced or modified inode.
    match installed.verify_live_for_commit_at(parent_fd.as_raw_fd(), &leaf, &target, &st) {
        Ok(true) => {}
        Ok(false) => return Err(rollback_target_changed(target, None)),
        Err(err) => return Err(rollback_io(target, err, None)),
    }
    drop(parent_fd);

    // Isolate-first, validate-second in Bucket B (`displaced/`) with a durable
    // `RollbackCheck` `.record` BEFORE moving `target` out of the live tree.
    // A crash at any point preserves any concurrent in-place user edit instead
    // of letting startup wipe disposable staging.
    let rb_disposition = disposition.rollback_check();
    let expected_meta = installed.expected_file_meta();
    let isolated = match move_to_displaced_with_record(
        &root,
        &target_rel,
        &rb_disposition,
        None,
        Some(installed.dev_ino()),
        expected_meta.as_ref(),
    ) {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            cleanup_empty_parents_at(&root, &created_parents);
            return Ok(());
        }
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    };

    match installed.matches_entry_verified_at(
        isolated.dir_fd(),
        isolated.entry_name_c(),
        isolated.entry_path(),
        isolated.orig_dir_mode(),
        false,
    ) {
        Ok(true) => {
            if let Err(err) = isolated.commit_reclaim() {
                log::warn!(
                    "rollback removed {} but failed to clean isolated staging: {err}",
                    target.display()
                );
            }
            cleanup_empty_parents_at(&root, &created_parents);
            Ok(())
        }
        Ok(false) => match isolated.restore_noreplace_or_quarantine(&target_rel, &target) {
            Ok(()) => Err(rollback_target_changed(target, None)),
            Err(RollbackError::TargetChanged {
                retained_displaced, ..
            }) => Err(rollback_target_changed(target, retained_displaced)),
            Err(RollbackError::Io {
                source,
                retained_displaced,
                ..
            }) => Err(rollback_io(target, source, retained_displaced)),
        },
        Err(err) => {
            let kept = match isolated.restore_noreplace_or_quarantine(&target_rel, &target) {
                Ok(()) => None,
                Err(RollbackError::TargetChanged {
                    retained_displaced, ..
                })
                | Err(RollbackError::Io {
                    retained_displaced, ..
                }) => retained_displaced,
            };
            Err(rollback_io(target, err, kept))
        }
    }
}

fn rollback_restore_displaced(
    target_rel: CanonicalPath,
    target: PathBuf,
    installed: Option<TargetIdentity>,
    mut d: DisplacedEntry,
) -> Result<(), RollbackError> {
    let root_handle = d.root_handle().clone();
    let slot = match probe_target_slot_at(&root_handle, &target_rel) {
        Ok(slot) => slot,
        Err(err) => {
            let kept =
                d.quarantine_or_retain(&format!("failed to probe target before rollback: {err}"));
            return Err(rollback_io(target, apply_err_into_io(err), Some(kept)));
        }
    };
    if let TargetSlotStateAt::ObstructedAncestor { ancestor, detail } = slot {
        let kept = d.quarantine_or_retain(&format!(
            "obstructed ancestor {} before rollback ({detail})",
            ancestor.display()
        ));
        return Err(rollback_target_changed(target, Some(kept)));
    }
    let Some(expected_id) = installed else {
        match slot {
            TargetSlotStateAt::Absent {
                missing_ancestors: false,
                ..
            } => {}
            TargetSlotStateAt::Occupied { .. } => {
                let kept = d.quarantine_or_retain("target occupied before removal rollback");
                return Err(rollback_target_changed(target, Some(kept)));
            }
            TargetSlotStateAt::Absent {
                missing_ancestors: true,
                ..
            } => {
                let kept = d.quarantine_or_retain("target parent missing before removal rollback");
                return Err(rollback_target_changed(target, Some(kept)));
            }
            TargetSlotStateAt::ObstructedAncestor { .. } => unreachable!(),
        }
        return d.restore_noreplace_or_quarantine(&target_rel, &target);
    };
    let (parent_fd, leaf, st) = match slot {
        TargetSlotStateAt::Occupied {
            parent_fd,
            leaf,
            stat,
            ..
        } => (parent_fd, leaf, stat),
        TargetSlotStateAt::Absent { .. } => {
            let kept = d.quarantine_or_retain("target vanished before rollback");
            return Err(rollback_target_changed(target, Some(kept)));
        }
        TargetSlotStateAt::ObstructedAncestor { .. } => unreachable!(),
    };
    let parent_display = target
        .parent()
        .unwrap_or_else(|| root_handle.display_root());
    let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)
        .ok()
        .flatten();
    // Fast pre-check so we do not flicker an already-replaced or modified inode.
    match expected_id.verify_live_for_commit_at(parent_fd.as_raw_fd(), &leaf, &target, &st) {
        Ok(true) => {}
        Ok(false) => {
            let kept = d.quarantine_or_retain("target changed before rollback");
            return Err(rollback_target_changed(target, Some(kept)));
        }
        Err(err) => {
            let kept = d.quarantine_or_retain(&format!(
                "failed to verify target before rollback: {err}"
            ));
            return Err(rollback_io(target, err, Some(kept)));
        }
    }

    // Ensure `d` lives in Bucket B (`displaced/`) with a durable `.record`
    // BEFORE swapping `target` into `d.entry_path()` so even a `DisposableTrash`
    // rollback cannot expose a concurrent in-place user edit to wipeable Bucket A!
    if !d.has_record() {
        if let Err(err) = d.promote_to_displaced_for_rollback(&target_rel, &expected_id) {
            let retained = d.retain_on_disk();
            return Err(rollback_io(target, apply_err_into_io(err), Some(retained)));
        }
    }

    // Isolate-first, validate-second: atomically swap `d` <-> `target` via
    // pinned directory FDs and validate the now-isolated ex-target against
    // `expected_id` (inode + content hash + metadata + emptiness for dirs)
    // before discarding it.
    match exchange_at_with_dir_widen(
        d.dir_fd(),
        d.entry_name_c(),
        parent_fd.as_raw_fd(),
        &leaf,
        &target,
    ) {
        Ok((true, swapped_orig_mode)) => {
            match expected_id.matches_entry_verified_at(
                d.dir_fd(),
                d.entry_name_c(),
                d.entry_path(),
                swapped_orig_mode,
                true,
            ) {
                Ok(true) => {
                    if let Some(orig_mode) = d.orig_dir_mode() {
                        let _ =
                            chmod_child_nofollow(parent_fd.as_raw_fd(), &leaf, orig_mode, &target);
                    }
                    let _ = sync_dir_fd(parent_fd.as_raw_fd(), parent_display, None);
                    // `d` now holds our verified, unmodified replacement; reclaim it.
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
                    // so the live modification stays at `target`, then durably quarantine the
                    // displaced original into Bucket C so BOTH versions survive and never resurrect!
                    if !matches!(
                        probe_target_slot_at(&root_handle, &target_rel),
                        Ok(TargetSlotStateAt::Occupied { .. })
                    ) {
                        let kept = d.quarantine_or_retain(
                            "ancestor obstructed or target vanished before swap-back",
                        );
                        return Err(rollback_target_changed(target, Some(kept)));
                    }
                    match exchange_at_with_dir_widen(
                        d.dir_fd(),
                        d.entry_name_c(),
                        parent_fd.as_raw_fd(),
                        &leaf,
                        &target,
                    ) {
                        Ok((true, _)) => {
                            if let Some(orig_mode) = swapped_orig_mode {
                                let _ = chmod_child_nofollow(
                                    parent_fd.as_raw_fd(),
                                    &leaf,
                                    orig_mode,
                                    &target,
                                );
                            }
                            let _ = sync_dir_fd(parent_fd.as_raw_fd(), parent_display, None);
                            let kept = d.quarantine_or_retain(
                                "concurrent in-place edit detected during rollback",
                            );
                            Err(rollback_target_changed(target, Some(kept)))
                        }
                        Ok((false, _)) => {
                            let kept = d.quarantine_or_retain(
                                "swap-back unavailable after detecting concurrent in-place edit",
                            );
                            Err(rollback_target_changed(target, Some(kept)))
                        }
                        Err(swap_err) => {
                            let kept = d.quarantine_or_retain(&format!(
                                "swap-back failed after detecting concurrent in-place edit: {swap_err}"
                            ));
                            Err(rollback_io(
                                target,
                                apply_err_into_io(swap_err),
                                Some(kept),
                            ))
                        }
                    }
                }
                Err(err) => {
                    if matches!(
                        probe_target_slot_at(&root_handle, &target_rel),
                        Ok(TargetSlotStateAt::Occupied { .. })
                    ) {
                        if let Ok((true, _)) = exchange_at_with_dir_widen(
                            d.dir_fd(),
                            d.entry_name_c(),
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                        ) {
                            if let Some(orig_mode) = swapped_orig_mode {
                                let _ = chmod_child_nofollow(
                                    parent_fd.as_raw_fd(),
                                    &leaf,
                                    orig_mode,
                                    &target,
                                );
                            }
                            let _ = sync_dir_fd(parent_fd.as_raw_fd(), parent_display, None);
                        }
                    }
                    let kept =
                        d.quarantine_or_retain(&format!("rollback verification error: {err}"));
                    Err(rollback_io(target, err, Some(kept)))
                }
            }
        }
        Ok((false, _)) => {
            drop(_widen);
            drop(parent_fd);
            // Non-exchange fallback: isolate `target` in Bucket B (`displaced/`)
            // with a durable `RollbackCheck` `.record` first, validate it, and only
            // restore `d` + discard `parked` when verified.
            let rb_disposition = d.disposition().rollback_check();
            let expected_meta = expected_id.expected_file_meta();
            let parked = match move_to_displaced_with_record(
                &root_handle,
                &target_rel,
                &rb_disposition,
                None,
                Some(expected_id.dev_ino()),
                expected_meta.as_ref(),
            ) {
                Ok(Some(entry)) => entry,
                Ok(None) => {
                    let kept = d.quarantine_or_retain(
                        "target vanished before fallback rollback isolation",
                    );
                    return Err(rollback_target_changed(target, Some(kept)));
                }
                Err(err) => {
                    let kept = d.quarantine_or_retain(&format!(
                        "failed to isolate target during fallback rollback: {err}"
                    ));
                    return Err(rollback_io(target, apply_err_into_io(err), Some(kept)));
                }
            };
            match expected_id.matches_entry_verified_at(
                parked.dir_fd(),
                parked.entry_name_c(),
                parked.entry_path(),
                parked.orig_dir_mode(),
                true,
            ) {
                Ok(true) => match d.restore_noreplace_or_quarantine(&target_rel, &target) {
                    Ok(()) => {
                        let _ = parked.commit_reclaim();
                        Ok(())
                    }
                    Err(rb_err) => {
                        if matches!(rb_err, RollbackError::TargetChanged { .. }) {
                            // `parked` was already proven to be our unmodified staged replacement.
                            let _ = parked.commit_reclaim();
                        } else {
                            let _ = parked.restore_noreplace_or_quarantine(&target_rel, &target);
                        }
                        Err(rb_err)
                    }
                },
                Ok(false) => {
                    let _ = parked.restore_noreplace_or_quarantine(&target_rel, &target);
                    let kept = d.quarantine_or_retain(
                        "concurrent in-place edit detected during fallback rollback",
                    );
                    Err(rollback_target_changed(target, Some(kept)))
                }
                Err(err) => {
                    let _ = parked.restore_noreplace_or_quarantine(&target_rel, &target);
                    let kept = d.quarantine_or_retain(&format!(
                        "verification failed during fallback rollback: {err}"
                    ));
                    Err(rollback_io(target, err, Some(kept)))
                }
            }
        }
        Err(err) => {
            let kept =
                d.quarantine_or_retain(&format!("atomic swap failed during rollback: {err}"));
            Err(rollback_io(target, apply_err_into_io(err), Some(kept)))
        }
    }
}

fn rollback_restore_root_children(
    root: meta::RootHandle,
    d: DisplacedEntry,
) -> Result<(), RollbackError> {
    let root_path = root.display_root().to_path_buf();
    match meta::fstat_fd(root.as_raw_fd()) {
        Ok(st) if st.is_dir() => {}
        Ok(_) => {
            let kept = d.quarantine_or_retain("root is no longer a directory before rollback");
            return Err(rollback_target_changed(root_path, Some(kept)));
        }
        Err(err) if meta::is_absent_err(&err) || is_obstructed_ancestor_io(&err) => {
            let kept = d.quarantine_or_retain("root vanished or obstructed before rollback");
            return Err(rollback_target_changed(root_path, Some(kept)));
        }
        Err(err) => {
            let kept =
                d.quarantine_or_retain(&format!("failed to stat root before rollback: {err}"));
            return Err(rollback_io(root_path, err, Some(kept)));
        }
    }
    let _widen = WidenParentGuard::widen_fd(root.as_raw_fd(), &root_path)
        .ok()
        .flatten();
    let disp_dir_fd = match open_child_dir_nofollow(d.dir_fd(), d.entry_name_c(), d.entry_path()) {
        Ok(fd) => fd,
        Err(err) => {
            let entry_path = d.entry_path().to_path_buf();
            let kept = d.quarantine_or_retain(&format!(
                "failed to open displaced root children dir: {err}"
            ));
            return Err(rollback_io(
                entry_path,
                apply_err_into_io(err),
                Some(kept),
            ));
        }
    };
    let names = match read_dir_names_fd(disp_dir_fd.as_raw_fd(), d.entry_path()) {
        Ok(names) => names,
        Err(err) => {
            let entry_path = d.entry_path().to_path_buf();
            let kept = d.quarantine_or_retain(&format!(
                "failed to read displaced root children dir: {err}"
            ));
            return Err(rollback_io(
                entry_path,
                apply_err_into_io(err),
                Some(kept),
            ));
        }
    };
    let mut first_exists_failure: Option<PathBuf> = None;
    let mut first_io_failure: Option<(PathBuf, io::Error)> = None;
    for c_name in names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src_display = d.entry_path().join(name);
        let dst = root_path.join(name);
        let is_dir =
            meta::fstatat_nofollow(disp_dir_fd.as_raw_fd(), &c_name).is_ok_and(|st| st.is_dir());
        match rename_noreplace_at_with_dir_widen(
            disp_dir_fd.as_raw_fd(),
            &c_name,
            &src_display,
            root.as_raw_fd(),
            &c_name,
            is_dir,
        ) {
            Ok(Some(orig_mode)) => {
                let _ = chmod_child_nofollow(root.as_raw_fd(), &c_name, orig_mode, &dst);
            }
            Ok(None) => {}
            Err(err) if is_exists_err(&err) || is_obstructed_ancestor_io(&err) => {
                if first_exists_failure.is_none() {
                    first_exists_failure = Some(dst);
                }
            }
            Err(err) => {
                if first_io_failure.is_none() {
                    first_io_failure = Some((dst, err));
                }
            }
        }
    }
    drop(disp_dir_fd);
    let _ = sync_dir_fd(root.as_raw_fd(), &root_path, None);
    if let Some((dst, err)) = first_io_failure {
        let kept = d.quarantine_or_retain("one or more displaced root children hit I/O error");
        return Err(rollback_io(dst, err, Some(kept)));
    }
    if let Some(dst) = first_exists_failure {
        let kept =
            d.quarantine_or_retain("one or more displaced root children conflicted on restore");
        return Err(rollback_target_changed(dst, Some(kept)));
    }
    let _ = d.commit_reclaim();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rollback_undo_rename(
    root: meta::RootHandle,
    from_rel: CanonicalPath,
    to_rel: CanonicalPath,
    from: PathBuf,
    to: PathBuf,
    installed_to: TargetIdentity,
    orig_from: Option<FileMetadata>,
    created_parents: Vec<CanonicalPath>,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    let quarantine_if_any = |d: &mut Option<DisplacedEntry>, reason: &str| {
        d.take().map(|entry| entry.quarantine_or_retain(reason))
    };
    let (to_parent_fd, to_leaf) = match probe_target_slot_at(&root, &to_rel) {
        Ok(TargetSlotStateAt::Occupied {
            parent_fd, leaf, ..
        }) => (parent_fd, leaf),
        Ok(TargetSlotStateAt::Absent { .. } | TargetSlotStateAt::ObstructedAncestor { .. }) => {
            let kept = quarantine_if_any(
                &mut displaced,
                "rename destination vanished or ancestor obstructed before rollback",
            );
            return Err(rollback_target_changed(to, kept));
        }
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to probe rename destination during rollback: {err}"),
            );
            return Err(rollback_io(to, apply_err_into_io(err), kept));
        }
    };
    match probe_target_slot_at(&root, &from_rel) {
        Ok(TargetSlotStateAt::Absent {
            missing_ancestors: false,
            ..
        }) => {}
        Ok(
            TargetSlotStateAt::Occupied { .. }
            | TargetSlotStateAt::ObstructedAncestor { .. }
            | TargetSlotStateAt::Absent {
                missing_ancestors: true,
                ..
            },
        ) => {
            let kept = quarantine_if_any(
                &mut displaced,
                "rename source occupied, parent missing, or ancestor obstructed before rollback",
            );
            return Err(rollback_target_changed(from, kept));
        }
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to probe rename source during rollback: {err}"),
            );
            return Err(rollback_io(from, apply_err_into_io(err), kept));
        }
    }
    let (from_parent_fd, from_leaf) = match open_parent_for_mutation(&root, &from_rel) {
        Ok(MutationParent::Entry { parent_fd, leaf }) => (parent_fd, leaf),
        Ok(MutationParent::Missing | MutationParent::NonDirAncestor)
        | Err(super::ApplyError::EscapesRoot) => {
            let kept = quarantine_if_any(
                &mut displaced,
                "rename source parent vanished or obstructed before rollback",
            );
            return Err(rollback_target_changed(from, kept));
        }
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to open rename source parent during rollback: {err}"),
            );
            return Err(rollback_io(from, apply_err_into_io(err), kept));
        }
    };
    match installed_to.matches_entry_verified_at(
        to_parent_fd.as_raw_fd(),
        &to_leaf,
        &to,
        None,
        false,
    ) {
        Ok(true) => {}
        Ok(false) => {
            let kept =
                quarantine_if_any(&mut displaced, "rename destination changed before rollback");
            return Err(rollback_target_changed(to, kept));
        }
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to verify rename destination during rollback: {err}"),
            );
            return Err(rollback_io(to, err, kept));
        }
    }
    let to_parent_display = to_rel
        .parent()
        .map(|p| canonical_to_host(root.display_root(), &p))
        .unwrap_or_else(|| root.display_root().to_path_buf());
    let from_parent_display = from_rel
        .parent()
        .map(|p| canonical_to_host(root.display_root(), &p))
        .unwrap_or_else(|| root.display_root().to_path_buf());
    let _widen_to = WidenParentGuard::widen_fd(to_parent_fd.as_raw_fd(), &to_parent_display)
        .ok()
        .flatten();
    let _widen_from = WidenParentGuard::widen_fd(from_parent_fd.as_raw_fd(), &from_parent_display)
        .ok()
        .flatten();
    let is_dir = installed_to.kind == EntryKind::Dir;
    let moved_orig_mode = match rename_noreplace_at_with_dir_widen(
        to_parent_fd.as_raw_fd(),
        &to_leaf,
        &to,
        from_parent_fd.as_raw_fd(),
        &from_leaf,
        is_dir,
    ) {
        Ok(orig) => orig,
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to restore renamed entry back to source: {err}"),
            );
            return if is_exists_err(&err)
                || is_obstructed_ancestor_io(&err)
                || meta::is_absent_err(&err)
            {
                Err(rollback_target_changed(from, kept))
            } else {
                Err(rollback_io(from, err, kept))
            };
        }
    };
    // Re-verify after moving back to `from` to catch any in-place write that
    // raced between the pre-check and `rename_noreplace_at`.
    if !is_dir && installed_to.expected.is_some() {
        match installed_to.matches_entry_verified_at(
            from_parent_fd.as_raw_fd(),
            &from_leaf,
            &from,
            None,
            false,
        ) {
            Ok(true) => {}
            Ok(false) => {
                let _ = rename_noreplace_at_with_dir_widen(
                    from_parent_fd.as_raw_fd(),
                    &from_leaf,
                    &from,
                    to_parent_fd.as_raw_fd(),
                    &to_leaf,
                    false,
                );
                let kept = quarantine_if_any(
                    &mut displaced,
                    "concurrent in-place edit detected during rename rollback",
                );
                return Err(rollback_target_changed(to, kept));
            }
            Err(err) => {
                let _ = rename_noreplace_at_with_dir_widen(
                    from_parent_fd.as_raw_fd(),
                    &from_leaf,
                    &from,
                    to_parent_fd.as_raw_fd(),
                    &to_leaf,
                    false,
                );
                let kept = quarantine_if_any(
                    &mut displaced,
                    &format!("re-verification failed during rename rollback: {err}"),
                );
                return Err(rollback_io(from, err, kept));
            }
        }
    }
    if let Some(orig) = &orig_from {
        let _ = restore_entry_meta_at(from_parent_fd.as_raw_fd(), &from_leaf, &from, orig);
    } else if let Some(orig_mode) = moved_orig_mode {
        let _ = chmod_child_nofollow(from_parent_fd.as_raw_fd(), &from_leaf, orig_mode, &from);
    }
    drop(_widen_from);
    drop(_widen_to);
    drop(from_parent_fd);
    drop(to_parent_fd);
    if let Some(d) = displaced.take() {
        d.restore_noreplace_or_quarantine(&to_rel, &to)?;
    }
    cleanup_empty_parents_at(&root, &created_parents);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;

    use filetime::FileTime;

    use super::*;
    use crate::apply::displacement::{displaced_dir_for, retained_dir_for};
    use crate::apply::{
        DisplacedDisposition, FileSource, Mutation, PreparedEntry, PreparedMutation,
        PreparedRename, RenameOutcome, RootRole, TxOutcome, prepare_root, prepare_slave_root,
    };
    use crate::meta::{DirMetadata, RegularFileMetadata, hash_bytes};
    use crate::path::{CanonicalPath, RESERVED_TMP, conflict_sidecar_path};

    fn root_handle(root: &Path) -> meta::RootHandle {
        meta::RootHandle::open(root).unwrap()
    }

    fn target_in(root: &Path, path: &CanonicalPath) -> meta::RootedTarget {
        meta::RootedTarget::new(root_handle(root), path.clone())
    }

    #[test]
    fn rollback_refuses_to_clobber_concurrent_target_and_retains_displaced_entry() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        let v1 = b"original-v1";
        let host = root.join("doc.txt");
        fs::write(&host, v1).unwrap();

        let v2 = b"installed-v2";
        let m2 = RegularFileMetadata::new(
            v2.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(v2),
        );
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/doc.txt").unwrap()),
            Mutation::ForceInstall(PreparedEntry::File(FileSource::Bytes(v2), m2)),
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

        // Rollback MUST detect the inode change, refuse to clobber `v3`, and quarantine `v1`
        // directly into Slave Bucket C (`.arborsync-conflicts/`) while cleaning `displaced/`!
        let sc_v1 = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/doc.txt").unwrap(),
            &hash_bytes(v1),
        );
        let rb_err = validated
            .rollback()
            .expect_err("rollback must fail when target inode changed");
        assert!(
            matches!(
                rb_err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: Some(ref kept),
                } if target == &host && kept == &sc_v1
            ),
            "unexpected rollback error: {rb_err:?}"
        );
        assert_eq!(fs::read(&host).unwrap(), b"concurrent-v3");
        assert!(!displaced_path.exists());
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&sc_v1).unwrap(), v1);

        // Startup recovery remains idempotent and leaves `.arborsync-tmp/` clean!
        prepare_slave_root(&root).unwrap();
        assert_eq!(fs::read(&host).unwrap(), b"concurrent-v3");
        assert_eq!(fs::read(&sc_v1).unwrap(), v1);
        assert!(!root.join(RESERVED_TMP).exists());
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
        let m1_file = RegularFileMetadata::new(
            v1.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(v1),
        );
        let m1 = m1_file.into_file_metadata();
        let TxOutcome::Ready(seed) = PreparedMutation::execute(
            &target_in(&root, &f_path),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(v1), m1_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed.commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();

        let v2 = b"installed-v2";
        let m2 = RegularFileMetadata::new(
            v2.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(v2),
        );
        let TxOutcome::Ready(validated_replace) = PreparedMutation::execute(
            &target_in(&root, &f_path),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(&m1),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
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
        let retained_dir = retained_dir_for(&root);
        let retained_path = match rb_err {
            RollbackError::TargetChanged {
                ref target,
                retained_displaced: Some(ref kept),
            } if target == &f_host && kept.parent() == Some(retained_dir.as_path()) => kept.clone(),
            other => panic!("unexpected rollback error: {other:?}"),
        };
        assert_eq!(fs::read(&f_host).unwrap(), in_place);
        assert!(!displaced_path.exists());
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&retained_path).unwrap(), v1);

        // A later deletion of `doc.txt` followed by startup recovery MUST NOT resurrect `v1`,
        // while `v1` remains safely preserved inside `.arborsync-tmp/retained/`.
        fs::remove_file(&f_host).unwrap();
        prepare_root(&root, RootRole::Master).unwrap();
        assert!(!f_host.exists());
        assert_eq!(fs::read(&retained_path).unwrap(), v1);

        // 2. Conditional Create: external writer overwrites newly created file IN PLACE
        //    (same `(dev, ino)`, even matching size & mtime!). Rollback MUST preserve it!
        let c_path = CanonicalPath::parse("/created.txt").unwrap();
        let c_host = root.join("created.txt");
        let c_bytes = b"created-abc";
        let c_meta = RegularFileMetadata::new(
            c_bytes.len() as u64,
            1_700_000_002_000,
            0o100644,
            hash_bytes(c_bytes),
        );
        let TxOutcome::Ready(validated_create) = PreparedMutation::execute(
            &target_in(&root, &c_path),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(c_bytes), c_meta)),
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
        let r_file = RegularFileMetadata::new(
            r_bytes.len() as u64,
            1_700_000_003_000,
            0o100644,
            hash_bytes(r_bytes),
        );
        let r_meta = r_file.into_file_metadata();
        let TxOutcome::Ready(seed_r) = PreparedMutation::execute(
            &target_in(&root, &r_from),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(r_bytes), r_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed_r
            .commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();

        let RenameOutcome::Ready(validated_rename) = PreparedRename::execute_conditional(
            &root_handle(&root),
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
    fn live_rollback_refuses_to_follow_symlink_ancestor_outside_root() {
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Conditional Replace rollback: move `root/src` outside root (preserving inode!)
        //    and replace `root/src` with a symlink pointing outside root.
        let p_rep = CanonicalPath::parse("/src/rep.txt").unwrap();
        let v1 = b"rep-orig-v1";
        let m1_file = RegularFileMetadata::new(
            v1.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(v1),
        );
        let m1 = m1_file.into_file_metadata();
        let TxOutcome::Ready(seed) = PreparedMutation::execute(
            &target_in(&root, &p_rep),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(v1), m1_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed.commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();

        let v2 = b"rep-new-v2";
        let m2 = RegularFileMetadata::new(
            v2.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(v2),
        );
        let TxOutcome::Ready(validated_rep) = PreparedMutation::execute(
            &target_in(&root, &p_rep),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(&m1),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };

        let outside_rep = base.path().join("outside_rep");
        fs::rename(root.join("src"), &outside_rep).unwrap();
        symlink(&outside_rep, root.join("src")).unwrap();

        let rb_err = validated_rep
            .rollback()
            .expect_err("rollback must refuse to follow symlink ancestor");
        let retained_dir = retained_dir_for(&root);
        let kept_rep = match rb_err {
            RollbackError::TargetChanged {
                retained_displaced: Some(kept),
                ..
            } => kept,
            other => panic!("expected TargetChanged with retained displaced, got {other:?}"),
        };
        assert_eq!(kept_rep.parent(), Some(retained_dir.as_path()));
        assert_eq!(fs::read(&kept_rep).unwrap(), v1);
        assert_eq!(
            fs::read(outside_rep.join("rep.txt")).unwrap(),
            v2,
            "external target pointed to by symlink must remain completely untouched"
        );
        assert!(
            fs::symlink_metadata(root.join("src"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!displaced_dir_for(&root).exists());

        // 2. Conditional Create rollback: move `root/created_dir` outside root (preserving inode!)
        //    and replace `root/created_dir` with a symlink pointing outside root.
        let p_create = CanonicalPath::parse("/created_dir/c.txt").unwrap();
        let c_bytes = b"created-bytes";
        let c_meta = RegularFileMetadata::new(
            c_bytes.len() as u64,
            1_700_000_002_000,
            0o100644,
            hash_bytes(c_bytes),
        );
        let TxOutcome::Ready(validated_create) = PreparedMutation::execute(
            &target_in(&root, &p_create),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(c_bytes), c_meta)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let outside_create = base.path().join("outside_create");
        fs::rename(root.join("created_dir"), &outside_create).unwrap();
        symlink(&outside_create, root.join("created_dir")).unwrap();

        let create_err = validated_create
            .rollback()
            .expect_err("create rollback must refuse to delete through symlink ancestor");
        assert!(matches!(create_err, RollbackError::TargetChanged { .. }));
        assert_eq!(
            fs::read(outside_create.join("c.txt")).unwrap(),
            c_bytes,
            "file outside root must NOT be deleted through symlink ancestor"
        );

        // 3. Conditional Remove rollback: replace `root/rm_dir` with symlink to outside dir.
        let p_rm = CanonicalPath::parse("/rm_dir/gone.txt").unwrap();
        let rm_bytes = b"removed-bytes";
        let rm_file = RegularFileMetadata::new(
            rm_bytes.len() as u64,
            1_700_000_003_000,
            0o100644,
            hash_bytes(rm_bytes),
        );
        let rm_meta = rm_file.into_file_metadata();
        let TxOutcome::Ready(seed_rm) = PreparedMutation::execute(
            &target_in(&root, &p_rm),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(rm_bytes), rm_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed_rm
            .commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();

        let TxOutcome::Ready(validated_rm) = PreparedMutation::execute(
            &target_in(&root, &p_rm),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(&rm_meta),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let outside_rm = base.path().join("outside_rm");
        fs::create_dir_all(&outside_rm).unwrap();
        fs::remove_dir(root.join("rm_dir")).unwrap();
        symlink(&outside_rm, root.join("rm_dir")).unwrap();

        let rm_err = validated_rm
            .rollback()
            .expect_err("remove rollback must refuse to restore through symlink ancestor");
        let kept_rm = match rm_err {
            RollbackError::TargetChanged {
                retained_displaced: Some(kept),
                ..
            } => kept,
            other => panic!("expected TargetChanged with retained displaced, got {other:?}"),
        };
        assert_eq!(kept_rm.parent(), Some(retained_dir.as_path()));
        assert_eq!(fs::read(&kept_rm).unwrap(), rm_bytes);
        assert!(
            !outside_rm.join("gone.txt").exists(),
            "displaced file must NOT be restored outside root through symlink ancestor"
        );
    }

    #[test]
    fn live_rollback_preserves_directory_mode_change_and_rolls_back_unmodified_dirs() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Replace file with 0o755 dir, then user chmods to 0o700 before rollback:
        //    live rollback MUST detect the mode change (no 0o700 wildcard!), preserve the
        //    0o700 directory live, and quarantine the displaced original in retained/.
        let p_changed = CanonicalPath::parse("/dir_changed").unwrap();
        let host_changed = root.join("dir_changed");
        fs::write(&host_changed, b"orig-file").unwrap();
        let orig_obs = meta::observe_path(&host_changed)
            .unwrap()
            .into_present()
            .unwrap();
        let TxOutcome::Ready(validated_changed) = PreparedMutation::execute(
            &target_in(&root, &p_changed),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(orig_obs.as_meta()),
                new: PreparedEntry::Dir(DirMetadata::new(1_700_000_000_000, 0o040755)),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::symlink_metadata(&host_changed).unwrap().mode() & 0o777, 0o755);
        fs::set_permissions(&host_changed, Permissions::from_mode(0o700)).unwrap();

        let rb_err = validated_changed
            .rollback()
            .expect_err("rollback must not discard user chmod 0o700 on installed 0o755 dir");
        let kept = match rb_err {
            RollbackError::TargetChanged {
                ref target,
                retained_displaced: Some(ref kept),
            } if target == &host_changed => kept.clone(),
            other => panic!("unexpected rollback error: {other:?}"),
        };
        assert!(fs::symlink_metadata(&host_changed).unwrap().file_type().is_dir());
        assert_eq!(fs::symlink_metadata(&host_changed).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read(&kept).unwrap(), b"orig-file");

        // 2. Replace file with unmodified 0o555 read-only dir: rollback restores file cleanly.
        let p_ro = CanonicalPath::parse("/dir_ro").unwrap();
        let host_ro = root.join("dir_ro");
        fs::write(&host_ro, b"orig-ro-file").unwrap();
        let ro_obs = meta::observe_path(&host_ro).unwrap().into_present().unwrap();
        let TxOutcome::Ready(validated_ro) = PreparedMutation::execute(
            &target_in(&root, &p_ro),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(ro_obs.as_meta()),
                new: PreparedEntry::Dir(DirMetadata::new(1_700_000_000_000, 0o040555)),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::symlink_metadata(&host_ro).unwrap().mode() & 0o777, 0o555);
        validated_ro.rollback().unwrap();
        assert!(fs::symlink_metadata(&host_ro).unwrap().file_type().is_file());
        assert_eq!(fs::read(&host_ro).unwrap(), b"orig-ro-file");
    }

    #[test]
    fn rollback_error_mapping_returns_target_changed_for_removal_root_and_rename_races() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. RecreateEmptyDir when target is occupied by a concurrent file -> TargetChanged(None).
        let p_empty = CanonicalPath::parse("/empty_rm").unwrap();
        let host_empty = root.join("empty_rm");
        fs::create_dir(&host_empty).unwrap();
        let empty_obs = meta::observe_path(&host_empty)
            .unwrap()
            .into_present()
            .unwrap();
        let TxOutcome::Ready(v_empty) = PreparedMutation::execute(
            &target_in(&root, &p_empty),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(empty_obs.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(&host_empty, b"concurrent-entry").unwrap();
        let err = v_empty
            .rollback()
            .expect_err("RecreateEmptyDir must return TargetChanged when occupied");
        assert!(
            matches!(
                err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: None,
                } if target == &host_empty
            ),
            "unexpected RecreateEmptyDir error: {err:?}"
        );
        assert_eq!(fs::read(&host_empty).unwrap(), b"concurrent-entry");

        // 2. RestoreDisplaced { installed: None } when target is occupied -> TargetChanged(Some(kept)).
        let p_rm = CanonicalPath::parse("/rm_occ.txt").unwrap();
        let host_rm = root.join("rm_occ.txt");
        fs::write(&host_rm, b"removed-v1").unwrap();
        let rm_obs = meta::observe_path(&host_rm).unwrap().into_present().unwrap();
        let TxOutcome::Ready(v_rm) = PreparedMutation::execute(
            &target_in(&root, &p_rm),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(rm_obs.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(&host_rm, b"recreated-v2").unwrap();
        let rm_err = v_rm
            .rollback()
            .expect_err("RestoreDisplaced(None) must return TargetChanged when occupied");
        let kept_rm = match rm_err {
            RollbackError::TargetChanged {
                ref target,
                retained_displaced: Some(ref kept),
            } if target == &host_rm => kept.clone(),
            other => panic!("unexpected RestoreDisplaced(None) error: {other:?}"),
        };
        assert_eq!(fs::read(&host_rm).unwrap(), b"recreated-v2");
        assert_eq!(fs::read(&kept_rm).unwrap(), b"removed-v1");
        assert!(!displaced_dir_for(&root).exists());

        // 3. UndoRename when `from` is occupied -> leaves BOTH `from` and `to` intact,
        //    quarantines displaced, returns TargetChanged.
        let slave_root = prepare_slave_root(&base.path().join("checkout")).unwrap();
        let from_rel = CanonicalPath::parse("/u_from.txt").unwrap();
        let to_rel = CanonicalPath::parse("/u_to.txt").unwrap();
        let from_host = slave_root.join("u_from.txt");
        let to_host = slave_root.join("u_to.txt");
        fs::write(&from_host, b"src-bytes").unwrap();
        fs::write(&to_host, b"displaced-to").unwrap();
        let from_obs = meta::observe_path(&from_host)
            .unwrap()
            .into_present()
            .unwrap();
        let RenameOutcome::Ready(v_ren) = PreparedRename::execute_force(
            &root_handle(&slave_root),
            &from_rel,
            &to_rel,
            Some(&ExpectedEntry::from_meta(from_obs.as_meta())),
            from_obs.as_meta(),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/u_to.txt").unwrap(),
            },
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(&from_host, b"new-at-from").unwrap();
        let ren_err = v_ren
            .rollback()
            .expect_err("UndoRename must return TargetChanged when from is occupied");
        let sc_to = conflict_sidecar_path(
            &slave_root,
            &CanonicalPath::parse("/src/u_to.txt").unwrap(),
            &hash_bytes(b"displaced-to"),
        );
        assert!(
            matches!(
                ren_err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: Some(ref kept),
                } if target == &from_host && kept == &sc_to
            ),
            "unexpected UndoRename error: {ren_err:?}"
        );
        assert_eq!(fs::read(&from_host).unwrap(), b"new-at-from");
        assert_eq!(fs::read(&to_host).unwrap(), b"src-bytes");
        assert_eq!(fs::read(&sc_to).unwrap(), b"displaced-to");

        // 4. UndoRename when `to` is a dir chmodded 0o755 -> 0o700 -> TargetChanged,
        //    leaves `to` intact with 0o700 and `from` absent.
        let d_from_rel = CanonicalPath::parse("/ud_from").unwrap();
        let d_to_rel = CanonicalPath::parse("/ud_to").unwrap();
        let d_from_host = slave_root.join("ud_from");
        let d_to_host = slave_root.join("ud_to");
        fs::create_dir(&d_from_host).unwrap();
        fs::set_permissions(&d_from_host, Permissions::from_mode(0o755)).unwrap();
        let d_meta = FileMetadata::directory(1_700_000_000_000, 0o040755);
        let RenameOutcome::Ready(v_dren) = PreparedRename::execute_conditional(
            &root_handle(&slave_root),
            &d_from_rel,
            &d_to_rel,
            ExpectedEntry::from_meta(&d_meta),
            &d_meta,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::set_permissions(&d_to_host, Permissions::from_mode(0o700)).unwrap();
        let dren_err = v_dren
            .rollback()
            .expect_err("UndoRename must return TargetChanged when renamed dir was chmodded");
        assert!(
            matches!(
                dren_err,
                RollbackError::TargetChanged {
                    ref target,
                    retained_displaced: None,
                } if target == &d_to_host
            ),
            "unexpected dir UndoRename error: {dren_err:?}"
        );
        assert!(!d_from_host.exists());
        assert_eq!(fs::symlink_metadata(&d_to_host).unwrap().mode() & 0o777, 0o700);

        // 5. RestoreRootChildren when root has a conflicting concurrent child ->
        //    never overwrites existing entry, quarantines remaining displaced, returns TargetChanged.
        let wipe_root = prepare_root(&base.path().join("wipe_root"), RootRole::Master).unwrap();
        fs::write(wipe_root.join("keep.txt"), b"original-keep").unwrap();
        fs::write(wipe_root.join("other.txt"), b"original-other").unwrap();
        let TxOutcome::Ready(v_wipe) = PreparedMutation::execute(
            &target_in(&wipe_root, &CanonicalPath::root()),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(wipe_root.join("keep.txt"), b"concurrent-keep").unwrap();
        let wipe_err = v_wipe
            .rollback()
            .expect_err("RestoreRootChildren must return TargetChanged on EEXIST");
        let kept_wipe = match wipe_err {
            RollbackError::TargetChanged {
                ref target,
                retained_displaced: Some(ref kept),
            } if target == &wipe_root.join("keep.txt") => kept.clone(),
            other => panic!("unexpected RestoreRootChildren error: {other:?}"),
        };
        assert_eq!(
            fs::read(wipe_root.join("keep.txt")).unwrap(),
            b"concurrent-keep"
        );
        assert_eq!(
            fs::read(wipe_root.join("other.txt")).unwrap(),
            b"original-other"
        );
        assert_eq!(
            fs::read(kept_wipe.join("keep.txt")).unwrap(),
            b"original-keep"
        );
        assert!(!displaced_dir_for(&wipe_root).exists());
    }

    #[test]
    fn target_identity_racy_ctime_reverifies_delayed_small_file_and_symlink() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Small regular file with racy ctime at install time: even after a
        // >25ms delay before commit verification, altered bytes with identical
        // size/mtime/mode/ctime/nlink must be detected.
        let file = dir.path().join("small.txt");
        fs::write(&file, b"old-body").unwrap();
        let old_md = fs::symlink_metadata(&file).unwrap();
        let old_meta = FileMetadata::file(
            old_md.len(),
            mtime_ns_from_md(&old_md),
            old_md.mode(),
            meta::hash_bytes(b"old-body"),
        );
        let mut file_id = TargetIdentity::from_metadata_and_expected(
            &old_md,
            Some(ExpectedEntry::from_meta(&old_meta)),
        )
        .unwrap();
        assert!(file_id.ctime_racy);

        let orig_mtime = filetime::FileTime::from_last_modification_time(&old_md);
        let orig_mode = old_md.mode() & 0o7777;
        fs::write(&file, b"new-body").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(&file, orig_mtime).unwrap();
        let live_md = fs::symlink_metadata(&file).unwrap();
        // Simulate same-coarse-tick overwrite leaving ctime unchanged.
        file_id.ctime = Some((live_md.ctime(), live_md.ctime_nsec()));
        file_id.ctime_racy = true;

        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !file_id.verify_live_for_commit(&file, &live_md).unwrap(),
            "racy-ctime small file must still detect overwritten bytes after delay"
        );

        // Restoring original bytes verifies cleanly.
        fs::write(&file, b"old-body").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(&file, orig_mtime).unwrap();
        let restored_md = fs::symlink_metadata(&file).unwrap();
        file_id.ctime = Some((restored_md.ctime(), restored_md.ctime_nsec()));
        assert!(file_id.verify_live_for_commit(&file, &restored_md).unwrap());

        // 2. Symlink with racy ctime at install time: even after >25ms delay,
        // altered symlink target with matching stat/ctime must be detected.
        let link = dir.path().join("sym");
        std::os::unix::fs::symlink("aaaa", &link).unwrap();
        let link_md = fs::symlink_metadata(&link).unwrap();
        let link_meta = FileMetadata::symlink(
            4,
            mtime_ns_from_md(&link_md),
            meta::SYMLINK_MODE,
            meta::hash_bytes(b"aaaa"),
        );
        let mut link_id = TargetIdentity::from_metadata_and_expected(
            &link_md,
            Some(ExpectedEntry::from_meta(&link_meta)),
        )
        .unwrap();
        assert!(link_id.ctime_racy);

        let link_mtime = filetime::FileTime::from_last_modification_time(&link_md);
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("bbbb", &link).unwrap();
        filetime::set_symlink_file_times(&link, link_mtime, link_mtime).unwrap();
        let live_link_md = fs::symlink_metadata(&link).unwrap();
        // Simulate same-ino / same-coarse-tick symlink replacement.
        link_id.ino = live_link_md.ino();
        link_id.ctime = Some((live_link_md.ctime(), live_link_md.ctime_nsec()));
        link_id.ctime_racy = true;

        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !link_id.verify_live_for_commit(&link, &live_link_md).unwrap(),
            "racy-ctime symlink must still detect altered target after delay"
        );
    }

    #[test]
    fn target_identity_racy_ctime_reverifies_delayed_large_file() {
        let dir = tempfile::tempdir().unwrap();
        let large = dir.path().join("large.bin");
        let original = vec![b'a'; 70 * 1024];
        fs::write(&large, &original).unwrap();

        let md = fs::symlink_metadata(&large).unwrap();
        let meta = FileMetadata::file(
            md.len(),
            mtime_ns_from_md(&md),
            md.mode(),
            meta::hash_bytes(&original),
        );
        let id = TargetIdentity::from_metadata_and_expected(
            &md,
            Some(ExpectedEntry::from_meta(&meta)),
        )
        .unwrap();
        assert!(
            id.ctime_racy,
            "freshly written large file must be marked ctime_racy"
        );
        let verified_id = TargetIdentity::of_path_verified(&large).unwrap();
        assert!(
            verified_id.ctime_racy,
            "of_path_verified must capture pre-read ctime_racy"
        );

        std::thread::sleep(std::time::Duration::from_millis(30));
        let live_md = fs::symlink_metadata(&large).unwrap();
        assert!(
            meta::coarse_tick_passed(live_md.ctime(), live_md.ctime_nsec()),
            "coarse ctime tick must have passed after sleep"
        );

        // Unmodified delayed large file still passes commit verification (no false rollback).
        assert!(
            id.verify_live_for_commit(&large, &live_md).unwrap(),
            "unmodified delayed large file must return Ok(true)"
        );

        // Refreshing after install/meta update once the coarse tick passed must
        // preserve ctime_racy monotonicity.
        let mut refreshed_install = id.clone();
        refreshed_install.refresh_after_install(&large);
        assert!(refreshed_install.ctime_racy);

        let mut refreshed_meta = id.clone();
        refreshed_meta
            .refresh_after_meta_update(&large, &meta)
            .unwrap();
        assert!(refreshed_meta.ctime_racy);

        // Simulate a same-coarse-tick overwrite where (dev, ino, size, mtime,
        // mode, ctime, nlink) all match live_md while expected content differs.
        let different = vec![b'b'; 70 * 1024];
        let diff_meta = FileMetadata::file(
            live_md.len(),
            mtime_ns_from_md(&live_md),
            live_md.mode(),
            meta::hash_bytes(&different),
        );
        let mut mismatched = id;
        mismatched.expected = Some(ExpectedEntry::from_meta(&diff_meta));
        assert!(
            !mismatched.verify_live_for_commit(&large, &live_md).unwrap(),
            "delayed large file with differing live bytes and matching stat/ctime must return Ok(false)"
        );
    }
}
