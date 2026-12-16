use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::meta::{self, EntryKind, FileMetadata, VerifiedMetadata};

use super::displacement::{DisplacedEntry, displaced_dir_for};
use super::filesystem::{
    StableObservation, WidenParentGuard, apply_mode_and_mtime, cleanup_empty_parents, dir_is_empty,
    exchange_with_dir_widen, is_exists_err, is_not_empty_err, kind_from_metadata, mtime_ns_from_md,
    observe_path_once_stable, open_dir_nofollow, read_dir_names_fd, remove_path_tree,
    rename_noreplace_with_dir_widen, rename_with_dir_widen, restore_entry_meta, sync_dir, tmp_path,
    unique_tmp_name, widen_parent,
};
use super::{ApplyError, ExpectedEntry, RollbackError, apply_err_into_io};

/// Captured inode + content/metadata identity of a live entry installed or
/// modified by a mutation. Verified during rollback (after isolating the entry
/// where possible) so neither replacement nor in-place mutation by a concurrent
/// external writer is ever clobbered or discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetIdentity {
    dev: u64,
    ino: u64,
    kind: EntryKind,
    expected: Option<ExpectedEntry>,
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
        }
    }

    pub(super) fn dev_ino(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    pub(super) fn from_metadata_and_expected(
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

    pub(super) fn of_dir(path: &Path) -> io::Result<Self> {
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
    pub(super) fn for_staged(path: &Path, meta: &FileMetadata) -> io::Result<(Self, FileMetadata)> {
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

    pub(super) fn of_path_verified(path: &Path) -> io::Result<Self> {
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

    pub(super) fn refresh_dir_mode(&mut self, path: &Path) {
        if self.kind != EntryKind::Dir {
            return;
        }
        if let Ok(md) = fs::symlink_metadata(path) {
            if md.dev() == self.dev && md.ino() == self.ino && md.file_type().is_dir() {
                self.expected = Some(ExpectedEntry::Dir { mode: md.mode() });
            }
        }
    }

    pub(super) fn refresh_after_meta_update(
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

pub(super) enum RollbackPlan {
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

pub(super) fn execute_rollback(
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

    // Isolate-first, validate-second: atomically swap `d.entry_path()` <-> `target`
    // and validate the now-isolated ex-target against `expected_id` (inode +
    // content hash + metadata + emptiness for dirs) before discarding it.
    match exchange_with_dir_widen(d.entry_path(), &target) {
        Ok((true, swapped_orig_mode)) => {
            match expected_id.matches_path_verified(d.entry_path(), swapped_orig_mode, true) {
                Ok(true) => {
                    if let Some(orig_mode) = d.orig_dir_mode() {
                        let _ = fs::set_permissions(
                            &target,
                            Permissions::from_mode(orig_mode & 0o7777),
                        );
                    }
                    // `d.entry_path()` now holds our verified, unmodified replacement; reclaim it.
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
                    match exchange_with_dir_widen(d.entry_path(), &target) {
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
                    if let Ok((true, _)) = exchange_with_dir_widen(d.entry_path(), &target) {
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
            let parked = match tmp_path(d.root(), "rollback-check-") {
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
                            let _ = retain_isolated_in_displaced(d.root(), &parked);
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
                        let _ = retain_isolated_in_displaced(d.root(), &parked);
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
                        let _ = retain_isolated_in_displaced(d.root(), &parked);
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

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;

    use filetime::FileTime;

    use super::*;
    use crate::apply::{
        DisplacedDisposition, LiveSource, Mutation, PreparedEntry, PreparedMutation,
        PreparedRename, RenameOutcome, RootRole, TxOutcome, prepare_root, prepare_slave_root,
    };
    use crate::meta::hash_bytes;
    use crate::path::{CanonicalPath, RESERVED_TMP, conflict_sidecar_path};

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
}
