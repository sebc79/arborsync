use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::meta::{self, EntryKind, FileMetadata, VerifiedMetadata};
use crate::path::CanonicalPath;

use super::displacement::{
    DisplacedDisposition, DisplacedEntry, move_to_displaced_with_record,
};
use super::filesystem::{
    StableObservation, WidenParentGuard, apply_mode_and_mtime, cleanup_empty_parents, dir_is_empty,
    exchange_with_dir_widen, is_exists_err, is_not_empty_err, kind_from_metadata, mtime_ns_from_md,
    observe_path_once_stable, open_dir_nofollow, read_dir_names_fd,
    rename_noreplace_with_dir_widen, restore_entry_meta, sync_parent, widen_parent,
};
use super::recovery::{TargetSlotState, probe_target_slot};
use super::{ExpectedEntry, RollbackError, apply_err_into_io};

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

    pub(super) fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }

    /// Fast `lstat`-only check used by `ValidatedMutation::verify_installed`
    /// and rollback pre-checks: verifies `(dev, ino)` and `EntryKind` for all
    /// entry kinds, and for regular files / symlinks also verifies `lstat`
    /// attributes (`size`, `mtime_ns`, and `mode` for regular files) against
    /// the captured installed identity so concurrent in-place overwrites or
    /// permission changes on the same inode are detected immediately.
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
            _ => true,
        }
    }

    pub(super) fn expected_file_meta(&self) -> Option<FileMetadata> {
        match self.expected.as_ref()? {
            ExpectedEntry::Exact(meta) => Some(meta.clone()),
            ExpectedEntry::Dir { mode } => Some(FileMetadata::directory(0, *mode)),
            ExpectedEntry::ExactNode(_) => None,
        }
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
        let (expected, actual_meta) = match *meta {
            FileMetadata::File(file) => {
                let actual = FileMetadata::file(
                    md.len(),
                    mtime_ns_from_md(&md),
                    md.mode(),
                    file.content_hash(),
                );
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Symlink(sym) => {
                let actual = sym.with_mtime(mtime_ns_from_md(&md)).into_file_metadata();
                (ExpectedEntry::Exact(actual.clone()), actual)
            }
            FileMetadata::Dir(_) => (ExpectedEntry::Dir { mode: md.mode() }, meta.clone()),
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
        self.expected = Some(match *new_meta {
            FileMetadata::Dir(_) => ExpectedEntry::Dir { mode: md.mode() },
            FileMetadata::File(file) => ExpectedEntry::Exact(FileMetadata::file(
                md.len(),
                mtime_ns_from_md(&md),
                md.mode(),
                file.content_hash(),
            )),
            FileMetadata::Symlink(sym) => {
                ExpectedEntry::Exact(sym.with_mtime(mtime_ns_from_md(&md)).into_file_metadata())
            }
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
    /// Checkout/central root directory ensured by `ForceRootDir`. Root creation
    /// is never rolled back, but retaining `(root, installed)` lets
    /// `ValidatedMutation::verify_installed` verify the live root directory.
    KeepRootDir {
        root: PathBuf,
        installed: TargetIdentity,
    },
    RemoveCreated {
        root: PathBuf,
        target_rel: CanonicalPath,
        target: PathBuf,
        disposition: DisplacedDisposition,
        installed: TargetIdentity,
        created_parents: Vec<PathBuf>,
    },
    RestoreDisplaced {
        root: PathBuf,
        target_rel: CanonicalPath,
        target: PathBuf,
        /// `Some(id)` when `target` was replaced by a new entry; `None` when
        /// `target` was removed (so `target` must still be absent).
        installed: Option<TargetIdentity>,
    },
    RestoreRootChildren {
        root: PathBuf,
    },
    RecreateEmptyDir {
        root: PathBuf,
        target_rel: CanonicalPath,
        target: PathBuf,
        orig: FileMetadata,
    },
    RestoreMeta {
        root: PathBuf,
        target_rel: CanonicalPath,
        target: PathBuf,
        installed: TargetIdentity,
        orig: FileMetadata,
    },
    UndoRename {
        root: PathBuf,
        from_rel: CanonicalPath,
        to_rel: CanonicalPath,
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

pub(super) fn execute_rollback(
    plan: RollbackPlan,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    match plan {
        RollbackPlan::None | RollbackPlan::KeepRootDir { .. } => Ok(()),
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
            root: _,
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
        } => {
            match probe_target_slot(&root, &target_rel) {
                Ok(TargetSlotState::Absent {
                    missing_ancestors: false,
                    ..
                }) => {}
                Ok(
                    TargetSlotState::ObstructedAncestor { .. }
                    | TargetSlotState::Occupied { .. }
                    | TargetSlotState::Absent {
                        missing_ancestors: true,
                        ..
                    },
                ) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
            }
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
            root,
            target_rel,
            target,
            installed,
            orig,
        } => {
            if !target_rel.is_root() {
                match probe_target_slot(&root, &target_rel) {
                    Ok(TargetSlotState::Occupied { .. }) => {}
                    Ok(
                        TargetSlotState::Absent { .. }
                        | TargetSlotState::ObstructedAncestor { .. },
                    ) => return Err(rollback_target_changed(target, None)),
                    Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
                }
            }
            match installed.matches_path_verified(&target, None, false) {
                Ok(true) => {}
                Ok(false) => return Err(rollback_target_changed(target, None)),
                Err(err) => return Err(rollback_io(target, err, None)),
            }
            restore_entry_meta(&target, &orig)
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
    root: PathBuf,
    target_rel: CanonicalPath,
    target: PathBuf,
    disposition: DisplacedDisposition,
    installed: TargetIdentity,
    created_parents: Vec<PathBuf>,
) -> Result<(), RollbackError> {
    let md = match probe_target_slot(&root, &target_rel) {
        Ok(TargetSlotState::Absent { .. }) => {
            cleanup_empty_parents(&created_parents);
            return Ok(());
        }
        Ok(TargetSlotState::ObstructedAncestor { .. }) => {
            return Err(rollback_target_changed(target, None));
        }
        Ok(TargetSlotState::Occupied { meta, .. }) => meta,
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    };

    if installed.kind == EntryKind::Dir {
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

    // Fast pre-check so we do not flicker an already-replaced or visibly modified inode.
    if !installed.matches_live_stat(&md) {
        return Err(rollback_target_changed(target, None));
    }

    // Isolate-first, validate-second in Bucket B (`displaced/`) with a durable
    // `RollbackCheck` `.record` BEFORE moving `target` out of the live tree.
    // A crash at any point preserves any concurrent in-place user edit instead
    // of letting startup wipe disposable staging.
    let rb_disposition = disposition.rollback_check();
    let expected_meta = installed.expected_file_meta();
    let isolated = match move_to_displaced_with_record(
        &target,
        &root,
        &target_rel,
        &rb_disposition,
        None,
        Some(installed.dev_ino()),
        expected_meta.as_ref(),
    ) {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            cleanup_empty_parents(&created_parents);
            return Ok(());
        }
        Err(err) => return Err(rollback_io(target, apply_err_into_io(err), None)),
    };

    match installed.matches_path_verified(isolated.entry_path(), isolated.orig_dir_mode(), false) {
        Ok(true) => {
            if let Err(err) = isolated.commit_reclaim() {
                log::warn!(
                    "rollback removed {} but failed to clean isolated staging: {err}",
                    target.display()
                );
            }
            cleanup_empty_parents(&created_parents);
            Ok(())
        }
        Ok(false) => match isolated.restore_noreplace_or_quarantine(&target) {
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
            let kept = match isolated.restore_noreplace_or_quarantine(&target) {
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
    let slot = match probe_target_slot(d.root(), &target_rel) {
        Ok(slot) => slot,
        Err(err) => {
            let kept =
                d.quarantine_or_retain(&format!("failed to probe target before rollback: {err}"));
            return Err(rollback_io(target, apply_err_into_io(err), Some(kept)));
        }
    };
    if let TargetSlotState::ObstructedAncestor { ancestor, detail } = slot {
        let kept = d.quarantine_or_retain(&format!(
            "obstructed ancestor {} before rollback ({detail})",
            ancestor.display()
        ));
        return Err(rollback_target_changed(target, Some(kept)));
    }
    let _widen = widen_parent(&target).ok().flatten();
    let Some(expected_id) = installed else {
        return d.restore_noreplace_or_quarantine(&target);
    };
    // Fast pre-check so we do not flicker an already-replaced or visibly modified inode.
    match slot {
        TargetSlotState::Occupied { meta: md, .. } if expected_id.matches_live_stat(&md) => {}
        TargetSlotState::Occupied { .. } => {
            let kept = d.quarantine_or_retain("target changed before rollback");
            return Err(rollback_target_changed(target, Some(kept)));
        }
        TargetSlotState::Absent { .. } => {
            let kept = d.quarantine_or_retain("target vanished before rollback");
            return Err(rollback_target_changed(target, Some(kept)));
        }
        TargetSlotState::ObstructedAncestor { .. } => unreachable!(),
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
                    let _ = sync_parent(&target, None);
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
                    // so the live modification stays at `target`, then durably quarantine the
                    // displaced original into Bucket C so BOTH versions survive and never resurrect!
                    if !matches!(
                        probe_target_slot(d.root(), &target_rel),
                        Ok(TargetSlotState::Occupied { .. })
                    ) {
                        let kept = d.quarantine_or_retain(
                            "ancestor obstructed or target vanished before swap-back",
                        );
                        return Err(rollback_target_changed(target, Some(kept)));
                    }
                    match exchange_with_dir_widen(d.entry_path(), &target) {
                        Ok((true, _)) => {
                            if let Some(orig_mode) = swapped_orig_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            let _ = sync_parent(&target, None);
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
                        probe_target_slot(d.root(), &target_rel),
                        Ok(TargetSlotState::Occupied { .. })
                    ) {
                        if let Ok((true, _)) = exchange_with_dir_widen(d.entry_path(), &target) {
                            if let Some(orig_mode) = swapped_orig_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            let _ = sync_parent(&target, None);
                        }
                    }
                    let kept =
                        d.quarantine_or_retain(&format!("rollback verification error: {err}"));
                    Err(rollback_io(target, err, Some(kept)))
                }
            }
        }
        Ok((false, _)) => {
            // Non-exchange fallback: isolate `target` in Bucket B (`displaced/`)
            // with a durable `RollbackCheck` `.record` first, validate it, and only
            // restore `d` + discard `parked` when verified.
            let rb_disposition = d.disposition().rollback_check();
            let expected_meta = expected_id.expected_file_meta();
            let parked = match move_to_displaced_with_record(
                &target,
                d.root(),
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
            match expected_id.matches_path_verified(
                parked.entry_path(),
                parked.orig_dir_mode(),
                true,
            ) {
                Ok(true) => match d.restore_noreplace_or_quarantine(&target) {
                    Ok(()) => {
                        let _ = parked.commit_reclaim();
                        Ok(())
                    }
                    Err(rb_err) => {
                        if matches!(rb_err, RollbackError::TargetChanged { .. }) {
                            // `parked` was already proven to be our unmodified staged replacement.
                            let _ = parked.commit_reclaim();
                        } else {
                            let _ = parked.restore_noreplace_or_quarantine(&target);
                        }
                        Err(rb_err)
                    }
                },
                Ok(false) => {
                    let _ = parked.restore_noreplace_or_quarantine(&target);
                    let kept = d.quarantine_or_retain(
                        "concurrent in-place edit detected during fallback rollback",
                    );
                    Err(rollback_target_changed(target, Some(kept)))
                }
                Err(err) => {
                    let _ = parked.restore_noreplace_or_quarantine(&target);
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

fn rollback_restore_root_children(root: PathBuf, d: DisplacedEntry) -> Result<(), RollbackError> {
    let _widen = WidenParentGuard::widen_if_needed(&root).ok().flatten();
    let dir_fd = match open_dir_nofollow(d.entry_path()) {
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
    let names = match read_dir_names_fd(dir_fd.as_raw_fd(), d.entry_path()) {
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
    drop(dir_fd);
    let mut first_failure: Option<(PathBuf, io::Error)> = None;
    for c_name in names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src = d.entry_path().join(name);
        let dst = root.join(name);
        let is_dir = fs::symlink_metadata(&src).is_ok_and(|m| m.file_type().is_dir());
        if let Err(err) = rename_noreplace_with_dir_widen(&src, &dst, is_dir) {
            if first_failure.is_none() {
                first_failure = Some((dst, err));
            }
        }
    }
    if let Some((dst, err)) = first_failure {
        let kept = d.quarantine_or_retain("one or more displaced root children could not restore");
        return if is_exists_err(&err) {
            Err(rollback_target_changed(dst, Some(kept)))
        } else {
            Err(rollback_io(dst, err, Some(kept)))
        };
    }
    let _ = d.commit_reclaim();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rollback_undo_rename(
    root: PathBuf,
    from_rel: CanonicalPath,
    to_rel: CanonicalPath,
    from: PathBuf,
    to: PathBuf,
    installed_to: TargetIdentity,
    orig_from: Option<FileMetadata>,
    created_parents: Vec<PathBuf>,
    mut displaced: Option<DisplacedEntry>,
) -> Result<(), RollbackError> {
    let quarantine_if_any = |d: &mut Option<DisplacedEntry>, reason: &str| {
        d.take().map(|entry| entry.quarantine_or_retain(reason))
    };
    match probe_target_slot(&root, &to_rel) {
        Ok(TargetSlotState::Occupied { .. }) => {}
        Ok(TargetSlotState::Absent { .. } | TargetSlotState::ObstructedAncestor { .. }) => {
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
    }
    match probe_target_slot(&root, &from_rel) {
        Ok(TargetSlotState::Absent { .. }) => {}
        Ok(TargetSlotState::Occupied { .. } | TargetSlotState::ObstructedAncestor { .. }) => {
            let kept = quarantine_if_any(
                &mut displaced,
                "rename source occupied or ancestor obstructed before rollback",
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
    match installed_to.matches_path_verified(&to, None, false) {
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
    let _widen_to = widen_parent(&to).ok().flatten();
    let _widen_from = widen_parent(&from).ok().flatten();
    let is_dir = installed_to.kind == EntryKind::Dir;
    let moved_orig_mode = match rename_noreplace_with_dir_widen(&to, &from, is_dir) {
        Ok(orig) => orig,
        Err(err) => {
            let kept = quarantine_if_any(
                &mut displaced,
                &format!("failed to restore renamed entry back to source: {err}"),
            );
            return if is_exists_err(&err) {
                Err(rollback_target_changed(from, kept))
            } else {
                Err(rollback_io(from, err, kept))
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
                let kept = quarantine_if_any(
                    &mut displaced,
                    "concurrent in-place edit detected during rename rollback",
                );
                return Err(rollback_target_changed(to, kept));
            }
            Err(err) => {
                let _ = rename_noreplace_with_dir_widen(&from, &to, false);
                let kept = quarantine_if_any(
                    &mut displaced,
                    &format!("re-verification failed during rename rollback: {err}"),
                );
                return Err(rollback_io(from, err, kept));
            }
        }
    }
    if let Some(orig) = &orig_from {
        let _ = restore_entry_meta(&from, orig);
    } else if let Some(orig_mode) = moved_orig_mode {
        let _ = fs::set_permissions(&from, Permissions::from_mode(orig_mode & 0o7777));
    }
    if let Some(d) = displaced.take() {
        d.restore_noreplace_or_quarantine(&to)?;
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
    use crate::apply::displacement::{displaced_dir_for, retained_dir_for};
    use crate::apply::{
        DisplacedDisposition, FileSource, Mutation, PreparedEntry, PreparedMutation,
        PreparedRename, RenameOutcome, RootRole, TxOutcome, prepare_root, prepare_slave_root,
    };
    use crate::meta::{DirMetadata, RegularFileMetadata, hash_bytes};
    use crate::path::{CanonicalPath, RESERVED_TMP, conflict_sidecar_path};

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
            &root,
            &CanonicalPath::parse("/doc.txt").unwrap(),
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
            &root,
            &f_path,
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
            &root,
            &f_path,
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
            &root,
            &c_path,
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
            &root,
            &r_from,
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
            &root,
            &p_rep,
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
            &root,
            &p_rep,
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
            &root,
            &p_create,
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
            &root,
            &p_rm,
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
            &root,
            &p_rm,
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
            &root,
            &p_changed,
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
            &root,
            &p_ro,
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
}
