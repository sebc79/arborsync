use std::ffi::CStr;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use crate::hash::ContentHash;
use crate::meta::{
    self, DirMetadata, FileMetadata, RegularFileMetadata, VerifiedMetadata,
};
use crate::path::{CanonicalPath, canonical_to_host};
use crate::storage::{MutationId, RedbStorage};

use super::displacement::{
    DisplacedDisposition, DisplacedEntry, SwapOutcome, move_root_children_to_displaced,
    move_to_displaced_with_record, try_swap_with_record,
};
use super::filesystem::{
    DirSyncBatch, EnsuredParents, MutationParent, StableStatObservation, WidenParentGuard,
    apply_mode_and_mtime_at, apply_mode_and_mtime_fd, chmod_child_nofollow,
    cleanup_empty_parents_at, dir_is_empty_at, dir_is_empty_ignoring_reserved_fd,
    ensure_parents_for_mutation_at, file_time, hash_open_file_counted, is_exists_err,
    is_not_dir_err, is_not_empty_err, observe_at_once_stable_with_stat, observe_at_stable,
    observe_at_stable_with_stat, open_parent_for_mutation, rename_noreplace_at_with_dir_widen,
    restore_entry_meta_at, set_symlink_mtime_at, sync_dir_fd,
};
use super::recovery::{TargetSlotStateAt, is_obstructed_ancestor_io, probe_target_slot_at};
use super::rollback::{RollbackPlan, TargetIdentity, execute_rollback};
use super::staging::{PublishNoReplaceOutcome, StageableEntry, StagedEntry, stage_prepared};
use super::{
    ApplyError, ExpectedEntry, Mutation, ObservedEntry, PreparedEntry, RollbackError, at,
    verify_live_root,
};

/// Linear outcome of a single-path transaction stage (`prepare`, `apply`, or `validate`).
pub(crate) enum TxOutcome<T> {
    Ready(T),
    Diverged(ObservedEntry),
}

/// Linear outcome of a rename transaction stage (`prepare`, `apply`, or `validate`).
pub(crate) enum RenameOutcome<T> {
    Ready(T),
    DivergedFrom(ObservedEntry),
    DivergedTo(ObservedEntry),
}

/// Verified live disk observation of a mutation's commit postcondition,
/// captured via [`ValidatedMutation::verify_postcondition`] immediately before
/// the database transaction begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InstalledObservation {
    /// Verified absent non-root path or empty root (ignoring reserved entries).
    Removed,
    /// Verified live directory still matching the installed `(dev, ino)`,
    /// kind, and permission bits.
    Dir(DirMetadata),
    /// Verified live regular file or symlink still matching the installed
    /// `(dev, ino)`, kind, `lstat` attributes, and change-indicator / content
    /// verification.
    Leaf,
}

/// Outcome of crossing the database commit boundary on a [`ValidatedMutation`].
pub(crate) enum CommitOutcome<T> {
    /// Installed entry verified live on disk and `db_commit` succeeded;
    /// rollback no longer exists at compile time.
    Committed(CommittedMutation, T),
    /// The installed entry disappeared, changed kind/inode/attributes, or had
    /// an ancestor obstructed before `db_commit` ran. `db_commit` was NOT
    /// invoked, and safe rollback ran (preserving any concurrent writer's
    /// replacement untouched and quarantining any displaced entry).
    Diverged,
}

#[cfg(test)]
impl<T> CommitOutcome<T> {
    pub(crate) fn unwrap_committed(self) -> (CommittedMutation, T) {
        match self {
            Self::Committed(committed, value) => (committed, value),
            Self::Diverged => panic!("expected CommitOutcome::Committed, got Diverged"),
        }
    }
}

/// Error returned by [`ValidatedMutation::commit_with`].
#[derive(Debug)]
pub(crate) enum CommitError<E> {
    /// Pre-commit `lstat` verification failed with an I/O or path error;
    /// automatic rollback was attempted.
    Verify(ApplyError, Result<(), RollbackError>),
    /// The installed entry diverged before `db_commit`, and safe rollback hit
    /// an I/O error (`RollbackError::Io`).
    DivergedRollback(RollbackError),
    /// `db_commit` returned `Err(err)`; automatic rollback was attempted.
    Db(E, Result<(), RollbackError>),
}

impl<E: std::fmt::Display + From<ApplyError>> CommitError<E> {
    /// Log any rollback failure with `context` and convert into the caller's
    /// error type.
    pub(crate) fn into_error_logged(self, context: &str) -> E {
        match self {
            Self::Verify(err, rb_res) => {
                if let Err(rb_err) = rb_res {
                    log::error!("{context} rollback failed after verify error ({err}): {rb_err}");
                }
                E::from(err)
            }
            Self::DivergedRollback(rb_err) => {
                log::error!("{context} rollback failed after pre-commit divergence: {rb_err}");
                E::from(ApplyError::Rollback(rb_err))
            }
            Self::Db(err, rb_res) => {
                if let Err(rb_err) = rb_res {
                    log::error!("{context} rollback failed after index error ({err}): {rb_err}");
                }
                err
            }
        }
    }
}

enum PreparedAction {
    CreateDir {
        meta: DirMetadata,
    },
    CreateLeaf {
        staged: StagedEntry,
        staged_id: TargetIdentity,
    },
    MetaInPlace {
        meta: FileMetadata,
        expected: Option<ExpectedEntry>,
    },
    Replace {
        expected: ExpectedEntry,
        staged: StagedEntry,
        new_meta: FileMetadata,
        pre_verified: VerifiedMetadata,
    },
    Remove {
        expected: ExpectedEntry,
        pre_verified: VerifiedMetadata,
    },
    ForceRootDir {
        meta: DirMetadata,
    },
    ForceInstallDir {
        meta: DirMetadata,
    },
    ForceInstallLeaf {
        staged: StagedEntry,
        staged_id: TargetIdentity,
        staged_meta: FileMetadata,
    },
    ForceRemoveRoot,
    ForceRemove {
        recursive: bool,
    },
}

/// Stage 1 of a single-path filesystem mutation: validated against root
/// confinement, pre-checked against conditional expectations, and staged into
/// disposable `.arborsync-tmp/` without touching the live tree.
#[must_use]
pub(crate) struct PreparedMutation {
    root: meta::RootHandle,
    target_rel: CanonicalPath,
    target: PathBuf,
    disposition: DisplacedDisposition,
    action: PreparedAction,
}

enum PostApplyCheck {
    None,
    DisplacedExpected { expected: ExpectedEntry },
}

/// Explicit postcondition that MUST still hold on live disk immediately before
/// a [`ValidatedMutation`] crosses the database commit boundary, decoupled
/// from [`RollbackPlan`].
pub(super) enum CommitPostcondition {
    /// Regular file or symlink installed/modified at non-root `target_rel`.
    LeafInstalled {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        installed: TargetIdentity,
    },
    /// Directory installed/modified at `target_rel` (may be root `"/"`).
    DirInstalled {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        installed: TargetIdentity,
    },
    /// Non-root `target_rel` must remain absent (unoccupied, unobstructed).
    Absent {
        root: meta::RootHandle,
        target_rel: CanonicalPath,
    },
    /// Checkout/central root must remain a directory with no non-reserved children.
    RootEmpty { root: meta::RootHandle },
    /// Both rename endpoints must hold: `from_rel` remains absent AND `to_rel`
    /// still holds `installed_to` (verifying leaf ctime/content or dir mode).
    Renamed {
        root: meta::RootHandle,
        from_rel: CanonicalPath,
        to_rel: CanonicalPath,
        installed_to: TargetIdentity,
    },
}

impl CommitPostcondition {
    fn root_handle(&self) -> &meta::RootHandle {
        match self {
            Self::LeafInstalled { root, .. }
            | Self::DirInstalled { root, .. }
            | Self::Absent { root, .. }
            | Self::RootEmpty { root }
            | Self::Renamed { root, .. } => root,
        }
    }

    fn installed(
        root: meta::RootHandle,
        target_rel: CanonicalPath,
        installed: TargetIdentity,
    ) -> Self {
        if installed.is_dir() {
            Self::DirInstalled {
                root,
                target_rel,
                installed,
            }
        } else {
            Self::LeafInstalled {
                root,
                target_rel,
                installed,
            }
        }
    }

    fn refresh_after_install(&mut self, root: &meta::RootHandle, target_rel: &CanonicalPath) {
        match self {
            Self::LeafInstalled { installed, .. }
            | Self::DirInstalled { installed, .. }
            | Self::Renamed {
                installed_to: installed,
                ..
            } => installed.refresh_after_install_at(root, target_rel),
            Self::Absent { .. } | Self::RootEmpty { .. } => {}
        }
    }

    fn refresh_after_meta_update(
        &mut self,
        root: &meta::RootHandle,
        target_rel: &CanonicalPath,
        new_meta: &FileMetadata,
    ) -> io::Result<()> {
        match self {
            Self::LeafInstalled { installed, .. }
            | Self::DirInstalled { installed, .. }
            | Self::Renamed {
                installed_to: installed,
                ..
            } => installed.refresh_after_meta_update_at(root, target_rel, new_meta),
            Self::Absent { .. } | Self::RootEmpty { .. } => Ok(()),
        }
    }
}

/// Stage 2 of a single-path filesystem mutation: the disk change has been
/// applied, capturing the installed [`TargetIdentity`], any durably retained
/// [`DisplacedEntry`], explicit [`CommitPostcondition`], and rollback plan.
/// Must transition via [`Self::validate`] or [`Self::rollback`].
#[must_use]
pub(crate) struct AppliedMutation {
    displaced: Option<DisplacedEntry>,
    rollback: RollbackPlan,
    postcondition: CommitPostcondition,
    check: PostApplyCheck,
}

/// Stage 3 of a filesystem mutation: post-apply validation succeeded. Exposes
/// [`Self::displaced`] for conflict preservation before committing the index,
/// [`Self::rollback`] for pre-commit failures, and [`Self::commit_with`] to
/// cross the database commit boundary atomically so rollback becomes
/// unrepresentable the instant the database transaction succeeds.
#[must_use]
pub(crate) struct ValidatedMutation {
    displaced: Option<DisplacedEntry>,
    rollback: RollbackPlan,
    postcondition: CommitPostcondition,
}

/// Stage 4 of a filesystem mutation: produced ONLY by
/// [`ValidatedMutation::commit_with`] after validation, conflict preservation,
/// and redb commitment all succeeded. Only this stage authorizes reclaiming or
/// detaching the displaced entry; rollback does not exist on this type.
#[must_use]
pub(crate) struct CommittedMutation {
    displaced: Option<DisplacedEntry>,
}

impl CommittedMutation {
    /// Delete the displaced entry and its durable `.record` now.
    pub(crate) fn reclaim(self) -> Result<(), ApplyError> {
        self.reclaim_inner(None)
    }

    /// Delete the displaced entry and its durable `.record` now, then prune
    /// its `MutationId` from `COMMITTED_MUTATIONS` (best-effort).
    pub(crate) fn reclaim_with_store(self, store: &RedbStorage) -> Result<(), ApplyError> {
        self.reclaim_inner(Some(store))
    }

    fn reclaim_inner(mut self, store: Option<&RedbStorage>) -> Result<(), ApplyError> {
        if let Some(displaced) = self.displaced.take() {
            let mid = displaced.mutation_id();
            displaced.commit_reclaim()?;
            if let (Some(id), Some(s)) = (mid, store) {
                let _ = s.delete_committed_mutation(id);
            }
        }
        Ok(())
    }

    /// Authorize background trash reclamation (`MasterStep::ReclaimTrash`):
    /// moves the entry into disposable `.arborsync-tmp/trash-*`, deletes and
    /// fsyncs the durable `.record`, and prunes its `MutationId` from
    /// `COMMITTED_MUTATIONS`.
    #[cfg(test)]
    pub(crate) fn into_trash_path(mut self) -> Result<Option<PathBuf>, ApplyError> {
        self.displaced
            .take()
            .map(DisplacedEntry::into_committed_trash)
            .transpose()
    }

    pub(crate) fn into_trash_path_with_store(
        mut self,
        store: &RedbStorage,
    ) -> Result<Option<PathBuf>, ApplyError> {
        let Some(displaced) = self.displaced.take() else {
            return Ok(None);
        };
        let mid = displaced.mutation_id();
        let trash = displaced.into_committed_trash()?;
        if let Some(id) = mid {
            let _ = store.delete_committed_mutation(id);
        }
        Ok(Some(trash))
    }
}

impl ValidatedMutation {
    pub(crate) fn displaced(&self) -> Option<&DisplacedEntry> {
        self.displaced.as_ref()
    }

    /// Verify the explicit [`CommitPostcondition`] of this mutation against
    /// live disk without following symlink ancestors:
    /// - `LeafInstalled`: `target_rel` is occupied and passes
    ///   [`TargetIdentity::verify_live_for_commit`] (`lstat` + `ctime`/`nlink`
    ///   change indicators + coarse-window / changed-indicator content check).
    /// - `DirInstalled`: `target_rel` (or root) is occupied and matches
    ///   `(dev, ino)`, directory kind, and permission bits (`mode & 0o7777`),
    ///   allowing directory `mtime_ns` updates from concurrent children.
    /// - `Absent`: non-root `target_rel` remains absent and unobstructed.
    /// - `RootEmpty`: root remains a directory with no non-reserved children.
    /// - `Renamed`: `from_rel` remains absent AND `to_rel` still satisfies
    ///   [`TargetIdentity::verify_live_for_commit`].
    ///
    /// Returns `Ok(None)` if a concurrent writer violated the postcondition.
    pub(crate) fn verify_postcondition(&self) -> Result<Option<InstalledObservation>, ApplyError> {
        verify_live_root(self.postcondition.root_handle())?;
        match &self.postcondition {
            CommitPostcondition::LeafInstalled {
                root,
                target_rel,
                installed,
            } => {
                let (parent_fd, leaf, target, st) = match probe_target_slot_at(root, target_rel)? {
                    TargetSlotStateAt::Occupied {
                        parent_fd,
                        leaf,
                        target,
                        stat,
                    } => (parent_fd, leaf, target, stat),
                    TargetSlotStateAt::Absent { .. }
                    | TargetSlotStateAt::ObstructedAncestor { .. } => return Ok(None),
                };
                if installed
                    .verify_live_for_commit_at(parent_fd.as_raw_fd(), &leaf, &target, &st)
                    .map_err(at(&target))?
                {
                    Ok(Some(InstalledObservation::Leaf))
                } else {
                    Ok(None)
                }
            }
            CommitPostcondition::DirInstalled {
                root,
                target_rel,
                installed,
            } => {
                let st = if target_rel.is_root() {
                    match meta::fstat_fd(root.as_raw_fd()) {
                        Ok(st) => st,
                        Err(err)
                            if meta::is_absent_err(&err) || is_obstructed_ancestor_io(&err) =>
                        {
                            return Ok(None);
                        }
                        Err(err) => return Err(at(root.display_root())(err)),
                    }
                } else {
                    match probe_target_slot_at(root, target_rel)? {
                        TargetSlotStateAt::Occupied { stat, .. } => stat,
                        TargetSlotStateAt::Absent { .. }
                        | TargetSlotStateAt::ObstructedAncestor { .. } => return Ok(None),
                    }
                };
                if installed.matches_live_stat_entry(&st) {
                    Ok(Some(InstalledObservation::Dir(DirMetadata::new(
                        st.mtime_ns(),
                        st.mode(),
                    ))))
                } else {
                    Ok(None)
                }
            }
            CommitPostcondition::Absent { root, target_rel } => {
                match probe_target_slot_at(root, target_rel)? {
                    TargetSlotStateAt::Absent { .. } => Ok(Some(InstalledObservation::Removed)),
                    TargetSlotStateAt::Occupied { .. }
                    | TargetSlotStateAt::ObstructedAncestor { .. } => Ok(None),
                }
            }
            CommitPostcondition::RootEmpty { root } => {
                match meta::fstat_fd(root.as_raw_fd()) {
                    Ok(st) if st.is_dir() => {}
                    Ok(_) => return Ok(None),
                    Err(err) if meta::is_absent_err(&err) || is_obstructed_ancestor_io(&err) => {
                        return Ok(None);
                    }
                    Err(err) => return Err(at(root.display_root())(err)),
                }
                if dir_is_empty_ignoring_reserved_fd(root.as_raw_fd(), root.display_root())? {
                    Ok(Some(InstalledObservation::Removed))
                } else {
                    Ok(None)
                }
            }
            CommitPostcondition::Renamed {
                root,
                from_rel,
                to_rel,
                installed_to,
            } => {
                match probe_target_slot_at(root, from_rel)? {
                    TargetSlotStateAt::Absent { .. } => {}
                    TargetSlotStateAt::Occupied { .. }
                    | TargetSlotStateAt::ObstructedAncestor { .. } => return Ok(None),
                }
                let (parent_fd, leaf, target, st) = match probe_target_slot_at(root, to_rel)? {
                    TargetSlotStateAt::Occupied {
                        parent_fd,
                        leaf,
                        target,
                        stat,
                    } => (parent_fd, leaf, target, stat),
                    TargetSlotStateAt::Absent { .. }
                    | TargetSlotStateAt::ObstructedAncestor { .. } => return Ok(None),
                };
                if !installed_to
                    .verify_live_for_commit_at(parent_fd.as_raw_fd(), &leaf, &target, &st)
                    .map_err(at(&target))?
                {
                    return Ok(None);
                }
                if installed_to.is_dir() {
                    Ok(Some(InstalledObservation::Dir(DirMetadata::new(
                        st.mtime_ns(),
                        st.mode(),
                    ))))
                } else {
                    Ok(Some(InstalledObservation::Leaf))
                }
            }
        }
    }

    /// Durable [`MutationId`] written into the displaced `.record` (if this
    /// mutation created a recoverable displacement). Private so callers can
    /// only receive it inside [`Self::commit_with`].
    fn mutation_id(&self) -> Option<MutationId> {
        self.displaced.as_ref().and_then(DisplacedEntry::mutation_id)
    }

    /// Roll back the filesystem mutation after verifying that no external
    /// writer replaced `target` in the meantime. Never deletes `displaced` on
    /// rollback failure.
    ///
    /// Callable ONLY before [`Self::commit_with`] (e.g. if pre-commit conflict
    /// sidecaring or ancestor collection fails before the database transaction
    /// is ever attempted).
    pub(crate) fn rollback(mut self) -> Result<(), RollbackError> {
        let plan = std::mem::replace(&mut self.rollback, RollbackPlan::None);
        execute_rollback(plan, self.displaced.take())
    }

    fn into_committed(mut self) -> CommittedMutation {
        self.rollback = RollbackPlan::None;
        CommittedMutation {
            displaced: self.displaced.take(),
        }
    }

    /// Verify the installed entry is still live on disk, then commit the
    /// database transaction while owning rollback authority.
    ///
    /// Consumes `self` so rollback becomes unrepresentable the instant
    /// `db_commit` returns `Ok(value)`.
    ///
    /// Execution order:
    /// 1. Run [`Self::verify_postcondition`] against live disk.
    ///    - On verification error: roll back automatically and return
    ///      [`CommitError::Verify`].
    ///    - On concurrent divergence (`Ok(None)`): do **not** call `db_commit`;
    ///      run safe [`Self::rollback`] (preserving any concurrent writer's
    ///      replacement untouched and quarantining any displaced entry) and
    ///      return `Ok(CommitOutcome::Diverged)` (or
    ///      `Err(CommitError::DivergedRollback)` on `RollbackError::Io`).
    /// 2. Call `db_commit(self.mutation_id(), observation)`.
    ///    - On `Ok(value)`: consume `self` into [`CommittedMutation`] and
    ///      return `Ok(CommitOutcome::Committed(committed, value))`.
    ///    - On `Err(err)`: roll back automatically and return
    ///      `Err(CommitError::Db(err, rollback))`.
    pub(crate) fn commit_with<T, E>(
        self,
        db_commit: impl FnOnce(Option<MutationId>, InstalledObservation) -> Result<T, E>,
    ) -> Result<CommitOutcome<T>, CommitError<E>> {
        let obs = match self.verify_postcondition() {
            Ok(Some(obs)) => obs,
            Ok(None) => {
                match self.rollback() {
                    Ok(()) => {
                        log::info!(
                            "installed entry diverged before DB commit; rolled back cleanly"
                        );
                    }
                    Err(RollbackError::TargetChanged { target, .. }) => {
                        log::info!(
                            "installed entry at {} diverged before DB commit; preserved concurrent writer change",
                            target.display()
                        );
                    }
                    Err(rb_err @ RollbackError::Io { .. }) => {
                        return Err(CommitError::DivergedRollback(rb_err));
                    }
                }
                return Ok(CommitOutcome::Diverged);
            }
            Err(verify_err) => {
                let rollback = self.rollback();
                return Err(CommitError::Verify(verify_err, rollback));
            }
        };

        let mid = self.mutation_id();
        match db_commit(mid, obs) {
            Ok(value) => Ok(CommitOutcome::Committed(self.into_committed(), value)),
            Err(err) => {
                let rollback = self.rollback();
                Err(CommitError::Db(err, rollback))
            }
        }
    }
}

impl AppliedMutation {
    fn refresh_installed_identity(&mut self, root: &meta::RootHandle, target_rel: &CanonicalPath) {
        self.postcondition.refresh_after_install(root, target_rel);
        match &mut self.rollback {
            RollbackPlan::RemoveCreated { installed, .. }
            | RollbackPlan::RestoreDisplaced {
                installed: Some(installed),
                ..
            }
            | RollbackPlan::RestoreMeta { installed, .. }
            | RollbackPlan::RecreateEmptyDir {
                installed: Some((installed, _)),
                ..
            }
            | RollbackPlan::UndoRename {
                installed_to: installed,
                ..
            } => installed.refresh_after_install_at(root, target_rel),
            RollbackPlan::None
            | RollbackPlan::RestoreDisplaced {
                installed: None, ..
            }
            | RollbackPlan::RestoreRootChildren { .. }
            | RollbackPlan::RecreateEmptyDir {
                installed: None, ..
            } => {}
        }
    }

    fn refresh_installed_after_meta_update(
        &mut self,
        root: &meta::RootHandle,
        target_rel: &CanonicalPath,
        new_meta: &FileMetadata,
    ) -> io::Result<()> {
        self.postcondition
            .refresh_after_meta_update(root, target_rel, new_meta)?;
        match &mut self.rollback {
            RollbackPlan::RemoveCreated { installed, .. }
            | RollbackPlan::RestoreDisplaced {
                installed: Some(installed),
                ..
            }
            | RollbackPlan::RestoreMeta { installed, .. }
            | RollbackPlan::RecreateEmptyDir {
                installed: Some((installed, _)),
                ..
            }
            | RollbackPlan::UndoRename {
                installed_to: installed,
                ..
            } => installed.refresh_after_meta_update_at(root, target_rel, new_meta),
            RollbackPlan::None
            | RollbackPlan::RestoreDisplaced {
                installed: None, ..
            }
            | RollbackPlan::RestoreRootChildren { .. }
            | RollbackPlan::RecreateEmptyDir {
                installed: None, ..
            } => Ok(()),
        }
    }

    pub(crate) fn rollback(mut self) -> Result<(), RollbackError> {
        let plan = std::mem::replace(&mut self.rollback, RollbackPlan::None);
        execute_rollback(plan, self.displaced.take())
    }

    /// Validate any conditional post-apply expectation against the isolated
    /// displaced entry (detecting concurrent open-fd/hard-link writes). On
    /// divergence, rolls back safely and returns [`TxOutcome::Diverged`].
    pub(crate) fn validate(mut self) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
        let check = std::mem::replace(&mut self.check, PostApplyCheck::None);
        match check {
            PostApplyCheck::None => Ok(TxOutcome::Ready(ValidatedMutation {
                displaced: self.displaced,
                rollback: self.rollback,
                postcondition: self.postcondition,
            })),
            PostApplyCheck::DisplacedExpected { expected } => {
                let Some(displaced) = self.displaced.as_ref() else {
                    return Ok(TxOutcome::Ready(ValidatedMutation {
                        displaced: None,
                        rollback: self.rollback,
                        postcondition: self.postcondition,
                    }));
                };
                let obs = match displaced.observe_for_validation() {
                    Ok(obs) => obs,
                    Err(err) => {
                        let path = displaced.entry_path().to_path_buf();
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after displaced observe error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let (valid, observed_on_diverge) = match obs {
                    StableStatObservation::Present(verified, stat)
                        if expected.matches_with_identity(
                            &verified,
                            Some(meta::FileIdentity {
                                dev: stat.dev,
                                ino: stat.ino,
                            }),
                        ) =>
                    {
                        if expected.expects_dir() {
                            match displaced.dir_is_empty() {
                                Ok(true) => (true, ObservedEntry::Present(verified)),
                                Ok(false) => (false, ObservedEntry::NonEmptyDir(verified)),
                                Err(err) => {
                                    if let Err(rb_err) = self.rollback() {
                                        log::error!(
                                            "rollback failed after dir_is_empty error ({err}): {rb_err}"
                                        );
                                    }
                                    return Err(err);
                                }
                            }
                        } else {
                            (true, ObservedEntry::Present(verified))
                        }
                    }
                    StableStatObservation::Present(verified, _) => {
                        (false, ObservedEntry::Present(verified))
                    }
                    StableStatObservation::Absent => (false, ObservedEntry::Absent),
                    StableStatObservation::Unreadable
                    | StableStatObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !valid {
                    self.rollback()?;
                    return Ok(TxOutcome::Diverged(observed_on_diverge));
                }
                Ok(TxOutcome::Ready(ValidatedMutation {
                    displaced: self.displaced,
                    rollback: self.rollback,
                    postcondition: self.postcondition,
                }))
            }
        }
    }
}

fn observe_for_divergence_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> Result<ObservedEntry, ApplyError> {
    let obs = observe_at_stable(parent_fd, leaf, display_path, 3).map_err(at(display_path))?;
    Ok(ObservedEntry::from_observation(obs))
}

fn observe_root_for_divergence(root: &meta::RootHandle) -> Result<ObservedEntry, ApplyError> {
    let st = meta::fstat_fd(root.as_raw_fd()).map_err(at(root.display_root()))?;
    Ok(ObservedEntry::Present(VerifiedMetadata::from_disk(
        FileMetadata::directory(st.mtime_ns(), st.mode()),
    )))
}

#[allow(clippy::too_many_arguments)]
fn finish_applied(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    parent_fd: RawFd,
    leaf: &CStr,
    target_display: &Path,
    new_dir_meta: Option<DirMetadata>,
    defer: Option<&mut DirSyncBatch>,
    mut applied: AppliedMutation,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if let Some(meta) = new_dir_meta {
        let dir_file_meta = meta.into_file_metadata();
        if let Err(err) = apply_mode_and_mtime_at(parent_fd, leaf, target_display, &dir_file_meta) {
            if let Err(rb_err) = applied.rollback() {
                log::error!("rollback failed after apply_mode_and_mtime error ({err}): {rb_err}");
            }
            return Err(err);
        }
    }
    applied.refresh_installed_identity(root, target_rel);
    let parent_display = target_display
        .parent()
        .unwrap_or_else(|| root.display_root());
    if let Err(err) = sync_dir_fd(parent_fd, parent_display, defer) {
        if let Err(rb_err) = applied.rollback() {
            log::error!("rollback failed after sync_parent error ({err}): {rb_err}");
        }
        return Err(err);
    }
    Ok(TxOutcome::Ready(applied))
}

fn apply_meta_in_place(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: &Path,
    new: &FileMetadata,
    expected: Option<&ExpectedEntry>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if target_rel.is_root() {
        let FileMetadata::Dir(_) = *new else {
            return Err(ApplyError::EscapesRoot);
        };
        let st = match meta::fstat_fd(root.as_raw_fd()) {
            Ok(st) => st,
            Err(err) if meta::is_absent_err(&err) => {
                return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
            }
            Err(err) => return Err(at(target)(err)),
        };
        let verified = VerifiedMetadata::from_disk(FileMetadata::directory(st.mtime_ns(), st.mode()));
        if let Some(exp) = expected {
            if !exp.matches_with_identity(&verified, Some(meta::FileIdentity::from_stat(&st))) {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
        }
        apply_mode_and_mtime_fd(root.as_raw_fd(), target, new)?;
        let after_st = match meta::fstat_fd(root.as_raw_fd()) {
            Ok(cur) if cur.is_dir() && (cur.dev(), cur.ino()) == (st.dev(), st.ino()) => cur,
            _ => st,
        };
        let installed = TargetIdentity::from_entry_stat_and_expected(
            &after_st,
            Some(ExpectedEntry::Dir {
                mode: after_st.mode(),
            }),
        )
        .map_err(at(target))?;
        let mut applied = AppliedMutation {
            displaced: None,
            postcondition: CommitPostcondition::DirInstalled {
                root: root.clone(),
                target_rel: target_rel.clone(),
                installed: installed.clone(),
            },
            rollback: RollbackPlan::RestoreMeta {
                root: root.clone(),
                target_rel: target_rel.clone(),
                target: target.to_path_buf(),
                installed,
                orig: verified.into_inner(),
            },
            check: PostApplyCheck::None,
        };
        applied.refresh_installed_identity(root, target_rel);
        return Ok(TxOutcome::Ready(applied));
    }

    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
    };

    match *new {
        FileMetadata::Dir(_) => {
            let st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => st,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            if !st.is_dir() {
                return Ok(TxOutcome::Diverged(observe_for_divergence_at(
                    parent_fd.as_raw_fd(),
                    &leaf,
                    target,
                )?));
            }
            let verified =
                VerifiedMetadata::from_disk(FileMetadata::directory(st.mtime_ns(), st.mode()));
            if let Some(exp) = expected {
                if !exp.matches_with_identity(&verified, Some(meta::FileIdentity::from_stat(&st))) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            apply_mode_and_mtime_at(parent_fd.as_raw_fd(), &leaf, target, new)?;
            let after_st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(cur) if cur.is_dir() && (cur.dev(), cur.ino()) == (st.dev(), st.ino()) => cur,
                _ => st,
            };
            let installed = TargetIdentity::from_entry_stat_and_expected(
                &after_st,
                Some(ExpectedEntry::Dir {
                    mode: after_st.mode(),
                }),
            )
            .map_err(at(target))?;
            let mut applied = AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::DirInstalled {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    installed: installed.clone(),
                },
                rollback: RollbackPlan::RestoreMeta {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            };
            applied.refresh_installed_identity(root, target_rel);
            Ok(TxOutcome::Ready(applied))
        }
        FileMetadata::File(file_meta) => {
            let (mut file, before) = match meta::open_regular_at_nofollow(parent_fd.as_raw_fd(), &leaf)
            {
                Ok(pair) => pair,
                Err(err) if meta::is_missing_or_non_regular(&err) => {
                    return Ok(TxOutcome::Diverged(observe_for_divergence_at(
                        parent_fd.as_raw_fd(),
                        &leaf,
                        target,
                    )?));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let (actual_hash, read_len) = hash_open_file_counted(&mut file).map_err(at(target))?;
            let after = meta::fstat_fd(file.as_raw_fd()).map_err(at(target))?;
            if read_len != before.len()
                || after.len() != before.len()
                || after.mtime_ns() != before.mtime_ns()
                || after.ctime() != before.ctime()
                || after.ctime_nsec() != before.ctime_nsec()
                || after.mode() != before.mode()
            {
                return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
            }
            let observed = VerifiedMetadata::from_disk(FileMetadata::file(
                before.len(),
                before.mtime_ns(),
                before.mode(),
                actual_hash,
            ));
            if let Some(exp) = expected {
                if !exp.matches_with_identity(
                    &observed,
                    Some(meta::FileIdentity::from_stat(&before)),
                ) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
                }
            }
            if before.len() != file_meta.size() || actual_hash != file_meta.content_hash() {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
            }
            if (before.mode() & 0o7777) != (file_meta.mode() & 0o7777) {
                file.set_permissions(Permissions::from_mode(file_meta.mode() & 0o7777))
                    .map_err(at(target))?;
            }
            if before.mtime_ns() != file_meta.mtime_ns() {
                filetime::set_file_handle_times(&file, None, Some(file_time(file_meta.mtime_ns())))
                    .map_err(at(target))?;
            }
            let post = meta::fstat_fd(file.as_raw_fd()).map_err(at(target))?;
            let installed = TargetIdentity::from_entry_stat_and_expected(
                &post,
                Some(ExpectedEntry::Exact(FileMetadata::file(
                    before.len(),
                    post.mtime_ns(),
                    post.mode(),
                    actual_hash,
                ))),
            )
            .map_err(at(target))?;
            let mut applied = AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::LeafInstalled {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    installed: installed.clone(),
                },
                rollback: RollbackPlan::RestoreMeta {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: observed.into_inner(),
                },
                check: PostApplyCheck::None,
            };
            applied.refresh_installed_identity(root, target_rel);
            Ok(TxOutcome::Ready(applied))
        }
        FileMetadata::Symlink(sym) => {
            let st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => st,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let obs = observe_at_stable_with_stat(parent_fd.as_raw_fd(), &leaf, target, 3)
                .map_err(at(target))?;
            let (verified, obs_stat) = match obs {
                StableStatObservation::Present(v, stat) => (v, stat),
                StableStatObservation::Absent => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                StableStatObservation::Unreadable | StableStatObservation::ConcurrentlyMutated => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
            };
            if let Some(exp) = expected {
                if !exp.matches_with_identity(
                    &verified,
                    Some(meta::FileIdentity {
                        dev: obs_stat.dev,
                        ino: obs_stat.ino,
                    }),
                ) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            if !verified.as_meta().is_symlink()
                || verified.content() != Some((sym.size(), sym.content_hash()))
            {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
            set_symlink_mtime_at(parent_fd.as_raw_fd(), &leaf, target, sym.mtime_ns())?;
            let post = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(cur) if cur.is_symlink() && (cur.dev(), cur.ino()) == (st.dev(), st.ino()) => {
                    cur
                }
                _ => st,
            };
            let installed = TargetIdentity::from_entry_stat_and_expected(
                &post,
                Some(ExpectedEntry::Exact(
                    sym.with_mtime(post.mtime_ns()).into_file_metadata(),
                )),
            )
            .map_err(at(target))?;
            let mut applied = AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::LeafInstalled {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    installed: installed.clone(),
                },
                rollback: RollbackPlan::RestoreMeta {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            };
            applied.refresh_installed_identity(root, target_rel);
            Ok(TxOutcome::Ready(applied))
        }
    }
}

/// Regular file opened and hashed off-actor for a two-phase in-place metadata
/// update. Carries the open file handle and pre-read `fstat` snapshot so the
/// actor can verify the file did not change before applying metadata and
/// committing the index.
#[derive(Debug)]
pub(crate) struct VerifiedMetaFile {
    file: fs::File,
    before: meta::EntryStat,
    before_racy: bool,
    observed: VerifiedMetadata,
}

/// Result of off-actor read-only verification for an in-place regular-file
/// metadata update.
#[derive(Debug)]
pub(crate) enum VerifyMetaResult {
    Matched(Box<VerifiedMetaFile>),
    Diverged,
    Unreadable,
}

/// Phase 1 (off-actor, read-only): open `target` strictly beneath its pinned
/// [`meta::RootHandle`] without following symlinks, fast-reject on size
/// mismatch without reading bytes, hash the open descriptor once, and verify
/// the file stayed unchanged across the read and matches `want_hash`.
pub(crate) fn verify_regular_file_for_meta(
    target: &meta::RootedTarget,
    want_size: u64,
    want_hash: ContentHash,
) -> Result<VerifyMetaResult, ApplyError> {
    let root = target.root_handle();
    verify_live_root(root)?;
    let display_path = target.display_path();
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target.relative())? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(VerifyMetaResult::Diverged);
        }
    };
    let (mut file, before) = match meta::open_regular_at_nofollow(parent_fd.as_raw_fd(), &leaf) {
        Ok(pair) => pair,
        Err(err) if meta::is_missing_or_non_regular(&err) => {
            return Ok(VerifyMetaResult::Diverged);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(VerifyMetaResult::Unreadable);
        }
        Err(err) => return Err(at(&display_path)(err)),
    };
    if before.len() != want_size {
        return Ok(VerifyMetaResult::Diverged);
    }
    let before_racy = meta::is_ctime_racy(before.ctime(), before.ctime_nsec());
    let (actual_hash, read_len) = hash_open_file_counted(&mut file).map_err(at(&display_path))?;
    let after = meta::fstat_fd(file.as_raw_fd()).map_err(at(&display_path))?;
    if read_len != before.len()
        || after.len() != before.len()
        || after.mtime_ns() != before.mtime_ns()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
        || after.mode() != before.mode()
        || after.nlink() != before.nlink()
    {
        return Ok(VerifyMetaResult::Diverged);
    }
    if actual_hash != want_hash {
        return Ok(VerifyMetaResult::Diverged);
    }
    let observed = VerifiedMetadata::from_disk(FileMetadata::file(
        before.len(),
        before.mtime_ns(),
        before.mode(),
        actual_hash,
    ));
    Ok(VerifyMetaResult::Matched(Box::new(VerifiedMetaFile {
        file,
        before,
        before_racy,
        observed,
    })))
}

/// Phase 2 (on-actor, no hashing): re-verify `target` still resolves to the
/// exact inode and unchanged `fstat` snapshot captured in Phase 1 under its
/// pinned [`meta::RootHandle`], apply mode/mtime changes in place via the
/// pinned descriptor, and return a [`ValidatedMutation`] ready for
/// `commit_with`.
pub(crate) fn apply_verified_file_meta_in_place(
    target: &meta::RootedTarget,
    verified: VerifiedMetaFile,
    file_meta: RegularFileMetadata,
) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
    let root = target.root_handle();
    verify_live_root(root)?;
    let target_rel = target.relative();
    let display_path = target.display_path();
    let VerifiedMetaFile {
        file,
        before,
        before_racy,
        observed,
    } = verified;
    if before.len() != file_meta.size()
        || observed.as_meta().content_hash() != file_meta.content_hash()
    {
        return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
    }
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
    };
    let live_st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
        Ok(st) => st,
        Err(err) if meta::is_absent_err(&err) => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
        }
        Err(err) => return Err(at(&display_path)(err)),
    };
    if !live_st.is_file() || (live_st.dev(), live_st.ino()) != (before.dev(), before.ino()) {
        return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
    }
    let cur = meta::fstat_fd(file.as_raw_fd()).map_err(at(&display_path))?;
    if cur.len() != before.len()
        || cur.mtime_ns() != before.mtime_ns()
        || cur.ctime() != before.ctime()
        || cur.ctime_nsec() != before.ctime_nsec()
        || cur.mode() != before.mode()
        || cur.nlink() != before.nlink()
    {
        return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
    }
    if (before.mode() & 0o7777) != (file_meta.mode() & 0o7777) {
        file.set_permissions(Permissions::from_mode(file_meta.mode() & 0o7777))
            .map_err(at(&display_path))?;
    }
    if before.mtime_ns() != file_meta.mtime_ns() {
        filetime::set_file_handle_times(&file, None, Some(file_time(file_meta.mtime_ns())))
            .map_err(at(&display_path))?;
    }
    let post = meta::fstat_fd(file.as_raw_fd()).map_err(at(&display_path))?;
    let installed = TargetIdentity::from_entry_stat_and_expected_with_racy(
        &post,
        Some(ExpectedEntry::Exact(FileMetadata::file(
            before.len(),
            post.mtime_ns(),
            post.mode(),
            file_meta.content_hash(),
        ))),
        before_racy,
    )
    .map_err(at(&display_path))?;
    let mut applied = AppliedMutation {
        displaced: None,
        postcondition: CommitPostcondition::LeafInstalled {
            root: root.clone(),
            target_rel: target_rel.clone(),
            installed: installed.clone(),
        },
        rollback: RollbackPlan::RestoreMeta {
            root: root.clone(),
            target_rel: target_rel.clone(),
            target: display_path,
            installed,
            orig: observed.into_inner(),
        },
        check: PostApplyCheck::None,
    };
    applied.refresh_installed_identity(root, target_rel);
    applied.validate()
}

impl PreparedMutation {
    /// Prepare a conditional or authoritative filesystem mutation at `target`,
    /// verifying live-root identity, pre-checking conditional expectations, and
    /// staging leaf content into disposable `.arborsync-tmp/` without mutating
    /// the live tree.
    pub(crate) fn prepare(
        rooted_target: &meta::RootedTarget,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
    ) -> Result<TxOutcome<Self>, ApplyError> {
        let root = rooted_target.root_handle();
        verify_live_root(root)?;
        let path = rooted_target.relative();
        let target = rooted_target.display_path();
        if !path.is_root() {
            // Reject symlink ancestors up front before staging anything.
            let _ = open_parent_for_mutation(root, path)?;
        }
        let action = match mutation {
            Mutation::Create(entry) => {
                if matches!(entry, PreparedEntry::MetaOnly(_)) {
                    return Err(at(&target)(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot Create with MetaOnly",
                    )));
                }
                if path.as_str() == "/" {
                    return Ok(TxOutcome::Diverged(observe_root_for_divergence(root)?));
                }
                match entry {
                    PreparedEntry::Dir(meta) => PreparedAction::CreateDir { meta },
                    PreparedEntry::File(source, meta) => {
                        let new_meta = meta.into_file_metadata();
                        let staged = stage_prepared(root, StageableEntry::File(source, meta))?;
                        let (staged_id, _) = TargetIdentity::for_staged(&staged, &new_meta)?;
                        PreparedAction::CreateLeaf { staged, staged_id }
                    }
                    PreparedEntry::Symlink(source, meta) => {
                        let new_meta = meta.into_file_metadata();
                        let staged = stage_prepared(root, StageableEntry::Symlink(source, meta))?;
                        let (staged_id, _) = TargetIdentity::for_staged(&staged, &new_meta)?;
                        PreparedAction::CreateLeaf { staged, staged_id }
                    }
                    PreparedEntry::MetaOnly(_) => unreachable!(),
                }
            }
            Mutation::Replace { expected, new } => {
                if let PreparedEntry::MetaOnly(meta) = new {
                    PreparedAction::MetaInPlace {
                        meta,
                        expected: Some(expected),
                    }
                } else if path.as_str() == "/" {
                    match new {
                        PreparedEntry::Dir(meta) => PreparedAction::MetaInPlace {
                            meta: meta.into_file_metadata(),
                            expected: Some(expected),
                        },
                        _ => return Err(ApplyError::EscapesRoot),
                    }
                } else if expected.expects_dir() && matches!(new, PreparedEntry::Dir(_)) {
                    let PreparedEntry::Dir(meta) = new else {
                        unreachable!()
                    };
                    PreparedAction::MetaInPlace {
                        meta: meta.into_file_metadata(),
                        expected: Some(expected),
                    }
                } else {
                    // Pre-check disk state before staging or displacing so ordinary
                    // conflicts return `Diverged` without touching the live tree.
                    let (parent_fd, leaf) = match open_parent_for_mutation(root, path)? {
                        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
                        MutationParent::Missing | MutationParent::NonDirAncestor => {
                            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                        }
                    };
                    let pre_obs =
                        observe_at_stable_with_stat(parent_fd.as_raw_fd(), &leaf, &target, 3)
                            .map_err(at(&target))?;
                    let (pre_verified, pre_stat) = match pre_obs {
                        StableStatObservation::Present(v, stat) => (v, stat),
                        StableStatObservation::Absent => {
                            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                        }
                        StableStatObservation::Unreadable
                        | StableStatObservation::ConcurrentlyMutated => {
                            return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                        }
                    };
                    if !expected.matches_with_identity(
                        &pre_verified,
                        Some(meta::FileIdentity {
                            dev: pre_stat.dev,
                            ino: pre_stat.ino,
                        }),
                    ) {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Present(pre_verified)));
                    }
                    if expected.expects_dir()
                        && !dir_is_empty_at(parent_fd.as_raw_fd(), &leaf, &target)?
                    {
                        return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(
                            pre_verified,
                        )));
                    }
                    let new_meta = new.file_metadata();
                    let stageable = match new {
                        PreparedEntry::File(source, meta) => StageableEntry::File(source, meta),
                        PreparedEntry::Symlink(source, meta) => {
                            StageableEntry::Symlink(source, meta)
                        }
                        PreparedEntry::Dir(meta) => StageableEntry::Dir(meta),
                        PreparedEntry::MetaOnly(_) => unreachable!(),
                    };
                    let staged = stage_prepared(root, stageable)?;
                    PreparedAction::Replace {
                        expected,
                        staged,
                        new_meta,
                        pre_verified,
                    }
                }
            }
            Mutation::Remove { expected } => {
                if path.as_str() == "/" {
                    return Err(ApplyError::EscapesRoot);
                }
                let (parent_fd, leaf) = match open_parent_for_mutation(root, path)? {
                    MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
                    MutationParent::Missing | MutationParent::NonDirAncestor => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                };
                let pre_obs =
                    observe_at_stable_with_stat(parent_fd.as_raw_fd(), &leaf, &target, 3)
                        .map_err(at(&target))?;
                let (pre_verified, pre_stat) = match pre_obs {
                    StableStatObservation::Present(v, stat) => (v, stat),
                    StableStatObservation::Absent => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                    StableStatObservation::Unreadable
                    | StableStatObservation::ConcurrentlyMutated => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                    }
                };
                if !expected.matches_with_identity(
                    &pre_verified,
                    Some(meta::FileIdentity {
                        dev: pre_stat.dev,
                        ino: pre_stat.ino,
                    }),
                ) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(pre_verified)));
                }
                PreparedAction::Remove {
                    expected,
                    pre_verified,
                }
            }
            Mutation::ForceInstall(entry) => match entry {
                PreparedEntry::MetaOnly(meta) => PreparedAction::MetaInPlace {
                    meta,
                    expected: None,
                },
                PreparedEntry::Dir(meta) if path.as_str() == "/" => {
                    PreparedAction::ForceRootDir { meta }
                }
                _ if path.as_str() == "/" => return Err(ApplyError::EscapesRoot),
                PreparedEntry::Dir(meta) => PreparedAction::ForceInstallDir { meta },
                PreparedEntry::File(source, meta) => {
                    let new_meta = meta.into_file_metadata();
                    let staged = stage_prepared(root, StageableEntry::File(source, meta))?;
                    let (staged_id, staged_meta) = TargetIdentity::for_staged(&staged, &new_meta)?;
                    PreparedAction::ForceInstallLeaf {
                        staged,
                        staged_id,
                        staged_meta,
                    }
                }
                PreparedEntry::Symlink(source, meta) => {
                    let new_meta = meta.into_file_metadata();
                    let staged = stage_prepared(root, StageableEntry::Symlink(source, meta))?;
                    let (staged_id, staged_meta) = TargetIdentity::for_staged(&staged, &new_meta)?;
                    PreparedAction::ForceInstallLeaf {
                        staged,
                        staged_id,
                        staged_meta,
                    }
                }
            },
            Mutation::ForceRemove { recursive } => {
                if path.as_str() == "/" {
                    if !recursive {
                        return Err(ApplyError::EscapesRoot);
                    }
                    PreparedAction::ForceRemoveRoot
                } else {
                    PreparedAction::ForceRemove { recursive }
                }
            }
        };

        Ok(TxOutcome::Ready(Self {
            root: root.clone(),
            target_rel: path.clone(),
            target,
            disposition,
            action,
        }))
    }

    /// Execute the prepared mutation against the filesystem, returning an
    /// [`AppliedMutation`] ready for post-apply validation or rollback.
    pub(crate) fn apply(
        self,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
        let Self {
            root,
            target_rel,
            target,
            disposition,
            action,
        } = self;
        verify_live_root(&root)?;
        match action {
            PreparedAction::CreateDir { meta } => {
                apply_create_dir(&root, &target_rel, target, meta, &disposition, defer)
            }
            PreparedAction::CreateLeaf { staged, staged_id } => apply_create_leaf(
                &root,
                &target_rel,
                target,
                staged,
                staged_id,
                &disposition,
                defer,
            ),
            PreparedAction::MetaInPlace { meta, expected } => {
                apply_meta_in_place(&root, &target_rel, &target, &meta, expected.as_ref())
            }
            PreparedAction::Replace {
                expected,
                staged,
                new_meta,
                pre_verified,
            } => apply_replace(
                &root,
                &target_rel,
                target,
                expected,
                staged,
                new_meta,
                pre_verified,
                &disposition,
                defer,
            ),
            PreparedAction::Remove {
                expected,
                pre_verified,
            } => apply_remove(
                &root,
                &target_rel,
                target,
                expected,
                pre_verified,
                &disposition,
                defer,
            ),
            PreparedAction::ForceRootDir { meta } => {
                let dir_file_meta = meta.into_file_metadata();
                apply_mode_and_mtime_fd(root.as_raw_fd(), &target, &dir_file_meta)?;
                sync_dir_fd(root.as_raw_fd(), &target, defer)?;
                let installed = TargetIdentity::of_dir_fd(root.as_raw_fd()).map_err(at(&target))?;
                let mut applied = AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    postcondition: CommitPostcondition::DirInstalled {
                        root: root.clone(),
                        target_rel: CanonicalPath::root(),
                        installed,
                    },
                    check: PostApplyCheck::None,
                };
                applied.refresh_installed_identity(&root, &CanonicalPath::root());
                Ok(TxOutcome::Ready(applied))
            }
            PreparedAction::ForceInstallDir { meta } => {
                apply_force_install_dir(&root, &target_rel, target, meta, &disposition, defer)
            }
            PreparedAction::ForceInstallLeaf {
                staged,
                staged_id,
                staged_meta,
            } => apply_force_install_leaf(
                &root,
                &target_rel,
                target,
                staged,
                staged_id,
                &staged_meta,
                &disposition,
                defer,
            ),
            PreparedAction::ForceRemoveRoot => {
                let displaced = move_root_children_to_displaced(&root, &disposition)?;
                let applied = AppliedMutation {
                    rollback: if displaced.is_some() {
                        RollbackPlan::RestoreRootChildren { root: root.clone() }
                    } else {
                        RollbackPlan::None
                    },
                    postcondition: CommitPostcondition::RootEmpty { root: root.clone() },
                    displaced,
                    check: PostApplyCheck::None,
                };
                if let Err(err) = sync_dir_fd(root.as_raw_fd(), root.display_root(), defer) {
                    if let Err(rb_err) = applied.rollback() {
                        log::error!("rollback failed after root sync_dir error ({err}): {rb_err}");
                    }
                    return Err(err);
                }
                Ok(TxOutcome::Ready(applied))
            }
            PreparedAction::ForceRemove { recursive } => {
                apply_force_remove(&root, &target_rel, target, recursive, &disposition, defer)
            }
        }
    }

    /// Convenience pipeline: `prepare` -> `apply` -> `validate`.
    pub(crate) fn execute(
        target: &meta::RootedTarget,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
        let prepared = match Self::prepare(target, mutation, disposition)? {
            TxOutcome::Ready(p) => p,
            TxOutcome::Diverged(obs) => return Ok(TxOutcome::Diverged(obs)),
        };
        let applied = match prepared.apply(defer)? {
            TxOutcome::Ready(a) => a,
            TxOutcome::Diverged(obs) => return Ok(TxOutcome::Diverged(obs)),
        };
        applied.validate()
    }
}

fn ensure_mutation_parents(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    defer: Option<&mut DirSyncBatch>,
    error_on_non_dir: bool,
) -> Result<EnsuredParents, ApplyError> {
    match ensure_parents_for_mutation_at(root, target_rel, defer)? {
        ready @ EnsuredParents::Ready { .. } => Ok(ready),
        EnsuredParents::NonDirAncestor if error_on_non_dir => {
            let parent_display = target_rel
                .parent()
                .map(|p| canonical_to_host(root.display_root(), &p))
                .unwrap_or_else(|| root.display_root().to_path_buf());
            Err(at(&parent_display)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "not a directory",
            )))
        }
        EnsuredParents::NonDirAncestor => Ok(EnsuredParents::NonDirAncestor),
    }
}

fn apply_create_dir(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    meta: DirMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let (parent_fd, leaf, created_parents) =
        match ensure_mutation_parents(root, target_rel, defer.as_deref_mut(), false)? {
            EnsuredParents::Ready {
                parent_fd,
                leaf,
                created,
            } => (parent_fd, leaf, created),
            EnsuredParents::NonDirAncestor => {
                return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor));
            }
        };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    let _widen = match WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents_at(root, &created_parents);
            return Err(err);
        }
    };
    if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) } == 0 {
        let installed = TargetIdentity::of_dir_at(parent_fd.as_raw_fd(), &leaf).map_err(at(&target))?;
        let applied = AppliedMutation {
            displaced: None,
            postcondition: CommitPostcondition::DirInstalled {
                root: root.clone(),
                target_rel: target_rel.clone(),
                installed: installed.clone(),
            },
            rollback: RollbackPlan::RemoveCreated {
                root: root.clone(),
                target_rel: target_rel.clone(),
                target: target.clone(),
                disposition: disposition.clone(),
                installed,
                created_parents,
            },
            check: PostApplyCheck::None,
        };
        finish_applied(
            root,
            target_rel,
            parent_fd.as_raw_fd(),
            &leaf,
            &target,
            Some(meta),
            defer,
            applied,
        )
    } else {
        let err = io::Error::last_os_error();
        if is_exists_err(&err) {
            let obs = observe_for_divergence_at(parent_fd.as_raw_fd(), &leaf, &target)?;
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Ok(TxOutcome::Diverged(obs))
        } else if is_not_dir_err(&err) {
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        } else {
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Err(at(&target)(err))
        }
    }
}

fn apply_create_leaf(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    staged: StagedEntry,
    staged_id: TargetIdentity,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let (parent_fd, leaf, created_parents) =
        match ensure_mutation_parents(root, target_rel, defer.as_deref_mut(), false)? {
            EnsuredParents::Ready {
                parent_fd,
                leaf,
                created,
            } => (parent_fd, leaf, created),
            EnsuredParents::NonDirAncestor => {
                return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor));
            }
        };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    let _widen = match WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents_at(root, &created_parents);
            return Err(err);
        }
    };
    match staged.publish_noreplace_into(parent_fd.as_raw_fd(), &leaf, &target) {
        Ok(PublishNoReplaceOutcome::Published) => {
            let applied = AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::LeafInstalled {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    installed: staged_id.clone(),
                },
                rollback: RollbackPlan::RemoveCreated {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    disposition: disposition.clone(),
                    installed: staged_id,
                    created_parents,
                },
                check: PostApplyCheck::None,
            };
            finish_applied(
                root,
                target_rel,
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
                None,
                defer,
                applied,
            )
        }
        Ok(PublishNoReplaceOutcome::Exists(_staged)) => {
            let obs = observe_for_divergence_at(parent_fd.as_raw_fd(), &leaf, &target)?;
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Ok(TxOutcome::Diverged(obs))
        }
        Err(ApplyError::Io { ref source, .. }) if is_not_dir_err(source) => {
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        }
        Err(err) => {
            drop(_widen);
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_replace(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    expected: ExpectedEntry,
    staged: StagedEntry,
    new_meta: FileMetadata,
    pre_verified: VerifiedMetadata,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let dir_meta = new_meta.as_dir();
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
    };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)?;

    match try_swap_with_record(
        staged,
        &new_meta,
        Some(&expected),
        parent_fd.as_raw_fd(),
        &leaf,
        &target,
        root,
        target_rel,
        disposition,
    )? {
        SwapOutcome::Swapped {
            displaced,
            installed,
        } => {
            let applied = AppliedMutation {
                displaced: Some(displaced),
                postcondition: CommitPostcondition::installed(
                    root.clone(),
                    target_rel.clone(),
                    installed.clone(),
                ),
                rollback: RollbackPlan::RestoreDisplaced {
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    installed: Some(installed),
                },
                check: PostApplyCheck::DisplacedExpected { expected },
            };
            finish_applied(
                root,
                target_rel,
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
                dir_meta,
                defer,
                applied,
            )
        }
        SwapOutcome::Unsupported(staged, staged_id) => {
            // Fallback when OS/filesystem lacks atomic rename exchange.
            if expected.expects_dir() {
                let live_st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                    Ok(st) => st,
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                    }
                    Err(err) => return Err(at(&target)(err)),
                };
                if !live_st.is_dir() {
                    return Ok(TxOutcome::Diverged(observe_for_divergence_at(
                        parent_fd.as_raw_fd(),
                        &leaf,
                        &target,
                    )?));
                }
                let live_verified = VerifiedMetadata::from_disk(FileMetadata::directory(
                    live_st.mtime_ns(),
                    live_st.mode(),
                ));
                if !expected.matches_with_identity(
                    &live_verified,
                    Some(meta::FileIdentity::from_stat(&live_st)),
                ) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(live_verified)));
                }
                if unsafe {
                    libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR)
                } != 0
                {
                    let err = io::Error::last_os_error();
                    if is_not_empty_err(&err) {
                        return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)));
                    }
                    if meta::is_absent_err(&err) {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                    return Err(at(&target)(err));
                }
                match staged.publish_noreplace_into(parent_fd.as_raw_fd(), &leaf, &target) {
                    Ok(PublishNoReplaceOutcome::Published) => {
                        let applied = AppliedMutation {
                            displaced: None,
                            postcondition: CommitPostcondition::installed(
                                root.clone(),
                                target_rel.clone(),
                                staged_id.clone(),
                            ),
                            rollback: RollbackPlan::RecreateEmptyDir {
                                root: root.clone(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                orig: pre_verified.into_inner(),
                                installed: Some((staged_id, disposition.clone())),
                            },
                            check: PostApplyCheck::None,
                        };
                        finish_applied(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                            dir_meta,
                            defer,
                            applied,
                        )
                    }
                    Ok(PublishNoReplaceOutcome::Exists(_staged)) => Ok(TxOutcome::Diverged(
                        observe_for_divergence_at(parent_fd.as_raw_fd(), &leaf, &target)?,
                    )),
                    Err(err) => {
                        if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) }
                            == 0
                        {
                            let _ = apply_mode_and_mtime_at(
                                parent_fd.as_raw_fd(),
                                &leaf,
                                &target,
                                pre_verified.as_meta(),
                            );
                        }
                        Err(err)
                    }
                }
            } else {
                let (_, actual_staged_meta) = TargetIdentity::for_staged(&staged, &new_meta)?;
                let Some(displaced) = move_to_displaced_with_record(
                    root,
                    target_rel,
                    disposition,
                    Some(&expected),
                    Some(staged_id.dev_ino()),
                    Some(&actual_staged_meta),
                )?
                else {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                };
                match staged.publish_noreplace_into(parent_fd.as_raw_fd(), &leaf, &target) {
                    Ok(PublishNoReplaceOutcome::Published) => {
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            postcondition: CommitPostcondition::installed(
                                root.clone(),
                                target_rel.clone(),
                                staged_id.clone(),
                            ),
                            rollback: RollbackPlan::RestoreDisplaced {
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(staged_id),
                            },
                            check: PostApplyCheck::DisplacedExpected { expected },
                        };
                        finish_applied(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                            dir_meta,
                            defer,
                            applied,
                        )
                    }
                    Ok(PublishNoReplaceOutcome::Exists(_staged)) => {
                        let _ = displaced.quarantine_or_retain(
                            "target appeared before fallback replace installed staged entry",
                        );
                        Ok(TxOutcome::Diverged(observe_for_divergence_at(
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                        )?))
                    }
                    Err(err) => {
                        let _ = displaced.restore_noreplace_or_quarantine(target_rel, &target);
                        Err(err)
                    }
                }
            }
        }
        SwapOutcome::Failed {
            err: ApplyError::Io { source, .. },
            ..
        } if meta::is_absent_err(&source) => Ok(TxOutcome::Diverged(ObservedEntry::Absent)),
        SwapOutcome::Failed { err, .. } => Err(err),
    }
}

fn apply_remove(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    expected: ExpectedEntry,
    pre_verified: VerifiedMetadata,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
    };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    if expected.expects_dir() {
        let live_st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
            Ok(st) => st,
            Err(err) if meta::is_absent_err(&err) => {
                return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
            }
            Err(err) => return Err(at(&target)(err)),
        };
        if !live_st.is_dir() {
            return Ok(TxOutcome::Diverged(observe_for_divergence_at(
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
            )?));
        }
        let live_verified = VerifiedMetadata::from_disk(FileMetadata::directory(
            live_st.mtime_ns(),
            live_st.mode(),
        ));
        if !expected.matches_with_identity(
            &live_verified,
            Some(meta::FileIdentity::from_stat(&live_st)),
        ) {
            return Ok(TxOutcome::Diverged(ObservedEntry::Present(live_verified)));
        }
        let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)?;
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) } == 0
        {
            let applied = AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::Absent {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                },
                rollback: RollbackPlan::RecreateEmptyDir {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    orig: pre_verified.into_inner(),
                    installed: None,
                },
                check: PostApplyCheck::None,
            };
            return finish_applied(
                root,
                target_rel,
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
                None,
                defer,
                applied,
            );
        }
        let err = io::Error::last_os_error();
        if is_not_empty_err(&err) {
            return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)));
        }
        if meta::is_absent_err(&err) {
            return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
        }
        if is_not_dir_err(&err) {
            return Ok(TxOutcome::Diverged(observe_for_divergence_at(
                parent_fd.as_raw_fd(),
                &leaf,
                &target,
            )?));
        }
        return Err(at(&target)(err));
    }

    let Some(displaced) = move_to_displaced_with_record(
        root,
        target_rel,
        disposition,
        Some(&expected),
        None,
        None,
    )?
    else {
        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
    };
    let applied = AppliedMutation {
        displaced: Some(displaced),
        postcondition: CommitPostcondition::Absent {
            root: root.clone(),
            target_rel: target_rel.clone(),
        },
        rollback: RollbackPlan::RestoreDisplaced {
            target_rel: target_rel.clone(),
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::DisplacedExpected { expected },
    };
    finish_applied(
        root,
        target_rel,
        parent_fd.as_raw_fd(),
        &leaf,
        &target,
        None,
        defer,
        applied,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_over_moved_displaced(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    parent_fd: RawFd,
    leaf: &CStr,
    target: PathBuf,
    staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    dir_meta: Option<DirMetadata>,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let displaced = move_to_displaced_with_record(
        root,
        target_rel,
        disposition,
        None,
        Some(staged_id.dev_ino()),
        Some(staged_meta),
    )?;
    match staged.publish_into(parent_fd, leaf, &target) {
        Ok(()) => {
            let postcondition = CommitPostcondition::installed(
                root.clone(),
                target_rel.clone(),
                staged_id.clone(),
            );
            let rollback = if displaced.is_some() {
                RollbackPlan::RestoreDisplaced {
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    installed: Some(staged_id),
                }
            } else {
                RollbackPlan::RemoveCreated {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    disposition: disposition.clone(),
                    installed: staged_id,
                    created_parents: Vec::new(),
                }
            };
            let applied = AppliedMutation {
                displaced,
                rollback,
                postcondition,
                check: PostApplyCheck::None,
            };
            finish_applied(
                root,
                target_rel,
                parent_fd,
                leaf,
                &target,
                dir_meta,
                defer,
                applied,
            )
        }
        Err(err) => {
            if let Some(d) = displaced {
                let _ = d.restore_noreplace_or_quarantine(target_rel, &target);
            }
            Err(err)
        }
    }
}

fn apply_force_install_dir(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    meta: DirMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let dir_file_meta = meta.into_file_metadata();
    let (parent_fd, leaf, created_parents) =
        match ensure_mutation_parents(root, target_rel, defer.as_deref_mut(), true)? {
            EnsuredParents::Ready {
                parent_fd,
                leaf,
                created,
            } => (parent_fd, leaf, created),
            EnsuredParents::NonDirAncestor => unreachable!("error_on_non_dir=true"),
        };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    for attempt in 0..4 {
        match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
            Ok(st) if st.is_dir() => {
                let orig = FileMetadata::directory(st.mtime_ns(), st.mode());
                apply_mode_and_mtime_at(parent_fd.as_raw_fd(), &leaf, &target, &dir_file_meta)?;
                let post_st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                    Ok(cur) if cur.is_dir() && (cur.dev(), cur.ino()) == (st.dev(), st.ino()) => {
                        cur
                    }
                    _ => st,
                };
                let installed = TargetIdentity::from_entry_stat_and_expected(
                    &post_st,
                    Some(ExpectedEntry::Dir {
                        mode: post_st.mode(),
                    }),
                )
                .map_err(at(&target))?;
                let mut applied = AppliedMutation {
                    displaced: None,
                    postcondition: CommitPostcondition::DirInstalled {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                        installed: installed.clone(),
                    },
                    rollback: RollbackPlan::RestoreMeta {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                        target: target.clone(),
                        installed,
                        orig,
                    },
                    check: PostApplyCheck::None,
                };
                applied.refresh_installed_identity(root, target_rel);
                return Ok(TxOutcome::Ready(applied));
            }
            Ok(_) => {
                let staged = stage_prepared(root, StageableEntry::Dir(meta))?;
                let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)?;
                match try_swap_with_record(
                    staged,
                    &dir_file_meta,
                    None,
                    parent_fd.as_raw_fd(),
                    &leaf,
                    &target,
                    root,
                    target_rel,
                    disposition,
                )? {
                    SwapOutcome::Swapped {
                        displaced,
                        installed,
                    } => {
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            postcondition: CommitPostcondition::DirInstalled {
                                root: root.clone(),
                                target_rel: target_rel.clone(),
                                installed: installed.clone(),
                            },
                            rollback: RollbackPlan::RestoreDisplaced {
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                            Some(meta),
                            defer,
                            applied,
                        );
                    }
                    SwapOutcome::Unsupported(staged, staged_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            target,
                            staged,
                            staged_id,
                            &dir_file_meta,
                            Some(meta),
                            disposition,
                            defer,
                        );
                    }
                    SwapOutcome::Failed {
                        err: ApplyError::Io { source, .. },
                        ..
                    } if meta::is_absent_err(&source) && attempt < 3 => continue,
                    SwapOutcome::Failed { err, .. } => return Err(err),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let _widen = match WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)
                {
                    Ok(w) => w,
                    Err(widen_err) => {
                        drop(parent_fd);
                        cleanup_empty_parents_at(root, &created_parents);
                        return Err(widen_err);
                    }
                };
                if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) } == 0 {
                    let installed = TargetIdentity::of_dir_at(parent_fd.as_raw_fd(), &leaf)
                        .map_err(at(&target))?;
                    let applied = AppliedMutation {
                        displaced: None,
                        postcondition: CommitPostcondition::DirInstalled {
                            root: root.clone(),
                            target_rel: target_rel.clone(),
                            installed: installed.clone(),
                        },
                        rollback: RollbackPlan::RemoveCreated {
                            root: root.clone(),
                            target_rel: target_rel.clone(),
                            target: target.clone(),
                            disposition: disposition.clone(),
                            installed,
                            created_parents,
                        },
                        check: PostApplyCheck::None,
                    };
                    return finish_applied(
                        root,
                        target_rel,
                        parent_fd.as_raw_fd(),
                        &leaf,
                        &target,
                        Some(meta),
                        defer,
                        applied,
                    );
                }
                let create_err = io::Error::last_os_error();
                if is_exists_err(&create_err) && attempt < 3 {
                    continue;
                }
                drop(_widen);
                drop(parent_fd);
                cleanup_empty_parents_at(root, &created_parents);
                return Err(at(&target)(create_err));
            }
            Err(err) => {
                drop(parent_fd);
                cleanup_empty_parents_at(root, &created_parents);
                return Err(at(&target)(err));
            }
        }
    }
    drop(parent_fd);
    cleanup_empty_parents_at(root, &created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall(Dir)",
    )))
}

#[allow(clippy::too_many_arguments)]
fn apply_force_install_leaf(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let (parent_fd, leaf, created_parents) =
        match ensure_mutation_parents(root, target_rel, defer.as_deref_mut(), true)? {
            EnsuredParents::Ready {
                parent_fd,
                leaf,
                created,
            } => (parent_fd, leaf, created),
            EnsuredParents::NonDirAncestor => unreachable!("error_on_non_dir=true"),
        };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    let _widen = match WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display) {
        Ok(w) => w,
        Err(err) => {
            drop(parent_fd);
            cleanup_empty_parents_at(root, &created_parents);
            return Err(err);
        }
    };
    for attempt in 0..4 {
        match staged.publish_noreplace_into(parent_fd.as_raw_fd(), &leaf, &target) {
            Ok(PublishNoReplaceOutcome::Published) => {
                let applied = AppliedMutation {
                    displaced: None,
                    postcondition: CommitPostcondition::LeafInstalled {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                        installed: staged_id.clone(),
                    },
                    rollback: RollbackPlan::RemoveCreated {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                        target: target.clone(),
                        disposition: disposition.clone(),
                        installed: staged_id,
                        created_parents,
                    },
                    check: PostApplyCheck::None,
                };
                return finish_applied(
                    root,
                    target_rel,
                    parent_fd.as_raw_fd(),
                    &leaf,
                    &target,
                    None,
                    defer,
                    applied,
                );
            }
            Ok(PublishNoReplaceOutcome::Exists(recovered_staged)) => {
                match try_swap_with_record(
                    recovered_staged,
                    staged_meta,
                    None,
                    parent_fd.as_raw_fd(),
                    &leaf,
                    &target,
                    root,
                    target_rel,
                    disposition,
                )? {
                    SwapOutcome::Swapped {
                        displaced,
                        installed,
                    } => {
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            postcondition: CommitPostcondition::LeafInstalled {
                                root: root.clone(),
                                target_rel: target_rel.clone(),
                                installed: installed.clone(),
                            },
                            rollback: RollbackPlan::RestoreDisplaced {
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            &target,
                            None,
                            defer,
                            applied,
                        );
                    }
                    SwapOutcome::Unsupported(recovered, recovered_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
                            parent_fd.as_raw_fd(),
                            &leaf,
                            target,
                            recovered,
                            recovered_id,
                            staged_meta,
                            None,
                            disposition,
                            defer,
                        );
                    }
                    SwapOutcome::Failed {
                        err: ApplyError::Io { source, .. },
                        staged: recovered,
                    } if meta::is_absent_err(&source) && attempt < 3 => {
                        staged = recovered;
                        continue;
                    }
                    SwapOutcome::Failed { err, .. } => {
                        drop(_widen);
                        drop(parent_fd);
                        cleanup_empty_parents_at(root, &created_parents);
                        return Err(err);
                    }
                }
            }
            Err(err) => {
                drop(_widen);
                drop(parent_fd);
                cleanup_empty_parents_at(root, &created_parents);
                return Err(err);
            }
        }
    }
    drop(_widen);
    drop(parent_fd);
    cleanup_empty_parents_at(root, &created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall",
    )))
}

fn apply_force_remove(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    target: PathBuf,
    recursive: bool,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => {
            return Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                postcondition: CommitPostcondition::Absent {
                    root: root.clone(),
                    target_rel: target_rel.clone(),
                },
                rollback: RollbackPlan::None,
                check: PostApplyCheck::None,
            }));
        }
    };
    let parent_display = target.parent().unwrap_or_else(|| root.display_root());
    if !recursive {
        let st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
            Ok(st) => st,
            Err(err) if meta::is_absent_err(&err) => {
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    postcondition: CommitPostcondition::Absent {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                    },
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                }));
            }
            Err(err) => return Err(at(&target)(err)),
        };
        if st.is_dir() {
            let orig = FileMetadata::directory(st.mtime_ns(), st.mode());
            let _widen = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)?;
            if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) }
                == 0
            {
                let applied = AppliedMutation {
                    displaced: None,
                    postcondition: CommitPostcondition::Absent {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                    },
                    rollback: RollbackPlan::RecreateEmptyDir {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                        target: target.clone(),
                        orig,
                        installed: None,
                    },
                    check: PostApplyCheck::None,
                };
                return finish_applied(
                    root,
                    target_rel,
                    parent_fd.as_raw_fd(),
                    &leaf,
                    &target,
                    None,
                    defer,
                    applied,
                );
            }
            let err = io::Error::last_os_error();
            if is_not_empty_err(&err) {
                return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(
                    VerifiedMetadata::from_disk(orig),
                )));
            }
            if meta::is_absent_err(&err) {
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    postcondition: CommitPostcondition::Absent {
                        root: root.clone(),
                        target_rel: target_rel.clone(),
                    },
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                }));
            }
            return Err(at(&target)(err));
        }
    }

    let Some(displaced) =
        move_to_displaced_with_record(root, target_rel, disposition, None, None, None)?
    else {
        return Ok(TxOutcome::Ready(AppliedMutation {
            displaced: None,
            postcondition: CommitPostcondition::Absent {
                root: root.clone(),
                target_rel: target_rel.clone(),
            },
            rollback: RollbackPlan::None,
            check: PostApplyCheck::None,
        }));
    };
    let applied = AppliedMutation {
        displaced: Some(displaced),
        postcondition: CommitPostcondition::Absent {
            root: root.clone(),
            target_rel: target_rel.clone(),
        },
        rollback: RollbackPlan::RestoreDisplaced {
            target_rel: target_rel.clone(),
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::None,
    };
    finish_applied(
        root,
        target_rel,
        parent_fd.as_raw_fd(),
        &leaf,
        &target,
        None,
        defer,
        applied,
    )
}

/// Stage 1 of a rename transaction (`from` -> `to`), supporting both
/// conditional master renames (`overwrite_to = false`) and authoritative slave
/// renames (`overwrite_to = true`, displacing any existing `to` durably).
#[must_use]
pub(crate) struct PreparedRename {
    root: meta::RootHandle,
    from_rel: CanonicalPath,
    from_host: PathBuf,
    to_rel: CanonicalPath,
    to_host: PathBuf,
    expected_from: Option<ExpectedEntry>,
    orig_from: Option<FileMetadata>,
    to_new: FileMetadata,
    overwrite_to: bool,
    disposition: DisplacedDisposition,
}

/// Stage 2 of a rename transaction: `from` has been moved to `to` (with any
/// displaced `to` durably recorded). Transitions via [`Self::validate`] into
/// [`ValidatedMutation`] or via [`Self::rollback`].
#[must_use]
pub(crate) struct AppliedRename {
    root: meta::RootHandle,
    from_rel: CanonicalPath,
    to_rel: CanonicalPath,
    inner: AppliedMutation,
    to_host: PathBuf,
    expected_from: Option<ExpectedEntry>,
    to_new: FileMetadata,
    is_dir: bool,
    widened_dir_mode: Option<u32>,
    from_host: PathBuf,
}

impl AppliedRename {
    pub(crate) fn rollback(self) -> Result<(), RollbackError> {
        self.inner.rollback()
    }

    pub(crate) fn validate(mut self) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        let (to_parent_fd, to_leaf) = match open_parent_for_mutation(&self.root, &self.to_rel) {
            Ok(MutationParent::Entry { parent_fd, leaf }) => (parent_fd, leaf),
            Ok(MutationParent::Missing | MutationParent::NonDirAncestor) => {
                let to_host = self.to_host.clone();
                if let Err(rb_err) = self.rollback() {
                    log::error!(
                        "rollback failed after rename destination parent disappeared: {rb_err}"
                    );
                }
                return Err(at(&to_host)(io::Error::from(io::ErrorKind::NotFound)));
            }
            Err(err) => {
                if let Err(rb_err) = self.rollback() {
                    log::error!(
                        "rollback failed after rename destination parent error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        };

        if let Some(expected) = &self.expected_from {
            if !self.is_dir {
                let obs = match observe_at_once_stable_with_stat(
                    to_parent_fd.as_raw_fd(),
                    &to_leaf,
                    &self.to_host,
                ) {
                    Ok(obs) => obs,
                    Err(err) => {
                        let path = self.to_host.clone();
                        drop(to_parent_fd);
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after rename observe error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let (matched, diverged_obs) = match obs {
                    StableStatObservation::Present(v, stat)
                        if expected.matches_with_identity(
                            &v,
                            Some(meta::FileIdentity {
                                dev: stat.dev,
                                ino: stat.ino,
                            }),
                        ) =>
                    {
                        (true, ObservedEntry::Present(v))
                    }
                    StableStatObservation::Present(v, _) => (false, ObservedEntry::Present(v)),
                    StableStatObservation::Absent => (false, ObservedEntry::Absent),
                    StableStatObservation::Unreadable
                    | StableStatObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !matched {
                    drop(to_parent_fd);
                    self.rollback()?;
                    return Ok(RenameOutcome::DivergedFrom(diverged_obs));
                }
            } else if matches!(expected, ExpectedEntry::DirExact { .. }) {
                let st = match meta::fstatat_nofollow(to_parent_fd.as_raw_fd(), &to_leaf) {
                    Ok(st) => st,
                    Err(err) if meta::is_absent_err(&err) => {
                        drop(to_parent_fd);
                        self.rollback()?;
                        return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
                    }
                    Err(err) => {
                        let path = self.to_host.clone();
                        drop(to_parent_fd);
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after rename dir stat error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let effective_mode = self.widened_dir_mode.unwrap_or_else(|| st.mode());
                let verified = VerifiedMetadata::from_disk(FileMetadata::directory(
                    st.mtime_ns(),
                    effective_mode,
                ));
                if !st.is_dir()
                    || !expected.matches_with_identity(
                        &verified,
                        Some(meta::FileIdentity::from_stat(&st)),
                    )
                {
                    drop(to_parent_fd);
                    self.rollback()?;
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Present(verified)));
                }
            }
        }

        if let Err(err) = restore_entry_meta_at(
            to_parent_fd.as_raw_fd(),
            &to_leaf,
            &self.to_host,
            &self.to_new,
        ) {
            let widened = self.widened_dir_mode;
            let root = self.root.clone();
            let from_rel = self.from_rel.clone();
            let from_host = self.from_host.clone();
            drop(to_parent_fd);
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename meta restore error ({err}): {rb_err}");
            } else if let Some(orig) = widened {
                if let Ok(MutationParent::Entry { parent_fd, leaf }) =
                    open_parent_for_mutation(&root, &from_rel)
                {
                    let _ = chmod_child_nofollow(parent_fd.as_raw_fd(), &leaf, orig, &from_host);
                }
            }
            return Err(err);
        }
        let _ = self
            .inner
            .refresh_installed_after_meta_update(&self.root, &self.to_rel, &self.to_new);
        let to_parent_display = self
            .to_host
            .parent()
            .unwrap_or_else(|| self.root.display_root());
        if let Err(err) = sync_dir_fd(to_parent_fd.as_raw_fd(), to_parent_display, None) {
            drop(to_parent_fd);
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename sync_parent(to) error ({err}): {rb_err}");
            }
            return Err(err);
        }
        drop(to_parent_fd);
        if self.from_rel.parent() != self.to_rel.parent() {
            if let Ok(MutationParent::Entry { parent_fd, .. }) =
                open_parent_for_mutation(&self.root, &self.from_rel)
            {
                let from_parent_display = self
                    .from_host
                    .parent()
                    .unwrap_or_else(|| self.root.display_root());
                if let Err(err) = sync_dir_fd(parent_fd.as_raw_fd(), from_parent_display, None) {
                    drop(parent_fd);
                    if let Err(rb_err) = self.rollback() {
                        log::error!(
                            "rollback failed after rename sync_parent(from) error ({err}): {rb_err}"
                        );
                    }
                    return Err(err);
                }
            }
        }
        Ok(RenameOutcome::Ready(ValidatedMutation {
            displaced: self.inner.displaced,
            rollback: self.inner.rollback,
            postcondition: self.inner.postcondition,
        }))
    }
}

impl PreparedRename {
    pub(crate) fn prepare_conditional(
        root: &meta::RootHandle,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: ExpectedEntry,
        to_new: &FileMetadata,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        Self::prepare_inner(
            root,
            from,
            to,
            Some(expected_from),
            to_new,
            false,
            DisplacedDisposition::RestoreIfMissing,
        )
    }

    pub(crate) fn prepare_force(
        root: &meta::RootHandle,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<&ExpectedEntry>,
        to_new: &FileMetadata,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        Self::prepare_inner(
            root,
            from,
            to,
            expected_from.cloned(),
            to_new,
            true,
            disposition,
        )
    }

    fn prepare_inner(
        root: &meta::RootHandle,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<ExpectedEntry>,
        to_new: &FileMetadata,
        overwrite_to: bool,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        verify_live_root(root)?;
        let from_host = canonical_to_host(root.display_root(), from);
        let to_host = canonical_to_host(root.display_root(), to);

        // Reject root endpoints and symlink ancestors up front.
        let from_parent = open_parent_for_mutation(root, from)?;
        let _ = open_parent_for_mutation(root, to)?;

        let orig_from = if let Some(expected) = &expected_from {
            let (parent_fd, leaf) = match from_parent {
                MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
                MutationParent::Missing | MutationParent::NonDirAncestor => {
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
                }
            };
            let pre_obs =
                observe_at_stable_with_stat(parent_fd.as_raw_fd(), &leaf, &from_host, 3)
                    .map_err(at(&from_host))?;
            let (pre_verified, pre_stat) = match pre_obs {
                StableStatObservation::Present(v, stat) => (v, stat),
                StableStatObservation::Absent => {
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
                }
                StableStatObservation::Unreadable | StableStatObservation::ConcurrentlyMutated => {
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Unreadable));
                }
            };
            if !expected.matches_with_identity(
                &pre_verified,
                Some(meta::FileIdentity {
                    dev: pre_stat.dev,
                    ino: pre_stat.ino,
                }),
            ) {
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Present(
                    pre_verified,
                )));
            }
            Some(pre_verified.into_inner())
        } else {
            None
        };

        Ok(RenameOutcome::Ready(Self {
            root: root.clone(),
            from_rel: from.clone(),
            from_host,
            to_rel: to.clone(),
            to_host,
            expected_from,
            orig_from,
            to_new: to_new.clone(),
            overwrite_to,
            disposition,
        }))
    }

    pub(crate) fn apply(self) -> Result<RenameOutcome<AppliedRename>, ApplyError> {
        let Self {
            root,
            from_rel,
            from_host,
            to_rel,
            to_host,
            expected_from,
            orig_from,
            to_new,
            overwrite_to,
            disposition,
        } = self;

        verify_live_root(&root)?;

        let (to_parent_fd, to_leaf, created_parents) =
            match ensure_mutation_parents(&root, &to_rel, None, overwrite_to)? {
                EnsuredParents::Ready {
                    parent_fd,
                    leaf,
                    created,
                } => (parent_fd, leaf, created),
                EnsuredParents::NonDirAncestor => {
                    return Ok(RenameOutcome::DivergedTo(ObservedEntry::NonDirAncestor));
                }
            };
        let (from_parent_fd, from_leaf) = match open_parent_for_mutation(&root, &from_rel) {
            Ok(MutationParent::Entry { parent_fd, leaf }) => (parent_fd, leaf),
            Ok(MutationParent::Missing | MutationParent::NonDirAncestor) => {
                drop(to_parent_fd);
                cleanup_empty_parents_at(&root, &created_parents);
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
            }
            Err(err) => {
                drop(to_parent_fd);
                cleanup_empty_parents_at(&root, &created_parents);
                return Err(err);
            }
        };
        let from_parent_display = from_host.parent().unwrap_or_else(|| root.display_root());
        let to_parent_display = to_host.parent().unwrap_or_else(|| root.display_root());
        let _widen_from =
            match WidenParentGuard::widen_fd(from_parent_fd.as_raw_fd(), from_parent_display) {
                Ok(w) => w,
                Err(err) => {
                    drop(from_parent_fd);
                    drop(to_parent_fd);
                    cleanup_empty_parents_at(&root, &created_parents);
                    return Err(err);
                }
            };
        let _widen_to =
            match WidenParentGuard::widen_fd(to_parent_fd.as_raw_fd(), to_parent_display) {
                Ok(w) => w,
                Err(err) => {
                    drop(_widen_from);
                    drop(from_parent_fd);
                    drop(to_parent_fd);
                    cleanup_empty_parents_at(&root, &created_parents);
                    return Err(err);
                }
            };

        let is_dir = expected_from
            .as_ref()
            .map(ExpectedEntry::expects_dir)
            .unwrap_or_else(|| to_new.is_dir());

        let mut displaced: Option<DisplacedEntry> = None;
        let moved = match rename_noreplace_at_with_dir_widen(
            from_parent_fd.as_raw_fd(),
            &from_leaf,
            &from_host,
            to_parent_fd.as_raw_fd(),
            &to_leaf,
            is_dir,
        ) {
            Ok(widened) => Ok(widened),
            Err(err) if is_exists_err(&err) && overwrite_to => {
                displaced = move_to_displaced_with_record(
                    &root,
                    &to_rel,
                    &disposition,
                    None,
                    None,
                    None,
                )?;
                rename_noreplace_at_with_dir_widen(
                    from_parent_fd.as_raw_fd(),
                    &from_leaf,
                    &from_host,
                    to_parent_fd.as_raw_fd(),
                    &to_leaf,
                    is_dir,
                )
            }
            Err(err) => Err(err),
        };

        let widened_dir_mode = match moved {
            Ok(widened) => widened,
            Err(err) => {
                let to_obs = if !overwrite_to && is_exists_err(&err) {
                    Some(observe_for_divergence_at(
                        to_parent_fd.as_raw_fd(),
                        &to_leaf,
                        &to_host,
                    )?)
                } else {
                    None
                };
                drop(_widen_to);
                drop(_widen_from);
                drop(from_parent_fd);
                drop(to_parent_fd);
                if let Some(d) = displaced {
                    let _ = d.restore_noreplace_or_quarantine(&to_rel, &to_host);
                }
                cleanup_empty_parents_at(&root, &created_parents);
                if let Some(obs) = to_obs {
                    return Ok(RenameOutcome::DivergedTo(obs));
                }
                if meta::is_absent_err(&err) {
                    return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Absent));
                }
                if !overwrite_to && is_not_dir_err(&err) {
                    return Ok(RenameOutcome::DivergedTo(ObservedEntry::NonDirAncestor));
                }
                return Err(at(&to_host)(err));
            }
        };

        let installed_to =
            TargetIdentity::of_entry_verified_at(to_parent_fd.as_raw_fd(), &to_leaf, &to_host)
                .map_err(at(&to_host))?;
        let mut inner = AppliedMutation {
            displaced,
            postcondition: CommitPostcondition::Renamed {
                root: root.clone(),
                from_rel: from_rel.clone(),
                to_rel: to_rel.clone(),
                installed_to: installed_to.clone(),
            },
            rollback: RollbackPlan::UndoRename {
                root: root.clone(),
                from_rel: from_rel.clone(),
                to_rel: to_rel.clone(),
                from: from_host.clone(),
                to: to_host.clone(),
                installed_to,
                orig_from,
                created_parents,
            },
            check: PostApplyCheck::None,
        };
        inner.refresh_installed_identity(&root, &to_rel);
        Ok(RenameOutcome::Ready(AppliedRename {
            root,
            from_rel,
            to_rel,
            inner,
            to_host,
            expected_from,
            to_new,
            is_dir,
            widened_dir_mode,
            from_host,
        }))
    }

    pub(crate) fn execute_conditional(
        root: &meta::RootHandle,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: ExpectedEntry,
        to_new: &FileMetadata,
    ) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        let prepared = match Self::prepare_conditional(root, from, to, expected_from, to_new)? {
            RenameOutcome::Ready(p) => p,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        let applied = match prepared.apply()? {
            RenameOutcome::Ready(a) => a,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        applied.validate()
    }

    pub(crate) fn execute_force(
        root: &meta::RootHandle,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<&ExpectedEntry>,
        to_new: &FileMetadata,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<ValidatedMutation>, ApplyError> {
        let prepared =
            match Self::prepare_force(root, from, to, expected_from, to_new, disposition)? {
                RenameOutcome::Ready(p) => p,
                RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
                RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
            };
        let applied = match prepared.apply()? {
            RenameOutcome::Ready(a) => a,
            RenameOutcome::DivergedFrom(obs) => return Ok(RenameOutcome::DivergedFrom(obs)),
            RenameOutcome::DivergedTo(obs) => return Ok(RenameOutcome::DivergedTo(obs)),
        };
        applied.validate()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use filetime::FileTime;

    use super::*;
    use crate::apply::displacement::displaced_dir_for;
    use crate::apply::filesystem::{mtime_ns_from_md, rename_noreplace_with_os};
    use crate::apply::test_helpers::{atomic_put, remove_live, replace_live};
    use crate::apply::{
        FileSource, RootRole, prepare_root, prepare_slave_root, write_sidecar_hashed,
    };
    use crate::meta::{EntryKind, RegularFileMetadata, hash_bytes};
    use crate::path::conflict_sidecar_path;

    fn root_handle(root: &Path) -> meta::RootHandle {
        meta::RootHandle::open(root).unwrap()
    }

    fn target_in(root: &Path, path: &CanonicalPath) -> meta::RootedTarget {
        meta::RootedTarget::new(root_handle(root), path.clone())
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
    fn conditional_create_preserves_existing_file_and_dir_atomically() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let existing = root.join("src/x");
        fs::create_dir_all(existing.parent().unwrap()).unwrap();
        fs::write(&existing, b"local").unwrap();

        let incoming = b"incoming";
        let meta = RegularFileMetadata::new(
            incoming.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(incoming),
        );
        let res = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/src/x").unwrap()),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(incoming), meta)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        match res {
            TxOutcome::Diverged(ObservedEntry::Present(obs)) => {
                assert_eq!(obs.content_hash(), hash_bytes(b"local"));
            }
            _ => panic!("expected Diverged(Present)"),
        }
        assert_eq!(fs::read(&existing).unwrap(), b"local");

        // Creating a file under a regular file ancestor returns Diverged(NonDirAncestor).
        let under_file = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/src/x/child").unwrap()),
            Mutation::Create(PreparedEntry::Dir(DirMetadata::new(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        assert!(matches!(
            under_file,
            TxOutcome::Diverged(ObservedEntry::NonDirAncestor)
        ));
    }

    #[test]
    fn conditional_replace_validates_same_size_same_mtime_and_supports_rollback() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let v1 = b"abc";
        let m1 = RegularFileMetadata::new(
            v1.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(v1),
        );
        let path = CanonicalPath::parse("/f.txt").unwrap();
        let TxOutcome::Ready(created) = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(v1), m1)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        created
            .commit_with(|_, obs| {
                assert_eq!(obs, InstalledObservation::Leaf);
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();

        // Silently edit file bytes to "xyz" while preserving size and mtime.
        let host = root.join("f.txt");
        let orig_time = FileTime::from_last_modification_time(&fs::metadata(&host).unwrap());
        fs::write(&host, b"xyz").unwrap();
        filetime::set_file_mtime(&host, orig_time).unwrap();

        // Conditional Replace expecting v1 must diverge and preserve "xyz".
        let v2 = b"new-content";
        let m2 = RegularFileMetadata::new(
            v2.len() as u64,
            1_700_000_000_001,
            0o100644,
            hash_bytes(v2),
        );
        let res = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Replace {
                expected: ExpectedEntry::ExactNode(crate::merkle::file_node(
                    &m1.into_file_metadata(),
                )),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        match res {
            TxOutcome::Diverged(ObservedEntry::Present(obs)) => {
                assert_eq!(obs.content_hash(), hash_bytes(b"xyz"));
            }
            _ => panic!("expected Diverged(Present)"),
        }
        assert_eq!(fs::read(&host).unwrap(), b"xyz");

        // Now match actual on-disk "xyz", apply Replace, inspect displaced, and roll back.
        let actual = meta::observe_path(&host).unwrap().into_present().unwrap();
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(actual.as_meta()),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::read(&host).unwrap(), v2);
        assert_eq!(
            fs::read(validated.displaced().unwrap().entry_path()).unwrap(),
            b"xyz"
        );
        validated.rollback().unwrap();
        assert_eq!(fs::read(&host).unwrap(), b"xyz");
    }

    #[test]
    fn conditional_remove_rejects_non_empty_dir_and_rename_refuses_overwrite() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();

        let d_dir = DirMetadata::new(1_700_000_000_000, 0o040755);
        let d_meta = d_dir.into_file_metadata();
        let d_path = CanonicalPath::parse("/d").unwrap();
        let TxOutcome::Ready(created_d) = PreparedMutation::execute(
            &target_in(&root, &d_path),
            Mutation::Create(PreparedEntry::Dir(d_dir)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        created_d
            .commit_with(|_, obs| {
                assert!(matches!(obs, InstalledObservation::Dir(_)));
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();
        fs::write(root.join("d/child"), b"local").unwrap();

        let res = PreparedMutation::execute(
            &target_in(&root, &d_path),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(&d_meta),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap();
        assert!(matches!(
            res,
            TxOutcome::Diverged(ObservedEntry::NonEmptyDir(_))
        ));
        assert_eq!(fs::read(root.join("d/child")).unwrap(), b"local");

        // Remove the child and verify empty dir removal succeeds and supports rollback.
        fs::remove_file(root.join("d/child")).unwrap();
        let TxOutcome::Ready(validated_rm) = PreparedMutation::execute(
            &target_in(&root, &d_path),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(&d_meta),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(!root.join("d").exists());
        validated_rm.rollback().unwrap();
        assert!(root.join("d").is_dir());

        // Conditional rename refuses to overwrite an existing destination.
        let a_file = RegularFileMetadata::new(1, 1_700_000_000_000, 0o100644, hash_bytes(b"a"));
        let a_meta = a_file.into_file_metadata();
        let b_file = RegularFileMetadata::new(1, 1_700_000_000_000, 0o100644, hash_bytes(b"b"));
        let TxOutcome::Ready(ca) = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/a").unwrap()),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(b"a"), a_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        ca.commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();
        let TxOutcome::Ready(cb) = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/b").unwrap()),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(b"b"), b_file)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        cb.commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
            .unwrap();
        let ren = PreparedRename::execute_conditional(
            &root_handle(&root),
            &CanonicalPath::parse("/a").unwrap(),
            &CanonicalPath::parse("/b").unwrap(),
            ExpectedEntry::from_meta(&a_meta),
            &a_meta,
        )
        .unwrap();
        assert!(matches!(
            ren,
            RenameOutcome::DivergedTo(ObservedEntry::Present(obs))
                if obs.content_hash() == hash_bytes(b"b")
        ));
        assert_eq!(fs::read(root.join("a")).unwrap(), b"a");
        assert_eq!(fs::read(root.join("b")).unwrap(), b"b");

        // ForceRemove on file returns displaced entry that is reclaimed via CommittedMutation.
        let TxOutcome::Ready(rm) = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::parse("/b").unwrap()),
            Mutation::ForceRemove { recursive: false },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(rm.displaced().is_some());
        rm.commit_with(|_, obs| {
            assert_eq!(obs, InstalledObservation::Removed);
            Ok::<_, ()>(())
        })
        .unwrap()
        .unwrap_committed()
        .0
        .reclaim()
        .unwrap();
        assert!(!root.join("b").exists());
    }

    #[test]
    fn typed_transaction_pipeline_and_dir_noreplace_unsupported_behavior() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // Explicitly drive `PreparedMutation -> AppliedMutation -> ValidatedMutation -> CommittedMutation::reclaim`.
        let host = root.join("item.txt");
        fs::write(&host, b"old").unwrap();
        let new_bytes = b"new";
        let new_meta = RegularFileMetadata::new(
            new_bytes.len() as u64,
            1_700_000_010_000,
            0o100644,
            hash_bytes(new_bytes),
        );
        let TxOutcome::Ready(prepared) = PreparedMutation::prepare(
            &target_in(&root, &CanonicalPath::parse("/item.txt").unwrap()),
            Mutation::ForceInstall(PreparedEntry::File(
                FileSource::Bytes(new_bytes),
                new_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/item.txt").unwrap(),
            },
        )
        .unwrap() else {
            panic!("expected Prepared");
        };
        let TxOutcome::Ready(applied) = prepared.apply(None).unwrap() else {
            panic!("expected Applied");
        };
        let TxOutcome::Ready(validated) = applied.validate().unwrap() else {
            panic!("expected Validated");
        };
        let displaced_path = validated.displaced().unwrap().entry_path().to_path_buf();
        assert!(displaced_path.exists());
        let (committed, ()) = validated
            .commit_with(|_, obs| {
                assert_eq!(obs, InstalledObservation::Leaf);
                Ok::<_, ()>(())
            })
            .unwrap()
            .unwrap_committed();
        committed.reclaim().unwrap();
        assert!(!displaced_path.exists());
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&host).unwrap(), new_bytes);

        // Verify `rename_noreplace_with_os` refuses racy fallback for directories.
        let src_dir = root.join("src_dir");
        let dst_dir = root.join("dst_dir");
        fs::create_dir(&src_dir).unwrap();
        let err = rename_noreplace_with_os(&src_dir, &dst_dir, true, |_, _| Ok(false))
            .expect_err("directory no-replace must not use racy fallback");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(src_dir.is_dir());
        assert!(!dst_dir.exists());

        // Non-directory fallback (`linkat` + `unlink`) remains atomic no-replace.
        let src_file = root.join("src_file");
        let dst_file = root.join("dst_file");
        fs::write(&src_file, b"atomic-link").unwrap();
        rename_noreplace_with_os(&src_file, &dst_file, false, |_, _| Ok(false)).unwrap();
        assert!(!src_file.exists());
        assert_eq!(fs::read(&dst_file).unwrap(), b"atomic-link");

        // Verify `write_sidecar_hashed` names the sidecar from the exact streamed bytes.
        let live_f = root.join("streamed.txt");
        fs::write(&live_f, b"streamed-content").unwrap();
        let (sc_path, sc_hash) = write_sidecar_hashed(&root_handle(&root), &live_f, EntryKind::File, |hash| {
            conflict_sidecar_path(
                &root,
                &CanonicalPath::parse("/src/streamed.txt").unwrap(),
                hash,
            )
        })
        .unwrap();
        assert_eq!(sc_hash, hash_bytes(b"streamed-content"));
        assert_eq!(fs::read(&sc_path).unwrap(), b"streamed-content");

        // Verify `PreparedRename -> AppliedRename::rollback` restores the source entry cleanly.
        let r_from = CanonicalPath::parse("/streamed.txt").unwrap();
        let r_to = CanonicalPath::parse("/streamed_moved.txt").unwrap();
        let r_obs = meta::observe_path(&live_f).unwrap().into_present().unwrap();
        let RenameOutcome::Ready(prep_ren) = PreparedRename::prepare_conditional(
            &root_handle(&root),
            &r_from,
            &r_to,
            ExpectedEntry::from_meta(r_obs.as_meta()),
            r_obs.as_meta(),
        )
        .unwrap() else {
            panic!("expected PreparedRename");
        };
        let RenameOutcome::Ready(app_ren) = prep_ren.apply().unwrap() else {
            panic!("expected AppliedRename");
        };
        assert!(!live_f.exists() && root.join("streamed_moved.txt").exists());
        app_ren.rollback().unwrap();
        assert_eq!(fs::read(&live_f).unwrap(), b"streamed-content");
        assert!(!root.join("streamed_moved.txt").exists());
    }

    #[test]
    fn commit_with_rolls_back_on_db_error_and_commits_on_db_ok() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();
        let store = RedbStorage::in_memory().unwrap();

        let path = CanonicalPath::parse("/doc.txt").unwrap();
        let host = root.join("doc.txt");
        let v1 = b"version-one";
        let m1 = RegularFileMetadata::new(
            v1.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(v1),
        );
        let TxOutcome::Ready(seed) = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(v1), m1)),
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        seed.commit_with(|_, obs| {
            assert_eq!(obs, InstalledObservation::Leaf);
            Ok::<_, ()>(())
        })
        .unwrap()
        .unwrap_committed()
        .0
        .reclaim_with_store(&store)
        .unwrap();
        let live_v1 = meta::observe_path(&host).unwrap().into_present().unwrap();

        // 1. When `db_commit` returns `Err`, `commit_with` automatically rolls back
        //    the filesystem mutation and restores `v1` without leaving displaced files.
        let v2 = b"version-two";
        let m2 = RegularFileMetadata::new(
            v2.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(v2),
        );
        let TxOutcome::Ready(validated_err) = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(live_v1.as_meta()),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::read(&host).unwrap(), v2);
        let displaced_err = validated_err.displaced().unwrap().entry_path().to_path_buf();
        assert!(displaced_err.exists());

        let Err(CommitError::Db(db_err, rb_res)) = validated_err.commit_with(|mid, obs| {
            assert!(mid.is_some(), "recoverable Replace must carry a MutationId");
            assert_eq!(obs, InstalledObservation::Leaf);
            Err::<(), _>("simulated redb commit failure")
        }) else {
            panic!("failed db_commit must return CommitError::Db");
        };
        assert_eq!(db_err, "simulated redb commit failure");
        assert!(rb_res.is_ok(), "automatic rollback must succeed: {rb_res:?}");
        assert_eq!(fs::read(&host).unwrap(), v1);
        assert!(!displaced_err.exists());
        assert!(!displaced_dir_for(&root).exists());

        // 2. When `db_commit` returns `Ok`, `commit_with` consumes `ValidatedMutation`
        //    into `CommittedMutation` (which has no rollback path) and authorizes
        //    reclamation plus pruning of `MutationId` from `COMMITTED_MUTATIONS`.
        let live_v1_after_rb = meta::observe_path(&host).unwrap().into_present().unwrap();
        let TxOutcome::Ready(validated_ok) = PreparedMutation::execute(
            &target_in(&root, &path),
            Mutation::Replace {
                expected: ExpectedEntry::from_meta(live_v1_after_rb.as_meta()),
                new: PreparedEntry::File(FileSource::Bytes(v2), m2),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_ok = validated_ok.displaced().unwrap().entry_path().to_path_buf();
        assert!(displaced_ok.exists());

        let (committed, committed_mid) = validated_ok
            .commit_with(|mid, obs| {
                let id = mid.expect("recoverable Replace must carry a MutationId");
                assert_eq!(obs, InstalledObservation::Leaf);
                store.write_batch(|batch| batch.put_committed_mutation(id))?;
                Ok::<_, crate::storage::RedbStoreError>(id)
            })
            .expect("db_commit Ok must yield CommitOutcome::Committed")
            .unwrap_committed();
        assert!(store.has_committed_mutation(committed_mid).unwrap());
        committed.reclaim_with_store(&store).unwrap();
        assert_eq!(fs::read(&host).unwrap(), v2);
        assert!(!displaced_ok.exists());
        assert!(!displaced_dir_for(&root).exists());
        assert!(!store.has_committed_mutation(committed_mid).unwrap());
    }

    #[test]
    fn verify_postcondition_and_commit_with_detect_divergence_across_all_mutation_kinds() {
        use crate::apply::SymlinkSource;
        use crate::meta::SymlinkMetadata;
        use std::io::Write;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();
        let outside = base.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        // 1. Intact Create(Dir) returns Some(InstalledObservation::Dir), including
        //    after child creation updates the directory's mtime_ns while keeping
        //    its installed permission bits (0o755).
        let created_rel = CanonicalPath::parse("/created").unwrap();
        let created_host = root.join("created");
        let TxOutcome::Ready(v_created) = PreparedMutation::execute(
            &target_in(&root, &created_rel),
            Mutation::Create(PreparedEntry::Dir(DirMetadata::new(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let Some(InstalledObservation::Dir(initial_obs)) = v_created.verify_postcondition().unwrap()
        else {
            panic!("newly created dir must verify as Dir");
        };
        assert_eq!(initial_obs.mode() & 0o7777, 0o755);

        fs::write(created_host.join("child.txt"), b"child").unwrap();
        let bumped_mtime_secs = 1_700_000_123i64;
        filetime::set_file_mtime(
            &created_host,
            FileTime::from_unix_time(bumped_mtime_secs, 0),
        )
        .unwrap();
        let (committed_dir, obs_in_commit) = v_created
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        let InstalledObservation::Dir(updated_obs) = obs_in_commit else {
            panic!("expected Dir observation inside commit_with");
        };
        assert_eq!(updated_obs.mode() & 0o7777, 0o755);
        assert_eq!(updated_obs.mtime_ns(), bumped_mtime_secs * 1_000_000_000);
        committed_dir.reclaim().unwrap();

        // 2. ForceInstall(Dir) over a file (`RestoreDisplaced`): detects removal,
        //    replacement by regular file, replacement by symlink, and replacement
        //    by a different directory inode; commit_with returns Diverged WITHOUT
        //    invoking db_commit, keeps replacement, and quarantines displaced.
        let swapped_rel = CanonicalPath::parse("/swapped").unwrap();
        let swapped_host = root.join("swapped");
        fs::write(&swapped_host, b"original-file").unwrap();
        let TxOutcome::Ready(v_swapped) = PreparedMutation::execute(
            &target_in(&root, &swapped_rel),
            Mutation::ForceInstall(PreparedEntry::Dir(DirMetadata::new(0, 0o040755))),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/swapped").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(matches!(
            v_swapped.verify_postcondition().unwrap(),
            Some(InstalledObservation::Dir(_))
        ));

        fs::remove_dir(&swapped_host).unwrap();
        assert_eq!(v_swapped.verify_postcondition().unwrap(), None);

        fs::write(&swapped_host, b"replacement-file").unwrap();
        assert_eq!(v_swapped.verify_postcondition().unwrap(), None);

        fs::remove_file(&swapped_host).unwrap();
        symlink(&outside, &swapped_host).unwrap();
        assert_eq!(v_swapped.verify_postcondition().unwrap(), None);

        fs::remove_file(&swapped_host).unwrap();
        fs::create_dir(&swapped_host).unwrap();
        assert_eq!(v_swapped.verify_postcondition().unwrap(), None);

        let mut db_called = false;
        let outcome = v_swapped
            .commit_with(|_, _| {
                db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(outcome, CommitOutcome::Diverged));
        assert!(!db_called, "db_commit must NEVER run when installed dir diverged");
        assert!(swapped_host.is_dir());
        assert!(!displaced_dir_for(&root).exists());

        // 3. Ancestor replaced with a symlink pointing outside root (even when
        //    the symlink target holds the exact same directory inode!) -> Diverged.
        let nested_rel = CanonicalPath::parse("/parent/child").unwrap();
        let TxOutcome::Ready(v_nested) = PreparedMutation::execute(
            &target_in(&root, &nested_rel),
            Mutation::Create(PreparedEntry::Dir(DirMetadata::new(0, 0o040755))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(matches!(
            v_nested.verify_postcondition().unwrap(),
            Some(InstalledObservation::Dir(_))
        ));
        let moved_parent = outside.join("parent_moved");
        fs::rename(root.join("parent"), &moved_parent).unwrap();
        symlink(&moved_parent, root.join("parent")).unwrap();
        let mut nested_db_called = false;
        let nested_out = v_nested
            .commit_with(|_, _| {
                nested_db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(nested_out, CommitOutcome::Diverged));
        assert!(!nested_db_called);
        fs::remove_file(root.join("parent")).unwrap();

        // 4. RestoreMeta on an existing directory and ForceRootDir on `/`.
        let existing_rel = CanonicalPath::parse("/existing").unwrap();
        let existing_host = root.join("existing");
        fs::create_dir(&existing_host).unwrap();
        let TxOutcome::Ready(v_meta) = PreparedMutation::execute(
            &target_in(&root, &existing_rel),
            Mutation::ForceInstall(PreparedEntry::Dir(DirMetadata::new(0, 0o040755))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::remove_dir(&existing_host).unwrap();
        fs::write(&existing_host, b"now-file").unwrap();
        let mut meta_db_called = false;
        assert!(matches!(
            v_meta
                .commit_with(|_, _| {
                    meta_db_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            CommitOutcome::Diverged
        ));
        assert!(!meta_db_called);
        assert_eq!(fs::read(&existing_host).unwrap(), b"now-file");

        let TxOutcome::Ready(v_root) = PreparedMutation::execute(
            &target_in(&root, &CanonicalPath::root()),
            Mutation::ForceInstall(PreparedEntry::Dir(DirMetadata::new(0, 0o040755))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let (committed_root, root_obs) = v_root
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert!(matches!(root_obs, InstalledObservation::Dir(_)));
        committed_root.reclaim().unwrap();

        // 5. Regular file: intact -> Leaf; removed / replaced / overwritten in place
        //    (same inode!) / ancestor obstructed -> Diverged without invoking db_commit!
        let file_bytes = b"installed-leaf";
        let file_meta = RegularFileMetadata::new(
            file_bytes.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(file_bytes),
        );
        let plain_rel = CanonicalPath::parse("/plain.txt").unwrap();
        let plain_host = root.join("plain.txt");
        fs::write(&plain_host, b"displaced-prev").unwrap();
        let TxOutcome::Ready(v_file_inplace) = PreparedMutation::execute(
            &target_in(&root, &plain_rel),
            Mutation::ForceInstall(PreparedEntry::File(FileSource::Bytes(file_bytes), file_meta)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/plain.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            v_file_inplace.verify_postcondition().unwrap(),
            Some(InstalledObservation::Leaf)
        );
        // Overwrite IN PLACE on the exact same inode.
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&plain_host)
                .unwrap();
            f.write_all(b"user-in-place-edit").unwrap();
            f.sync_all().unwrap();
        }
        let mut inplace_db_called = false;
        assert!(matches!(
            v_file_inplace
                .commit_with(|_, _| {
                    inplace_db_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            CommitOutcome::Diverged
        ));
        assert!(!inplace_db_called);
        assert_eq!(fs::read(&plain_host).unwrap(), b"user-in-place-edit");
        assert!(!displaced_dir_for(&root).exists());

        // File removed before commit_with -> Diverged, db_commit not called.
        let rm_rel = CanonicalPath::parse("/vanished.txt").unwrap();
        let rm_host = root.join("vanished.txt");
        let TxOutcome::Ready(v_vanished) = PreparedMutation::execute(
            &target_in(&root, &rm_rel),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(file_bytes), file_meta)),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::remove_file(&rm_host).unwrap();
        let mut vanished_db_called = false;
        assert!(matches!(
            v_vanished
                .commit_with(|_, _| {
                    vanished_db_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            CommitOutcome::Diverged
        ));
        assert!(!vanished_db_called);
        assert!(!rm_host.exists());

        // 6. Symlink replaced before commit_with -> Diverged, db_commit not called.
        let sym_target = b"target-v1";
        let sym_meta =
            SymlinkMetadata::new(sym_target.len() as u64, 1_700_000_000_000, hash_bytes(sym_target));
        let sym_rel = CanonicalPath::parse("/link").unwrap();
        let sym_host = root.join("link");
        let TxOutcome::Ready(v_sym) = PreparedMutation::execute(
            &target_in(&root, &sym_rel),
            Mutation::ForceInstall(PreparedEntry::Symlink(
                SymlinkSource::Bytes(sym_target),
                sym_meta,
            )),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            v_sym.verify_postcondition().unwrap(),
            Some(InstalledObservation::Leaf)
        );
        fs::remove_file(&sym_host).unwrap();
        symlink("target-v2", &sym_host).unwrap();
        let mut sym_db_called = false;
        assert!(matches!(
            v_sym
                .commit_with(|_, _| {
                    sym_db_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            CommitOutcome::Diverged
        ));
        assert!(!sym_db_called);
        assert_eq!(
            fs::read_link(&sym_host).unwrap(),
            PathBuf::from("target-v2")
        );

        // 7. Rename (`UndoRename`): replacing `to` before commit_with -> Diverged,
        //    db_commit not called, replacement preserved, displaced quarantined.
        let ren_from_rel = CanonicalPath::parse("/ren_from.txt").unwrap();
        let ren_to_rel = CanonicalPath::parse("/ren_to.txt").unwrap();
        let ren_from_host = root.join("ren_from.txt");
        let ren_to_host = root.join("ren_to.txt");
        fs::write(&ren_from_host, file_bytes).unwrap();
        fs::write(&ren_to_host, b"displaced-at-to").unwrap();
        let from_obs = meta::observe_path(&ren_from_host)
            .unwrap()
            .into_present()
            .unwrap();
        let RenameOutcome::Ready(v_ren) = PreparedRename::execute_force(
            &root_handle(&root),
            &ren_from_rel,
            &ren_to_rel,
            Some(&ExpectedEntry::from_meta(from_obs.as_meta())),
            from_obs.as_meta(),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/ren_to.txt").unwrap(),
            },
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            v_ren.verify_postcondition().unwrap(),
            Some(InstalledObservation::Leaf)
        );
        fs::remove_file(&ren_to_host).unwrap();
        fs::write(&ren_to_host, b"user-overwrote-renamed-to").unwrap();
        let mut ren_db_called = false;
        assert!(matches!(
            v_ren
                .commit_with(|_, _| {
                    ren_db_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            CommitOutcome::Diverged
        ));
        assert!(!ren_db_called);
        assert_eq!(
            fs::read(&ren_to_host).unwrap(),
            b"user-overwrote-renamed-to"
        );
        assert!(!displaced_dir_for(&root).exists());

        // 8. Removal (`ForceRemove`) observes `InstalledObservation::Removed`.
        let TxOutcome::Ready(v_del) = PreparedMutation::execute(
            &target_in(&root, &ren_to_rel),
            Mutation::ForceRemove { recursive: false },
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let (committed_del, del_obs) = v_del
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert_eq!(del_obs, InstalledObservation::Removed);
        committed_del.reclaim().unwrap();
    }

    fn overwrite_in_place_same_stat(path: &Path, new_bytes: &[u8]) {
        use std::io::Write;

        let before = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            before.len(),
            new_bytes.len() as u64,
            "same-stat overwrite requires identical byte length"
        );
        let orig_mtime = FileTime::from_last_modification_time(&before);
        let orig_mode = before.mode() & 0o7777;
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            f.write_all(new_bytes).unwrap();
            f.sync_all().unwrap();
        }
        fs::set_permissions(path, Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(path, orig_mtime).unwrap();
        let after = fs::symlink_metadata(path).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(before.len(), after.len());
        assert_eq!(mtime_ns_from_md(&before), mtime_ns_from_md(&after));
        assert_eq!(before.mode() & 0o7777, after.mode() & 0o7777);
    }

    #[test]
    fn commit_postcondition_leaf_detects_same_stat_in_place_overwrite_immediate_and_after_delay() {
        use std::time::Duration;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // 1. Immediate (same coarse tick) in-place overwrite preserving size, mtime, mode.
        let p_imm = CanonicalPath::parse("/imm.txt").unwrap();
        let host_imm = root.join("imm.txt");
        let prev_imm = b"displaced-imm";
        fs::write(&host_imm, prev_imm).unwrap();
        let v_in = b"same-len-aaa";
        let m_in = RegularFileMetadata::new(
            v_in.len() as u64,
            1_700_000_000_000,
            0o100644,
            hash_bytes(v_in),
        );
        let TxOutcome::Ready(validated_imm) = PreparedMutation::execute(
            &target_in(&root, &p_imm),
            Mutation::ForceInstall(PreparedEntry::File(FileSource::Bytes(v_in), m_in)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/imm.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let user_imm = b"same-len-zzz";
        overwrite_in_place_same_stat(&host_imm, user_imm);

        let mut db_called = false;
        let out = validated_imm
            .commit_with(|_, _| {
                db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out, CommitOutcome::Diverged));
        assert!(!db_called);
        assert_eq!(fs::read(&host_imm).unwrap(), user_imm);
        assert!(!displaced_dir_for(&root).exists());
        let sc_imm = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/imm.txt").unwrap(),
            &hash_bytes(prev_imm),
        );
        assert_eq!(fs::read(&sc_imm).unwrap(), prev_imm);

        // 2. Delayed (outside the 20ms coarse window) in-place overwrite preserving
        //    size, mtime, and mode -> caught via `ctime` change indicator.
        let p_del = CanonicalPath::parse("/delayed.txt").unwrap();
        let host_del = root.join("delayed.txt");
        let prev_del = b"displaced-del";
        fs::write(&host_del, prev_del).unwrap();
        let TxOutcome::Ready(validated_del) = PreparedMutation::execute(
            &target_in(&root, &p_del),
            Mutation::ForceInstall(PreparedEntry::File(FileSource::Bytes(v_in), m_in)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/delayed.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        std::thread::sleep(Duration::from_millis(30));
        let user_del = b"same-len-yyy";
        overwrite_in_place_same_stat(&host_del, user_del);

        let mut del_db_called = false;
        let del_out = validated_del
            .commit_with(|_, _| {
                del_db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(del_out, CommitOutcome::Diverged));
        assert!(!del_db_called);
        assert_eq!(fs::read(&host_del).unwrap(), user_del);
        assert!(!displaced_dir_for(&root).exists());
        let sc_del = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/delayed.txt").unwrap(),
            &hash_bytes(prev_del),
        );
        assert_eq!(fs::read(&sc_del).unwrap(), prev_del);

        // 3. Unmodified file outside the 20ms window commits cleanly via O(1) fast path.
        let p_ok = CanonicalPath::parse("/intact.txt").unwrap();
        let TxOutcome::Ready(validated_ok) = PreparedMutation::execute(
            &target_in(&root, &p_ok),
            Mutation::Create(PreparedEntry::File(FileSource::Bytes(v_in), m_in)),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        std::thread::sleep(Duration::from_millis(30));
        let (committed_ok, obs_ok) = validated_ok
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert_eq!(obs_ok, InstalledObservation::Leaf);
        committed_ok.reclaim().unwrap();
    }

    #[test]
    fn commit_postcondition_dir_detects_chmod_and_allows_child_mtime_bump() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // 1. Concurrent `chmod 0o700` on an installed `0o755` dir (replacing a file)
        //    MUST diverge without invoking db_commit, keep the `0o700` dir live, and
        //    quarantine the displaced file into conflicts.
        let p_dir = CanonicalPath::parse("/d_chmod").unwrap();
        let host_dir = root.join("d_chmod");
        let displaced_bytes = b"orig-file-before-dir";
        fs::write(&host_dir, displaced_bytes).unwrap();
        let TxOutcome::Ready(v_dir) = PreparedMutation::execute(
            &target_in(&root, &p_dir),
            Mutation::ForceInstall(PreparedEntry::Dir(DirMetadata::new(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/d_chmod").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(fs::symlink_metadata(&host_dir).unwrap().mode() & 0o777, 0o755);
        fs::set_permissions(&host_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(v_dir.verify_postcondition().unwrap(), None);

        let mut db_called = false;
        let out = v_dir
            .commit_with(|_, _| {
                db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out, CommitOutcome::Diverged));
        assert!(!db_called);
        assert!(host_dir.is_dir());
        assert_eq!(fs::symlink_metadata(&host_dir).unwrap().mode() & 0o777, 0o700);
        assert!(!displaced_dir_for(&root).exists());
        let sc = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/d_chmod").unwrap(),
            &hash_bytes(displaced_bytes),
        );
        assert_eq!(fs::read(&sc).unwrap(), displaced_bytes);

        // 2. Creating a child inside an installed `0o755` dir updates dir `mtime_ns`
        //    only (permission bits remain `0o755`) and STILL commits cleanly.
        let p_child_dir = CanonicalPath::parse("/d_child_ok").unwrap();
        let host_child_dir = root.join("d_child_ok");
        let TxOutcome::Ready(v_child_dir) = PreparedMutation::execute(
            &target_in(&root, &p_child_dir),
            Mutation::Create(PreparedEntry::Dir(DirMetadata::new(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(host_child_dir.join("new_child.txt"), b"hello").unwrap();
        let live_mtime = mtime_ns_from_md(&fs::symlink_metadata(&host_child_dir).unwrap());
        let (committed, obs) = v_child_dir
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert_eq!(
            obs,
            InstalledObservation::Dir(DirMetadata::new(live_mtime, 0o040755))
        );
        committed.reclaim().unwrap();

        // 3. ForceRootDir (`0o755`) detects concurrent `chmod 0o700` on root itself.
        let root_dir = prepare_slave_root(&base.path().join("root_chmod_test")).unwrap();
        let TxOutcome::Ready(v_root) = PreparedMutation::execute(
            &target_in(&root_dir, &CanonicalPath::root()),
            Mutation::ForceInstall(PreparedEntry::Dir(DirMetadata::new(
                1_700_000_000_000,
                0o040755,
            ))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::set_permissions(&root_dir, Permissions::from_mode(0o700)).unwrap();
        let mut root_db_called = false;
        let root_out = v_root
            .commit_with(|_, _| {
                root_db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(root_out, CommitOutcome::Diverged));
        assert!(!root_db_called);
        assert_eq!(fs::symlink_metadata(&root_dir).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn commit_postcondition_absent_detects_recreation_and_obstructed_ancestor() {
        use crate::apply::displacement::retained_dir_for;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Conditional Remove on regular file, then concurrent file recreation ->
        //    Diverged without calling db_commit; recreated file preserved, displaced quarantined.
        let p_file = CanonicalPath::parse("/gone_file.txt").unwrap();
        let host_file = root.join("gone_file.txt");
        let orig_bytes = b"original-deleted";
        fs::write(&host_file, orig_bytes).unwrap();
        let orig_obs = meta::observe_path(&host_file)
            .unwrap()
            .into_present()
            .unwrap();
        let TxOutcome::Ready(v_rm_file) = PreparedMutation::execute(
            &target_in(&root, &p_file),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(orig_obs.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            v_rm_file.verify_postcondition().unwrap(),
            Some(InstalledObservation::Removed)
        );
        fs::write(&host_file, b"recreated-by-user").unwrap();
        assert_eq!(v_rm_file.verify_postcondition().unwrap(), None);

        let mut db_called = false;
        let out = v_rm_file
            .commit_with(|_, _| {
                db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out, CommitOutcome::Diverged));
        assert!(!db_called);
        assert_eq!(fs::read(&host_file).unwrap(), b"recreated-by-user");
        assert!(!displaced_dir_for(&root).exists());
        let retained_entries: Vec<_> = fs::read_dir(retained_dir_for(&root))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("entry"))
            .collect();
        assert_eq!(retained_entries.len(), 1);
        assert_eq!(fs::read(&retained_entries[0]).unwrap(), orig_bytes);

        // 2. Conditional Remove on empty directory (`RecreateEmptyDir`), then concurrent
        //    file creation at the same path -> Diverged without db_commit, new file preserved.
        let p_dir = CanonicalPath::parse("/gone_dir").unwrap();
        let host_dir = root.join("gone_dir");
        fs::create_dir(&host_dir).unwrap();
        let dir_obs = meta::observe_path(&host_dir).unwrap().into_present().unwrap();
        let TxOutcome::Ready(v_rm_dir) = PreparedMutation::execute(
            &target_in(&root, &p_dir),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(dir_obs.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(&host_dir, b"file-replacing-removed-dir").unwrap();
        let mut dir_db_called = false;
        let dir_out = v_rm_dir
            .commit_with(|_, _| {
                dir_db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(dir_out, CommitOutcome::Diverged));
        assert!(!dir_db_called);
        assert_eq!(fs::read(&host_dir).unwrap(), b"file-replacing-removed-dir");

        // 3. ForceRemove on nested file, then ancestor directory replaced by regular file
        //    (ObstructedAncestor) -> Diverged without db_commit, obstructing file preserved.
        let slave_root = prepare_slave_root(&base.path().join("checkout")).unwrap();
        let p_nested = CanonicalPath::parse("/sub/item.txt").unwrap();
        let sub_dir = slave_root.join("sub");
        fs::create_dir(&sub_dir).unwrap();
        fs::write(sub_dir.join("item.txt"), b"nested-orig").unwrap();
        let TxOutcome::Ready(v_nested_rm) = PreparedMutation::execute(
            &target_in(&slave_root, &p_nested),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/sub/item.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::remove_dir(&sub_dir).unwrap();
        fs::write(&sub_dir, b"obstructing-file").unwrap();
        let mut nested_db_called = false;
        let nested_out = v_nested_rm
            .commit_with(|_, _| {
                nested_db_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(nested_out, CommitOutcome::Diverged));
        assert!(!nested_db_called);
        assert_eq!(fs::read(&sub_dir).unwrap(), b"obstructing-file");
        assert!(!displaced_dir_for(&slave_root).exists());
        let sc_nested = conflict_sidecar_path(
            &slave_root,
            &CanonicalPath::parse("/src/sub/item.txt").unwrap(),
            &hash_bytes(b"nested-orig"),
        );
        assert_eq!(fs::read(&sc_nested).unwrap(), b"nested-orig");
    }

    #[test]
    fn commit_postcondition_root_empty_detects_concurrent_child_creation() {
        let base = tempfile::tempdir().unwrap();

        // 1. ForceRemoveRoot with displaced children, followed by concurrent child with
        //    conflicting name -> Diverged without db_commit; new file preserved, displaced quarantined.
        let root1 = prepare_slave_root(&base.path().join("root1")).unwrap();
        fs::write(root1.join("a.txt"), b"old-a").unwrap();
        let TxOutcome::Ready(v_rm1) = PreparedMutation::execute(
            &target_in(&root1, &CanonicalPath::root()),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::root(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(
            v_rm1.verify_postcondition().unwrap(),
            Some(InstalledObservation::Removed)
        );
        fs::write(root1.join("a.txt"), b"concurrent-new-a").unwrap();
        assert_eq!(v_rm1.verify_postcondition().unwrap(), None);

        let mut db1_called = false;
        let out1 = v_rm1
            .commit_with(|_, _| {
                db1_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out1, CommitOutcome::Diverged));
        assert!(!db1_called);
        assert_eq!(fs::read(root1.join("a.txt")).unwrap(), b"concurrent-new-a");
        assert!(!displaced_dir_for(&root1).exists());

        // 2. ForceRemoveRoot with displaced child `old.txt`, followed by concurrent child
        //    `brand_new.txt` (non-conflicting name) -> Diverged, restores `old.txt` AND keeps `brand_new.txt`.
        let root2 = prepare_slave_root(&base.path().join("root2")).unwrap();
        fs::write(root2.join("old.txt"), b"old-data").unwrap();
        let TxOutcome::Ready(v_rm2) = PreparedMutation::execute(
            &target_in(&root2, &CanonicalPath::root()),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(root2.join("brand_new.txt"), b"new-data").unwrap();
        let mut db2_called = false;
        let out2 = v_rm2
            .commit_with(|_, _| {
                db2_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out2, CommitOutcome::Diverged));
        assert!(!db2_called);
        assert_eq!(fs::read(root2.join("old.txt")).unwrap(), b"old-data");
        assert_eq!(fs::read(root2.join("brand_new.txt")).unwrap(), b"new-data");

        // 3. ForceRemoveRoot on an already-empty root (`RollbackPlan::None`), then concurrent
        //    child created -> Diverged without db_commit, new child preserved.
        let root3 = prepare_slave_root(&base.path().join("root3")).unwrap();
        let TxOutcome::Ready(v_rm3) = PreparedMutation::execute(
            &target_in(&root3, &CanonicalPath::root()),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(root3.join("appeared.txt"), b"appeared").unwrap();
        let mut db3_called = false;
        let out3 = v_rm3
            .commit_with(|_, _| {
                db3_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out3, CommitOutcome::Diverged));
        assert!(!db3_called);
        assert_eq!(fs::read(root3.join("appeared.txt")).unwrap(), b"appeared");

        // 4. ForceRemoveRoot with ONLY reserved directories (`.arborsync-tmp` / `.arborsync-conflicts`)
        //    present commits cleanly as `InstalledObservation::Removed`.
        let root4 = prepare_slave_root(&base.path().join("root4")).unwrap();
        fs::create_dir_all(root4.join(crate::path::RESERVED_CONFLICTS)).unwrap();
        fs::write(root4.join("gone.txt"), b"gone").unwrap();
        let TxOutcome::Ready(v_rm4) = PreparedMutation::execute(
            &target_in(&root4, &CanonicalPath::root()),
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let (committed4, obs4) = v_rm4
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert_eq!(obs4, InstalledObservation::Removed);
        committed4.reclaim().unwrap();
    }

    #[test]
    fn commit_postcondition_renamed_verifies_both_from_absent_and_to_intact() {
        use std::time::Duration;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // 1. Concurrent file recreation at `from_rel` -> Diverged without db_commit,
        //    leaves BOTH recreated `from` and renamed `to` intact, quarantines displaced!
        let from1 = CanonicalPath::parse("/r1_from.txt").unwrap();
        let to1 = CanonicalPath::parse("/r1_to.txt").unwrap();
        fs::write(root.join("r1_from.txt"), b"moved-payload").unwrap();
        fs::write(root.join("r1_to.txt"), b"old-at-to").unwrap();
        let obs1 = meta::observe_path(&root.join("r1_from.txt"))
            .unwrap()
            .into_present()
            .unwrap();
        let RenameOutcome::Ready(v_ren1) = PreparedRename::execute_force(
            &root_handle(&root),
            &from1,
            &to1,
            Some(&ExpectedEntry::from_meta(obs1.as_meta())),
            obs1.as_meta(),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/r1_to.txt").unwrap(),
            },
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(root.join("r1_from.txt"), b"recreated-at-from").unwrap();
        assert_eq!(v_ren1.verify_postcondition().unwrap(), None);

        let mut db1_called = false;
        let out1 = v_ren1
            .commit_with(|_, _| {
                db1_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out1, CommitOutcome::Diverged));
        assert!(!db1_called);
        assert_eq!(fs::read(root.join("r1_from.txt")).unwrap(), b"recreated-at-from");
        assert_eq!(fs::read(root.join("r1_to.txt")).unwrap(), b"moved-payload");
        assert!(!displaced_dir_for(&root).exists());
        let sc1 = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/r1_to.txt").unwrap(),
            &hash_bytes(b"old-at-to"),
        );
        assert_eq!(fs::read(&sc1).unwrap(), b"old-at-to");

        // 2. Concurrent `chmod 0o700` on renamed `0o755` dir at `to_rel` -> Diverged
        //    without db_commit, leaves `0o700` dir intact at `to_rel`.
        let from2 = CanonicalPath::parse("/d_from").unwrap();
        let to2 = CanonicalPath::parse("/d_to").unwrap();
        fs::create_dir(root.join("d_from")).unwrap();
        fs::set_permissions(root.join("d_from"), Permissions::from_mode(0o755)).unwrap();
        let d_meta = FileMetadata::directory(1_700_000_000_000, 0o040755);
        let RenameOutcome::Ready(v_ren2) = PreparedRename::execute_conditional(
            &root_handle(&root),
            &from2,
            &to2,
            ExpectedEntry::from_meta(&d_meta),
            &d_meta,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::set_permissions(root.join("d_to"), Permissions::from_mode(0o700)).unwrap();
        assert_eq!(v_ren2.verify_postcondition().unwrap(), None);

        let mut db2_called = false;
        let out2 = v_ren2
            .commit_with(|_, _| {
                db2_called = true;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(matches!(out2, CommitOutcome::Diverged));
        assert!(!db2_called);
        assert!(!root.join("d_from").exists());
        assert_eq!(
            fs::symlink_metadata(root.join("d_to")).unwrap().mode() & 0o777,
            0o700
        );

        // 3. Adding a child inside renamed `0o755` dir at `to_rel` (mtime only) commits cleanly.
        let from3 = CanonicalPath::parse("/d3_from").unwrap();
        let to3 = CanonicalPath::parse("/d3_to").unwrap();
        fs::create_dir(root.join("d3_from")).unwrap();
        fs::set_permissions(root.join("d3_from"), Permissions::from_mode(0o755)).unwrap();
        let RenameOutcome::Ready(v_ren3) = PreparedRename::execute_conditional(
            &root_handle(&root),
            &from3,
            &to3,
            ExpectedEntry::from_meta(&d_meta),
            &d_meta,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        fs::write(root.join("d3_to/child.txt"), b"kid").unwrap();
        let (committed3, obs3) = v_ren3
            .commit_with(|_, obs| Ok::<_, ()>(obs))
            .unwrap()
            .unwrap_committed();
        assert!(matches!(obs3, InstalledObservation::Dir(d) if d.mode() & 0o7777 == 0o755));
        committed3.reclaim().unwrap();

        // 4. Same-stat in-place overwrite of renamed file at `to_rel` (both immediate
        //    and after delay) -> Diverged without db_commit, leaves modified `to` intact.
        for (idx, delay_ms) in [(0u8, 0u64), (1u8, 30u64)] {
            let from_f = CanonicalPath::parse(&format!("/rf_{idx}_from.txt")).unwrap();
            let to_f = CanonicalPath::parse(&format!("/rf_{idx}_to.txt")).unwrap();
            let from_host = root.join(format!("rf_{idx}_from.txt"));
            let to_host = root.join(format!("rf_{idx}_to.txt"));
            fs::write(&from_host, b"ren-same-111").unwrap();
            let obs_f = meta::observe_path(&from_host)
                .unwrap()
                .into_present()
                .unwrap();
            let RenameOutcome::Ready(v_ren_f) = PreparedRename::execute_conditional(
                &root_handle(&root),
                &from_f,
                &to_f,
                ExpectedEntry::from_meta(obs_f.as_meta()),
                obs_f.as_meta(),
            )
            .unwrap() else {
                panic!("expected Ready");
            };
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            overwrite_in_place_same_stat(&to_host, b"ren-same-999");
            let mut db_f_called = false;
            let out_f = v_ren_f
                .commit_with(|_, _| {
                    db_f_called = true;
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert!(matches!(out_f, CommitOutcome::Diverged));
            assert!(!db_f_called);
            assert!(!from_host.exists());
            assert_eq!(fs::read(&to_host).unwrap(), b"ren-same-999");
        }
    }

    #[test]
    fn dir_exact_rejects_substituted_dir_with_same_mode_across_remove_and_replace() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();

        // Helper to swap an empty directory at `path` with a brand-new directory
        // having the exact same permissions (0o755) but a different inode.
        let swap_same_mode_dir = |dir: &Path, aside: &Path| {
            let old_md = fs::symlink_metadata(dir).unwrap();
            fs::rename(dir, aside).unwrap();
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, Permissions::from_mode(old_md.mode() & 0o7777)).unwrap();
            let new_md = fs::symlink_metadata(dir).unwrap();
            assert_ne!(
                (old_md.dev(), old_md.ino()),
                (new_md.dev(), new_md.ino()),
                "replacement directory must have a distinct inode"
            );
            (old_md, new_md)
        };

        // 1. Remove: prepare + between-prepare-and-apply substitution both diverge
        //    and preserve the replacement directory untouched.
        {
            let rel = CanonicalPath::parse("/rm_dir").unwrap();
            let dir = root.join("rm_dir");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
            let orig_md = fs::symlink_metadata(&dir).unwrap();
            let expected = ExpectedEntry::DirExact {
                mode: orig_md.mode(),
                dev: orig_md.dev(),
                ino: orig_md.ino(),
            };

            // Prepare while original dir is in place, then swap before apply().
            let TxOutcome::Ready(prepared) = PreparedMutation::prepare(
                &target_in(&root, &rel),
                Mutation::Remove {
                    expected: expected.clone(),
                },
                DisplacedDisposition::DisposableTrash,
            )
            .unwrap() else {
                panic!("expected Ready before swap");
            };
            let (_, repl_md) = swap_same_mode_dir(&dir, &base.path().join("rm_aside_1"));
            assert!(
                matches!(prepared.apply(None).unwrap(), TxOutcome::Diverged(_)),
                "Remove(DirExact) must diverge when directory inode changed between prepare and apply"
            );
            let live_md = fs::symlink_metadata(&dir).unwrap();
            assert_eq!((live_md.dev(), live_md.ino()), (repl_md.dev(), repl_md.ino()));

            // Also rejected upfront in prepare().
            assert!(
                matches!(
                    PreparedMutation::prepare(
                        &target_in(&root, &rel),
                        Mutation::Remove { expected },
                        DisplacedDisposition::DisposableTrash,
                    )
                    .unwrap(),
                    TxOutcome::Diverged(_)
                ),
                "Remove(DirExact) must diverge in prepare() on substituted directory"
            );

            // Matching exact identity succeeds.
            let TxOutcome::Ready(v) = PreparedMutation::execute(
                &target_in(&root, &rel),
                Mutation::Remove {
                    expected: ExpectedEntry::DirExact {
                        mode: repl_md.mode(),
                        dev: repl_md.dev(),
                        ino: repl_md.ino(),
                    },
                },
                DisplacedDisposition::DisposableTrash,
                None,
            )
            .unwrap() else {
                panic!("Remove(DirExact) with matching identity must succeed");
            };
            v.commit_with(|_, _| Ok::<_, ()>(()))
                .unwrap()
                .unwrap_committed()
                .0
                .reclaim()
                .unwrap();
            assert!(!dir.exists());
        }

        // 2. Replace (Dir -> File): between-prepare-and-apply substitution diverges
        //    in validate() and rolls the replacement directory back intact.
        {
            let rel = CanonicalPath::parse("/rep_dir").unwrap();
            let dir = root.join("rep_dir");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
            let orig_md = fs::symlink_metadata(&dir).unwrap();
            let expected = ExpectedEntry::DirExact {
                mode: orig_md.mode(),
                dev: orig_md.dev(),
                ino: orig_md.ino(),
            };
            let body = b"replacement-file";
            let file_meta = RegularFileMetadata::new(
                body.len() as u64,
                1_700_000_000_000,
                0o100644,
                hash_bytes(body),
            );

            let TxOutcome::Ready(prepared) = PreparedMutation::prepare(
                &target_in(&root, &rel),
                Mutation::Replace {
                    expected,
                    new: PreparedEntry::File(FileSource::Bytes(body), file_meta),
                },
                DisplacedDisposition::DisposableTrash,
            )
            .unwrap() else {
                panic!("expected Ready before swap");
            };
            let (_, repl_md) = swap_same_mode_dir(&dir, &base.path().join("rep_aside_1"));
            let outcome = match prepared.apply(None).unwrap() {
                TxOutcome::Ready(applied) => applied.validate().unwrap(),
                TxOutcome::Diverged(obs) => TxOutcome::Diverged(obs),
            };
            assert!(
                matches!(outcome, TxOutcome::Diverged(_)),
                "Replace(DirExact -> File) must diverge when directory inode changed between prepare and apply"
            );
            let live_md = fs::symlink_metadata(&dir).unwrap();
            assert!(live_md.is_dir());
            assert_eq!(
                (live_md.dev(), live_md.ino()),
                (repl_md.dev(), repl_md.ino()),
                "replacement directory must be rolled back untouched"
            );
        }

        // 3. Replace (Dir -> Dir metadata update): rejects substituted dir with same mode.
        {
            let rel = CanonicalPath::parse("/meta_dir").unwrap();
            let dir = root.join("meta_dir");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
            let orig_md = fs::symlink_metadata(&dir).unwrap();
            let expected = ExpectedEntry::DirExact {
                mode: orig_md.mode(),
                dev: orig_md.dev(),
                ino: orig_md.ino(),
            };
            let (_, repl_md) = swap_same_mode_dir(&dir, &base.path().join("meta_aside_1"));
            let new_dir = DirMetadata::new(1_700_000_000_000, 0o040700);
            assert!(
                matches!(
                    PreparedMutation::execute(
                        &target_in(&root, &rel),
                        Mutation::Replace {
                            expected,
                            new: PreparedEntry::Dir(new_dir),
                        },
                        DisplacedDisposition::DisposableTrash,
                        None,
                    )
                    .unwrap(),
                    TxOutcome::Diverged(_)
                ),
                "Replace(DirExact -> Dir) must diverge on substituted directory"
            );
            let live_md = fs::symlink_metadata(&dir).unwrap();
            assert_eq!((live_md.dev(), live_md.ino()), (repl_md.dev(), repl_md.ino()));
            assert_eq!(live_md.mode() & 0o7777, 0o755);
        }
    }
}
