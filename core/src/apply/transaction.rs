use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::meta::{self, DirMetadata, FileMetadata, Observation, VerifiedMetadata};
use crate::path::CanonicalPath;
use crate::storage::{MutationId, RedbStorage};

use super::displacement::{
    DisplacedDisposition, DisplacedEntry, SwapOutcome, move_root_children_to_displaced,
    move_to_displaced_with_record, try_swap_with_record,
};
use super::filesystem::{
    DirSyncBatch, StableObservation, apply_mode_and_mtime, cleanup_empty_parents,
    create_dir_all_with_mode, dir_is_empty, ensure_parents_for_mutation, file_time,
    hash_open_file_counted, is_exists_err, is_not_dir_err, is_not_empty_err, mtime_ns_from_md,
    observe_path_once_stable, rename_noreplace, rename_noreplace_with_dir_widen,
    restore_entry_meta, set_symlink_mtime, sync_dir, sync_parent, widen_parent,
};
use super::recovery::{TargetSlotState, is_obstructed_ancestor_io, probe_target_slot};
use super::rollback::{RollbackPlan, TargetIdentity, execute_rollback};
use super::staging::{StageableEntry, StagedEntry, stage_prepared};
use super::{
    ApplyError, ExpectedEntry, Mutation, ObservedEntry, PreparedEntry, RollbackError,
    apply_err_into_io, at, host_in_root,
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

/// Verified live disk observation of the entry installed by a mutation,
/// captured via `lstat`-only [`probe_target_slot`] immediately before the
/// database transaction begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InstalledObservation {
    /// Mutations that removed a path (no installed entry to verify).
    Removed,
    /// Verified live directory still matching the installed `(dev, ino)`.
    Dir(DirMetadata),
    /// Verified live regular file or symlink still matching the installed
    /// `(dev, ino)`, kind, and `lstat` attributes.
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
    root: PathBuf,
    target_rel: CanonicalPath,
    target: PathBuf,
    disposition: DisplacedDisposition,
    action: PreparedAction,
}

enum PostApplyCheck {
    None,
    DisplacedExpected { expected: ExpectedEntry },
}

/// Stage 2 of a single-path filesystem mutation: the disk change has been
/// applied, capturing the installed [`TargetIdentity`], any durably retained
/// [`DisplacedEntry`], and rollback plan. Must transition via [`Self::validate`]
/// or [`Self::rollback`].
#[must_use]
pub(crate) struct AppliedMutation {
    displaced: Option<DisplacedEntry>,
    rollback: RollbackPlan,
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

    /// Verify via `lstat`-only [`probe_target_slot`] (never following symlink
    /// ancestors) that the entry installed or modified by this mutation still
    /// occupies its target path with the captured `(dev, ino)`, `EntryKind`,
    /// and (for leaves) `lstat` attributes.
    ///
    /// Returns:
    /// - `Ok(Some(InstalledObservation::Removed))` for removal mutations.
    /// - `Ok(Some(InstalledObservation::Dir(meta)))` for directory mutations
    ///   with live kernel-observed metadata when intact.
    /// - `Ok(Some(InstalledObservation::Leaf))` for regular-file or symlink
    ///   mutations when intact.
    /// - `Ok(None)` if a concurrent writer removed, replaced, modified, or
    ///   obstructed the installed entry before commitment.
    pub(crate) fn verify_installed(&self) -> Result<Option<InstalledObservation>, ApplyError> {
        let (root, target_rel, installed) = match &self.rollback {
            RollbackPlan::RemoveCreated {
                root,
                target_rel,
                installed,
                ..
            }
            | RollbackPlan::RestoreDisplaced {
                root,
                target_rel,
                installed: Some(installed),
                ..
            }
            | RollbackPlan::RestoreMeta {
                root,
                target_rel,
                installed,
                ..
            }
            | RollbackPlan::UndoRename {
                root,
                to_rel: target_rel,
                installed_to: installed,
                ..
            } => (root.as_path(), Some(target_rel), installed),
            RollbackPlan::KeepRootDir { root, installed } => (root.as_path(), None, installed),
            RollbackPlan::None
            | RollbackPlan::RestoreDisplaced {
                installed: None, ..
            }
            | RollbackPlan::RestoreRootChildren { .. }
            | RollbackPlan::RecreateEmptyDir { .. } => {
                return Ok(Some(InstalledObservation::Removed));
            }
        };

        let is_root = target_rel.is_none_or(CanonicalPath::is_root);
        let meta = if is_root {
            match fs::symlink_metadata(root) {
                Ok(meta) => meta,
                Err(err) if meta::is_absent_err(&err) || is_obstructed_ancestor_io(&err) => {
                    return Ok(None);
                }
                Err(err) => return Err(at(root)(err)),
            }
        } else {
            let rel = target_rel.expect("non-root target_rel present");
            match probe_target_slot(root, rel)? {
                TargetSlotState::Occupied { meta, .. } => meta,
                TargetSlotState::Absent { .. } | TargetSlotState::ObstructedAncestor { .. } => {
                    return Ok(None);
                }
            }
        };

        if !installed.matches_live_stat(&meta) {
            return Ok(None);
        }

        if installed.is_dir() {
            Ok(Some(InstalledObservation::Dir(DirMetadata::new(
                mtime_ns_from_md(&meta),
                meta.mode(),
            ))))
        } else {
            Ok(Some(InstalledObservation::Leaf))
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
    /// 1. Run `lstat`-only [`Self::verify_installed`] via `probe_target_slot`.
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
        let obs = match self.verify_installed() {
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
    fn refresh_installed_dir_mode(&mut self, target: &Path) {
        match &mut self.rollback {
            RollbackPlan::RemoveCreated { installed, .. }
            | RollbackPlan::RestoreDisplaced {
                installed: Some(installed),
                ..
            } => installed.refresh_dir_mode(target),
            _ => {}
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
                displaced: self.displaced.take(),
                rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
            })),
            PostApplyCheck::DisplacedExpected { expected } => {
                let Some(displaced) = self.displaced.as_ref() else {
                    return Ok(TxOutcome::Ready(ValidatedMutation {
                        displaced: None,
                        rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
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
                    StableObservation::Present(verified) if expected.matches(&verified) => {
                        if expected.expects_dir() {
                            match dir_is_empty(displaced.entry_path()) {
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
                    StableObservation::Present(verified) => {
                        (false, ObservedEntry::Present(verified))
                    }
                    StableObservation::Absent => (false, ObservedEntry::Absent),
                    StableObservation::Unreadable | StableObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !valid {
                    self.rollback()?;
                    return Ok(TxOutcome::Diverged(observed_on_diverge));
                }
                Ok(TxOutcome::Ready(ValidatedMutation {
                    displaced: self.displaced.take(),
                    rollback: std::mem::replace(&mut self.rollback, RollbackPlan::None),
                }))
            }
        }
    }
}

fn observe_for_divergence(target: &Path) -> Result<ObservedEntry, ApplyError> {
    let obs = meta::observe_path(target).map_err(at(target))?;
    Ok(ObservedEntry::from_observation(obs))
}

fn finish_applied(
    target: &Path,
    new_dir_meta: Option<DirMetadata>,
    defer: Option<&mut DirSyncBatch>,
    mut applied: AppliedMutation,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if let Some(meta) = new_dir_meta {
        let dir_file_meta = meta.into_file_metadata();
        if let Err(err) = apply_mode_and_mtime(target, &dir_file_meta) {
            if let Err(rb_err) = applied.rollback() {
                log::error!("rollback failed after apply_mode_and_mtime error ({err}): {rb_err}");
            }
            return Err(err);
        }
        applied.refresh_installed_dir_mode(target);
    }
    if let Err(err) = sync_parent(target, defer) {
        if let Err(rb_err) = applied.rollback() {
            log::error!("rollback failed after sync_parent error ({err}): {rb_err}");
        }
        return Err(err);
    }
    Ok(TxOutcome::Ready(applied))
}

fn apply_meta_in_place(
    root: &Path,
    target_rel: &CanonicalPath,
    target: &Path,
    new: &FileMetadata,
    expected: Option<&ExpectedEntry>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    match *new {
        FileMetadata::Dir(_) => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(obs)));
            };
            if !verified.is_dir() {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
            if let Some(exp) = expected {
                if !exp.matches(&verified) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            apply_mode_and_mtime(target, new)?;
            let after_md = match fs::symlink_metadata(target) {
                Ok(cur) if cur.file_type().is_dir() && (cur.dev(), cur.ino()) == (md.dev(), md.ino()) => {
                    cur
                }
                _ => md,
            };
            let installed = TargetIdentity::from_metadata_and_expected(
                &after_md,
                Some(ExpectedEntry::Dir {
                    mode: after_md.mode(),
                }),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
        FileMetadata::File(file_meta) => {
            let (mut file, before) = match meta::open_regular_nofollow(target) {
                Ok(pair) => pair,
                Err(err) if meta::is_missing_or_non_regular(&err) => {
                    return Ok(TxOutcome::Diverged(observe_for_divergence(target)?));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let (actual_hash, read_len) = hash_open_file_counted(&mut file).map_err(at(target))?;
            let after = file.metadata().map_err(at(target))?;
            if read_len != before.len()
                || after.len() != before.len()
                || after.mtime() != before.mtime()
                || after.mtime_nsec() != before.mtime_nsec()
                || after.ctime() != before.ctime()
                || after.ctime_nsec() != before.ctime_nsec()
                || after.mode() != before.mode()
            {
                return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
            }
            let observed = VerifiedMetadata::from_disk(FileMetadata::file(
                before.len(),
                mtime_ns_from_md(&before),
                before.mode(),
                actual_hash,
            ));
            if let Some(exp) = expected {
                if !exp.matches(&observed) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
                }
            }
            if before.len() != file_meta.size() || actual_hash != file_meta.content_hash() {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(observed)));
            }
            file.set_permissions(Permissions::from_mode(file_meta.mode() & 0o7777))
                .map_err(at(target))?;
            filetime::set_file_handle_times(&file, None, Some(file_time(file_meta.mtime_ns())))
                .map_err(at(target))?;
            let post = file.metadata().map_err(at(target))?;
            let installed = TargetIdentity::from_metadata_and_expected(
                &post,
                Some(ExpectedEntry::Exact(FileMetadata::file(
                    post.len(),
                    mtime_ns_from_md(&post),
                    post.mode(),
                    actual_hash,
                ))),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: observed.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
        FileMetadata::Symlink(sym) => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(err) if meta::is_absent_err(&err) => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Unreadable));
                }
                Err(err) => return Err(at(target)(err)),
            };
            let obs = meta::observe_path(target).map_err(at(target))?;
            let Observation::Present(verified) = obs else {
                return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(obs)));
            };
            if let Some(exp) = expected {
                if !exp.matches(&verified) {
                    return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
                }
            }
            if !verified.as_meta().is_symlink()
                || verified.content() != Some((sym.size(), sym.content_hash()))
            {
                return Ok(TxOutcome::Diverged(ObservedEntry::Present(verified)));
            }
            set_symlink_mtime(target, sym.mtime_ns())?;
            let post = match fs::symlink_metadata(target) {
                Ok(cur)
                    if cur.file_type().is_symlink()
                        && (cur.dev(), cur.ino()) == (md.dev(), md.ino()) =>
                {
                    cur
                }
                _ => md,
            };
            let installed = TargetIdentity::from_metadata_and_expected(
                &post,
                Some(ExpectedEntry::Exact(
                    sym.with_mtime(mtime_ns_from_md(&post)).into_file_metadata(),
                )),
            )
            .map_err(at(target))?;
            Ok(TxOutcome::Ready(AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RestoreMeta {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.to_path_buf(),
                    installed,
                    orig: verified.into_inner(),
                },
                check: PostApplyCheck::None,
            }))
        }
    }
}

impl PreparedMutation {
    /// Prepare a conditional or authoritative filesystem mutation at `path`
    /// under `root`, pre-checking conditional expectations and staging leaf
    /// content into disposable `.arborsync-tmp/` without mutating the live tree.
    pub(crate) fn prepare(
        root: &Path,
        path: &CanonicalPath,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
    ) -> Result<TxOutcome<Self>, ApplyError> {
        let target = host_in_root(root, path)?;
        let action = match mutation {
            Mutation::Create(entry) => {
                if matches!(entry, PreparedEntry::MetaOnly(_)) {
                    return Err(at(&target)(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot Create with MetaOnly",
                    )));
                }
                if path.as_str() == "/" {
                    return Ok(TxOutcome::Diverged(observe_for_divergence(&target)?));
                }
                match entry {
                    PreparedEntry::Dir(meta) => PreparedAction::CreateDir { meta },
                    PreparedEntry::File(source, meta) => {
                        let new_meta = meta.into_file_metadata();
                        let staged = stage_prepared(root, StageableEntry::File(source, meta))?;
                        let (staged_id, _) = TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
                        PreparedAction::CreateLeaf { staged, staged_id }
                    }
                    PreparedEntry::Symlink(source, meta) => {
                        let new_meta = meta.into_file_metadata();
                        let staged = stage_prepared(root, StageableEntry::Symlink(source, meta))?;
                        let (staged_id, _) = TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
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
                    let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
                    let Observation::Present(pre_verified) = pre_obs else {
                        return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(pre_obs)));
                    };
                    if !expected.matches(&pre_verified) {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Present(pre_verified)));
                    }
                    if expected.expects_dir() && !dir_is_empty(&target)? {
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
                let pre_obs = meta::observe_path(&target).map_err(at(&target))?;
                let Observation::Present(pre_verified) = pre_obs else {
                    return Ok(TxOutcome::Diverged(ObservedEntry::from_observation(pre_obs)));
                };
                if !expected.matches(&pre_verified) {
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
                    let (staged_id, staged_meta) =
                        TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
                    PreparedAction::ForceInstallLeaf {
                        staged,
                        staged_id,
                        staged_meta,
                    }
                }
                PreparedEntry::Symlink(source, meta) => {
                    let new_meta = meta.into_file_metadata();
                    let staged = stage_prepared(root, StageableEntry::Symlink(source, meta))?;
                    let (staged_id, staged_meta) =
                        TargetIdentity::for_staged(staged.path(), &new_meta)
                            .map_err(at(staged.path()))?;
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
            root: root.to_path_buf(),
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
                create_dir_all_with_mode(&target, meta.mode() & 0o7777, defer)?;
                apply_mode_and_mtime(&target, &dir_file_meta)?;
                let installed = TargetIdentity::of_dir(&target).map_err(at(&target))?;
                Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::KeepRootDir { root, installed },
                    check: PostApplyCheck::None,
                }))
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
                    displaced,
                    check: PostApplyCheck::None,
                };
                if let Err(err) = sync_dir(&root, defer) {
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
        root: &Path,
        path: &CanonicalPath,
        mutation: Mutation<'_>,
        disposition: DisplacedDisposition,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<TxOutcome<ValidatedMutation>, ApplyError> {
        let prepared = match Self::prepare(root, path, mutation, disposition)? {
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
    target: &Path,
    defer: Option<&mut DirSyncBatch>,
    error_on_non_dir: bool,
) -> Result<Result<Vec<PathBuf>, ()>, ApplyError> {
    let Some(parent) = target.parent() else {
        return Ok(Ok(Vec::new()));
    };
    match ensure_parents_for_mutation(parent, defer)? {
        Ok(dirs) => Ok(Ok(dirs)),
        Err(()) if error_on_non_dir => Err(at(parent)(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "not a directory",
        ))),
        Err(()) => Ok(Err(())),
    }
}

fn apply_create_dir(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    meta: DirMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), false)? {
        Ok(dirs) => dirs,
        Err(()) => return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor)),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    match fs::create_dir(&target) {
        Ok(()) => {
            let installed = TargetIdentity::of_dir(&target).map_err(at(&target))?;
            let applied = AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RemoveCreated {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    disposition: disposition.clone(),
                    installed,
                    created_parents,
                },
                check: PostApplyCheck::None,
            };
            finish_applied(&target, Some(meta), defer, applied)
        }
        Err(err) if is_exists_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
        }
        Err(err) if is_not_dir_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        }
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            Err(at(&target)(err))
        }
    }
}

fn apply_create_leaf(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), false)? {
        Ok(dirs) => dirs,
        Err(()) => return Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor)),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    match rename_noreplace(staged.path(), &target, false) {
        Ok(()) => {
            staged.disarm();
            let applied = AppliedMutation {
                displaced: None,
                rollback: RollbackPlan::RemoveCreated {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    disposition: disposition.clone(),
                    installed: staged_id,
                    created_parents,
                },
                check: PostApplyCheck::None,
            };
            finish_applied(&target, None, defer, applied)
        }
        Err(err) if is_exists_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
        }
        Err(err) if is_not_dir_err(&err) => {
            cleanup_empty_parents(&created_parents);
            Ok(TxOutcome::Diverged(ObservedEntry::NonDirAncestor))
        }
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            Err(at(&target)(err))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_replace(
    root: &Path,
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
    let new_is_dir = dir_meta.is_some();
    let _widen = widen_parent(&target)?;

    match try_swap_with_record(
        staged,
        &new_meta,
        Some(&expected),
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
                rollback: RollbackPlan::RestoreDisplaced {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    installed: Some(installed),
                },
                check: PostApplyCheck::DisplacedExpected { expected },
            };
            finish_applied(&target, dir_meta, defer, applied)
        }
        SwapOutcome::Unsupported(mut staged, staged_id) => {
            // Fallback when OS/filesystem lacks atomic rename exchange.
            if expected.expects_dir() {
                match fs::remove_dir(&target) {
                    Ok(()) => {}
                    Err(err) if is_not_empty_err(&err) => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)));
                    }
                    Err(err) if meta::is_absent_err(&err) => {
                        return Ok(TxOutcome::Diverged(ObservedEntry::Absent));
                    }
                    Err(err) => return Err(at(&target)(err)),
                }
                match rename_noreplace(staged.path(), &target, new_is_dir) {
                    Ok(()) => {
                        staged.disarm();
                        let applied = AppliedMutation {
                            displaced: None,
                            rollback: RollbackPlan::RecreateEmptyDir {
                                root: root.to_path_buf(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                orig: pre_verified.into_inner(),
                            },
                            check: PostApplyCheck::None,
                        };
                        finish_applied(&target, dir_meta, defer, applied)
                    }
                    Err(err) if is_exists_err(&err) => {
                        Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
                    }
                    Err(err) => {
                        let _ = fs::create_dir(&target).and_then(|()| {
                            apply_mode_and_mtime(&target, pre_verified.as_meta())
                                .map_err(apply_err_into_io)
                        });
                        Err(at(&target)(err))
                    }
                }
            } else {
                let (_, actual_staged_meta) =
                    TargetIdentity::for_staged(staged.path(), &new_meta)
                        .map_err(at(staged.path()))?;
                let Some(displaced) = move_to_displaced_with_record(
                    &target,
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
                match rename_noreplace(staged.path(), &target, new_is_dir) {
                    Ok(()) => {
                        staged.disarm();
                        let applied = AppliedMutation {
                            displaced: Some(displaced),
                            rollback: RollbackPlan::RestoreDisplaced {
                                root: root.to_path_buf(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(staged_id),
                            },
                            check: PostApplyCheck::DisplacedExpected { expected },
                        };
                        finish_applied(&target, dir_meta, defer, applied)
                    }
                    Err(err) if is_exists_err(&err) => {
                        let _ = displaced.quarantine_or_retain(
                            "target appeared before fallback replace installed staged entry",
                        );
                        Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
                    }
                    Err(err) => {
                        let _ = displaced.restore_noreplace_or_quarantine(&target);
                        Err(at(&target)(err))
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
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    expected: ExpectedEntry,
    pre_verified: VerifiedMetadata,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if expected.expects_dir() {
        let _widen = widen_parent(&target)?;
        return match fs::remove_dir(&target) {
            Ok(()) => {
                let applied = AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RecreateEmptyDir {
                        root: root.to_path_buf(),
                        target_rel: target_rel.clone(),
                        target: target.clone(),
                        orig: pre_verified.into_inner(),
                    },
                    check: PostApplyCheck::None,
                };
                finish_applied(&target, None, defer, applied)
            }
            Err(err) if is_not_empty_err(&err) => {
                Ok(TxOutcome::Diverged(ObservedEntry::NonEmptyDir(pre_verified)))
            }
            Err(err) if meta::is_absent_err(&err) => Ok(TxOutcome::Diverged(ObservedEntry::Absent)),
            Err(err) if is_not_dir_err(&err) => {
                Ok(TxOutcome::Diverged(observe_for_divergence(&target)?))
            }
            Err(err) => Err(at(&target)(err)),
        };
    }

    let Some(displaced) = move_to_displaced_with_record(
        &target,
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
        rollback: RollbackPlan::RestoreDisplaced {
            root: root.to_path_buf(),
            target_rel: target_rel.clone(),
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::DisplacedExpected { expected },
    };
    finish_applied(&target, None, defer, applied)
}

#[allow(clippy::too_many_arguments)]
fn install_over_moved_displaced(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    dir_meta: Option<DirMetadata>,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let displaced = move_to_displaced_with_record(
        &target,
        root,
        target_rel,
        disposition,
        None,
        Some(staged_id.dev_ino()),
        Some(staged_meta),
    )?;
    match fs::rename(staged.path(), &target) {
        Ok(()) => {
            staged.disarm();
            let rollback = if displaced.is_some() {
                RollbackPlan::RestoreDisplaced {
                    root: root.to_path_buf(),
                    target_rel: target_rel.clone(),
                    target: target.clone(),
                    installed: Some(staged_id),
                }
            } else {
                RollbackPlan::RemoveCreated {
                    root: root.to_path_buf(),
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
                check: PostApplyCheck::None,
            };
            finish_applied(&target, dir_meta, defer, applied)
        }
        Err(err) => {
            if let Some(d) = displaced {
                let _ = d.restore_noreplace_or_quarantine(&target);
            }
            Err(at(&target)(err))
        }
    }
}

fn apply_force_install_dir(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    meta: DirMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let dir_file_meta = meta.into_file_metadata();
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), true)? {
        Ok(dirs) => dirs,
        Err(()) => unreachable!("error_on_non_dir=true"),
    };
    for attempt in 0..4 {
        match fs::symlink_metadata(&target) {
            Ok(md) if md.file_type().is_dir() => {
                let orig = FileMetadata::directory(mtime_ns_from_md(&md), md.mode());
                apply_mode_and_mtime(&target, &dir_file_meta)?;
                let post_md = match fs::symlink_metadata(&target) {
                    Ok(cur)
                        if cur.file_type().is_dir()
                            && (cur.dev(), cur.ino()) == (md.dev(), md.ino()) =>
                    {
                        cur
                    }
                    _ => md,
                };
                let installed = TargetIdentity::from_metadata_and_expected(
                    &post_md,
                    Some(ExpectedEntry::Dir {
                        mode: post_md.mode(),
                    }),
                )
                .map_err(at(&target))?;
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RestoreMeta {
                        root: root.to_path_buf(),
                        target_rel: target_rel.clone(),
                        target,
                        installed,
                        orig,
                    },
                    check: PostApplyCheck::None,
                }));
            }
            Ok(_) => {
                let staged = stage_prepared(root, StageableEntry::Dir(meta))?;
                let _widen = widen_parent(&target)?;
                match try_swap_with_record(
                    staged,
                    &dir_file_meta,
                    None,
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
                            rollback: RollbackPlan::RestoreDisplaced {
                                root: root.to_path_buf(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, Some(meta), defer, applied);
                    }
                    SwapOutcome::Unsupported(staged, staged_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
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
                let _widen = match widen_parent(&target) {
                    Ok(w) => w,
                    Err(widen_err) => {
                        cleanup_empty_parents(&created_parents);
                        return Err(widen_err);
                    }
                };
                match fs::create_dir(&target) {
                    Ok(()) => {
                        let installed = TargetIdentity::of_dir(&target).map_err(at(&target))?;
                        let applied = AppliedMutation {
                            displaced: None,
                            rollback: RollbackPlan::RemoveCreated {
                                root: root.to_path_buf(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                disposition: disposition.clone(),
                                installed,
                                created_parents,
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, Some(meta), defer, applied);
                    }
                    Err(create_err) if is_exists_err(&create_err) && attempt < 3 => continue,
                    Err(create_err) => {
                        cleanup_empty_parents(&created_parents);
                        return Err(at(&target)(create_err));
                    }
                }
            }
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(at(&target)(err));
            }
        }
    }
    cleanup_empty_parents(&created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall(Dir)",
    )))
}

#[allow(clippy::too_many_arguments)]
fn apply_force_install_leaf(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    mut staged: StagedEntry,
    staged_id: TargetIdentity,
    staged_meta: &FileMetadata,
    disposition: &DisplacedDisposition,
    mut defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    let created_parents = match ensure_mutation_parents(&target, defer.as_deref_mut(), true)? {
        Ok(dirs) => dirs,
        Err(()) => unreachable!("error_on_non_dir=true"),
    };
    let _widen = match widen_parent(&target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_empty_parents(&created_parents);
            return Err(err);
        }
    };
    for attempt in 0..4 {
        match rename_noreplace(staged.path(), &target, false) {
            Ok(()) => {
                staged.disarm();
                let applied = AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::RemoveCreated {
                        root: root.to_path_buf(),
                        target_rel: target_rel.clone(),
                        target: target.clone(),
                        disposition: disposition.clone(),
                        installed: staged_id,
                        created_parents,
                    },
                    check: PostApplyCheck::None,
                };
                return finish_applied(&target, None, defer, applied);
            }
            Err(err) if is_exists_err(&err) => {
                match try_swap_with_record(
                    staged,
                    staged_meta,
                    None,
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
                            rollback: RollbackPlan::RestoreDisplaced {
                                root: root.to_path_buf(),
                                target_rel: target_rel.clone(),
                                target: target.clone(),
                                installed: Some(installed),
                            },
                            check: PostApplyCheck::None,
                        };
                        return finish_applied(&target, None, defer, applied);
                    }
                    SwapOutcome::Unsupported(recovered, recovered_id) => {
                        return install_over_moved_displaced(
                            root,
                            target_rel,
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
                        cleanup_empty_parents(&created_parents);
                        return Err(err);
                    }
                }
            }
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(at(&target)(err));
            }
        }
    }
    cleanup_empty_parents(&created_parents);
    Err(at(&target)(io::Error::other(
        "target path changed repeatedly during ForceInstall",
    )))
}

fn apply_force_remove(
    root: &Path,
    target_rel: &CanonicalPath,
    target: PathBuf,
    recursive: bool,
    disposition: &DisplacedDisposition,
    defer: Option<&mut DirSyncBatch>,
) -> Result<TxOutcome<AppliedMutation>, ApplyError> {
    if !recursive {
        let md = match fs::symlink_metadata(&target) {
            Ok(md) => md,
            Err(err) if meta::is_absent_err(&err) => {
                return Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                }));
            }
            Err(err) => return Err(at(&target)(err)),
        };
        if md.file_type().is_dir() {
            let orig = FileMetadata::directory(mtime_ns_from_md(&md), md.mode());
            let _widen = widen_parent(&target)?;
            return match fs::remove_dir(&target) {
                Ok(()) => {
                    let applied = AppliedMutation {
                        displaced: None,
                        rollback: RollbackPlan::RecreateEmptyDir {
                            root: root.to_path_buf(),
                            target_rel: target_rel.clone(),
                            target: target.clone(),
                            orig,
                        },
                        check: PostApplyCheck::None,
                    };
                    finish_applied(&target, None, defer, applied)
                }
                Err(err) if is_not_empty_err(&err) => Ok(TxOutcome::Diverged(
                    ObservedEntry::NonEmptyDir(VerifiedMetadata::from_disk(orig)),
                )),
                Err(err) if meta::is_absent_err(&err) => Ok(TxOutcome::Ready(AppliedMutation {
                    displaced: None,
                    rollback: RollbackPlan::None,
                    check: PostApplyCheck::None,
                })),
                Err(err) => Err(at(&target)(err)),
            };
        }
    }

    let Some(displaced) =
        move_to_displaced_with_record(&target, root, target_rel, disposition, None, None, None)?
    else {
        return Ok(TxOutcome::Ready(AppliedMutation {
            displaced: None,
            rollback: RollbackPlan::None,
            check: PostApplyCheck::None,
        }));
    };
    let applied = AppliedMutation {
        displaced: Some(displaced),
        rollback: RollbackPlan::RestoreDisplaced {
            root: root.to_path_buf(),
            target_rel: target_rel.clone(),
            target: target.clone(),
            installed: None,
        },
        check: PostApplyCheck::None,
    };
    finish_applied(&target, None, defer, applied)
}

/// Stage 1 of a rename transaction (`from` -> `to`), supporting both
/// conditional master renames (`overwrite_to = false`) and authoritative slave
/// renames (`overwrite_to = true`, displacing any existing `to` durably).
#[must_use]
pub(crate) struct PreparedRename {
    root: PathBuf,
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
        if let Some(expected) = &self.expected_from {
            if !self.is_dir {
                let obs = match observe_path_once_stable(&self.to_host) {
                    Ok(obs) => obs,
                    Err(err) => {
                        let path = self.to_host.clone();
                        if let Err(rb_err) = self.rollback() {
                            log::error!(
                                "rollback failed after rename observe error ({err}): {rb_err}"
                            );
                        }
                        return Err(at(&path)(err));
                    }
                };
                let (matched, diverged_obs) = match obs {
                    StableObservation::Present(v) if expected.matches(&v) => {
                        (true, ObservedEntry::Present(v))
                    }
                    StableObservation::Present(v) => (false, ObservedEntry::Present(v)),
                    StableObservation::Absent => (false, ObservedEntry::Absent),
                    StableObservation::Unreadable | StableObservation::ConcurrentlyMutated => {
                        (false, ObservedEntry::Unreadable)
                    }
                };
                if !matched {
                    self.rollback()?;
                    return Ok(RenameOutcome::DivergedFrom(diverged_obs));
                }
            }
        }

        if let Err(err) = restore_entry_meta(&self.to_host, &self.to_new) {
            let widened = self.widened_dir_mode;
            let from_host = self.from_host.clone();
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename meta restore error ({err}): {rb_err}");
            } else if let Some(orig) = widened {
                let _ = fs::set_permissions(&from_host, Permissions::from_mode(orig & 0o7777));
            }
            return Err(err);
        }
        if let RollbackPlan::UndoRename { installed_to, .. } = &mut self.inner.rollback {
            let _ = installed_to.refresh_after_meta_update(&self.to_host, &self.to_new);
        }
        if let Err(err) = sync_parent(&self.to_host, None) {
            if let Err(rb_err) = self.rollback() {
                log::error!("rollback failed after rename sync_parent(to) error ({err}): {rb_err}");
            }
            return Err(err);
        }
        if self.from_host.parent() != self.to_host.parent() {
            if let Err(err) = sync_parent(&self.from_host, None) {
                if let Err(rb_err) = self.rollback() {
                    log::error!(
                        "rollback failed after rename sync_parent(from) error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
        Ok(RenameOutcome::Ready(ValidatedMutation {
            displaced: self.inner.displaced,
            rollback: self.inner.rollback,
        }))
    }
}

impl PreparedRename {
    pub(crate) fn prepare_conditional(
        root: &Path,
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
        root: &Path,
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
        root: &Path,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<ExpectedEntry>,
        to_new: &FileMetadata,
        overwrite_to: bool,
        disposition: DisplacedDisposition,
    ) -> Result<RenameOutcome<Self>, ApplyError> {
        let from_host = host_in_root(root, from)?;
        let to_host = host_in_root(root, to)?;

        let orig_from = if let Some(expected) = &expected_from {
            let pre_obs = meta::observe_path(&from_host).map_err(at(&from_host))?;
            let Observation::Present(pre_verified) = pre_obs else {
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::from_observation(
                    pre_obs,
                )));
            };
            if !expected.matches(&pre_verified) {
                return Ok(RenameOutcome::DivergedFrom(ObservedEntry::Present(
                    pre_verified,
                )));
            }
            Some(pre_verified.into_inner())
        } else {
            None
        };

        Ok(RenameOutcome::Ready(Self {
            root: root.to_path_buf(),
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

        let created_parents = match ensure_mutation_parents(&to_host, None, overwrite_to)? {
            Ok(dirs) => dirs,
            Err(()) => return Ok(RenameOutcome::DivergedTo(ObservedEntry::NonDirAncestor)),
        };
        let _widen_from = match widen_parent(&from_host) {
            Ok(w) => w,
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(err);
            }
        };
        let _widen_to = match widen_parent(&to_host) {
            Ok(w) => w,
            Err(err) => {
                cleanup_empty_parents(&created_parents);
                return Err(err);
            }
        };

        let is_dir = expected_from
            .as_ref()
            .map(ExpectedEntry::expects_dir)
            .unwrap_or_else(|| to_new.is_dir());

        let mut displaced: Option<DisplacedEntry> = None;
        let moved = match rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir) {
            Ok(widened) => Ok(widened),
            Err(err) if is_exists_err(&err) && overwrite_to => {
                displaced = move_to_displaced_with_record(
                    &to_host,
                    &root,
                    &to_rel,
                    &disposition,
                    None,
                    None,
                    None,
                )?;
                rename_noreplace_with_dir_widen(&from_host, &to_host, is_dir)
            }
            Err(err) => Err(err),
        };

        let widened_dir_mode = match moved {
            Ok(widened) => widened,
            Err(err) => {
                if let Some(d) = displaced {
                    let _ = d.restore_noreplace_or_quarantine(&to_host);
                }
                cleanup_empty_parents(&created_parents);
                if !overwrite_to && is_exists_err(&err) {
                    return Ok(RenameOutcome::DivergedTo(observe_for_divergence(&to_host)?));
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

        let installed_to = TargetIdentity::of_path_verified(&to_host).map_err(at(&to_host))?;
        let inner = AppliedMutation {
            displaced,
            rollback: RollbackPlan::UndoRename {
                root,
                from_rel,
                to_rel,
                from: from_host.clone(),
                to: to_host.clone(),
                installed_to,
                orig_from,
                created_parents,
            },
            check: PostApplyCheck::None,
        };
        Ok(RenameOutcome::Ready(AppliedRename {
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
        root: &Path,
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
        root: &Path,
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
    use std::os::unix::fs::symlink;

    use filetime::FileTime;

    use super::*;
    use crate::apply::displacement::displaced_dir_for;
    use crate::apply::filesystem::rename_noreplace_with_os;
    use crate::apply::test_helpers::{atomic_put, remove_live, replace_live};
    use crate::apply::{
        FileSource, RootRole, prepare_root, prepare_slave_root, write_sidecar_hashed,
    };
    use crate::meta::{EntryKind, RegularFileMetadata, hash_bytes};
    use crate::path::conflict_sidecar_path;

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
            &root,
            &CanonicalPath::parse("/src/x").unwrap(),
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
            &root,
            &CanonicalPath::parse("/src/x/child").unwrap(),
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
            &root,
            &path,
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
            &root,
            &path,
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
            &root,
            &path,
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
            &root,
            &d_path,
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
            &root,
            &d_path,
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
            &root,
            &d_path,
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
            &root,
            &CanonicalPath::parse("/a").unwrap(),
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
            &root,
            &CanonicalPath::parse("/b").unwrap(),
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
            &root,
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
            &root,
            &CanonicalPath::parse("/b").unwrap(),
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
            &root,
            &CanonicalPath::parse("/item.txt").unwrap(),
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
        let (sc_path, sc_hash) = write_sidecar_hashed(&live_f, EntryKind::File, |hash| {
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
            &root,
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
            &root,
            &path,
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
            &root,
            &path,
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
            &root,
            &path,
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
    fn verify_installed_and_commit_with_detect_divergence_across_all_mutation_kinds() {
        use crate::apply::SymlinkSource;
        use crate::meta::SymlinkMetadata;
        use std::io::Write;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();
        let outside = base.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        // 1. Intact Create(Dir) returns Some(InstalledObservation::Dir), including
        //    after in-place mtime/mode updates on the exact same directory inode.
        let created_rel = CanonicalPath::parse("/created").unwrap();
        let created_host = root.join("created");
        let TxOutcome::Ready(v_created) = PreparedMutation::execute(
            &root,
            &created_rel,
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
        let Some(InstalledObservation::Dir(initial_obs)) = v_created.verify_installed().unwrap()
        else {
            panic!("newly created dir must verify as Dir");
        };
        assert_eq!(initial_obs.mode() & 0o7777, 0o755);

        fs::set_permissions(&created_host, Permissions::from_mode(0o700)).unwrap();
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
        assert_eq!(updated_obs.mode() & 0o7777, 0o700);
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
            &root,
            &swapped_rel,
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
            v_swapped.verify_installed().unwrap(),
            Some(InstalledObservation::Dir(_))
        ));

        fs::remove_dir(&swapped_host).unwrap();
        assert_eq!(v_swapped.verify_installed().unwrap(), None);

        fs::write(&swapped_host, b"replacement-file").unwrap();
        assert_eq!(v_swapped.verify_installed().unwrap(), None);

        fs::remove_file(&swapped_host).unwrap();
        symlink(&outside, &swapped_host).unwrap();
        assert_eq!(v_swapped.verify_installed().unwrap(), None);

        fs::remove_file(&swapped_host).unwrap();
        fs::create_dir(&swapped_host).unwrap();
        assert_eq!(v_swapped.verify_installed().unwrap(), None);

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
            &root,
            &nested_rel,
            Mutation::Create(PreparedEntry::Dir(DirMetadata::new(0, 0o040755))),
            DisplacedDisposition::DisposableTrash,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(matches!(
            v_nested.verify_installed().unwrap(),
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
            &root,
            &existing_rel,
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
            &root,
            &CanonicalPath::root(),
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
            &root,
            &plain_rel,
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
            v_file_inplace.verify_installed().unwrap(),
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
            &root,
            &rm_rel,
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
            &root,
            &sym_rel,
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
            v_sym.verify_installed().unwrap(),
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
            &root,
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
            v_ren.verify_installed().unwrap(),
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
            &root,
            &ren_to_rel,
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
}
