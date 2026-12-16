use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::meta::{self, FileMetadata, Observation, VerifiedMetadata};
use crate::path::{CanonicalPath, RESERVED_TMP, is_reserved_root_entry};
use crate::storage::MutationId;

use super::filesystem::{
    StableObservation, WidenParentGuard, exchange_with_dir_widen, is_exists_err,
    make_dir_owner_rwx, observe_path_once_stable, observe_path_stable, open_dir_nofollow,
    open_new_nofollow, read_dir_names_fd, remove_path_tree, rename_noreplace_with_dir_widen,
    rename_with_dir_widen, sync_dir, sync_parent, tmp_path, unique_tmp_name, widen_parent,
};
use super::recovery::{
    RootRole, TargetSlotState, is_obstructed_ancestor_io, probe_target_slot,
    quarantine_displaced_entry,
};
use super::rollback::{
    RollbackPlan, TargetIdentity, execute_rollback, rollback_io, rollback_target_changed,
};
use super::staging::{StagedEntry, TempFile};
use super::{ApplyError, ExpectedEntry, RollbackError, apply_err_into_io, at};

/// Subdirectory inside `{root}/.arborsync-tmp/` (Bucket B) holding active
/// pending crash-recoverable displaced entries alongside their durable `.record`
/// metadata files.
pub(super) const DISPLACED_SUBDIR: &str = "displaced";
/// Subdirectory inside `{root}/.arborsync-tmp/` (Bucket C on Master) holding
/// quarantined conflict entries that are NEVER wiped by startup and NEVER
/// auto-restored into the live tree.
pub(super) const RETAINED_SUBDIR: &str = "retained";
const DISPLACED_RECORD_VERSION_V1: u8 = 1;
const DISPLACED_RECORD_VERSION: u8 = 2;

/// Crash-recovery disposition recorded durably alongside a displaced entry in
/// `{root}/.arborsync-tmp/displaced/` *before* the live entry is displaced.
///
/// NOTE: Enum variant order is part of the on-disk bincode wire format for v1
/// and v2 `.record` files. New variants MUST ONLY be appended at the end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DisplacedDisposition {
    /// Slave steady-state mutation (sidecars enabled): on crash recovery,
    /// rescue into `{root}/.arborsync-conflicts/` using `canonical_path`.
    PreserveAsConflict { canonical_path: CanonicalPath },
    /// Master conditional mutation: on crash recovery before redb commits,
    /// restore back to `target_rel` via `rename_noreplace` if absent.
    RestoreIfMissing,
    /// Explicitly disposable entry (Master recovery, Slave `suppress_sidecar`,
    /// `restore.rs`, etc.): lives in disposable `.arborsync-tmp/` with no
    /// durable `.record`, and may be cleaned up on `Drop` unless rollback failed.
    DisposableTrash,
    /// Rollback isolation check: isolated target entry moved into Bucket B
    /// (`displaced/`) while rollback verifies whether it still matches our
    /// installed `staged_meta` or holds a concurrent user modification.
    RollbackCheck {
        canonical_path: Option<CanonicalPath>,
    },
}

impl DisplacedDisposition {
    pub(super) fn is_recoverable(&self) -> bool {
        !matches!(self, Self::DisposableTrash)
    }

    pub(super) fn rollback_check(&self) -> Self {
        match self {
            Self::PreserveAsConflict { canonical_path } => Self::RollbackCheck {
                canonical_path: Some(canonical_path.clone()),
            },
            Self::RollbackCheck { canonical_path } => Self::RollbackCheck {
                canonical_path: canonical_path.clone(),
            },
            Self::RestoreIfMissing | Self::DisposableTrash => Self::RollbackCheck {
                canonical_path: None,
            },
        }
    }

    pub(super) fn infer_role(&self) -> RootRole {
        match self {
            Self::PreserveAsConflict { .. }
            | Self::RollbackCheck {
                canonical_path: Some(_),
            } => RootRole::Slave,
            Self::RestoreIfMissing
            | Self::DisposableTrash
            | Self::RollbackCheck {
                canonical_path: None,
            } => RootRole::Master,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DisplacedRecordV1 {
    version: u8,
    entry_name: String,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    staged_ino: Option<(u64, u64)>,
    disposition: DisplacedDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DisplacedRecord {
    version: u8,
    mutation_id: MutationId,
    entry_name: String,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    /// `(dev, ino)` of the freshly staged replacement before an atomic exchange
    /// (or non-exchange replace). If a crash happens before the swap executes,
    /// `entry_path` still has this `(dev, ino)` and startup recovery knows the
    /// swap never took place.
    staged_ino: Option<(u64, u64)>,
    /// Expected installed metadata of the uncommitted incoming entry. Used on
    /// startup recovery to prove `target` was not modified after a post-swap
    /// crash before swapping the displaced entry back.
    staged_meta: Option<FileMetadata>,
    /// Expected previous entry for conditional Master `Replace` / `Remove`.
    expected_previous: Option<ExpectedEntry>,
    disposition: DisplacedDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DecodedDisplacedRecord {
    pub(super) mutation_id: Option<MutationId>,
    pub(super) entry_name: String,
    pub(super) target_rel: CanonicalPath,
    pub(super) orig_dir_mode: Option<u32>,
    pub(super) staged_ino: Option<(u64, u64)>,
    pub(super) staged_meta: Option<FileMetadata>,
    #[allow(dead_code)]
    pub(super) expected_previous: Option<ExpectedEntry>,
    pub(super) disposition: DisplacedDisposition,
}

pub(super) fn decode_displaced_record(raw: &[u8]) -> Result<DecodedDisplacedRecord, String> {
    match raw.first().copied() {
        Some(DISPLACED_RECORD_VERSION) => {
            let (rec, consumed): (DisplacedRecord, usize) =
                bincode::serde::decode_from_slice(raw, bincode::config::standard())
                    .map_err(|err| format!("decode v2 displaced record: {err}"))?;
            if rec.version != DISPLACED_RECORD_VERSION || consumed != raw.len() {
                return Err("corrupt v2 displaced record framing".into());
            }
            Ok(DecodedDisplacedRecord {
                mutation_id: Some(rec.mutation_id),
                entry_name: rec.entry_name,
                target_rel: rec.target_rel,
                orig_dir_mode: rec.orig_dir_mode,
                staged_ino: rec.staged_ino,
                staged_meta: rec.staged_meta,
                expected_previous: rec.expected_previous,
                disposition: rec.disposition,
            })
        }
        Some(DISPLACED_RECORD_VERSION_V1) => {
            let (rec, consumed): (DisplacedRecordV1, usize) =
                bincode::serde::decode_from_slice(raw, bincode::config::standard())
                    .map_err(|err| format!("decode v1 displaced record: {err}"))?;
            if rec.version != DISPLACED_RECORD_VERSION_V1 || consumed != raw.len() {
                return Err("corrupt v1 displaced record framing".into());
            }
            Ok(DecodedDisplacedRecord {
                mutation_id: None,
                entry_name: rec.entry_name,
                target_rel: rec.target_rel,
                orig_dir_mode: rec.orig_dir_mode,
                staged_ino: rec.staged_ino,
                staged_meta: None,
                expected_previous: None,
                disposition: rec.disposition,
            })
        }
        Some(other) => Err(format!("unsupported displaced record version {other}")),
        None => Err("empty displaced record".into()),
    }
}

/// An entry that was atomically displaced out of the live namespace.
///
/// Recoverable dispositions (`PreserveAsConflict`, `RestoreIfMissing`) live in
/// `{root}/.arborsync-tmp/displaced/{id}.entry` paired with a durable
/// `{id}.record` written and fsynced *before* displacement. They are NEVER
/// deleted on [`Drop`]: only [`super::transaction::CommittedMutation::reclaim`],
/// [`super::transaction::CommittedMutation::into_trash_path`], or a successful
/// rollback may dispose of them. Dropping without commit/rollback logs a warning
/// and leaves both files intact on disk for startup recovery.
pub struct DisplacedEntry {
    root: PathBuf,
    entry_path: PathBuf,
    record_path: Option<PathBuf>,
    record: Option<Box<DisplacedRecord>>,
    /// Original mode bits if a read-only/unreadable directory was widened to
    /// allow moving or swapping it out of the live tree.
    orig_dir_mode: Option<u32>,
    disposition: DisplacedDisposition,
    retained: bool,
    /// Set when rollback fails so even a `DisposableTrash` entry is preserved
    /// on disk rather than deleted by `Drop`.
    preserve_on_drop: bool,
}

impl DisplacedEntry {
    fn new(
        root: &Path,
        entry_path: PathBuf,
        record_path: Option<PathBuf>,
        record: Option<DisplacedRecord>,
        orig_dir_mode: Option<u32>,
        disposition: DisplacedDisposition,
    ) -> Self {
        Self {
            root: root.to_path_buf(),
            entry_path,
            record_path,
            record: record.map(Box::new),
            orig_dir_mode,
            disposition,
            retained: true,
            preserve_on_drop: false,
        }
    }

    pub fn entry_path(&self) -> &Path {
        &self.entry_path
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn orig_dir_mode(&self) -> Option<u32> {
        self.orig_dir_mode
    }

    pub(super) fn disposition(&self) -> &DisplacedDisposition {
        &self.disposition
    }

    pub(super) fn has_record(&self) -> bool {
        self.record_path.is_some()
    }

    pub(crate) fn mutation_id(&self) -> Option<MutationId> {
        self.record.as_ref().map(|r| r.mutation_id)
    }

    fn is_dir(&self) -> bool {
        fs::symlink_metadata(&self.entry_path).is_ok_and(|md| md.file_type().is_dir())
    }

    /// Promote a Bucket A (`DisposableTrash`) entry into Bucket B (`displaced/`)
    /// with a durable `RollbackCheck` `.record` *before* swapping a live target
    /// into its slot during rollback. This ensures a crash mid-swap never leaves
    /// an in-place user edit inside wipeable Bucket A staging.
    pub(super) fn promote_to_displaced_for_rollback(
        &mut self,
        target_rel: &CanonicalPath,
        expected_id: &TargetIdentity,
    ) -> Result<(), ApplyError> {
        if self.record_path.is_some() {
            return Ok(());
        }
        let dir = displaced_dir_for(&self.root);
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        let id = unique_tmp_name("disp-rb-");
        let entry_name = format!("{id}.entry");
        let dst = dir.join(&entry_name);
        let rec_path = dir.join(format!("{id}.record"));
        let rb_disposition = self.disposition.rollback_check();
        let record = DisplacedRecord {
            version: DISPLACED_RECORD_VERSION,
            mutation_id: MutationId::random(),
            entry_name,
            target_rel: target_rel.clone(),
            orig_dir_mode: self.orig_dir_mode,
            staged_ino: Some(expected_id.dev_ino()),
            staged_meta: expected_id.expected_file_meta(),
            expected_previous: None,
            disposition: rb_disposition.clone(),
        };
        write_displaced_record(&dir, &rec_path, &record)?;
        match rename_with_dir_widen(&self.entry_path, &dst) {
            Ok(widened_orig) => {
                if self.orig_dir_mode.is_none() {
                    if let Some(orig) = widened_orig {
                        self.orig_dir_mode = Some(orig);
                    }
                }
                self.entry_path = dst;
                self.record_path = Some(rec_path);
                self.record = Some(Box::new(record));
                self.disposition = rb_disposition;
                if let Some(mode) = self.orig_dir_mode {
                    self.update_record_orig_dir_mode(mode);
                }
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&rec_path);
                let _ = fs::remove_dir(&dir);
                Err(err)
            }
        }
    }

    /// Move this displaced entry durably into Bucket C (`.arborsync-conflicts/`
    /// on Slave, `.arborsync-tmp/retained/` on Master) and delete its pending
    /// `.record` from Bucket B (`displaced/`).
    ///
    /// If quarantining fails with an I/O error, retains the entry intact on disk
    /// (never discarding user data) and returns its existing path.
    pub(super) fn quarantine_or_retain(mut self, reason: &str) -> PathBuf {
        let role = self.disposition.infer_role();
        let entry_name = self
            .record
            .as_ref()
            .map(|r| r.entry_name.clone())
            .or_else(|| {
                self.entry_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| format!("{}.entry", unique_tmp_name("retained-")));
        let target_rel = self
            .record
            .as_ref()
            .map(|r| r.target_rel.clone())
            .unwrap_or_else(CanonicalPath::root);
        let mutation_id = self.record.as_ref().map(|r| r.mutation_id);
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| displaced_dir_for(&self.root));

        match quarantine_displaced_entry(
            &self.root,
            &displaced_dir,
            self.record_path.as_deref(),
            &self.entry_path,
            &entry_name,
            &target_rel,
            mutation_id,
            &self.disposition,
            role,
            reason,
        ) {
            Ok(quarantined_path) => {
                let _ = fs::remove_dir(&displaced_dir);
                let _ = fs::remove_dir(self.root.join(RESERVED_TMP));
                self.retained = false;
                self.record_path = None;
                self.entry_path.clear();
                quarantined_path
            }
            Err(err) => {
                log::error!(
                    "failed to quarantine displaced entry {} ({reason}): {err}; retaining in place",
                    self.entry_path.display()
                );
                self.retain_on_disk()
            }
        }
    }

    /// Restore this displaced entry back to an absent `target` via atomic
    /// `rename_noreplace`. On `EEXIST`, obstructed ancestor, or I/O error,
    /// durably quarantines the displaced entry into Bucket C (falling back to
    /// retaining it on disk if quarantine fails) and returns a descriptive
    /// [`RollbackError`].
    pub(super) fn restore_noreplace_or_quarantine(
        mut self,
        target: &Path,
    ) -> Result<(), RollbackError> {
        let rel_opt = self
            .record
            .as_ref()
            .map(|r| r.target_rel.clone())
            .or_else(|| crate::path::host_to_canonical(&self.root, target).ok());
        if let Some(rel) = rel_opt {
            match probe_target_slot(&self.root, &rel) {
                Ok(TargetSlotState::ObstructedAncestor { ancestor, detail }) => {
                    let kept = self.quarantine_or_retain(&format!(
                        "obstructed ancestor {} during restore ({detail})",
                        ancestor.display()
                    ));
                    return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
                }
                Ok(TargetSlotState::Occupied { .. }) => {
                    let kept = self.quarantine_or_retain("target already exists during restore");
                    return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
                }
                Ok(TargetSlotState::Absent {
                    missing_ancestors: true,
                    ..
                }) => {
                    let kept =
                        self.quarantine_or_retain("target parent directory missing during restore");
                    return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
                }
                Ok(TargetSlotState::Absent {
                    missing_ancestors: false,
                    ..
                }) => {}
                Err(err) => {
                    let kept = self.quarantine_or_retain(&format!(
                        "failed to probe target before restore: {err}"
                    ));
                    return Err(rollback_io(
                        target.to_path_buf(),
                        apply_err_into_io(err),
                        Some(kept),
                    ));
                }
            }
        }
        let is_dir = self.is_dir();
        match rename_noreplace_with_dir_widen(&self.entry_path, target, is_dir) {
            Ok(widened_orig) => {
                if let Some(orig_mode) = self.orig_dir_mode.or(widened_orig) {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig_mode & 0o7777));
                }
                let _ = sync_parent(target, None);
                self.mark_restored();
                Ok(())
            }
            Err(err) if is_exists_err(&err) || is_obstructed_ancestor_io(&err) => {
                let reason = if is_obstructed_ancestor_io(&err) {
                    format!("obstructed ancestor during restore ({err})")
                } else {
                    "target already exists during restore".to_string()
                };
                let kept = self.quarantine_or_retain(&reason);
                Err(rollback_target_changed(target.to_path_buf(), Some(kept)))
            }
            Err(err) => {
                let kept = self.quarantine_or_retain(&format!("restore failed: {err}"));
                Err(rollback_io(target.to_path_buf(), err, Some(kept)))
            }
        }
    }

    fn update_record_orig_dir_mode(&mut self, mode: u32) {
        self.orig_dir_mode = Some(mode);
        let (Some(record_path), Some(record)) = (&self.record_path, &mut self.record) else {
            return;
        };
        let Some(displaced_dir) = record_path.parent() else {
            return;
        };
        record.orig_dir_mode = Some(mode);
        if let Err(err) = write_displaced_record(displaced_dir, record_path, record) {
            log::warn!(
                "failed to update displaced record {}: {err}",
                record_path.display()
            );
        }
    }

    /// Fully observe the displaced entry on disk without reusing cached hashes,
    /// retrying briefly if an external open fd / hard link mutates a regular
    /// file mid-read. If the displaced directory had to be widened during
    /// displacement, its original mode bits are reported.
    pub fn observe(&self) -> io::Result<Observation> {
        let obs = observe_path_stable(&self.entry_path, 3)?;
        Ok(self.apply_orig_dir_mode(obs))
    }

    /// Single-pass verified observation for conditional `Replace`/`Remove`
    /// validation. Detects concurrent mutation via an external open fd or hard
    /// link (`nlink > 1`) across the BLAKE3 hash read.
    pub(super) fn observe_for_validation(&self) -> io::Result<StableObservation> {
        let obs = observe_path_once_stable(&self.entry_path)?;
        Ok(match obs {
            StableObservation::Present(meta) => {
                match self.apply_orig_dir_mode(Observation::Present(meta)) {
                    Observation::Present(restored) => StableObservation::Present(restored),
                    Observation::Absent => StableObservation::Absent,
                    Observation::Unreadable => StableObservation::Unreadable,
                }
            }
            other => other,
        })
    }

    fn apply_orig_dir_mode(&self, obs: Observation) -> Observation {
        match (obs, self.orig_dir_mode) {
            (Observation::Present(meta), Some(orig_mode)) if meta.is_dir() => {
                Observation::Present(VerifiedMetadata::from_disk(FileMetadata::directory(
                    meta.as_meta().mtime_ns(),
                    orig_mode,
                )))
            }
            (other, _) => other,
        }
    }

    pub(super) fn retain_on_disk(&mut self) -> PathBuf {
        self.preserve_on_drop = true;
        self.entry_path.clone()
    }

    fn clear_record_file(&mut self, sync_dir_now: bool) -> Result<(), ApplyError> {
        let Some(record_path) = self.record_path.take() else {
            return Ok(());
        };
        match fs::remove_file(&record_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                self.record_path = Some(record_path.clone());
                return Err(at(&record_path)(err));
            }
        }
        if sync_dir_now {
            if let Some(dir) = record_path.parent() {
                sync_dir(dir, None)?;
            }
        }
        Ok(())
    }

    fn mark_restored(&mut self) {
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        if let Err(err) = self.clear_record_file(true) {
            log::warn!("failed to remove restored displaced record: {err}");
        }
        if let Some(dir) = displaced_dir {
            let _ = fs::remove_dir(dir);
            let _ = fs::remove_dir(self.root.join(RESERVED_TMP));
        }
        self.retained = false;
        self.entry_path.clear();
    }

    /// Remove `entry_path`, delete and fsync the durable `.record`, and prune
    /// an empty `displaced/` directory. Callable ONLY from
    /// [`super::transaction::CommittedMutation::reclaim`] (or rollback of our own
    /// verified replacement) after durable completion.
    pub(super) fn commit_reclaim(mut self) -> Result<(), ApplyError> {
        let has_record = self.record_path.is_some();
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let path = std::mem::take(&mut self.entry_path);
        if !path.as_os_str().is_empty() {
            if let Err(err) = remove_path_tree(&path, false, true) {
                self.entry_path = path;
                return Err(err);
            }
        }
        self.retained = false;
        self.clear_record_file(has_record)?;
        if let Some(dir) = displaced_dir {
            let _ = fs::remove_dir(dir);
            let _ = fs::remove_dir(self.root.join(RESERVED_TMP));
        }
        Ok(())
    }

    /// Authorize background trash reclamation after redb has committed: deletes
    /// the `.record`, syncs `displaced/`, and moves `entry_path` into
    /// disposable `.arborsync-tmp/trash-*` so a subsequent crash-restart wipes
    /// it without resurrecting the deleted path.
    pub(super) fn into_committed_trash(mut self) -> Result<PathBuf, ApplyError> {
        if self.record_path.is_some() {
            let displaced_dir = self
                .record_path
                .as_ref()
                .and_then(|p| p.parent().map(Path::to_path_buf));
            let trash_dst = tmp_path(&self.root, "trash-")?;
            rename_with_dir_widen(&self.entry_path, &trash_dst)?;
            self.clear_record_file(true)?;
            if let Some(dir) = displaced_dir {
                let _ = fs::remove_dir(dir);
            }
            self.retained = false;
            self.entry_path.clear();
            Ok(trash_dst)
        } else {
            self.retained = false;
            Ok(std::mem::take(&mut self.entry_path))
        }
    }
}

impl Drop for DisplacedEntry {
    fn drop(&mut self) {
        if !self.retained || self.entry_path.as_os_str().is_empty() {
            return;
        }
        if self.disposition.is_recoverable() || self.preserve_on_drop {
            log::warn!(
                "displaced entry retained on disk without commit or rollback: {}",
                self.entry_path.display()
            );
            return;
        }
        if let Some(record) = self.record_path.take() {
            let _ = fs::remove_file(record);
        }
        let _ = remove_path_tree(&self.entry_path, false, true);
    }
}

pub(super) fn displaced_dir_for(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join(DISPLACED_SUBDIR)
}

pub(super) fn retained_dir_for(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join(RETAINED_SUBDIR)
}

fn write_displaced_record(
    displaced_dir: &Path,
    record_path: &Path,
    record: &DisplacedRecord,
) -> Result<(), ApplyError> {
    let encoded = bincode::serde::encode_to_vec(record, bincode::config::standard()).map_err(
        |err| ApplyError::Io {
            path: record_path.to_path_buf(),
            source: io::Error::other(format!("encode displaced record: {err}")),
        },
    )?;
    let tmp_name = format!(
        ".{}.tmp",
        record_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record")
    );
    let mut tmp = TempFile(displaced_dir.join(tmp_name));
    let mut file = open_new_nofollow(tmp.path())?;
    file.write_all(&encoded).map_err(at(tmp.path()))?;
    file.sync_all().map_err(at(tmp.path()))?;
    drop(file);
    fs::rename(tmp.path(), record_path).map_err(at(record_path))?;
    tmp.disarm();
    sync_dir(displaced_dir, None)
}

pub(super) enum SwapOutcome {
    Swapped {
        displaced: DisplacedEntry,
        installed: TargetIdentity,
    },
    Unsupported(StagedEntry, TargetIdentity),
    Failed {
        err: ApplyError,
        staged: StagedEntry,
    },
}

fn cleanup_unused_swap_slot(
    root: &Path,
    mut slot_staged: StagedEntry,
    record_path: Option<PathBuf>,
    displaced_dir: Option<PathBuf>,
) -> StagedEntry {
    if let Some(rec) = record_path {
        let _ = fs::remove_file(rec);
    }
    if let Some(dir) = displaced_dir {
        if let Ok(disposable) = tmp_path(root, "stage-") {
            if fs::rename(slot_staged.path(), &disposable).is_ok() {
                slot_staged.disarm();
                slot_staged = StagedEntry(disposable);
            }
        }
        let _ = fs::remove_dir(dir);
    }
    slot_staged
}

/// Atomically exchange `staged` with `target`. When `disposition` is
/// recoverable, moves `staged` into `{root}/.arborsync-tmp/displaced/{id}.entry`
/// and writes + fsyncs `{id}.record` (v2, with `mutation_id`, `staged_ino`,
/// `staged_meta`, and `expected_previous`) *before* executing the swap so a
/// crash at any point is cleanly distinguishable and recoverable.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_swap_with_record(
    mut staged: StagedEntry,
    staged_meta: &FileMetadata,
    expected_previous: Option<&ExpectedEntry>,
    target: &Path,
    root: &Path,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
) -> Result<SwapOutcome, ApplyError> {
    let (mut slot_staged, record_path, record_opt, displaced_dir, staged_id) =
        if disposition.is_recoverable() {
            let dir = displaced_dir_for(root);
            fs::create_dir_all(&dir).map_err(at(&dir))?;
            let id = unique_tmp_name("disp-");
            let entry_name = format!("{id}.entry");
            let entry_path = dir.join(&entry_name);
            let rec_path = dir.join(format!("{id}.record"));
            fs::rename(staged.path(), &entry_path).map_err(at(&entry_path))?;
            staged.disarm();
            let slot = StagedEntry(entry_path);
            let (staged_id, actual_staged_meta) =
                TargetIdentity::for_staged(slot.path(), staged_meta).map_err(at(slot.path()))?;
            let record = DisplacedRecord {
                version: DISPLACED_RECORD_VERSION,
                mutation_id: MutationId::random(),
                entry_name,
                target_rel: target_rel.clone(),
                orig_dir_mode: None,
                staged_ino: Some(staged_id.dev_ino()),
                staged_meta: Some(actual_staged_meta),
                expected_previous: expected_previous.cloned(),
                disposition: disposition.clone(),
            };
            write_displaced_record(&dir, &rec_path, &record)?;
            (slot, Some(rec_path), Some(record), Some(dir), staged_id)
        } else {
            let (staged_id, _) = TargetIdentity::for_staged(staged.path(), staged_meta)
                .map_err(at(staged.path()))?;
            (staged, None, None, None, staged_id)
        };

    match exchange_with_dir_widen(slot_staged.path(), target) {
        Ok((true, orig_dir_mode)) => {
            let entry_path = slot_staged.disarm();
            let mut displaced = DisplacedEntry::new(
                root,
                entry_path,
                record_path,
                record_opt,
                orig_dir_mode,
                disposition.clone(),
            );
            if let Some(mode) = orig_dir_mode {
                displaced.update_record_orig_dir_mode(mode);
            }
            Ok(SwapOutcome::Swapped {
                displaced,
                installed: staged_id,
            })
        }
        Ok((false, _)) => Ok(SwapOutcome::Unsupported(
            cleanup_unused_swap_slot(root, slot_staged, record_path, displaced_dir),
            staged_id,
        )),
        Err(err) => Ok(SwapOutcome::Failed {
            err,
            staged: cleanup_unused_swap_slot(root, slot_staged, record_path, displaced_dir),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn move_to_displaced_with_record(
    target: &Path,
    root: &Path,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
    expected_previous: Option<&ExpectedEntry>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<&FileMetadata>,
) -> Result<Option<DisplacedEntry>, ApplyError> {
    let (dst, record_path, record_opt, displaced_dir) = if disposition.is_recoverable() {
        let dir = displaced_dir_for(root);
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        let id = unique_tmp_name("disp-");
        let entry_name = format!("{id}.entry");
        let entry_path = dir.join(&entry_name);
        let rec_path = dir.join(format!("{id}.record"));
        let record = DisplacedRecord {
            version: DISPLACED_RECORD_VERSION,
            mutation_id: MutationId::random(),
            entry_name,
            target_rel: target_rel.clone(),
            orig_dir_mode: None,
            staged_ino,
            staged_meta: staged_meta.cloned(),
            expected_previous: expected_previous.cloned(),
            disposition: disposition.clone(),
        };
        write_displaced_record(&dir, &rec_path, &record)?;
        (entry_path, Some(rec_path), Some(record), Some(dir))
    } else {
        (tmp_path(root, "trash-")?, None, None, None)
    };

    let cleanup_unused = |rec: Option<&Path>, dir: Option<&Path>| {
        if let Some(rec) = rec {
            let _ = fs::remove_file(rec);
        }
        if let Some(dir) = dir {
            let _ = fs::remove_dir(dir);
        }
    };

    let _widen_parent = match widen_parent(target) {
        Ok(w) => w,
        Err(err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Err(err);
        }
    };
    let orig_dir_mode = match fs::rename(target, &dst) {
        Ok(()) => None,
        Err(err) if meta::is_absent_err(&err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Ok(None);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let md = match fs::symlink_metadata(target) {
                Ok(md) => md,
                Err(meta_err) if meta::is_absent_err(&meta_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Ok(None);
                }
                Err(meta_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(at(target)(meta_err));
                }
            };
            if !md.file_type().is_dir() {
                cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                return Err(at(target)(err));
            }
            let orig = match make_dir_owner_rwx(target) {
                Ok(orig) => orig,
                Err(widen_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(widen_err);
                }
            };
            match fs::rename(target, &dst) {
                Ok(()) => Some(orig),
                Err(retry_err) if meta::is_absent_err(&retry_err) => {
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Ok(None);
                }
                Err(retry_err) => {
                    let _ = fs::set_permissions(target, Permissions::from_mode(orig & 0o7777));
                    cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
                    return Err(at(target)(retry_err));
                }
            }
        }
        Err(err) => {
            cleanup_unused(record_path.as_deref(), displaced_dir.as_deref());
            return Err(at(target)(err));
        }
    };
    let mut displaced = DisplacedEntry::new(
        root,
        dst,
        record_path,
        record_opt,
        orig_dir_mode,
        disposition.clone(),
    );
    if let Some(mode) = orig_dir_mode {
        displaced.update_record_orig_dir_mode(mode);
    }
    Ok(Some(displaced))
}

pub(super) fn move_root_children_to_displaced(
    root: &Path,
    disposition: &DisplacedDisposition,
) -> Result<Option<DisplacedEntry>, ApplyError> {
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

    let (trash_root, record_path, record_opt) = if disposition.is_recoverable() {
        let dir = displaced_dir_for(root);
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        let id = unique_tmp_name("disp-root-");
        let entry_name = format!("{id}.entry");
        let entry_path = dir.join(&entry_name);
        let rec_path = dir.join(format!("{id}.record"));
        fs::create_dir(&entry_path).map_err(at(&entry_path))?;
        let record = DisplacedRecord {
            version: DISPLACED_RECORD_VERSION,
            mutation_id: MutationId::random(),
            entry_name,
            target_rel: CanonicalPath::root(),
            orig_dir_mode: None,
            staged_ino: None,
            staged_meta: None,
            expected_previous: None,
            disposition: disposition.clone(),
        };
        if let Err(err) = write_displaced_record(&dir, &rec_path, &record) {
            let _ = fs::remove_dir(&entry_path);
            let _ = fs::remove_dir(&dir);
            return Err(err);
        }
        (entry_path, Some(rec_path), Some(record))
    } else {
        let path = tmp_path(root, "trash-root-")?;
        fs::create_dir(&path).map_err(at(&path))?;
        (path, None, None)
    };

    let displaced = DisplacedEntry::new(
        root,
        trash_root.clone(),
        record_path,
        record_opt,
        None,
        disposition.clone(),
    );
    for c_name in non_reserved {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src = root.join(name);
        let dst = trash_root.join(name);
        match rename_with_dir_widen(&src, &dst) {
            Ok(_) => {}
            Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {}
            Err(err) => {
                let rollback = RollbackPlan::RestoreRootChildren {
                    root: root.to_path_buf(),
                };
                if let Err(rb_err) = execute_rollback(rollback, Some(displaced)) {
                    log::error!(
                        "rollback failed after root child displacement error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
    }
    Ok(Some(displaced))
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_test_displaced_record_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: MutationId,
    entry_name: &str,
    target_rel: CanonicalPath,
    orig_dir_mode: Option<u32>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<FileMetadata>,
    expected_previous: Option<ExpectedEntry>,
    disposition: DisplacedDisposition,
) -> Result<PathBuf, ApplyError> {
    let dir = displaced_dir_for(root);
    fs::create_dir_all(&dir).map_err(at(&dir))?;
    let record_path = dir.join(format!("{record_stem}.record"));
    let record = DisplacedRecord {
        version: DISPLACED_RECORD_VERSION,
        mutation_id,
        entry_name: entry_name.to_string(),
        target_rel,
        orig_dir_mode,
        staged_ino,
        staged_meta,
        expected_previous,
        disposition,
    };
    write_displaced_record(&dir, &record_path, &record)?;
    Ok(record_path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;
    use crate::apply::{Mutation, PreparedMutation, RootRole, TxOutcome, prepare_root, remove_trash};

    fn trash_live(root: &Path, path: &CanonicalPath) -> Result<Option<PathBuf>, ApplyError> {
        if path.as_str() == "/" {
            return Err(ApplyError::EscapesRoot);
        }
        match PreparedMutation::execute(
            root,
            path,
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )? {
            TxOutcome::Ready(validated) => validated
                .commit_with(|_, _| Ok::<_, ()>(()))
                .unwrap()
                .unwrap_committed()
                .0
                .into_trash_path(),
            TxOutcome::Diverged(_) => unreachable!(),
        }
    }

    #[test]
    fn trash_live_handles_readonly_dir_in_readonly_parent_and_symlinks() {
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("root"), RootRole::Master).unwrap();
        let parent = root.join("ro_parent");
        let child_dir = parent.join("ro_child");
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(child_dir.join("inner.txt"), b"locked").unwrap();
        let target_outside = base.path().join("outside.txt");
        fs::write(&target_outside, b"must-survive").unwrap();
        symlink(&target_outside, parent.join("link")).unwrap();

        fs::set_permissions(&child_dir, Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&parent, Permissions::from_mode(0o555)).unwrap();

        // Trash the symlink without touching its external target.
        let link_trash = trash_live(&root, &CanonicalPath::parse("/ro_parent/link").unwrap())
            .unwrap()
            .expect("symlink trashed");
        assert!(fs::symlink_metadata(parent.join("link")).is_err());
        assert_eq!(fs::symlink_metadata(&parent).unwrap().mode() & 0o777, 0o555);
        remove_trash(&link_trash).unwrap();
        assert_eq!(fs::read(&target_outside).unwrap(), b"must-survive");

        // Trash the read-only directory inside a read-only parent.
        let dir_trash = trash_live(&root, &CanonicalPath::parse("/ro_parent/ro_child").unwrap())
            .unwrap()
            .expect("dir trashed");
        assert!(!child_dir.exists());
        assert_eq!(fs::symlink_metadata(&parent).unwrap().mode() & 0o777, 0o555);
        assert!(dir_trash.join("inner.txt").is_file());
        remove_trash(&dir_trash).unwrap();
        assert!(!dir_trash.exists());

        // Trashing a missing path is an Ok(None) no-op.
        assert!(
            trash_live(&root, &CanonicalPath::parse("/ro_parent/missing").unwrap())
                .unwrap()
                .is_none()
        );

        fs::set_permissions(&parent, Permissions::from_mode(0o755)).unwrap();
    }
}
