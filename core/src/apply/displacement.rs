use std::ffi::{CStr, CString, OsStr};
#[cfg(any(test, feature = "test-support"))]
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::meta::{self, FileMetadata, Observation, VerifiedMetadata};
use crate::path::{CanonicalPath, RESERVED_TMP, canonical_to_host, is_reserved_root_entry};
use crate::storage::MutationId;

use super::filesystem::{
    MutationParent, StableObservation, WidenParentGuard, chmod_child_nofollow, dir_is_empty_at,
    exchange_at_with_dir_widen, is_exists_err, make_child_dir_owner_rwx, observe_at_once_stable,
    observe_at_stable, open_child_dir_nofollow, open_displaced_dir_fd, open_new_at_nofollow,
    open_parent_for_mutation, open_tmp_dir_fd, read_dir_names_fd, remove_child_tree_at,
    rename_at_with_dir_widen, rename_noreplace_at_with_dir_widen, renameat_fd, sync_dir_fd,
    unique_tmp_name,
};
#[cfg(any(test, feature = "test-support"))]
use super::filesystem::{open_new_nofollow, sync_dir};
use super::recovery::{
    RootRole, TargetSlotStateAt, is_obstructed_ancestor_io, probe_target_slot_at,
    quarantine_displaced_entry,
};
use super::rollback::{
    RollbackPlan, TargetIdentity, execute_rollback, rollback_io, rollback_target_changed,
};
use super::staging::StagedEntry;
#[cfg(any(test, feature = "test-support"))]
use super::staging::TempFile;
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
    root_handle: meta::RootHandle,
    dir_fd: Option<OwnedFd>,
    entry_name_c: CString,
    entry_path: PathBuf,
    record_name_c: Option<CString>,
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

fn try_prune_empty_tmp_dirs(root: &meta::RootHandle) {
    if let Ok(tmp_fd) = open_tmp_dir_fd(root) {
        let _ = unsafe {
            libc::unlinkat(
                tmp_fd.as_raw_fd(),
                c"displaced".as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
    }
    let _ = unsafe {
        libc::unlinkat(
            root.as_raw_fd(),
            c".arborsync-tmp".as_ptr(),
            libc::AT_REMOVEDIR,
        )
    };
}

impl DisplacedEntry {
    #[allow(clippy::too_many_arguments)]
    fn new(
        root_handle: meta::RootHandle,
        dir_fd: OwnedFd,
        entry_name_c: CString,
        entry_path: PathBuf,
        record_name_c: Option<CString>,
        record_path: Option<PathBuf>,
        record: Option<DisplacedRecord>,
        orig_dir_mode: Option<u32>,
        disposition: DisplacedDisposition,
    ) -> Self {
        Self {
            root_handle,
            dir_fd: Some(dir_fd),
            entry_name_c,
            entry_path,
            record_name_c,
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

    pub(super) fn root_handle(&self) -> &meta::RootHandle {
        &self.root_handle
    }

    pub(super) fn dir_fd(&self) -> RawFd {
        self.dir_fd
            .as_ref()
            .expect("DisplacedEntry dir_fd active while armed")
            .as_raw_fd()
    }

    pub(super) fn entry_name_c(&self) -> &CStr {
        &self.entry_name_c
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

    pub(super) fn dir_is_empty(&self) -> Result<bool, ApplyError> {
        dir_is_empty_at(self.dir_fd(), &self.entry_name_c, &self.entry_path)
    }

    fn is_dir(&self) -> bool {
        self.dir_fd
            .as_ref()
            .and_then(|fd| meta::fstatat_nofollow(fd.as_raw_fd(), &self.entry_name_c).ok())
            .is_some_and(|st| st.is_dir())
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
        let disp_fd = open_displaced_dir_fd(&self.root_handle)?;
        let dir_display = displaced_dir_for(self.root_handle.display_root());
        let id = unique_tmp_name("disp-rb-");
        let entry_name = format!("{id}.entry");
        let entry_name_c =
            meta::c_string_from_bytes(entry_name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let rec_name = format!("{id}.record");
        let rec_name_c =
            meta::c_string_from_bytes(rec_name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
        let dst = dir_display.join(&entry_name);
        let rec_path = dir_display.join(&rec_name);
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
        write_displaced_record_at(
            disp_fd.as_raw_fd(),
            &dir_display,
            &rec_name_c,
            &rec_path,
            &record,
        )?;
        match rename_at_with_dir_widen(
            self.dir_fd(),
            &self.entry_name_c,
            &self.entry_path,
            disp_fd.as_raw_fd(),
            &entry_name_c,
        ) {
            Ok(widened_orig) => {
                if self.orig_dir_mode.is_none() {
                    if let Some(orig) = widened_orig {
                        self.orig_dir_mode = Some(orig);
                    }
                }
                self.dir_fd = Some(disp_fd);
                self.entry_name_c = entry_name_c;
                self.entry_path = dst;
                self.record_name_c = Some(rec_name_c);
                self.record_path = Some(rec_path);
                self.record = Some(Box::new(record));
                self.disposition = rb_disposition;
                if let Some(mode) = self.orig_dir_mode {
                    self.update_record_orig_dir_mode(mode);
                }
                Ok(())
            }
            Err(err) => {
                let _ = unsafe { libc::unlinkat(disp_fd.as_raw_fd(), rec_name_c.as_ptr(), 0) };
                try_prune_empty_tmp_dirs(&self.root_handle);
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
        let root_path = self.root_handle.display_root().to_path_buf();
        let displaced_dir = self
            .record_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| displaced_dir_for(&root_path));

        if let Err(err) = self.root_handle.verify_live_root() {
            log::error!(
                "refusing to quarantine displaced entry {} ({reason}): {err}; retaining in place",
                self.entry_path.display()
            );
            return self.retain_on_disk();
        }

        match quarantine_displaced_entry(
            &root_path,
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
                try_prune_empty_tmp_dirs(&self.root_handle);
                self.retained = false;
                self.dir_fd = None;
                self.record_name_c = None;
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
    /// descriptor-relative `rename_noreplace_at`. On `EEXIST`, obstructed
    /// ancestor, or I/O error, durably quarantines the displaced entry into
    /// Bucket C (falling back to retaining it on disk if quarantine fails) and
    /// returns a descriptive [`RollbackError`].
    pub(super) fn restore_noreplace_or_quarantine(
        mut self,
        target_rel: &CanonicalPath,
        target: &Path,
    ) -> Result<(), RollbackError> {
        match probe_target_slot_at(&self.root_handle, target_rel) {
            Ok(TargetSlotStateAt::ObstructedAncestor { ancestor, detail }) => {
                let kept = self.quarantine_or_retain(&format!(
                    "obstructed ancestor {} during restore ({detail})",
                    ancestor.display()
                ));
                return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
            }
            Ok(TargetSlotStateAt::Occupied { .. }) => {
                let kept = self.quarantine_or_retain("target already exists during restore");
                return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
            }
            Ok(TargetSlotStateAt::Absent {
                missing_ancestors: true,
                ..
            }) => {
                let kept =
                    self.quarantine_or_retain("target parent directory missing during restore");
                return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
            }
            Ok(TargetSlotStateAt::Absent {
                missing_ancestors: false,
                ..
            }) => {}
            Err(err) => {
                let kept = self
                    .quarantine_or_retain(&format!("failed to probe target before restore: {err}"));
                return Err(rollback_io(
                    target.to_path_buf(),
                    apply_err_into_io(err),
                    Some(kept),
                ));
            }
        }
        let (parent_fd, leaf) = match open_parent_for_mutation(&self.root_handle, target_rel) {
            Ok(MutationParent::Entry { parent_fd, leaf }) => (parent_fd, leaf),
            Ok(MutationParent::Missing | MutationParent::NonDirAncestor)
            | Err(ApplyError::EscapesRoot) => {
                let kept = self.quarantine_or_retain("target parent vanished or obstructed");
                return Err(rollback_target_changed(target.to_path_buf(), Some(kept)));
            }
            Err(err) => {
                let kept = self.quarantine_or_retain(&format!(
                    "failed to open target parent before restore: {err}"
                ));
                return Err(rollback_io(
                    target.to_path_buf(),
                    apply_err_into_io(err),
                    Some(kept),
                ));
            }
        };
        let parent_display = target
            .parent()
            .unwrap_or_else(|| self.root_handle.display_root());
        let _widen_parent = WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), parent_display)
            .ok()
            .flatten();
        let is_dir = self.is_dir();
        match rename_noreplace_at_with_dir_widen(
            self.dir_fd(),
            &self.entry_name_c,
            &self.entry_path,
            parent_fd.as_raw_fd(),
            &leaf,
            is_dir,
        ) {
            Ok(widened_orig) => {
                if let Some(orig_mode) = self.orig_dir_mode.or(widened_orig) {
                    let _ = chmod_child_nofollow(parent_fd.as_raw_fd(), &leaf, orig_mode, target);
                }
                let _ = sync_dir_fd(parent_fd.as_raw_fd(), parent_display, None);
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
        let (Some(dir_fd), Some(rec_name_c), Some(record_path), Some(record)) = (
            self.dir_fd.as_ref(),
            self.record_name_c.as_ref(),
            self.record_path.as_ref(),
            self.record.as_mut(),
        ) else {
            return;
        };
        let Some(displaced_dir) = record_path.parent() else {
            return;
        };
        record.orig_dir_mode = Some(mode);
        if let Err(err) = write_displaced_record_at(
            dir_fd.as_raw_fd(),
            displaced_dir,
            rec_name_c,
            record_path,
            record,
        ) {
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
        let obs = observe_at_stable(self.dir_fd(), &self.entry_name_c, &self.entry_path, 3)?;
        Ok(self.apply_orig_dir_mode(obs))
    }

    /// Single-pass verified observation for conditional `Replace`/`Remove`
    /// validation. Detects concurrent mutation via an external open fd or hard
    /// link (`nlink > 1`) across the BLAKE3 hash read.
    pub(super) fn observe_for_validation(&self) -> io::Result<StableObservation> {
        let obs = observe_at_once_stable(self.dir_fd(), &self.entry_name_c, &self.entry_path)?;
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
        let (Some(rec_name_c), Some(record_path)) =
            (self.record_name_c.take(), self.record_path.take())
        else {
            return Ok(());
        };
        let Some(dir_fd) = self.dir_fd.as_ref() else {
            return Ok(());
        };
        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), rec_name_c.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                self.record_name_c = Some(rec_name_c);
                self.record_path = Some(record_path.clone());
                return Err(at(&record_path)(err));
            }
        }
        if sync_dir_now {
            if let Some(dir) = record_path.parent() {
                sync_dir_fd(dir_fd.as_raw_fd(), dir, None)?;
            }
        }
        Ok(())
    }

    fn mark_restored(&mut self) {
        let had_record = self.record_path.is_some();
        if let Err(err) = self.clear_record_file(true) {
            log::warn!("failed to remove restored displaced record: {err}");
        }
        if had_record {
            try_prune_empty_tmp_dirs(&self.root_handle);
        }
        self.retained = false;
        self.dir_fd = None;
        self.entry_path.clear();
    }

    /// Remove `entry_path`, delete and fsync the durable `.record`, and prune
    /// an empty `displaced/` directory. Callable ONLY from
    /// [`super::transaction::CommittedMutation::reclaim`] (or rollback of our own
    /// verified replacement) after durable completion.
    pub(super) fn commit_reclaim(mut self) -> Result<(), ApplyError> {
        let has_record = self.record_path.is_some();
        if let Some(dir_fd) = self.dir_fd.as_ref() {
            if !self.entry_path.as_os_str().is_empty() {
                remove_child_tree_at(dir_fd.as_raw_fd(), &self.entry_name_c, &self.entry_path)?;
            }
        }
        self.retained = false;
        self.clear_record_file(has_record)?;
        self.dir_fd = None;
        self.entry_path.clear();
        if has_record {
            try_prune_empty_tmp_dirs(&self.root_handle);
        }
        Ok(())
    }

    /// Authorize background trash reclamation after redb has committed: deletes
    /// the `.record`, syncs `displaced/`, and moves `entry_path` into
    /// disposable `.arborsync-tmp/trash-*` so a subsequent crash-restart wipes
    /// it without resurrecting the deleted path.
    pub(super) fn into_committed_trash(mut self) -> Result<PathBuf, ApplyError> {
        if self.record_path.is_some() {
            let tmp_fd = open_tmp_dir_fd(&self.root_handle)?;
            let trash_name = unique_tmp_name("trash-");
            let trash_name_c = meta::c_string_from_bytes(trash_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let trash_dst = self
                .root_handle
                .display_root()
                .join(RESERVED_TMP)
                .join(&trash_name);
            rename_at_with_dir_widen(
                self.dir_fd(),
                &self.entry_name_c,
                &self.entry_path,
                tmp_fd.as_raw_fd(),
                &trash_name_c,
            )?;
            self.clear_record_file(true)?;
            self.dir_fd = None;
            let _ = unsafe {
                libc::unlinkat(
                    tmp_fd.as_raw_fd(),
                    c"displaced".as_ptr(),
                    libc::AT_REMOVEDIR,
                )
            };
            self.retained = false;
            self.entry_path.clear();
            Ok(trash_dst)
        } else {
            self.retained = false;
            self.dir_fd = None;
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
        if let Some(dir_fd) = self.dir_fd.take() {
            if let Some(rec_c) = self.record_name_c.take() {
                let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), rec_c.as_ptr(), 0) };
            }
            let _ = remove_child_tree_at(dir_fd.as_raw_fd(), &self.entry_name_c, &self.entry_path);
        }
    }
}

pub(super) fn displaced_dir_for(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join(DISPLACED_SUBDIR)
}

pub(super) fn retained_dir_for(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join(RETAINED_SUBDIR)
}

#[cfg(any(test, feature = "test-support"))]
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

fn write_displaced_record_at(
    displaced_dir_fd: RawFd,
    displaced_dir_display: &Path,
    record_name_c: &CStr,
    record_display: &Path,
    record: &DisplacedRecord,
) -> Result<(), ApplyError> {
    let encoded = bincode::serde::encode_to_vec(record, bincode::config::standard()).map_err(
        |err| ApplyError::Io {
            path: record_display.to_path_buf(),
            source: io::Error::other(format!("encode displaced record: {err}")),
        },
    )?;
    let tmp_name_str = format!(
        ".{}.tmp",
        record_name_c.to_str().unwrap_or("record")
    );
    let tmp_name_c =
        meta::c_string_from_bytes(tmp_name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let tmp_display = displaced_dir_display.join(&tmp_name_str);
    let mut file = open_new_at_nofollow(displaced_dir_fd, &tmp_name_c, &tmp_display)?;
    if let Err(err) = file
        .write_all(&encoded)
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = unsafe { libc::unlinkat(displaced_dir_fd, tmp_name_c.as_ptr(), 0) };
        return Err(at(&tmp_display)(err));
    }
    drop(file);
    if let Err(err) = renameat_fd(
        displaced_dir_fd,
        &tmp_name_c,
        displaced_dir_fd,
        record_name_c,
    ) {
        let _ = unsafe { libc::unlinkat(displaced_dir_fd, tmp_name_c.as_ptr(), 0) };
        return Err(at(record_display)(err));
    }
    sync_dir_fd(displaced_dir_fd, displaced_dir_display, None)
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
    root: &meta::RootHandle,
    mut slot_staged: StagedEntry,
    record_name_c: Option<CString>,
    had_displaced_dir: bool,
) -> StagedEntry {
    if let Some(rec_c) = record_name_c {
        let _ = unsafe { libc::unlinkat(slot_staged.dir_fd(), rec_c.as_ptr(), 0) };
    }
    if had_displaced_dir {
        if let Ok(tmp_fd) = open_tmp_dir_fd(root) {
            let disposable_name = unique_tmp_name("stage-");
            if let Ok(disposable_c) = meta::c_string_from_bytes(disposable_name.as_bytes()) {
                let disposable_path = root
                    .display_root()
                    .join(RESERVED_TMP)
                    .join(&disposable_name);
                if renameat_fd(
                    slot_staged.dir_fd(),
                    slot_staged.name(),
                    tmp_fd.as_raw_fd(),
                    &disposable_c,
                )
                .is_ok()
                {
                    let _ = slot_staged.disarm();
                    slot_staged = StagedEntry::new(tmp_fd, disposable_c, disposable_path);
                }
            }
        }
        try_prune_empty_tmp_dirs(root);
    }
    slot_staged
}

/// Atomically exchange `staged` with `target` via pinned directory FDs. When
/// `disposition` is recoverable, moves `staged` into
/// `{root}/.arborsync-tmp/displaced/{id}.entry` and writes + fsyncs
/// `{id}.record` (v2, with `mutation_id`, `staged_ino`, `staged_meta`, and
/// `expected_previous`) *before* executing the swap so a crash at any point is
/// cleanly distinguishable and recoverable.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_swap_with_record(
    mut staged: StagedEntry,
    staged_meta: &FileMetadata,
    expected_previous: Option<&ExpectedEntry>,
    target_parent_fd: RawFd,
    target_leaf: &CStr,
    target_display: &Path,
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
) -> Result<SwapOutcome, ApplyError> {
    let (mut slot_staged, rec_name_opt, record_path, record_opt, had_displaced_dir, staged_id) =
        if disposition.is_recoverable() {
            let disp_fd = open_displaced_dir_fd(root)?;
            let dir_display = displaced_dir_for(root.display_root());
            let id = unique_tmp_name("disp-");
            let entry_name = format!("{id}.entry");
            let entry_name_c = meta::c_string_from_bytes(entry_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let rec_name = format!("{id}.record");
            let rec_name_c = meta::c_string_from_bytes(rec_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let entry_path = dir_display.join(&entry_name);
            let rec_path = dir_display.join(&rec_name);
            renameat_fd(
                staged.dir_fd(),
                staged.name(),
                disp_fd.as_raw_fd(),
                &entry_name_c,
            )
            .map_err(at(&entry_path))?;
            let _ = staged.disarm();
            let slot = StagedEntry::new(disp_fd, entry_name_c, entry_path);
            let (staged_id, actual_staged_meta) =
                TargetIdentity::for_staged_at(slot.dir_fd(), slot.name(), staged_meta)
                    .map_err(at(slot.path()))?;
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
            write_displaced_record_at(
                slot.dir_fd(),
                &dir_display,
                &rec_name_c,
                &rec_path,
                &record,
            )?;
            (
                slot,
                Some(rec_name_c),
                Some(rec_path),
                Some(record),
                true,
                staged_id,
            )
        } else {
            let (staged_id, _) =
                TargetIdentity::for_staged_at(staged.dir_fd(), staged.name(), staged_meta)
                    .map_err(at(staged.path()))?;
            (staged, None, None, None, false, staged_id)
        };

    match exchange_at_with_dir_widen(
        slot_staged.dir_fd(),
        slot_staged.name(),
        target_parent_fd,
        target_leaf,
        target_display,
    ) {
        Ok((true, orig_dir_mode)) => {
            let (dir_fd, entry_name_c, entry_path) = slot_staged.disarm();
            let mut displaced = DisplacedEntry::new(
                root.clone(),
                dir_fd,
                entry_name_c,
                entry_path,
                rec_name_opt,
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
            cleanup_unused_swap_slot(root, slot_staged, rec_name_opt, had_displaced_dir),
            staged_id,
        )),
        Err(err) => Ok(SwapOutcome::Failed {
            err,
            staged: cleanup_unused_swap_slot(root, slot_staged, rec_name_opt, had_displaced_dir),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn move_to_displaced_with_record(
    root: &meta::RootHandle,
    target_rel: &CanonicalPath,
    disposition: &DisplacedDisposition,
    expected_previous: Option<&ExpectedEntry>,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<&FileMetadata>,
) -> Result<Option<DisplacedEntry>, ApplyError> {
    let (parent_fd, leaf) = match open_parent_for_mutation(root, target_rel)? {
        MutationParent::Entry { parent_fd, leaf } => (parent_fd, leaf),
        MutationParent::Missing | MutationParent::NonDirAncestor => return Ok(None),
    };
    let target_display = canonical_to_host(root.display_root(), target_rel);
    let parent_display = target_rel
        .parent()
        .map(|p| canonical_to_host(root.display_root(), &p))
        .unwrap_or_else(|| root.display_root().to_path_buf());

    let (dest_dir_fd, entry_name_c, dst_display, rec_name_opt, record_path, record_opt, is_rec) =
        if disposition.is_recoverable() {
            let disp_fd = open_displaced_dir_fd(root)?;
            let dir_display = displaced_dir_for(root.display_root());
            let id = unique_tmp_name("disp-");
            let entry_name = format!("{id}.entry");
            let entry_name_c = meta::c_string_from_bytes(entry_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let rec_name = format!("{id}.record");
            let rec_name_c = meta::c_string_from_bytes(rec_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let entry_path = dir_display.join(&entry_name);
            let rec_path = dir_display.join(&rec_name);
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
            write_displaced_record_at(
                disp_fd.as_raw_fd(),
                &dir_display,
                &rec_name_c,
                &rec_path,
                &record,
            )?;
            (
                disp_fd,
                entry_name_c,
                entry_path,
                Some(rec_name_c),
                Some(rec_path),
                Some(record),
                true,
            )
        } else {
            let tmp_fd = open_tmp_dir_fd(root)?;
            let trash_name = unique_tmp_name("trash-");
            let trash_name_c = meta::c_string_from_bytes(trash_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let trash_path = root.display_root().join(RESERVED_TMP).join(&trash_name);
            (tmp_fd, trash_name_c, trash_path, None, None, None, false)
        };

    let cleanup_unused = |dir_fd: RawFd, rec_c: Option<&CStr>, prune: bool| {
        if let Some(rec) = rec_c {
            let _ = unsafe { libc::unlinkat(dir_fd, rec.as_ptr(), 0) };
        }
        if prune {
            try_prune_empty_tmp_dirs(root);
        }
    };

    let _widen_parent = match WidenParentGuard::widen_fd(parent_fd.as_raw_fd(), &parent_display) {
        Ok(w) => w,
        Err(err) => {
            cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
            return Err(err);
        }
    };
    let orig_dir_mode = match renameat_fd(
        parent_fd.as_raw_fd(),
        &leaf,
        dest_dir_fd.as_raw_fd(),
        &entry_name_c,
    ) {
        Ok(()) => None,
        Err(err) if meta::is_absent_err(&err) => {
            cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
            return Ok(None);
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let st = match meta::fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => st,
                Err(meta_err) if meta::is_absent_err(&meta_err) => {
                    cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                    return Ok(None);
                }
                Err(meta_err) => {
                    cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                    return Err(at(&target_display)(meta_err));
                }
            };
            if !st.is_dir() {
                cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                return Err(at(&target_display)(err));
            }
            let orig = match make_child_dir_owner_rwx(parent_fd.as_raw_fd(), &leaf, &target_display)
            {
                Ok(orig) => orig,
                Err(widen_err) => {
                    cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                    return Err(widen_err);
                }
            };
            match renameat_fd(
                parent_fd.as_raw_fd(),
                &leaf,
                dest_dir_fd.as_raw_fd(),
                &entry_name_c,
            ) {
                Ok(()) => Some(orig),
                Err(retry_err) if meta::is_absent_err(&retry_err) => {
                    cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                    return Ok(None);
                }
                Err(retry_err) => {
                    let _ =
                        chmod_child_nofollow(parent_fd.as_raw_fd(), &leaf, orig, &target_display);
                    cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
                    return Err(at(&target_display)(retry_err));
                }
            }
        }
        Err(err) => {
            cleanup_unused(dest_dir_fd.as_raw_fd(), rec_name_opt.as_deref(), is_rec);
            return Err(at(&target_display)(err));
        }
    };
    let mut displaced = DisplacedEntry::new(
        root.clone(),
        dest_dir_fd,
        entry_name_c,
        dst_display,
        rec_name_opt,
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
    root: &meta::RootHandle,
    disposition: &DisplacedDisposition,
) -> Result<Option<DisplacedEntry>, ApplyError> {
    let root_display = root.display_root();
    let _widen_root = WidenParentGuard::widen_fd(root.as_raw_fd(), root_display)?;
    let names = read_dir_names_fd(root.as_raw_fd(), root_display)?;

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

    let (parent_dir_fd, entry_name_c, trash_root, rec_name_opt, record_path, record_opt) =
        if disposition.is_recoverable() {
            let disp_fd = open_displaced_dir_fd(root)?;
            let dir_display = displaced_dir_for(root_display);
            let id = unique_tmp_name("disp-root-");
            let entry_name = format!("{id}.entry");
            let entry_name_c = meta::c_string_from_bytes(entry_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let rec_name = format!("{id}.record");
            let rec_name_c = meta::c_string_from_bytes(rec_name.as_bytes())
                .map_err(|_| ApplyError::EscapesRoot)?;
            let entry_path = dir_display.join(&entry_name);
            let rec_path = dir_display.join(&rec_name);
            if unsafe { libc::mkdirat(disp_fd.as_raw_fd(), entry_name_c.as_ptr(), 0o755) } != 0 {
                return Err(at(&entry_path)(io::Error::last_os_error()));
            }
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
            if let Err(err) = write_displaced_record_at(
                disp_fd.as_raw_fd(),
                &dir_display,
                &rec_name_c,
                &rec_path,
                &record,
            ) {
                let _ = unsafe {
                    libc::unlinkat(disp_fd.as_raw_fd(), entry_name_c.as_ptr(), libc::AT_REMOVEDIR)
                };
                try_prune_empty_tmp_dirs(root);
                return Err(err);
            }
            (
                disp_fd,
                entry_name_c,
                entry_path,
                Some(rec_name_c),
                Some(rec_path),
                Some(record),
            )
        } else {
            let tmp_fd = open_tmp_dir_fd(root)?;
            let name = unique_tmp_name("trash-root-");
            let name_c =
                meta::c_string_from_bytes(name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
            let path = root_display.join(RESERVED_TMP).join(&name);
            if unsafe { libc::mkdirat(tmp_fd.as_raw_fd(), name_c.as_ptr(), 0o755) } != 0 {
                return Err(at(&path)(io::Error::last_os_error()));
            }
            (tmp_fd, name_c, path, None, None, None)
        };

    let trash_dir_fd =
        open_child_dir_nofollow(parent_dir_fd.as_raw_fd(), &entry_name_c, &trash_root)?;
    let displaced = DisplacedEntry::new(
        root.clone(),
        parent_dir_fd,
        entry_name_c,
        trash_root,
        rec_name_opt,
        record_path,
        record_opt,
        None,
        disposition.clone(),
    );
    for c_name in non_reserved {
        let name = OsStr::from_bytes(c_name.as_bytes());
        let src_display = root_display.join(name);
        match rename_at_with_dir_widen(
            root.as_raw_fd(),
            &c_name,
            &src_display,
            trash_dir_fd.as_raw_fd(),
            &c_name,
        ) {
            Ok(_) => {}
            Err(ApplyError::Io { source, .. }) if meta::is_absent_err(&source) => {}
            Err(err) => {
                drop(trash_dir_fd);
                let rollback = RollbackPlan::RestoreRootChildren { root: root.clone() };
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
    use std::fs::Permissions;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crate::apply::{Mutation, PreparedMutation, RootRole, TxOutcome, prepare_root, remove_trash};

    fn trash_live(root: &Path, path: &CanonicalPath) -> Result<Option<PathBuf>, ApplyError> {
        if path.as_str() == "/" {
            return Err(ApplyError::EscapesRoot);
        }
        let handle = meta::RootHandle::open(root).map_err(at(root))?;
        let target = meta::RootedTarget::new(handle, path.clone());
        match PreparedMutation::execute(
            &target,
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
