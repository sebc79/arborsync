use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::apply;
use crate::config::LoadedMaster;
use crate::hash::SubtreeRoot;
use crate::hashing::HashKey;
use crate::index;
use crate::merkle::empty_dir_node;
use crate::meta::{self, EntryKind, FileMetadata, Inspected, Observation, PathPresence};
use crate::path::{
    CanonicalPath, canonical_to_host, confine_host, is_reserved_root_entry, join_central,
};
use crate::protocol::{ProtocolMessage, TransferFailure};
use crate::recovery::{
    AbortPolicy, CheckoutEpochReport, ClearedEpoch, EpochId, MasterRecoveryMark,
    MasterRecoveryView, RecoveryClaim, RecoveryEntry, RecoveryPhaseView, RecoveryWriteIntent,
    SealedEpoch, SlaveConvergenceView, SlaveEpochRecord, prefixes_overlap, unix_now, valid_token,
};
use crate::rules::roots_match_for_checkout;
use crate::storage::{CheckoutId, RedbStorage};

use super::roster::{CheckoutName, SlaveId};
use super::{Master, MasterError, MasterStep, Reply, WriteAuthority};

#[derive(Debug, thiserror::Error)]
pub enum RecoveryControlError {
    #[error("unknown slave {0}")]
    UnknownSlave(String),
    #[error("slave {slave} is not allowed to access prefix {prefix}")]
    PrefixNotAllowed { slave: String, prefix: String },
    #[error("checkout {checkout} on {slave} has central {central}, which does not cover {prefix}")]
    CheckoutDoesNotCover {
        slave: String,
        checkout: String,
        central: String,
        prefix: String,
    },
    #[error("invalid recovery token {0}")]
    InvalidToken(String),
    #[error("recovery already active on overlapping prefix {0} (pass --replace to replace it)")]
    OverlappingActive(String),
    #[error("no active recovery at {0}")]
    NotRecovering(String),
    #[error(
        "recovery at {prefix} already applied {writes} change(s) to central; re-run abort with --seal-partial or --resume-steady"
    )]
    PartialAbortNeedsPolicy { prefix: String, writes: u64 },
    #[error(transparent)]
    Master(#[from] MasterError),
}

#[derive(Clone, Debug)]
pub struct StartRecoveryRequest {
    pub prefix: CanonicalPath,
    pub source_slave: String,
    pub source_checkout: String,
    pub token: Option<String>,
    pub replace: bool,
}

#[derive(Clone, Debug)]
pub struct StartRecoveryOutcome {
    pub view: MasterRecoveryView,
    pub source_already_armed: bool,
}

/// Off-actor two-phase recovery seal verification job.
///
/// Returned by [`Master::step_session`] as [`MasterStep::VerifyRecoverySeal`] so
/// the daemon can hash `central_root/prefix` on a blocking thread without
/// holding the master actor, then settle the result via
/// [`Master::finish_verify_recovery_seal`].
#[derive(Debug)]
pub struct SealVerifyJob {
    pub(super) peer: [u8; 32],
    pub(super) checkout_id: String,
    pub(super) epoch_id: EpochId,
    pub(super) path: CanonicalPath,
    pub(super) prefix: CanonicalPath,
    pub(super) reported_root: Option<SubtreeRoot>,
    pub(super) central_root: PathBuf,
    pub(super) verify_gen: u64,
}

/// Output of [`SealVerifyJob::run`], fed back into
/// [`Master::finish_verify_recovery_seal`] on the master actor.
#[derive(Debug)]
pub struct SealVerifyOutcome {
    pub(super) peer: [u8; 32],
    pub(super) checkout_id: String,
    pub(super) epoch_id: EpochId,
    pub(super) path: CanonicalPath,
    pub(super) prefix: CanonicalPath,
    pub(super) reported_root: Option<SubtreeRoot>,
    pub(super) verify_gen: u64,
    pub(super) disk_manifest: BTreeMap<CanonicalPath, meta::VerifiedMetadata>,
    prefix_absent: bool,
    dir_snapshots: Vec<DirSnapshot>,
    leaf_snapshots: Vec<LeafSnapshot>,
    pub(super) prefix_unverifiable: bool,
    pub(super) saw_unverifiable: bool,
    pub(super) concurrent_change: bool,
}

impl SealVerifyJob {
    pub fn prefix(&self) -> &CanonicalPath {
        &self.prefix
    }

    pub fn verify_gen(&self) -> u64 {
        self.verify_gen
    }

    /// Execute two-phase uncached verification of `central_root/prefix` off the
    /// master actor:
    ///
    /// - **Pass 1**: walk and hash every file/symlink via
    ///   `observe_path_once_stable_with_stat`, recording stat + sorted entry
    ///   snapshots for every visited directory and stat snapshots for every
    ///   visited leaf.
    /// - **Pass 2**: re-stat and re-enumerate every visited directory and
    ///   re-stat every visited leaf (or re-verify prefix absence) so external
    ///   writes that occur while hashing are detected even without watcher
    ///   events.
    pub fn run(self) -> Result<SealVerifyOutcome, MasterError> {
        let mut disk_manifest: BTreeMap<CanonicalPath, meta::VerifiedMetadata> = BTreeMap::new();
        let mut dir_snapshots: Vec<DirSnapshot> = Vec::new();
        let mut leaf_snapshots: Vec<LeafSnapshot> = Vec::new();
        let mut pending_dirs: Vec<(CanonicalPath, PathBuf, apply::StatSnapshot)> = Vec::new();
        let mut saw_unverifiable = false;
        let mut concurrent_change = false;
        let mut prefix_absent = false;
        let mut prefix_unverifiable = false;

        match resolve_prefix_root(&self.central_root, &self.prefix)? {
            PrefixRootState::Unverifiable => {
                log::warn!(
                    "recovery seal blocked: unverifiable ancestor for prefix {}",
                    self.prefix.as_str()
                );
                prefix_unverifiable = true;
                saw_unverifiable = true;
            }
            PrefixRootState::Absent => {
                prefix_absent = true;
            }
            PrefixRootState::Ready(prefix_host) => {
                match apply::observe_path_once_stable_with_stat(&prefix_host)
                    .map_err(MasterError::io(&prefix_host))?
                {
                    apply::StableStatObservation::Present(verified, stat) => {
                        let is_dir = verified.is_dir();
                        disk_manifest.insert(self.prefix.clone(), verified);
                        if is_dir {
                            pending_dirs.push((self.prefix.clone(), prefix_host, stat));
                        } else {
                            leaf_snapshots.push(LeafSnapshot::from_stat(prefix_host, stat));
                        }
                    }
                    apply::StableStatObservation::Absent => {
                        prefix_absent = true;
                    }
                    apply::StableStatObservation::Unreadable => {
                        log::warn!(
                            "recovery seal blocked: unverifiable prefix {}",
                            prefix_host.display()
                        );
                        saw_unverifiable = true;
                    }
                    apply::StableStatObservation::ConcurrentlyMutated => {
                        log::warn!(
                            "recovery seal blocked: prefix {} mutated concurrently during verification",
                            prefix_host.display()
                        );
                        concurrent_change = true;
                        saw_unverifiable = true;
                    }
                }
            }
        }

        // Pass 1: enumerate directories and hash leaves with full stat snapshots.
        while let Some((dir, dir_host, expected_stat)) = pending_dirs.pop() {
            if concurrent_change {
                break;
            }
            let at_root = dir.as_str() == "/";
            let dir_md = match fs::symlink_metadata(&dir_host) {
                Ok(md) if md.file_type().is_dir() => md,
                Ok(_) => {
                    log::warn!(
                        "recovery seal blocked: directory {} changed type during verification",
                        dir_host.display()
                    );
                    concurrent_change = true;
                    break;
                }
                Err(err) if meta::is_absent_err(&err) => {
                    log::warn!(
                        "recovery seal blocked: directory vanished during verification: {}",
                        dir_host.display()
                    );
                    concurrent_change = true;
                    saw_unverifiable = true;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!(
                        "recovery seal blocked: cannot stat directory {}: {err}",
                        dir_host.display()
                    );
                    saw_unverifiable = true;
                    continue;
                }
                Err(err) => return Err(MasterError::io(&dir_host)(err)),
            };
            let dir_stat = apply::StatSnapshot::from_md(EntryKind::Dir, &dir_md);
            if dir_stat != expected_stat {
                log::warn!(
                    "recovery seal blocked: directory {} changed before enumeration",
                    dir_host.display()
                );
                concurrent_change = true;
                break;
            }

            let entries = match read_dir_sorted_entries(&dir_host, at_root)? {
                ReadDirResult::Entries(entries) => entries,
                ReadDirResult::Absent => {
                    log::warn!(
                        "recovery seal blocked: directory vanished during verification: {}",
                        dir_host.display()
                    );
                    concurrent_change = true;
                    saw_unverifiable = true;
                    break;
                }
                ReadDirResult::PermissionDenied => {
                    log::warn!(
                        "recovery seal blocked: cannot read directory {}",
                        dir_host.display()
                    );
                    saw_unverifiable = true;
                    continue;
                }
            };

            dir_snapshots.push(DirSnapshot {
                host: dir_host.clone(),
                at_root,
                dev: dir_stat.dev,
                ino: dir_stat.ino,
                mtime_ns: dir_stat.mtime_ns,
                ctime_ns: dir_stat.ctime_ns,
                mode: dir_stat.mode,
                entries: entries.clone(),
            });

            for raw in &entries {
                let Some(name) = raw.to_str() else {
                    log::warn!(
                        "recovery seal blocked: non-UTF-8 entry under {}",
                        dir_host.display()
                    );
                    saw_unverifiable = true;
                    continue;
                };
                let child = match join_central(&dir, name) {
                    Ok(child) => child,
                    Err(err) => {
                        log::warn!(
                            "recovery seal blocked: non-canonical entry {:?} under {}: {err}",
                            name,
                            dir_host.display()
                        );
                        saw_unverifiable = true;
                        continue;
                    }
                };
                let child_host = dir_host.join(raw);
                match apply::observe_path_once_stable_with_stat(&child_host)
                    .map_err(MasterError::io(&child_host))?
                {
                    apply::StableStatObservation::Present(verified, stat) => {
                        let is_dir = verified.is_dir();
                        disk_manifest.insert(child.clone(), verified);
                        if is_dir {
                            pending_dirs.push((child, child_host, stat));
                        } else {
                            leaf_snapshots.push(LeafSnapshot::from_stat(child_host, stat));
                        }
                    }
                    apply::StableStatObservation::Unreadable => {
                        log::warn!(
                            "recovery seal blocked: unverifiable entry {}",
                            child_host.display()
                        );
                        saw_unverifiable = true;
                    }
                    apply::StableStatObservation::Absent => {
                        log::warn!(
                            "recovery seal blocked: entry vanished during verification: {}",
                            child_host.display()
                        );
                        concurrent_change = true;
                        saw_unverifiable = true;
                        break;
                    }
                    apply::StableStatObservation::ConcurrentlyMutated => {
                        log::warn!(
                            "recovery seal blocked: entry {} mutated concurrently during verification",
                            child_host.display()
                        );
                        concurrent_change = true;
                        saw_unverifiable = true;
                        break;
                    }
                }
            }
        }

        // Pass 2: post-hash re-check of prefix absence, every visited directory, and every leaf.
        if !concurrent_change
            && !prefix_unverifiable
            && recheck_seal_snapshots(
                &self.central_root,
                &self.prefix,
                prefix_absent,
                &dir_snapshots,
                &leaf_snapshots,
            )
        {
            concurrent_change = true;
        }

        Ok(SealVerifyOutcome {
            peer: self.peer,
            checkout_id: self.checkout_id,
            epoch_id: self.epoch_id,
            path: self.path,
            prefix: self.prefix,
            reported_root: self.reported_root,
            verify_gen: self.verify_gen,
            disk_manifest,
            prefix_absent,
            dir_snapshots,
            leaf_snapshots,
            prefix_unverifiable,
            saw_unverifiable,
            concurrent_change,
        })
    }
}

/// Metadata/entry re-check barrier for Pass 2 (off-actor) and pre-seal
/// settlement (on-actor). Returns `true` if any concurrent change or
/// unverifiable transition is observed on disk without reading or hashing
/// file bodies.
fn recheck_seal_snapshots(
    central_root: &Path,
    prefix: &CanonicalPath,
    prefix_absent: bool,
    dir_snapshots: &[DirSnapshot],
    leaf_snapshots: &[LeafSnapshot],
) -> bool {
    match resolve_prefix_root(central_root, prefix) {
        Ok(PrefixRootState::Unverifiable) => return true,
        Ok(PrefixRootState::Absent) => {
            if !prefix_absent {
                return true;
            }
        }
        Ok(PrefixRootState::Ready(prefix_host)) => {
            if prefix_absent {
                match fs::symlink_metadata(&prefix_host) {
                    Err(err) if meta::is_absent_err(&err) => {}
                    Ok(_) | Err(_) => return true,
                }
            }
        }
        Err(err) => {
            log::warn!(
                "recovery seal invalidated: failed to resolve prefix {}: {err}",
                prefix.as_str()
            );
            return true;
        }
    }

    for snap in dir_snapshots {
        let md = match fs::symlink_metadata(&snap.host) {
            Ok(md) if md.file_type().is_dir() => md,
            Ok(_) | Err(_) => {
                log::warn!(
                    "recovery seal invalidated: directory {} changed or disappeared on re-check",
                    snap.host.display()
                );
                return true;
            }
        };
        let cur = apply::StatSnapshot::from_md(EntryKind::Dir, &md);
        if cur.dev != snap.dev
            || cur.ino != snap.ino
            || cur.mtime_ns != snap.mtime_ns
            || cur.ctime_ns != snap.ctime_ns
            || cur.mode != snap.mode
        {
            log::warn!(
                "recovery seal invalidated: directory {} stat changed during verification",
                snap.host.display()
            );
            return true;
        }
        match read_dir_sorted_entries(&snap.host, snap.at_root) {
            Ok(ReadDirResult::Entries(entries)) if entries == snap.entries => {}
            _ => {
                log::warn!(
                    "recovery seal invalidated: directory {} entries changed during verification",
                    snap.host.display()
                );
                return true;
            }
        }
    }

    for snap in leaf_snapshots {
        let md = match fs::symlink_metadata(&snap.host) {
            Ok(md) => md,
            Err(_) => {
                log::warn!(
                    "recovery seal invalidated: entry {} disappeared or became unreadable on re-check",
                    snap.host.display()
                );
                return true;
            }
        };
        let ft = md.file_type();
        let kind_matches = match snap.kind {
            EntryKind::File => ft.is_file(),
            EntryKind::Symlink => ft.is_symlink(),
            EntryKind::Dir => ft.is_dir(),
        };
        if !kind_matches {
            log::warn!(
                "recovery seal invalidated: entry {} kind changed during verification",
                snap.host.display()
            );
            return true;
        }
        let cur = apply::StatSnapshot::from_md(snap.kind, &md);
        if cur.dev != snap.dev
            || cur.ino != snap.ino
            || cur.size != snap.size
            || cur.mtime_ns != snap.mtime_ns
            || cur.ctime_ns != snap.ctime_ns
            || cur.mode != snap.mode
        {
            log::warn!(
                "recovery seal invalidated: entry {} stat changed during verification",
                snap.host.display()
            );
            return true;
        }
    }

    false
}

impl SealVerifyOutcome {
    pub fn prefix(&self) -> &CanonicalPath {
        &self.prefix
    }

    pub fn concurrent_change(&self) -> bool {
        self.concurrent_change
    }

    pub fn saw_unverifiable(&self) -> bool {
        self.saw_unverifiable
    }
}

#[derive(Debug)]
struct DirSnapshot {
    host: PathBuf,
    at_root: bool,
    dev: u64,
    ino: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    mode: u32,
    entries: Vec<OsString>,
}

#[derive(Debug)]
struct LeafSnapshot {
    host: PathBuf,
    kind: EntryKind,
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    mode: u32,
}

impl LeafSnapshot {
    fn from_stat(host: PathBuf, stat: apply::StatSnapshot) -> Self {
        Self {
            host,
            kind: stat.kind,
            dev: stat.dev,
            ino: stat.ino,
            size: stat.size,
            mtime_ns: stat.mtime_ns,
            ctime_ns: stat.ctime_ns,
            mode: stat.mode,
        }
    }
}

enum ReadDirResult {
    Entries(Vec<OsString>),
    Absent,
    PermissionDenied,
}

fn read_dir_sorted_entries(dir_host: &Path, at_root: bool) -> Result<ReadDirResult, MasterError> {
    let read_dir = match fs::read_dir(dir_host) {
        Ok(rd) => rd,
        Err(err) if meta::is_absent_err(&err) => return Ok(ReadDirResult::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(ReadDirResult::PermissionDenied);
        }
        Err(err) => return Err(MasterError::io(dir_host)(err)),
    };
    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(ReadDirResult::PermissionDenied);
            }
            Err(err) if meta::is_absent_err(&err) => return Ok(ReadDirResult::Absent),
            Err(err) => return Err(MasterError::io(dir_host)(err)),
        };
        let raw = entry.file_name();
        if at_root && raw.to_str().is_some_and(is_reserved_root_entry) {
            continue;
        }
        entries.push(raw);
    }
    entries.sort();
    Ok(ReadDirResult::Entries(entries))
}

/// Directory-tolerant metadata equivalence matching seal verification semantics:
/// directories ignore POSIX mtime drift and compare permission/special mode bits
/// only, while files and symlinks compare exact kind, size, mtime, mode bits,
/// and content hash.
pub(super) fn recovery_meta_equivalent(a: &FileMetadata, b: &FileMetadata) -> bool {
    match (a, b) {
        (FileMetadata::Dir { mode: am, .. }, FileMetadata::Dir { mode: bm, .. }) => {
            (am & 0o7777) == (bm & 0o7777)
        }
        (
            FileMetadata::File {
                size: asz,
                mtime_ns: amt,
                mode: am,
                content_hash: ah,
            },
            FileMetadata::File {
                size: bsz,
                mtime_ns: bmt,
                mode: bm,
                content_hash: bh,
            },
        )
        | (
            FileMetadata::Symlink {
                size: asz,
                mtime_ns: amt,
                mode: am,
                content_hash: ah,
            },
            FileMetadata::Symlink {
                size: bsz,
                mtime_ns: bmt,
                mode: bm,
                content_hash: bh,
            },
        ) => asz == bsz && amt == bmt && (am & 0o7777) == (bm & 0o7777) && ah == bh,
        _ => false,
    }
}

/// Ordered in-memory observation tree for an active recovery prefix.
///
/// Backed by a [`BTreeMap`] keyed by [`CanonicalPath`] (whose `Ord` matches
/// `str::cmp` and implements `Borrow<str>`). Strict descendants of a non-root
/// path `p` occupy the exact half-open ASCII range `[format!("{p}/"), format!("{p}0"))`,
/// giving `O(log N)` leaf updates/deletes (zero heap allocations when `K = 0`)
/// and `O((K + 1) log N)` subtree pruning for `K` descendants.
#[derive(Clone, Debug, Default)]
pub(super) struct ObservedTree {
    entries: BTreeMap<CanonicalPath, FileMetadata>,
}

impl ObservedTree {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn from_map(entries: BTreeMap<CanonicalPath, FileMetadata>) -> Self {
        Self { entries }
    }

    pub(super) fn get(&self, path: &CanonicalPath) -> Option<&FileMetadata> {
        self.entries.get(path)
    }

    pub(super) fn contains_key(&self, path: &CanonicalPath) -> bool {
        self.entries.contains_key(path)
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn insert(&mut self, path: CanonicalPath, meta: FileMetadata) {
        self.entries.insert(path, meta);
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&CanonicalPath, &FileMetadata)> {
        self.entries.iter()
    }

    /// Remove all strict descendants of `path`, leaving `path` itself and all
    /// siblings untouched.
    pub(super) fn remove_strict_descendants(&mut self, path: &CanonicalPath) {
        if path.is_root() {
            if self.entries.is_empty()
                || (self.entries.len() == 1 && self.entries.contains_key("/"))
            {
                return;
            }
            let root = self.entries.remove("/");
            self.entries.clear();
            if let Some(meta) = root {
                self.entries.insert(CanonicalPath::root(), meta);
            }
            return;
        }
        let to_remove = path.with_strict_descendant_bounds(|lo, hi| {
            let mut iter = self.entries.range::<str, _>((lo, hi));
            let Some((first, _)) = iter.next() else {
                return Vec::new();
            };
            let mut keys = vec![first.clone()];
            keys.extend(iter.map(|(k, _)| k.clone()));
            keys
        });
        for key in to_remove {
            self.entries.remove(&key);
        }
    }

    /// Remove `path` itself and all strict descendants of `path`, leaving all
    /// siblings untouched.
    pub(super) fn remove_subtree(&mut self, path: &CanonicalPath) {
        if path.is_root() {
            self.entries.clear();
            return;
        }
        self.entries.remove(path);
        self.remove_strict_descendants(path);
    }
}

impl FromIterator<(CanonicalPath, FileMetadata)> for ObservedTree {
    fn from_iter<I: IntoIterator<Item = (CanonicalPath, FileMetadata)>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

impl IntoIterator for ObservedTree {
    type Item = (CanonicalPath, FileMetadata);
    type IntoIter = std::collections::btree_map::IntoIter<CanonicalPath, FileMetadata>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a> IntoIterator for &'a ObservedTree {
    type Item = (&'a CanonicalPath, &'a FileMetadata);
    type IntoIter = std::collections::btree_map::Iter<'a, CanonicalPath, FileMetadata>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

#[derive(Default)]
pub(super) struct RecoveryTracker {
    pub(super) marks: BTreeMap<CanonicalPath, MasterRecoveryMark>,
    active_claims: HashMap<(SlaveId, CheckoutName), RecoveryClaim>,
    session_cleared: HashMap<(SlaveId, CheckoutName), HashMap<CanonicalPath, (EpochId, u64)>>,
    session_quarantined: HashMap<(SlaveId, CheckoutName), HashSet<CanonicalPath>>,
    change_gen: HashMap<CanonicalPath, u64>,
    last_observed: HashMap<CanonicalPath, ObservedTree>,
}

impl RecoveryTracker {
    pub(super) fn load(store: &RedbStorage) -> Result<Self, MasterError> {
        let marks = store
            .recovery_marks()
            .map_err(MasterError::index)?
            .into_iter()
            .collect();
        Ok(Self {
            marks,
            ..Self::default()
        })
    }

    pub(super) fn on_slave_disconnected(&mut self, slave: &SlaveId) {
        self.active_claims.retain(|(s, _), _| s != slave);
        self.session_cleared.retain(|(s, _), _| s != slave);
        self.session_quarantined.retain(|(s, _), _| s != slave);
    }

    pub(super) fn on_checkout_dropped(&mut self, slave: &SlaveId, checkout: &CheckoutName) {
        let key = (slave.clone(), checkout.clone());
        self.active_claims.remove(&key);
        self.session_cleared.remove(&key);
        self.session_quarantined.remove(&key);
    }

    pub(super) fn is_cleared(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        prefix: &CanonicalPath,
        epoch_id: EpochId,
        seq: u64,
    ) -> bool {
        self.session_cleared
            .get(&(slave.clone(), checkout.clone()))
            .and_then(|map| map.get(prefix))
            .is_some_and(|&(id, s)| id == epoch_id && s == seq)
    }

    pub(super) fn mark_cleared(
        &mut self,
        slave: SlaveId,
        checkout: CheckoutName,
        prefix: CanonicalPath,
        epoch_id: EpochId,
        seq: u64,
    ) {
        self.session_cleared
            .entry((slave, checkout))
            .or_default()
            .insert(prefix, (epoch_id, seq));
    }

    pub(super) fn has_active_overlapping(&self, path: &CanonicalPath) -> bool {
        self.marks
            .iter()
            .any(|(prefix, mark)| mark.is_recovering() && prefixes_overlap(prefix, path))
    }

    pub(super) fn active_recovering_prefixes(&self) -> Vec<CanonicalPath> {
        self.marks
            .iter()
            .filter(|(_, mark)| mark.is_recovering())
            .map(|(prefix, _)| prefix.clone())
            .collect()
    }

    pub(super) fn seed_observed(&mut self, prefix: &CanonicalPath, entries: ObservedTree) {
        self.last_observed.insert(prefix.clone(), entries);
    }

    pub(super) fn last_observed_for(&self, prefix: &CanonicalPath) -> Option<&ObservedTree> {
        self.last_observed.get(prefix)
    }

    pub(super) fn has_observed_dir(&self, prefix: &CanonicalPath, path: &CanonicalPath) -> bool {
        self.last_observed
            .get(prefix)
            .and_then(|tree| tree.get(path))
            .is_some_and(FileMetadata::is_dir)
    }

    pub(super) fn record_write(
        &mut self,
        prefix: &CanonicalPath,
        path: &CanonicalPath,
        new: &FileMetadata,
        ancestors: &[(CanonicalPath, FileMetadata)],
    ) {
        if !self
            .marks
            .get(prefix)
            .is_some_and(MasterRecoveryMark::is_recovering)
        {
            return;
        }
        let observed = self.last_observed.entry(prefix.clone()).or_default();
        for (dir, found) in ancestors {
            if prefix.covers(dir) {
                observed.insert(dir.clone(), found.clone());
            }
        }
        if prefix.covers(path) {
            if !new.is_dir() {
                observed.remove_strict_descendants(path);
            }
            observed.insert(path.clone(), new.clone());
        }
    }

    pub(super) fn record_remove(&mut self, prefix: &CanonicalPath, path: &CanonicalPath) {
        if let Some(observed) = self.last_observed.get_mut(prefix) {
            observed.remove_subtree(path);
        }
    }

    /// Compare a survey snapshot `live` under active recovering `prefix`
    /// against `last_observed[prefix]` using [`recovery_meta_equivalent`].
    /// Advances `change_gen[prefix]` and updates `last_observed[prefix]` only
    /// when a genuine delta is observed.
    pub(super) fn observe_survey(
        &mut self,
        prefix: &CanonicalPath,
        live: ObservedTree,
        is_full_survey: bool,
    ) -> bool {
        if !self
            .marks
            .get(prefix)
            .is_some_and(MasterRecoveryMark::is_recovering)
        {
            return false;
        }
        let prev = self.last_observed.entry(prefix.clone()).or_default();
        let changed = if is_full_survey {
            prev.len() != live.len()
                || prev.iter().zip(live.iter()).any(|((pk, pm), (lk, lm))| {
                    pk != lk || !recovery_meta_equivalent(pm, lm)
                })
        } else {
            live.iter().any(|(path, new_meta)| {
                !prev
                    .get(path)
                    .is_some_and(|old_meta| recovery_meta_equivalent(old_meta, new_meta))
            })
        };
        if changed {
            if is_full_survey {
                *prev = live;
            } else {
                for (path, new_meta) in live {
                    prev.insert(path, new_meta);
                }
            }
            let entry = self.change_gen.entry(prefix.clone()).or_insert(0);
            *entry = entry.wrapping_add(1);
        }
        changed
    }

    pub(super) fn change_gen_for(&self, prefix: &CanonicalPath) -> u64 {
        self.change_gen.get(prefix).copied().unwrap_or(0)
    }

    pub(super) fn note_central_change(&mut self, changed_path: &CanonicalPath) {
        if changed_path.has_reserved_root_name() {
            return;
        }
        for (prefix, mark) in &self.marks {
            if mark.is_recovering() && prefixes_overlap(prefix, changed_path) {
                let entry = self.change_gen.entry(prefix.clone()).or_insert(0);
                *entry = entry.wrapping_add(1);
            }
        }
    }

    pub(super) fn claim_matches(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        prefix: &CanonicalPath,
        expected_token: Option<&str>,
    ) -> bool {
        self.active_claims
            .get(&(slave.clone(), checkout.clone()))
            .is_some_and(|c| &c.prefix == prefix && expected_token.is_none_or(|t| t == c.token))
    }

    pub(super) fn active_recovery_summary(&self) -> Option<String> {
        let mut parts: Vec<String> = self
            .marks
            .iter()
            .filter_map(|(prefix, mark)| match mark {
                MasterRecoveryMark::Recovering {
                    source_slave,
                    source_checkout,
                    ..
                } => Some(format!(
                    "{}({source_slave}:{source_checkout})",
                    prefix.as_str()
                )),
                _ => None,
            })
            .collect();
        parts.sort();
        (!parts.is_empty()).then(|| parts.join(","))
    }
}

enum AbortOutcome {
    ClearedReplacing,
    Transition {
        aborted_seq: u64,
        aborted_epoch_id: EpochId,
        writes_applied: u64,
        next_sealed: Option<SealedEpoch>,
        sealed_partial: bool,
    },
}

impl AbortOutcome {
    fn message(&self, prefix: &CanonicalPath) -> String {
        match self {
            Self::ClearedReplacing => {
                format!("cleared interrupted restore mark on {}", prefix.as_str())
            }
            Self::Transition {
                aborted_seq,
                writes_applied,
                sealed_partial: true,
                ..
            } => format!(
                "sealed partial recovery on {} at epoch {aborted_seq} ({writes_applied} writes applied)",
                prefix.as_str()
            ),
            Self::Transition {
                aborted_seq,
                writes_applied,
                sealed_partial: false,
                ..
            } => format!(
                "aborted recovery on {} (epoch {aborted_seq}, {writes_applied} writes applied)",
                prefix.as_str()
            ),
        }
    }
}

fn apply_abort_to_store(
    store: &RedbStorage,
    prefix: &CanonicalPath,
    mark: Option<MasterRecoveryMark>,
    policy: AbortPolicy,
) -> Result<AbortOutcome, RecoveryControlError> {
    let Some(MasterRecoveryMark::Recovering {
        seq,
        epoch_id,
        writes_applied,
        previous_sealed,
        ..
    }) = mark
    else {
        if matches!(mark, Some(MasterRecoveryMark::Replacing { .. })) {
            store
                .delete_recovery_mark(prefix)
                .map_err(MasterError::index)?;
            return Ok(AbortOutcome::ClearedReplacing);
        }
        return Err(RecoveryControlError::NotRecovering(
            prefix.as_str().to_string(),
        ));
    };

    let has_matching_intent = store
        .recovery_intent(prefix)
        .map_err(MasterError::index)?
        .is_some_and(|intent| intent.epoch_id == epoch_id);
    let effective_writes = if has_matching_intent {
        writes_applied.max(1)
    } else {
        writes_applied
    };

    if effective_writes > 0 && policy == AbortPolicy::CleanOnly {
        return Err(RecoveryControlError::PartialAbortNeedsPolicy {
            prefix: prefix.as_str().to_string(),
            writes: effective_writes,
        });
    }

    if effective_writes > 0 && policy == AbortPolicy::SealPartial {
        let sealed_root = index::subtree_root_opt(store, &CheckoutId::master(), prefix)
            .map_err(MasterError::index)?;
        let sealed = SealedEpoch {
            seq,
            epoch_id,
            sealed_root,
            sealed_at_unix: unix_now(),
        };
        store
            .seal_recovery_epoch(prefix, &sealed, None)
            .map_err(MasterError::index)?;
        return Ok(AbortOutcome::Transition {
            aborted_seq: seq,
            aborted_epoch_id: epoch_id,
            writes_applied: effective_writes,
            next_sealed: Some(sealed),
            sealed_partial: true,
        });
    }

    match &previous_sealed {
        Some(prev) => store
            .put_recovery_mark(prefix, &MasterRecoveryMark::Sealed(prev.clone()))
            .map_err(MasterError::index)?,
        None => store
            .delete_recovery_mark(prefix)
            .map_err(MasterError::index)?,
    }
    Ok(AbortOutcome::Transition {
        aborted_seq: seq,
        aborted_epoch_id: epoch_id,
        writes_applied: effective_writes,
        next_sealed: previous_sealed,
        sealed_partial: false,
    })
}

/// Abort an active recovery (or clear an interrupted offline restore mark) directly
/// in `store` while the master daemon is stopped.
pub fn abort_recovery_offline(
    store: &RedbStorage,
    prefix: &CanonicalPath,
    policy: AbortPolicy,
) -> Result<String, RecoveryControlError> {
    let mark = store.recovery_mark(prefix).map_err(MasterError::index)?;
    Ok(apply_abort_to_store(store, prefix, mark, policy)?.message(prefix))
}

/// Build recovery status views directly from a persisted master index while offline.
pub fn offline_recovery_status(
    cfg: &LoadedMaster,
    store: &RedbStorage,
) -> Result<Vec<MasterRecoveryView>, MasterError> {
    let marks = store
        .recovery_marks()
        .map_err(MasterError::index)?
        .into_iter()
        .collect();
    let persisted = store.list_slave_epochs().map_err(MasterError::index)?;
    Ok(build_master_views(cfg, &marks, &persisted, None))
}

impl Master {
    pub(super) fn check_steady_write_failure(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        paths: &[&CanonicalPath],
    ) -> Option<TransferFailure> {
        for (prefix, mark) in &self.recovery.marks {
            if !paths.iter().any(|path| prefixes_overlap(prefix, path)) {
                continue;
            }
            match mark {
                MasterRecoveryMark::Recovering { .. } | MasterRecoveryMark::Replacing { .. } => {
                    return Some(TransferFailure::RecoveryInProgress);
                }
                MasterRecoveryMark::Sealed(sealed)
                    if !self
                        .recovery
                        .is_cleared(slave, checkout, prefix, sealed.epoch_id, sealed.seq) =>
                {
                    return Some(TransferFailure::EpochUnapplied);
                }
                MasterRecoveryMark::Sealed(_) => {}
            }
        }
        None
    }

    pub(super) fn check_recovery_source_write_failure(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        epoch_id: EpochId,
        path: &CanonicalPath,
    ) -> Result<CanonicalPath, TransferFailure> {
        for (prefix, mark) in &self.recovery.marks {
            let MasterRecoveryMark::Recovering {
                epoch_id: active_id,
                source_slave,
                source_checkout,
                token,
                ..
            } = mark
            else {
                continue;
            };
            if *active_id != epoch_id {
                continue;
            }
            if source_slave != slave.as_str() || source_checkout != checkout.as_str() {
                return Err(TransferFailure::Other {
                    code: "recovery_not_authorized".into(),
                    message: format!(
                        "{}:{} is not the recovery source for {}",
                        slave.as_str(),
                        checkout.as_str(),
                        prefix.as_str()
                    ),
                });
            }
            if !prefix.covers(path) {
                return Err(TransferFailure::Other {
                    code: "outside_recovery_prefix".into(),
                    message: format!(
                        "{} is outside recovery prefix {}",
                        path.as_str(),
                        prefix.as_str()
                    ),
                });
            }
            if !self
                .recovery
                .claim_matches(slave, checkout, prefix, token.as_deref())
            {
                return Err(TransferFailure::Other {
                    code: "recovery_not_authorized".into(),
                    message: format!("missing matching recovery claim for {}", prefix.as_str()),
                });
            }
            return Ok(prefix.clone());
        }
        Err(TransferFailure::Other {
            code: "recovery_not_authorized".into(),
            message: format!("no active recovery matching epoch {}", epoch_id.short_hex()),
        })
    }

    pub(super) fn path_under_active_recovery(&self, path: &CanonicalPath) -> bool {
        self.recovery.has_active_overlapping(path)
    }

    pub(super) fn note_central_change(&mut self, changed_path: &CanonicalPath) {
        self.recovery.note_central_change(changed_path);
    }

    pub(super) fn recovery_entries_for_slave(
        &self,
        slave: &SlaveId,
        checkouts: &HashMap<CheckoutName, CanonicalPath>,
    ) -> Vec<RecoveryEntry> {
        self.recovery
            .marks
            .iter()
            .filter(|(prefix, _)| checkouts.values().any(|c| prefixes_overlap(c, prefix)))
            .filter_map(|(prefix, mark)| match mark {
                MasterRecoveryMark::Recovering {
                    seq,
                    epoch_id,
                    source_slave,
                    source_checkout,
                    token,
                    ..
                } => {
                    let ck = CheckoutName::new(source_checkout.as_str());
                    let granted = source_slave == slave.as_str()
                        && checkouts.get(&ck).is_some_and(|c| c.covers(prefix))
                        && self
                            .recovery
                            .claim_matches(slave, &ck, prefix, token.as_deref());
                    Some(RecoveryEntry::recovering(
                        prefix.clone(),
                        *epoch_id,
                        *seq,
                        granted.then(|| source_checkout.clone()),
                    ))
                }
                MasterRecoveryMark::Sealed(s) => Some(RecoveryEntry::sealed(prefix.clone(), s)),
                MasterRecoveryMark::Replacing { .. } => None,
            })
            .collect()
    }

    pub(super) fn on_epoch_report(
        &mut self,
        peer: [u8; 32],
        checkouts: Vec<CheckoutEpochReport>,
        claims: Vec<RecoveryClaim>,
    ) -> Result<Reply, MasterError> {
        let Some(slave) = self.roster.slave_of(&peer).cloned() else {
            return Ok(Reply::Send(ProtocolMessage::error(
                "not_subscribed",
                "no live session for this key",
            )));
        };

        for report in checkouts {
            let ck = CheckoutName::new(&report.checkout_id);
            let Some(central) = self.roster.checkout_central(&peer, &ck).cloned() else {
                continue;
            };
            let key = (slave.clone(), ck.clone());
            if report.quarantined_prefixes.is_empty() {
                self.recovery.session_quarantined.remove(&key);
            } else {
                self.recovery
                    .session_quarantined
                    .insert(key, report.quarantined_prefixes.into_iter().collect());
            }
            for entry in report.applied {
                let Some(MasterRecoveryMark::Sealed(sealed)) =
                    self.recovery.marks.get(&entry.prefix)
                else {
                    continue;
                };
                if !prefixes_overlap(&central, &entry.prefix)
                    || sealed.epoch_id != entry.epoch_id
                    || sealed.seq != entry.seq
                {
                    continue;
                }
                let persisted = self
                    .store
                    .slave_epoch(slave.as_str(), ck.as_str(), &entry.prefix)
                    .map_err(MasterError::index)?;
                if persisted.is_some_and(|r| r.epoch_id == sealed.epoch_id && r.seq == sealed.seq) {
                    self.recovery.mark_cleared(
                        slave.clone(),
                        ck.clone(),
                        entry.prefix,
                        sealed.epoch_id,
                        sealed.seq,
                    );
                }
            }
        }

        self.recovery.active_claims.retain(|(s, _), _| s != &slave);
        let mut newly_granted = Vec::new();
        for claim in claims {
            let ck = CheckoutName::new(&claim.checkout_id);
            if !self
                .roster
                .checkout_central(&peer, &ck)
                .is_some_and(|c| c.covers(&claim.prefix))
            {
                continue;
            }
            let prefix = claim.prefix.clone();
            self.recovery
                .active_claims
                .insert((slave.clone(), ck.clone()), claim);
            if let Some(MasterRecoveryMark::Recovering {
                seq,
                epoch_id,
                source_slave,
                source_checkout,
                token,
                ..
            }) = self.recovery.marks.get(&prefix).cloned()
            {
                if source_slave == slave.as_str()
                    && source_checkout == ck.as_str()
                    && self
                        .recovery
                        .claim_matches(&slave, &ck, &prefix, token.as_deref())
                {
                    self.survey_prefix_for_recovery(&prefix)?;
                    newly_granted.push(RecoveryEntry::recovering(
                        prefix,
                        epoch_id,
                        seq,
                        Some(source_checkout),
                    ));
                }
            }
        }

        Ok(if newly_granted.is_empty() {
            Reply::Quiet
        } else {
            Reply::Send(ProtocolMessage::RecoveryState {
                entries: newly_granted,
            })
        })
    }

    /// Persist a durable write intent before the first destructive recovery
    /// write (`writes_applied == 0`) touches central disk. Returns `true` if
    /// this call wrote a new intent (so a non-mutating `Diverged` outcome can
    /// clear it again).
    pub(super) fn persist_recovery_intent_if_clean(
        &self,
        authority: &WriteAuthority,
        path: &CanonicalPath,
    ) -> Result<bool, MasterError> {
        let WriteAuthority::Recovery { epoch_id, prefix } = authority else {
            return Ok(false);
        };
        let is_clean = matches!(
            self.recovery.marks.get(prefix),
            Some(MasterRecoveryMark::Recovering {
                epoch_id: active_id,
                writes_applied: 0,
                ..
            }) if active_id == epoch_id
        );
        if !is_clean {
            return Ok(false);
        }
        if self
            .store
            .recovery_intent(prefix)
            .map_err(MasterError::index)?
            .is_some_and(|existing| existing.epoch_id == *epoch_id)
        {
            return Ok(false);
        }
        let intent = RecoveryWriteIntent {
            epoch_id: *epoch_id,
            path: path.clone(),
        };
        self.store
            .put_recovery_intent(prefix, &intent)
            .map_err(MasterError::index)?;
        Ok(true)
    }

    /// Clear a write intent persisted by [`Self::persist_recovery_intent_if_clean`]
    /// when `apply::mutate` returned `Diverged` without touching disk.
    pub(super) fn clear_recovery_intent_if_clean(
        &self,
        authority: &WriteAuthority,
        wrote_intent: bool,
    ) -> Result<(), MasterError> {
        if !wrote_intent {
            return Ok(());
        }
        if let WriteAuthority::Recovery { epoch_id, prefix } = authority {
            let is_clean = matches!(
                self.recovery.marks.get(prefix),
                Some(MasterRecoveryMark::Recovering {
                    epoch_id: active_id,
                    writes_applied: 0,
                    ..
                }) if active_id == epoch_id
            );
            if is_clean {
                self.store
                    .delete_recovery_intent(prefix)
                    .map_err(MasterError::index)?;
            }
        }
        Ok(())
    }

    /// Resolve any durable recovery write intents left behind by a crash
    /// between a central filesystem mutation and its redb commit. Runs during
    /// [`Master::open`] before `rescan()`.
    pub(super) fn resolve_recovery_intents(&mut self) -> Result<(), MasterError> {
        let intents = self
            .store
            .list_recovery_intents()
            .map_err(MasterError::index)?;
        for (prefix, intent) in intents {
            let matches_active = matches!(
                self.recovery.marks.get(&prefix),
                Some(MasterRecoveryMark::Recovering { epoch_id, .. })
                    if *epoch_id == intent.epoch_id
            );
            if !matches_active {
                self.store
                    .delete_recovery_intent(&prefix)
                    .map_err(MasterError::index)?;
                continue;
            }

            let (missing_ancestors, leaf_change_meta, apply_leaf_change) =
                if prefix.covers(&intent.path) {
                    let host = confine_host(&self.central_root, &intent.path)?;
                    match meta::observe_path(&host).map_err(MasterError::io(&host))? {
                        Observation::Present(verified) => {
                            let observed = verified.into_inner();
                            let ancestors = self.collect_missing_ancestors(&intent.path)?;
                            (ancestors, Some(observed), true)
                        }
                        Observation::Absent => {
                            let remove = intent.path.as_str() != "/";
                            (Vec::new(), None, remove)
                        }
                        Observation::Unreadable => (Vec::new(), None, false),
                    }
                } else {
                    (Vec::new(), None, false)
                };

            let mut changes: Vec<index::LeafChange<'_>> =
                Vec::with_capacity(missing_ancestors.len() + usize::from(apply_leaf_change));
            for (dir, found) in &missing_ancestors {
                changes.push(index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }
            if apply_leaf_change {
                changes.push(index::LeafChange {
                    path: &intent.path,
                    meta: leaf_change_meta.as_ref(),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }

            let updated_mark = index::commit_leaves_with_hook(
                &self.store,
                &CheckoutId::master(),
                changes.iter().copied(),
                |batch| batch.ensure_recovery_dirty_and_clear_intent(&prefix, intent.epoch_id),
            )
            .map_err(MasterError::index)?;
            if let Some(mark) = updated_mark {
                self.recovery.marks.insert(prefix.clone(), mark);
            }
            log::warn!(
                "resolved recovery write intent for {} under {} (epoch {})",
                intent.path.as_str(),
                prefix.as_str(),
                intent.epoch_id.short_hex(),
            );
        }
        Ok(())
    }

    pub(super) fn on_recovery_root_report(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        root: Option<SubtreeRoot>,
        rescan_complete: bool,
    ) -> Result<MasterStep, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(MasterStep::Reply(Reply::Send(msg))),
        };
        let master_root = index::subtree_root_opt(&self.store, &CheckoutId::master(), &path)
            .map_err(MasterError::index)?;
        let root_ack = |matched, current_root: Option<SubtreeRoot>| ProtocolMessage::RootAck {
            checkout_id: checkout_id.clone(),
            path: path.clone(),
            matched,
            master_root: current_root.unwrap_or_else(|| empty_dir_node().into()),
        };

        let Some((prefix, mark)) = self
            .recovery
            .marks
            .iter()
            .find(|(_, m)| m.epoch_id() == epoch_id)
            .map(|(p, m)| (p.clone(), m.clone()))
        else {
            let matched = roots_match_for_checkout(&session.central, &path, root, master_root);
            return Ok(MasterStep::Reply(Reply::Send(root_ack(
                matched,
                master_root,
            ))));
        };

        match mark {
            MasterRecoveryMark::Recovering {
                source_slave,
                source_checkout,
                token,
                ..
            } => {
                let is_source = source_slave == session.slave.as_str()
                    && source_checkout == checkout.as_str()
                    && path == prefix
                    && self.recovery.claim_matches(
                        &session.slave,
                        &checkout,
                        &prefix,
                        token.as_deref(),
                    );
                if !is_source
                    || !rescan_complete
                    || self.has_outstanding_work_overlapping(&prefix)
                    || root != master_root
                {
                    return Ok(MasterStep::Reply(Reply::Send(root_ack(false, master_root))));
                }
                let verify_gen = self.recovery.change_gen_for(&prefix);
                Ok(MasterStep::VerifyRecoverySeal(SealVerifyJob {
                    peer,
                    checkout_id,
                    epoch_id,
                    path,
                    prefix,
                    reported_root: root,
                    central_root: self.central_root.clone(),
                    verify_gen,
                }))
            }
            MasterRecoveryMark::Replacing { .. } => {
                Ok(MasterStep::Reply(Reply::Send(root_ack(false, master_root))))
            }
            MasterRecoveryMark::Sealed(sealed) => {
                if !rescan_complete
                    || !roots_match_for_checkout(&session.central, &path, root, master_root)
                {
                    return Ok(MasterStep::Reply(Reply::Send(root_ack(false, master_root))));
                }

                let now = unix_now();
                let candidates: Vec<(CanonicalPath, SealedEpoch)> = self
                    .recovery
                    .marks
                    .iter()
                    .filter_map(|(ep_prefix, ep_mark)| match ep_mark {
                        MasterRecoveryMark::Sealed(s)
                            if (path.covers(ep_prefix)
                                || (path == session.central
                                    && ep_prefix.covers(&session.central)))
                                && !(ep_prefix == &prefix && s.epoch_id != sealed.epoch_id) =>
                        {
                            Some((ep_prefix.clone(), s.clone()))
                        }
                        _ => None,
                    })
                    .collect();

                let mut cleared = Vec::with_capacity(candidates.len());
                for (ep_prefix, ep_sealed) in candidates {
                    self.store
                        .put_slave_epoch(
                            session.slave.as_str(),
                            checkout.as_str(),
                            &ep_prefix,
                            SlaveEpochRecord {
                                epoch_id: ep_sealed.epoch_id,
                                seq: ep_sealed.seq,
                                converged_at_unix: now,
                            },
                        )
                        .map_err(MasterError::index)?;
                    self.recovery.mark_cleared(
                        session.slave.clone(),
                        checkout.clone(),
                        ep_prefix.clone(),
                        ep_sealed.epoch_id,
                        ep_sealed.seq,
                    );
                    if let Some(q) = self
                        .recovery
                        .session_quarantined
                        .get_mut(&(session.slave.clone(), checkout.clone()))
                    {
                        q.remove(&ep_prefix);
                    }
                    cleared.push(ClearedEpoch {
                        prefix: ep_prefix,
                        epoch_id: ep_sealed.epoch_id,
                        seq: ep_sealed.seq,
                    });
                }

                let ack = root_ack(true, master_root);
                Ok(MasterStep::Reply(if cleared.is_empty() {
                    Reply::Send(ack)
                } else {
                    Reply::SendMany(vec![
                        ProtocolMessage::EpochCleared {
                            checkout_id,
                            epochs: cleared,
                        },
                        ack,
                    ])
                }))
            }
        }
    }

    /// Settle the result of an off-actor [`SealVerifyJob::run`] back on the
    /// master actor. Refuses to seal (and avoids reconciling a torn manifest)
    /// whenever the off-actor verification observed concurrent disk changes,
    /// the per-prefix central change generation advanced, or overlapping work
    /// started while off-actor verification ran.
    pub fn finish_verify_recovery_seal(
        &mut self,
        outcome: SealVerifyOutcome,
    ) -> Result<Reply, MasterError> {
        let peer = outcome.peer;
        let reply = self.finish_verify_recovery_seal_inner(outcome)?;
        let slave = self.status_slave(&peer);
        self.record_reply(slave.as_deref(), &reply);
        Ok(reply)
    }

    fn finish_verify_recovery_seal_inner(
        &mut self,
        outcome: SealVerifyOutcome,
    ) -> Result<Reply, MasterError> {
        let (session, checkout) =
            match self.check_session_path(&outcome.peer, &outcome.checkout_id, &outcome.path, false)
            {
                Ok(pair) => pair,
                Err(msg) => {
                    return Ok(if self.roster.slave_of(&outcome.peer).is_none() {
                        Reply::Quiet
                    } else {
                        Reply::Send(msg)
                    });
                }
            };
        let master_root = index::subtree_root_opt(&self.store, &CheckoutId::master(), &outcome.path)
            .map_err(MasterError::index)?;
        let root_ack = |matched, current_root: Option<SubtreeRoot>| ProtocolMessage::RootAck {
            checkout_id: outcome.checkout_id.clone(),
            path: outcome.path.clone(),
            matched,
            master_root: current_root.unwrap_or_else(|| empty_dir_node().into()),
        };

        let still_active_source = match self.recovery.marks.get(&outcome.prefix) {
            Some(MasterRecoveryMark::Recovering {
                epoch_id,
                source_slave,
                source_checkout,
                token,
                ..
            }) => {
                *epoch_id == outcome.epoch_id
                    && source_slave == session.slave.as_str()
                    && source_checkout == checkout.as_str()
                    && outcome.path == outcome.prefix
                    && self.recovery.claim_matches(
                        &session.slave,
                        &checkout,
                        &outcome.prefix,
                        token.as_deref(),
                    )
            }
            _ => false,
        };
        if !still_active_source {
            return Ok(Reply::Send(root_ack(false, master_root)));
        }

        if outcome.concurrent_change
            || self.recovery.change_gen_for(&outcome.prefix) != outcome.verify_gen
            || self.has_outstanding_work_overlapping(&outcome.prefix)
        {
            return Ok(Reply::Send(root_ack(false, master_root)));
        }

        if outcome.prefix_unverifiable {
            self.invalidate_hash_prefix(&outcome.prefix);
            return Ok(Reply::Send(root_ack(false, master_root)));
        }

        // On-actor pre-seal barrier: re-verify Pass-1 directory/leaf metadata
        // and directory entries immediately before reconciling or committing
        // `Sealed`, closing any window between `SealVerifyJob::run()` finishing
        // off-actor and settlement arriving on the actor (including queued
        // watcher events not yet delivered).
        if recheck_seal_snapshots(
            &self.central_root,
            &outcome.prefix,
            outcome.prefix_absent,
            &outcome.dir_snapshots,
            &outcome.leaf_snapshots,
        ) {
            self.note_central_change(&outcome.prefix);
            return Ok(Reply::Send(root_ack(false, master_root)));
        }

        let verifiable = self.reconcile_seal_manifest(
            &outcome.prefix,
            &outcome.disk_manifest,
            outcome.saw_unverifiable,
        )?;
        let actual_root =
            index::subtree_root_opt(&self.store, &CheckoutId::master(), &outcome.prefix)
                .map_err(MasterError::index)?;
        if !verifiable || actual_root != outcome.reported_root {
            return Ok(Reply::Send(root_ack(false, actual_root)));
        }

        self.seal_active_recovery(&outcome.prefix, actual_root)?;
        Ok(Reply::Send(root_ack(true, actual_root)))
    }

    fn seal_active_recovery(
        &mut self,
        prefix: &CanonicalPath,
        sealed_root: Option<SubtreeRoot>,
    ) -> Result<SealedEpoch, MasterError> {
        let Some(MasterRecoveryMark::Recovering {
            seq,
            epoch_id,
            source_slave,
            source_checkout,
            ..
        }) = self.recovery.marks.get(prefix).cloned()
        else {
            return Err(MasterError::InvalidRecovery(format!(
                "no active recovery at {}",
                prefix.as_str()
            )));
        };
        let sealed = SealedEpoch {
            seq,
            epoch_id,
            sealed_root,
            sealed_at_unix: unix_now(),
        };
        self.store
            .seal_recovery_epoch(
                prefix,
                &sealed,
                Some((source_slave.as_str(), source_checkout.as_str())),
            )
            .map_err(MasterError::index)?;

        self.recovery.marks.retain(|other_prefix, other_mark| {
            !(other_prefix != prefix
                && prefix.covers(other_prefix)
                && matches!(other_mark, MasterRecoveryMark::Sealed(s) if s.seq < sealed.seq))
        });
        self.recovery
            .marks
            .insert(prefix.clone(), MasterRecoveryMark::Sealed(sealed.clone()));
        self.recovery.change_gen.remove(prefix);
        self.recovery.last_observed.remove(prefix);

        let src_slave = SlaveId::new(source_slave);
        let src_ck = CheckoutName::new(source_checkout);
        self.recovery
            .active_claims
            .remove(&(src_slave.clone(), src_ck.clone()));
        self.recovery.mark_cleared(
            src_slave,
            src_ck,
            prefix.clone(),
            sealed.epoch_id,
            sealed.seq,
        );

        let entry = RecoveryEntry::sealed(prefix.clone(), &sealed);
        self.broadcast_recovery_entries(prefix, |_| vec![entry.clone()]);
        log::info!(
            "recovery sealed {} epoch={} ({})",
            prefix.as_str(),
            sealed.seq,
            sealed.epoch_id.short_hex()
        );
        Ok(sealed)
    }

    fn broadcast_recovery_entries(
        &mut self,
        prefix: &CanonicalPath,
        build: impl Fn(&SlaveId) -> Vec<RecoveryEntry>,
    ) {
        let targets: Vec<SlaveId> = self
            .roster
            .by_slave
            .iter()
            .filter(|(_, live)| {
                live.checkouts
                    .values()
                    .any(|central| prefixes_overlap(central, prefix))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for slave_id in targets {
            let entries = build(&slave_id);
            self.roster
                .push_priority(&slave_id, ProtocolMessage::RecoveryState { entries });
        }
    }

    pub(super) fn has_outstanding_work_overlapping(&self, prefix: &CanonicalPath) -> bool {
        if self
            .pending
            .values()
            .any(|entry| prefixes_overlap(prefix, &entry.path))
        {
            return true;
        }
        if self
            .active_bulks
            .values()
            .any(|path| prefixes_overlap(prefix, path))
        {
            return true;
        }
        self.active_hash_gen.keys().any(|key| match key {
            HashKey::Central(path) => prefixes_overlap(prefix, path),
            HashKey::Checkout { .. } => false,
        })
    }

    /// Reconcile a consistent off-actor `disk_manifest` against the current
    /// master index under `prefix`, returning `true` iff every entry under
    /// `prefix` was verifiable.
    fn reconcile_seal_manifest(
        &mut self,
        prefix: &CanonicalPath,
        disk_manifest: &BTreeMap<CanonicalPath, meta::VerifiedMetadata>,
        mut saw_unverifiable: bool,
    ) -> Result<bool, MasterError> {
        let ck = CheckoutId::master();
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = self
            .store
            .range_meta(&ck, prefix)
            .map_err(MasterError::index)?
            .into_iter()
            .collect();

        let mut rows: Vec<(CanonicalPath, Option<FileMetadata>)> = Vec::new();
        for path in indexed.keys().filter(|p| !disk_manifest.contains_key(*p)) {
            if path.as_str() == "/" {
                continue;
            }
            if path
                .ancestors()
                .any(|anc| disk_manifest.get(&anc).is_some_and(|v| !v.is_dir()))
            {
                rows.push((path.clone(), None));
                continue;
            }
            match resolve_prefix_root(&self.central_root, path)? {
                PrefixRootState::Absent => rows.push((path.clone(), None)),
                PrefixRootState::Unverifiable => {
                    saw_unverifiable = true;
                }
                PrefixRootState::Ready(host) => {
                    match meta::probe_presence(&host).map_err(MasterError::io(&host))? {
                        PathPresence::Gone => rows.push((path.clone(), None)),
                        PathPresence::Here | PathPresence::Unreadable => {
                            saw_unverifiable = true;
                        }
                    }
                }
            }
        }

        let mut missing_ancestors: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        let mut collected_ancestors = false;
        for (path, verified) in disk_manifest {
            let matches_indexed = indexed
                .get(path)
                .is_some_and(|cur| apply::ExpectedEntry::from_meta(cur).matches(verified));
            if !matches_indexed {
                if !collected_ancestors {
                    missing_ancestors = self.collect_missing_ancestors(prefix)?;
                    collected_ancestors = true;
                }
                rows.push((path.clone(), Some(verified.as_meta().clone())));
            }
        }

        if !missing_ancestors.is_empty() || !rows.is_empty() {
            let mut changes: Vec<index::LeafChange<'_>> =
                Vec::with_capacity(missing_ancestors.len() + rows.len());
            for (dir, found) in &missing_ancestors {
                changes.push(index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }
            for (path, meta) in &rows {
                changes.push(index::LeafChange {
                    path,
                    meta: meta.as_ref(),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }
            self.write_indexes(changes)?;
        }
        self.recovery.seed_observed(
            prefix,
            disk_manifest
                .iter()
                .map(|(p, v)| (p.clone(), v.as_meta().clone()))
                .collect(),
        );
        self.invalidate_hash_prefix(prefix);
        Ok(!saw_unverifiable)
    }

    pub(super) fn seed_active_recovery_observations(&mut self) -> Result<(), MasterError> {
        let prefixes = self.recovery.active_recovering_prefixes();
        for prefix in prefixes {
            self.seed_observed_from_index(&prefix)?;
        }
        Ok(())
    }

    fn seed_observed_from_index(&mut self, prefix: &CanonicalPath) -> Result<(), MasterError> {
        let entries: ObservedTree = self
            .store
            .range_meta(&CheckoutId::master(), prefix)
            .map_err(MasterError::index)?
            .into_iter()
            .collect();
        self.recovery.seed_observed(prefix, entries);
        Ok(())
    }

    /// Pre-commit: collect any ancestor directories under `prefix` that are not
    /// yet tracked in `last_observed[prefix]` and not already present in
    /// `missing_ancestors`. Runs BEFORE `ValidatedMutation::commit_with` so
    /// post-commit bookkeeping performs zero filesystem or database I/O.
    pub(super) fn collect_recovery_ancestors(
        &self,
        prefix: &CanonicalPath,
        path: &CanonicalPath,
        missing_ancestors: &[(CanonicalPath, FileMetadata)],
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, MasterError> {
        let mut extra_ancestors: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for anc in path.ancestors() {
            if prefix.covers(&anc)
                && !self.recovery.has_observed_dir(prefix, &anc)
                && !missing_ancestors.iter().any(|(d, _)| d == &anc)
            {
                if let Some(indexed) = self.meta(&anc)? {
                    if indexed.is_dir() {
                        extra_ancestors.push((anc, indexed));
                        continue;
                    }
                }
                let host = confine_host(&self.central_root, &anc)?;
                if let Some(found) =
                    meta::collect_from_path(&host).map_err(MasterError::io(&host))?
                {
                    extra_ancestors.push((anc, found));
                }
            }
        }
        Ok(extra_ancestors)
    }

    /// Post-commit (strictly infallible): update in-memory `last_observed` for
    /// a committed recovery write using pre-collected ancestor metadata.
    pub(super) fn record_recovery_write(
        &mut self,
        prefix: &CanonicalPath,
        path: &CanonicalPath,
        new: &FileMetadata,
        ancestors: &[(CanonicalPath, FileMetadata)],
    ) {
        self.recovery.record_write(prefix, path, new, ancestors);
    }

    fn survey_prefix_for_recovery(&mut self, prefix: &CanonicalPath) -> Result<(), MasterError> {
        let root_host = canonical_to_host(&self.central_root, prefix);
        let ck = CheckoutId::master();
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = self
            .store
            .range_meta(&ck, prefix)
            .map_err(MasterError::index)?
            .into_iter()
            .collect();
        let mut live = BTreeMap::new();
        if let Some(meta) = collect_path_full(&root_host, indexed.get(prefix))? {
            let is_dir = meta.is_dir();
            live.insert(prefix.clone(), meta);
            if is_dir {
                crate::crawl::walk_children(
                    &self.central_root,
                    &CanonicalPath::root(),
                    prefix,
                    true,
                    true,
                    true,
                    |p, err| MasterError::io(p)(err),
                    MasterError::from,
                    |child, host_child| {
                        let Some(meta) = collect_path_full(&host_child, indexed.get(&child))?
                        else {
                            return Ok(false);
                        };
                        let descend = meta.is_dir();
                        live.insert(child, meta);
                        Ok(descend)
                    },
                )?;
            }
        }

        let mut rows: Vec<(CanonicalPath, Option<FileMetadata>)> = Vec::new();
        for path in indexed.keys().filter(|p| !live.contains_key(*p)) {
            let host = canonical_to_host(&self.central_root, path);
            if meta::probe_presence(&host).map_err(MasterError::io(&host))? == PathPresence::Gone {
                rows.push((path.clone(), None));
            }
        }
        for (path, found) in &live {
            if indexed.get(path) != Some(found) {
                self.index_ancestors(path)?;
                rows.push((path.clone(), Some(found.clone())));
            }
        }
        if !rows.is_empty() {
            let changes = rows.iter().map(|(path, meta)| index::LeafChange {
                path,
                meta: meta.as_ref(),
                last_synced: index::LastSynced::AdoptLeaf,
            });
            self.write_indexes(changes)?;
        }
        self.recovery
            .seed_observed(prefix, ObservedTree::from_map(live));
        self.invalidate_hash_prefix(prefix);
        self.note_central_change(prefix);
        Ok(())
    }

    pub fn start_recovery(
        &mut self,
        req: StartRecoveryRequest,
    ) -> Result<StartRecoveryOutcome, RecoveryControlError> {
        if let Some(token) = &req.token {
            if !valid_token(token) {
                return Err(RecoveryControlError::InvalidToken(token.clone()));
            }
        }
        let Some(acl) = self.cfg.acl_for_id(&req.source_slave) else {
            return Err(RecoveryControlError::UnknownSlave(req.source_slave));
        };
        if !acl.allows_central(&req.prefix) {
            return Err(RecoveryControlError::PrefixNotAllowed {
                slave: req.source_slave,
                prefix: req.prefix.as_str().to_string(),
            });
        }

        let source_slave_id = SlaveId::new(&req.source_slave);
        let source_ck_name = CheckoutName::new(&req.source_checkout);
        if let Some(central) = self
            .roster
            .by_slave
            .get(&source_slave_id)
            .and_then(|live| live.checkouts.get(&source_ck_name))
        {
            if !central.covers(&req.prefix) {
                return Err(RecoveryControlError::CheckoutDoesNotCover {
                    slave: req.source_slave,
                    checkout: req.source_checkout,
                    central: central.as_str().to_string(),
                    prefix: req.prefix.as_str().to_string(),
                });
            }
        }

        let overlapping: Vec<CanonicalPath> = self
            .recovery
            .marks
            .iter()
            .filter(|(p, m)| m.is_recovering() && prefixes_overlap(p, &req.prefix))
            .map(|(p, _)| p.clone())
            .collect();
        if !overlapping.is_empty() {
            if !req.replace {
                return Err(RecoveryControlError::OverlappingActive(
                    overlapping[0].as_str().to_string(),
                ));
            }
            for old_prefix in overlapping {
                let _ = self.abort_recovery(&old_prefix, AbortPolicy::ResumeSteady)?;
            }
        }

        let previous_sealed = match self.recovery.marks.get(&req.prefix) {
            Some(MasterRecoveryMark::Sealed(s)) => Some(s.clone()),
            _ => None,
        };
        let epoch_id = EpochId::random();
        let mark = self
            .store
            .allocate_recovery_mark(&req.prefix, |seq| MasterRecoveryMark::Recovering {
                seq,
                epoch_id,
                source_slave: req.source_slave.clone(),
                source_checkout: req.source_checkout.clone(),
                token: req.token.clone(),
                writes_applied: 0,
                previous_sealed,
                started_at_unix: unix_now(),
            })
            .map_err(MasterError::index)?;
        let seq = mark.seq();
        self.recovery.marks.insert(req.prefix.clone(), mark);
        self.recovery.change_gen.remove(&req.prefix);
        self.recovery.last_observed.remove(&req.prefix);
        self.invalidate_hash_prefix(&req.prefix);

        let source_peer = self.roster.peer_of(&source_slave_id);
        self.retain_pending(|(peer, _), entry| {
            !prefixes_overlap(&req.prefix, &entry.path)
                || (source_peer == Some(*peer) && entry.checkout_id == source_ck_name.as_str())
        });

        let source_already_armed = self
            .roster
            .by_slave
            .get(&source_slave_id)
            .and_then(|live| live.checkouts.get(&source_ck_name))
            .is_some_and(|central| central.covers(&req.prefix))
            && self.recovery.claim_matches(
                &source_slave_id,
                &source_ck_name,
                &req.prefix,
                req.token.as_deref(),
            );
        if source_already_armed {
            self.survey_prefix_for_recovery(&req.prefix)?;
        } else {
            self.seed_observed_from_index(&req.prefix)?;
        }

        self.broadcast_recovery_entries(&req.prefix, |slave_id| {
            let granted = source_already_armed && slave_id == &source_slave_id;
            vec![RecoveryEntry::recovering(
                req.prefix.clone(),
                epoch_id,
                seq,
                granted.then(|| req.source_checkout.clone()),
            )]
        });

        log::info!(
            "recovery started {} epoch={seq} ({}) source={}:{} armed={source_already_armed}",
            req.prefix.as_str(),
            epoch_id.short_hex(),
            req.source_slave,
            req.source_checkout,
        );
        let view = self
            .recovery_status()
            .into_iter()
            .find(|v| v.prefix == req.prefix)
            .expect("inserted recovery view");
        Ok(StartRecoveryOutcome {
            view,
            source_already_armed,
        })
    }

    pub fn abort_recovery(
        &mut self,
        prefix: &CanonicalPath,
        policy: AbortPolicy,
    ) -> Result<String, RecoveryControlError> {
        let mark = match self.recovery.marks.get(prefix).cloned() {
            Some(m @ MasterRecoveryMark::Recovering { .. }) => Some(m),
            _ => self.store.recovery_mark(prefix).map_err(MasterError::index)?,
        };
        let outcome = apply_abort_to_store(&self.store, prefix, mark, policy)?;
        self.invalidate_hash_prefix(prefix);
        self.recovery.change_gen.remove(prefix);
        self.recovery.last_observed.remove(prefix);
        match &outcome {
            AbortOutcome::ClearedReplacing => {
                self.recovery.marks.remove(prefix);
            }
            AbortOutcome::Transition {
                aborted_seq,
                aborted_epoch_id,
                writes_applied,
                next_sealed,
                sealed_partial,
            } => {
                self.retain_pending(|_, row| {
                    !matches!(
                        row.extra.authority,
                        WriteAuthority::Recovery { epoch_id: id, .. } if id == *aborted_epoch_id
                    )
                });
                let mut entries = vec![RecoveryEntry::aborted(
                    prefix.clone(),
                    *aborted_epoch_id,
                    *aborted_seq,
                )];
                match next_sealed {
                    Some(sealed) => {
                        self.recovery
                            .marks
                            .insert(prefix.clone(), MasterRecoveryMark::Sealed(sealed.clone()));
                        entries.push(RecoveryEntry::sealed(prefix.clone(), sealed));
                    }
                    None => {
                        self.recovery.marks.remove(prefix);
                    }
                }
                self.broadcast_recovery_entries(prefix, |_| entries.clone());
                if *sealed_partial {
                    log::warn!(
                        "recovery aborted with --seal-partial {} epoch={aborted_seq} ({writes_applied} writes)",
                        prefix.as_str(),
                    );
                } else {
                    log::info!(
                        "recovery aborted {} epoch={aborted_seq} writes_applied={writes_applied}",
                        prefix.as_str(),
                    );
                }
            }
        }
        Ok(outcome.message(prefix))
    }

    pub fn recovery_status(&self) -> Vec<MasterRecoveryView> {
        let persisted = self.store.list_slave_epochs().unwrap_or_default();
        build_master_views(&self.cfg, &self.recovery.marks, &persisted, Some(self))
    }

    pub fn active_recovery_summary(&self) -> Option<String> {
        self.recovery.active_recovery_summary()
    }
}

fn build_master_views(
    cfg: &LoadedMaster,
    marks: &BTreeMap<CanonicalPath, MasterRecoveryMark>,
    persisted_slaves: &[(String, String, CanonicalPath, SlaveEpochRecord)],
    master: Option<&Master>,
) -> Vec<MasterRecoveryView> {
    marks
        .iter()
        .map(|(prefix, mark)| {
            let pending_bulks = master.map_or(0, |m| {
                m.pending
                    .values()
                    .filter(|entry| prefixes_overlap(prefix, &entry.path))
                    .count()
            });
            let (seq, epoch_id, phase, source_slave, source_checkout, writes_applied) = match mark {
                MasterRecoveryMark::Recovering {
                    seq,
                    epoch_id,
                    source_slave,
                    source_checkout,
                    token,
                    writes_applied,
                    ..
                } => {
                    let armed = master.is_some_and(|m| {
                        let sid = SlaveId::new(source_slave.as_str());
                        let ck = CheckoutName::new(source_checkout.as_str());
                        m.roster.by_slave.contains_key(&sid)
                            && m.recovery
                                .claim_matches(&sid, &ck, prefix, token.as_deref())
                    });
                    let phase = if armed {
                        RecoveryPhaseView::Syncing
                    } else {
                        RecoveryPhaseView::WaitingForSource
                    };
                    (
                        *seq,
                        *epoch_id,
                        phase,
                        Some(source_slave.clone()),
                        Some(source_checkout.clone()),
                        *writes_applied,
                    )
                }
                MasterRecoveryMark::Replacing { seq, epoch_id } => {
                    (*seq, *epoch_id, RecoveryPhaseView::Surveying, None, None, 0)
                }
                MasterRecoveryMark::Sealed(s) => (
                    s.seq,
                    s.epoch_id,
                    RecoveryPhaseView::Sealed,
                    None,
                    None,
                    0,
                ),
            };

            let mut slaves: Vec<SlaveConvergenceView> = cfg
                .slaves()
                .iter()
                .filter(|acl| {
                    acl.allowed_prefixes()
                        .iter()
                        .any(|p| prefixes_overlap(p, prefix))
                })
                .map(|acl| {
                    let sid = SlaveId::new(acl.id());
                    let live = master.and_then(|m| m.roster.by_slave.get(&sid));
                    let connected = live.is_some();
                    let is_source = source_slave.as_deref() == Some(acl.id());
                    let mut cleared_seq = persisted_slaves
                        .iter()
                        .filter(|(s, _, p, _)| s == acl.id() && p == prefix)
                        .map(|(_, _, _, rec)| rec.seq)
                        .max();
                    let (mut quarantined, mut has_overlap, mut all_cleared) =
                        (false, false, connected);
                    if let (Some(m), Some(live)) = (master, live) {
                        for (ck, central) in &live.checkouts {
                            if !prefixes_overlap(central, prefix) {
                                continue;
                            }
                            has_overlap = true;
                            let key = (sid.clone(), ck.clone());
                            quarantined |= m
                                .recovery
                                .session_quarantined
                                .get(&key)
                                .is_some_and(|set| set.contains(prefix));
                            if let Some(&(_, s)) = m
                                .recovery
                                .session_cleared
                                .get(&key)
                                .and_then(|map| map.get(prefix))
                            {
                                cleared_seq = Some(cleared_seq.map_or(s, |c| c.max(s)));
                            }
                            all_cleared &= m.recovery.is_cleared(&sid, ck, prefix, epoch_id, seq);
                        }
                    }
                    let state = if is_source {
                        match (master.is_some(), phase, connected) {
                            (false, _, _) => "offline (source)",
                            (true, RecoveryPhaseView::WaitingForSource, true) => {
                                "connected (waiting for `recover push`)"
                            }
                            (true, RecoveryPhaseView::WaitingForSource, false) => {
                                "offline (waiting for source)"
                            }
                            _ => "pushing",
                        }
                    } else if !connected {
                        if cleared_seq == Some(seq) && matches!(mark, MasterRecoveryMark::Sealed(_))
                        {
                            "offline (converged)"
                        } else {
                            "offline (fenced on reconnect)"
                        }
                    } else if !has_overlap {
                        "connected (no overlapping checkout)"
                    } else if quarantined {
                        "quarantined (non-empty fresh checkout; run `recover adopt-central`)"
                    } else if mark.is_recovering() {
                        "fenced (receiving fanout)"
                    } else if all_cleared {
                        "converged"
                    } else {
                        "converging (fenced)"
                    };
                    SlaveConvergenceView {
                        slave_id: acl.id().to_string(),
                        connected,
                        role: if is_source { "source" } else { "follower" }.into(),
                        state: state.into(),
                        cleared_seq,
                        quarantined,
                    }
                })
                .collect();
            slaves.sort_by(|a, b| a.slave_id.cmp(&b.slave_id));

            MasterRecoveryView {
                prefix: prefix.clone(),
                seq,
                epoch_id,
                phase,
                source_slave,
                source_checkout,
                writes_applied,
                pending_bulks,
                slaves,
            }
        })
        .collect()
}

enum PrefixRootState {
    Ready(PathBuf),
    Absent,
    Unverifiable,
}

fn resolve_prefix_root(
    central_root: &Path,
    prefix: &CanonicalPath,
) -> Result<PrefixRootState, MasterError> {
    let relative = prefix.as_str().trim_start_matches('/');
    if relative.is_empty() {
        return Ok(PrefixRootState::Ready(central_root.to_path_buf()));
    }
    let mut current = central_root.to_path_buf();
    let parts: Vec<&str> = relative.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        let next = current.join(part);
        if i + 1 == parts.len() {
            return Ok(PrefixRootState::Ready(next));
        }
        match fs::symlink_metadata(&next) {
            Ok(md) if md.file_type().is_symlink() => return Ok(PrefixRootState::Unverifiable),
            Ok(md) if md.file_type().is_dir() => current = next,
            Ok(_) => return Ok(PrefixRootState::Absent),
            Err(err) if meta::is_absent_err(&err) => return Ok(PrefixRootState::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(PrefixRootState::Unverifiable);
            }
            Err(err) => return Err(MasterError::io(&next)(err)),
        }
    }
    Ok(PrefixRootState::Ready(current))
}

fn collect_path_full(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Option<FileMetadata>, MasterError> {
    match meta::inspect_for_hash(host, previous).map_err(MasterError::io(host))? {
        Inspected::Ready(meta) => Ok(Some(meta)),
        Inspected::NeedHash(p) => meta::collect_from_path(&p).map_err(MasterError::io(&p)),
        Inspected::Absent | Inspected::Skipped => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProtocolMessage;
    use crate::test_support::{ALICE, MemoryContent, SyncSandbox, p, two_slave_master};

    #[test]
    fn recovery_cannot_seal_while_central_hash_gen_overlaps_prefix() {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

        let token = "rec-hashgen1".to_string();
        let started = m
            .start_recovery(StartRecoveryRequest {
                prefix: p("/src"),
                source_slave: "dev-alice".into(),
                source_checkout: "src".into(),
                token: Some(token.clone()),
                replace: false,
            })
            .unwrap();
        let epoch_id = started.view.epoch_id;
        let _ = m
            .handle(
                ALICE,
                ProtocolMessage::EpochReport {
                    checkouts: vec![],
                    claims: vec![RecoveryClaim {
                        checkout_id: "src".into(),
                        prefix: p("/src"),
                        token,
                    }],
                },
            )
            .unwrap();

        let root = index::subtree_root_opt(&m.store, &CheckoutId::master(), &p("/src")).unwrap();
        // Inject an outstanding central hash overlapping `/src`.
        let key = HashKey::Central(p("/src/keep.txt"));
        m.active_hash_gen.insert(key.clone(), 42);

        let reply = m
            .handle(
                ALICE,
                ProtocolMessage::RecoveryRootReport {
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p("/src"),
                    root,
                    rescan_complete: true,
                },
            )
            .unwrap();
        assert!(
            matches!(
                reply,
                Reply::Send(ProtocolMessage::RootAck { matched: false, .. })
            ),
            "expected RootAck(matched=false) while central hash overlaps prefix, got {reply:?}"
        );
        assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);

        // Once the central hash completes, sealing succeeds.
        m.active_hash_gen.remove(&key);
        let reply = m
            .handle(
                ALICE,
                ProtocolMessage::RecoveryRootReport {
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p("/src"),
                    root,
                    rescan_complete: true,
                },
            )
            .unwrap();
        assert!(
            matches!(
                reply,
                Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
            ),
            "expected RootAck(matched=true) after central hash drains, got {reply:?}"
        );
        assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    }

    #[test]
    fn recovery_meta_equivalent_tolerates_dir_mtime_only() {
        let h1 = meta::hash_bytes(b"hello");
        let h2 = meta::hash_bytes(b"world");

        let d1 = FileMetadata::directory(100, 0o040755);
        let d2 = FileMetadata::directory(999, 0o040755);
        let d3 = FileMetadata::directory(100, 0o040700);
        assert!(recovery_meta_equivalent(&d1, &d2));
        assert!(!recovery_meta_equivalent(&d1, &d3));

        let f1 = FileMetadata::file(5, 100, 0o100644, h1);
        let f_same = FileMetadata::file(5, 100, 0o000644, h1);
        let f_mtime = FileMetadata::file(5, 101, 0o100644, h1);
        let f_size = FileMetadata::file(6, 100, 0o100644, h1);
        let f_mode = FileMetadata::file(5, 100, 0o100755, h1);
        let f_hash = FileMetadata::file(5, 100, 0o100644, h2);
        assert!(recovery_meta_equivalent(&f1, &f_same));
        assert!(!recovery_meta_equivalent(&f1, &f_mtime));
        assert!(!recovery_meta_equivalent(&f1, &f_size));
        assert!(!recovery_meta_equivalent(&f1, &f_mode));
        assert!(!recovery_meta_equivalent(&f1, &f_hash));

        let s1 = FileMetadata::symlink(5, 100, meta::SYMLINK_MODE, h1);
        let s2 = FileMetadata::symlink(5, 100, 0o000777, h1);
        let s_hash = FileMetadata::symlink(5, 100, meta::SYMLINK_MODE, h2);
        assert!(recovery_meta_equivalent(&s1, &s2));
        assert!(!recovery_meta_equivalent(&s1, &s_hash));

        assert!(!recovery_meta_equivalent(&d1, &f1));
        assert!(!recovery_meta_equivalent(&f1, &s1));
    }

    #[test]
    fn reopen_with_active_recovery_seeds_last_observed_across_rescans() {
        use crate::config::SlaveAcl;
        use crate::keys::format_hex_key;
        use crate::test_support::{dir_meta, subscribe};

        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        }]);

        let token = "rec-reopen01".to_string();
        {
            let store = RedbStorage::open(&s.master_db()).unwrap();
            let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
            m.handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
                .unwrap();
            let started = m
                .start_recovery(StartRecoveryRequest {
                    prefix: p("/src"),
                    source_slave: "dev-alice".into(),
                    source_checkout: "src".into(),
                    token: Some(token.clone()),
                    replace: false,
                })
                .unwrap();
            let _ = m
                .handle(
                    ALICE,
                    ProtocolMessage::EpochReport {
                        checkouts: vec![],
                        claims: vec![RecoveryClaim {
                            checkout_id: "src".into(),
                            prefix: p("/src"),
                            token: token.clone(),
                        }],
                    },
                )
                .unwrap();
            let _ = m
                .handle(
                    ALICE,
                    ProtocolMessage::RecoveryPush {
                        transfer_id: crate::protocol::TransferId(1),
                        checkout_id: "src".into(),
                        epoch_id: started.view.epoch_id,
                        path: p("/src/sub/newdir"),
                        new: dir_meta(),
                    },
                )
                .unwrap();
        }

        // Reopen with the active `Recovering` mark; `last_observed` must be seeded
        // so subsequent rescans do not bump `change_gen` despite dir mtime drift.
        let store = RedbStorage::open(&s.master_db()).unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        assert!(m.recovery.last_observed_for(&p("/src")).is_some());
        let gen_before = m.recovery.change_gen_for(&p("/src"));
        m.rescan().unwrap();
        m.rescan().unwrap();
        assert_eq!(m.recovery.change_gen_for(&p("/src")), gen_before);
    }

    #[test]
    fn recovery_commit_does_not_rollback_after_db_commit_even_when_ancestor_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        use crate::config::SlaveAcl;
        use crate::keys::format_hex_key;
        use crate::protocol::{TransferOutcome, TransferResult};
        use crate::test_support::{BACKUP, file_meta, subscribe, whole_header_id};

        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![
            SlaveAcl {
                id: "dev-alice".into(),
                public_keys: vec![format_hex_key(&ALICE)],
                allowed_prefixes: vec!["/src".into()],
            },
            SlaveAcl {
                id: "backup-1".into(),
                public_keys: vec![format_hex_key(&BACKUP)],
                allowed_prefixes: vec!["/".into()],
            },
        ]);

        // Seed `/src/ro` (read-only 0o555) and `/src/locked` (execute-only 0o111)
        // on central so both are indexed BEFORE recovery starts.
        let ro_host = s.central_root().join("src/ro");
        let locked_host = s.central_root().join("src/locked");
        std::fs::create_dir_all(&ro_host).unwrap();
        std::fs::create_dir_all(&locked_host).unwrap();
        std::fs::set_permissions(&ro_host, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&locked_host, std::fs::Permissions::from_mode(0o111)).unwrap();

        let store = RedbStorage::open(&s.master_db()).unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        assert!(m.meta(&p("/src/ro")).unwrap().is_some());
        assert!(m.meta(&p("/src/locked")).unwrap().is_some());

        m.handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        m.handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
            .unwrap();
        let _ = m.poll(BACKUP);

        let token = "rec-ro000001".to_string();
        let started = m
            .start_recovery(StartRecoveryRequest {
                prefix: p("/src"),
                source_slave: "dev-alice".into(),
                source_checkout: "src".into(),
                token: Some(token.clone()),
                replace: false,
            })
            .unwrap();
        let _ = m
            .handle(
                ALICE,
                ProtocolMessage::EpochReport {
                    checkouts: vec![],
                    claims: vec![RecoveryClaim {
                        checkout_id: "src".into(),
                        prefix: p("/src"),
                        token,
                    }],
                },
            )
            .unwrap();
        let _ = m.poll(BACKUP);

        // Clear `last_observed["/src"]` so `/src/ro` and `/src/locked` are
        // indexed in redb but absent from `last_observed`, exercising
        // pre-commit `collect_recovery_ancestors` and infallible post-commit
        // `record_recovery_write`.
        m.recovery.last_observed.remove(&p("/src"));
        assert!(m.recovery.last_observed_for(&p("/src")).is_none());

        for (i, (rel_path, body)) in [
            ("/src/ro/child.txt", &b"under-readonly"[..]),
            ("/src/locked/child.txt", &b"under-exec-only"[..]),
        ]
        .into_iter()
        .enumerate()
        {
            let tid = crate::protocol::TransferId((i as u64) + 1);
            let meta = file_meta(body);
            let reply = m
                .handle(
                    ALICE,
                    ProtocolMessage::RecoveryPush {
                        transfer_id: tid,
                        checkout_id: "src".into(),
                        epoch_id: started.view.epoch_id,
                        path: p(rel_path),
                        new: meta.clone(),
                    },
                )
                .unwrap();
            let pull_id = match reply {
                crate::master::Reply::Send(ProtocolMessage::SignatureRequest {
                    transfer_id, ..
                }) => transfer_id,
                other => panic!("expected SignatureRequest for {rel_path}, got {other:?}"),
            };
            let done = m
                .apply_bulk(ALICE, whole_header_id(pull_id, "src", rel_path, body), body)
                .unwrap();
            assert!(
                matches!(
                    done,
                    crate::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                        outcome: TransferOutcome::Accepted(Some(_)),
                        ..
                    }))
                ),
                "expected Accepted for {rel_path}, got {done:?}"
            );
            assert_eq!(m.meta(&p(rel_path)).unwrap(), Some(meta));
            assert_eq!(
                std::fs::read(canonical_to_host(&s.central_root(), &p(rel_path))).unwrap(),
                body
            );
        }

        // Verify redb recovery mark, `last_observed`, and fanout all updated cleanly.
        let mark = m
            .store
            .recovery_marks()
            .unwrap()
            .into_iter()
            .find(|(pfx, _)| pfx == &p("/src"))
            .map(|(_, mark)| mark)
            .expect("recovery mark present");
        assert!(matches!(
            mark,
            MasterRecoveryMark::Recovering {
                writes_applied: 2,
                ..
            }
        ));
        let observed = m
            .recovery
            .last_observed_for(&p("/src"))
            .expect("last_observed populated");
        assert!(observed.contains_key(&p("/src/ro")));
        assert!(observed.contains_key(&p("/src/ro/child.txt")));
        assert!(observed.contains_key(&p("/src/locked")));
        assert!(observed.contains_key(&p("/src/locked/child.txt")));

        let fanout = m.poll(BACKUP);
        assert!(fanout.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/ro/child.txt")
        )));
        assert!(fanout.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/locked/child.txt")
        )));

        // Directly verify `record_recovery_write` is strictly infallible (`-> ()`)
        // and performs zero filesystem I/O even when an ancestor does not exist on disk.
        let ghost_anc = p("/src/deleted_on_disk");
        let ghost_child = p("/src/deleted_on_disk/leaf.txt");
        let ghost_dir_meta = FileMetadata::directory(1_700_000_000_000, 0o040000);
        let ghost_file_meta = file_meta(b"ghost");
        let (): () = m.record_recovery_write(
            &p("/src"),
            &ghost_child,
            &ghost_file_meta,
            &[(ghost_anc.clone(), ghost_dir_meta.clone())],
        );
        let observed_after = m.recovery.last_observed_for(&p("/src")).unwrap();
        assert_eq!(observed_after.get(&ghost_anc), Some(&ghost_dir_meta));
        assert_eq!(observed_after.get(&ghost_child), Some(&ghost_file_meta));

        // Restore permissions before TempDir cleanup.
        std::fs::set_permissions(&ro_host, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&locked_host, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn observed_tree_prefix_bounds_isolate_ascii_adjacent_siblings_root_and_long_paths() {
        use crate::test_support::{dir_meta, file_meta};

        let mut tree = ObservedTree::new();
        assert!(tree.is_empty());

        let siblings_and_target = [
            ("/", dir_meta()),
            ("/src", dir_meta()),
            ("/src/a", dir_meta()),
            ("/src/a space", file_meta(b"space")),
            ("/src/a!", file_meta(b"bang")),
            ("/src/a-1", file_meta(b"dash")),
            ("/src/a.txt", file_meta(b"dot")),
            ("/src/a/child", file_meta(b"child")),
            ("/src/a/deep", dir_meta()),
            ("/src/a/deep/leaf", file_meta(b"leaf")),
            ("/src/a0", file_meta(b"zero")),
            ("/src/ab", file_meta(b"b")),
            ("/src/aé", file_meta(b"utf8")),
        ];
        for (path, m) in &siblings_and_target {
            tree.insert(p(path), m.clone());
        }
        assert_eq!(tree.len(), siblings_and_target.len());

        // `remove_strict_descendants("/src/a")` must remove ONLY `/src/a/child`,
        // `/src/a/deep`, `/src/a/deep/leaf` and preserve `/src/a`, root, and every
        // ASCII-adjacent / UTF-8 sibling.
        tree.remove_strict_descendants(&p("/src/a"));
        assert!(!tree.contains_key(&p("/src/a/child")));
        assert!(!tree.contains_key(&p("/src/a/deep")));
        assert!(!tree.contains_key(&p("/src/a/deep/leaf")));
        for kept in [
            "/",
            "/src",
            "/src/a",
            "/src/a space",
            "/src/a!",
            "/src/a-1",
            "/src/a.txt",
            "/src/a0",
            "/src/ab",
            "/src/aé",
        ] {
            assert!(tree.contains_key(&p(kept)), "expected {kept} to be kept");
        }
        assert_eq!(tree.len(), 10);

        // K = 0 fast path is an exact no-op.
        tree.remove_strict_descendants(&p("/src/a"));
        assert_eq!(tree.len(), 10);

        // Re-add descendants, then verify `remove_subtree("/src/a")` removes
        // `/src/a` AND its descendants while keeping all siblings and root.
        tree.insert(p("/src/a/child"), file_meta(b"child2"));
        tree.insert(p("/src/a/deep/leaf"), file_meta(b"leaf2"));
        tree.remove_subtree(&p("/src/a"));
        assert!(!tree.contains_key(&p("/src/a")));
        assert!(!tree.contains_key(&p("/src/a/child")));
        assert!(!tree.contains_key(&p("/src/a/deep/leaf")));
        for kept in [
            "/",
            "/src",
            "/src/a space",
            "/src/a!",
            "/src/a-1",
            "/src/a.txt",
            "/src/a0",
            "/src/ab",
            "/src/aé",
        ] {
            assert!(tree.contains_key(&p(kept)), "expected {kept} to survive remove_subtree");
        }
        assert_eq!(tree.len(), 9);

        // Long path (> 256 bytes, exercising heap fallback in `with_strict_descendant_bounds`).
        let long_base = format!("/src/{}/a", "segment_0123456789/".repeat(15).trim_end_matches('/'));
        assert!(long_base.len() > 256);
        let long_dash = format!("{long_base}-1");
        let long_dot = format!("{long_base}.txt");
        let long_child = format!("{long_base}/child");
        let long_zero = format!("{long_base}0");
        tree.insert(p(&long_base), dir_meta());
        tree.insert(p(&long_dash), file_meta(b"ld"));
        tree.insert(p(&long_dot), file_meta(b"ldot"));
        tree.insert(p(&long_child), file_meta(b"lc"));
        tree.insert(p(&long_zero), file_meta(b"lz"));

        tree.remove_strict_descendants(&p(&long_base));
        assert!(tree.contains_key(&p(&long_base)));
        assert!(tree.contains_key(&p(&long_dash)));
        assert!(tree.contains_key(&p(&long_dot)));
        assert!(!tree.contains_key(&p(&long_child)));
        assert!(tree.contains_key(&p(&long_zero)));

        tree.insert(p(&long_child), file_meta(b"lc2"));
        tree.remove_subtree(&p(&long_base));
        assert!(!tree.contains_key(&p(&long_base)));
        assert!(!tree.contains_key(&p(&long_child)));
        assert!(tree.contains_key(&p(&long_dash)));
        assert!(tree.contains_key(&p(&long_dot)));
        assert!(tree.contains_key(&p(&long_zero)));

        // Root `remove_strict_descendants("/")` preserves ONLY `"/"`.
        tree.remove_strict_descendants(&CanonicalPath::root());
        assert_eq!(tree.len(), 1);
        assert!(tree.contains_key(&CanonicalPath::root()));

        // Calling `remove_strict_descendants("/")` when only root exists is a no-op.
        tree.remove_strict_descendants(&CanonicalPath::root());
        assert_eq!(tree.len(), 1);
        assert!(tree.contains_key(&CanonicalPath::root()));

        // Root `remove_subtree("/")` empties the entire tree.
        tree.remove_subtree(&CanonicalPath::root());
        assert!(tree.is_empty());

        // Root `remove_strict_descendants("/")` on empty tree stays empty.
        tree.remove_strict_descendants(&CanonicalPath::root());
        assert!(tree.is_empty());
    }

    #[test]
    fn recovery_tracker_write_and_remove_scale_near_linearly() {
        use std::time::{Duration, Instant};

        use crate::test_support::{dir_meta, file_meta};

        fn bench(n: usize) -> Duration {
            let prefix = p("/src");
            let mut tracker = RecoveryTracker::default();
            tracker.marks.insert(
                prefix.clone(),
                MasterRecoveryMark::Recovering {
                    seq: 1,
                    epoch_id: EpochId::random(),
                    source_slave: "dev-alice".into(),
                    source_checkout: "src".into(),
                    token: None,
                    writes_applied: 0,
                    previous_sealed: None,
                    started_at_unix: 0,
                },
            );

            let dir = dir_meta();
            let paths: Vec<(CanonicalPath, CanonicalPath, FileMetadata)> = (0..n)
                .map(|i| {
                    let parent = p(&format!("/src/d{:02}", i / 100));
                    let file = p(&format!("/src/d{:02}/f{:05}.txt", i / 100, i));
                    let meta = file_meta(format!("body-{i}").as_bytes());
                    (parent, file, meta)
                })
                .collect();

            let start = Instant::now();
            for (parent, file, meta) in &paths {
                tracker.record_write(&prefix, file, meta, &[(parent.clone(), dir.clone())]);
            }
            for (_, file, _) in &paths {
                tracker.record_remove(&prefix, file);
            }
            let elapsed = start.elapsed();

            // All files removed, only parent dirs remain.
            let remaining = tracker.last_observed_for(&prefix).unwrap();
            assert_eq!(remaining.len(), n.div_ceil(100));
            elapsed
        }

        // Warm up allocator.
        let _ = bench(200);
        // 8x input growth: O(N²) would be ~64x, whereas O(N log N) is ~10x.
        let t_small = bench(500);
        let t_large = bench(4_000);
        let ratio = t_large.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
        eprintln!(
            "recovery tracker write+remove scaling: n=500 {t_small:?}, n=4000 {t_large:?}, ratio={ratio:.2}x"
        );
        assert!(
            t_large < Duration::from_secs(2),
            "4,000 record_write + record_remove ops took too long: {t_large:?}"
        );
        assert!(
            ratio < 32.0,
            "expected near-linear O(N log N) scaling (8x input -> ~10x, well below 64x quadratic): n=500 {t_small:?}, n=4000 {t_large:?}, ratio={ratio:.2}x"
        );
    }
}
