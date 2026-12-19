mod bulk;
mod cycle;
mod local;
mod reconcile;
mod rename;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::apply;
use crate::config::{ConfigError, LoadedSlave, ReloadError, SlaveReload};
use crate::crawl::Crawl;
use crate::hash::{ContentHash, FileNode};
use crate::hashing::{HashKey, HashNeed};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Observation};
use crate::path::{
    CanonicalPath, PathError, RESERVED_CONFLICTS, canonical_to_host, confine_host,
    conflict_sidecar_path, find_on_disk_case_collision, is_case_insensitive_path,
    local_paths_overlap, resolve_disk_spelling, strip_central,
};
use crate::plan::{LocalFingerprint, PlanAction, PlanEntry, SavedSyncPlan, SyncPlan};
use crate::protocol::{
    ChangeEntry, ChangeKind, CheckoutRef, ProtocolMessage, TransferFailure, TransferId,
    TransferOutcome, TransferResult,
};
use crate::status::{Queues, SlaveStatus, StatusLedger};
use crate::storage::{CheckoutId, LastSyncedRow, RedbStorage, RedbStoreError};
use crate::transfer::BulkTransfer;
use crate::tune::Tune;

use bulk::{PendingDownload, PendingUpload};
use cycle::{CheckoutCycle, DirtyMode, InFlightOp};

pub use crate::apply::ApplyError;
pub use crate::crawl::{RescanStat, RescanStated};
pub use crate::transfer::FulfillJob;

pub const CHANGE_FEED_PAGE_SIZE: u32 = 256;

struct StagedAnnounce {
    checkout_id: String,
    ck: CheckoutId,
    path: CanonicalPath,
    found: FileMetadata,
    stat: Option<meta::StatFingerprint>,
    last_synced: Option<FileNode>,
    last_synced_meta: Option<FileMetadata>,
    base_seq: Option<u64>,
    dirty: bool,
}

#[derive(Debug)]
pub enum Reply {
    Send(Vec<ProtocolMessage>),
    Hangup { reason: String },
    Bulk(Box<BulkTransfer>),
}

/// Unified outcome of one inbound control message on [`Slave`].
///
/// Off-actor disk work (bulk chunk streaming) is returned explicitly so the
/// daemon runs it off-actor while [`Slave::handle`] executes the exact same
/// transition path inline.
#[derive(Debug)]
pub enum SlaveStep {
    Reply(Reply),
    FulfillBulk {
        job: FulfillJob,
        size: Option<u64>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum SlaveError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Apply(#[from] apply::ApplyError),
    #[error("index: {0}")]
    Index(#[from] RedbStoreError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("unknown checkout {0}")]
    UnknownCheckout(String),
    #[error(transparent)]
    Reload(#[from] ReloadError),
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl SlaveError {
    fn index(err: RedbStoreError) -> Self {
        Self::Index(err)
    }

    fn io(path: &std::path::Path) -> impl Fn(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

pub use crate::rules::{
    DeleteAction, RenameAction, ReplicaAction, decide_incoming, decide_incoming_with_base,
    decide_master_won_delete, decide_rename,
};

pub(super) enum PlanGate {
    Live,
    Previewing {
        collected: Vec<ChangeEntry>,
        master_seq: u64,
    },
    VerifyingSaved {
        saved: SavedSyncPlan,
        collected: Vec<ChangeEntry>,
        master_seq: u64,
    },
    Held {
        plan: SyncPlan,
    },
}

impl PlanGate {
    pub(super) fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }

    pub(super) fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }
}

pub(super) struct SnapshotState {
    pub(super) seen: HashSet<CanonicalPath>,
    pub(super) absent_synced: Vec<(CanonicalPath, FileNode, Option<u64>)>,
    pub(super) target_seq: u64,
    pub(super) safe_only: bool,
}

struct Checkout {
    id: CheckoutId,
    central: CanonicalPath,
    local: PathBuf,
    case_insensitive: bool,
    synced_seq: u64,
    known_master_seq: u64,
    changes_in_flight: bool,
    snapshot: Option<SnapshotState>,
    pending_root_report: bool,
    last_snapshot_seq: Option<u64>,
    plan_gate: PlanGate,
    cycle: CheckoutCycle,
}

impl Checkout {
    fn new(id: CheckoutId, central: CanonicalPath, local: PathBuf, synced_seq: u64) -> Self {
        let case_insensitive = is_case_insensitive_path(&local);
        Self {
            id,
            central,
            local,
            case_insensitive,
            synced_seq,
            known_master_seq: 0,
            changes_in_flight: false,
            snapshot: None,
            pending_root_report: false,
            last_snapshot_seq: None,
            plan_gate: PlanGate::Live,
            cycle: CheckoutCycle::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SidecarPolicy {
    /// Sidecar displaced content only if it differs from both the incoming
    /// content and `expected` (or `last_synced_content`). Used for clean
    /// fast-forward applies so an edit made while bulk bytes are in flight is
    /// still preserved.
    IfChangedFrom(Option<ContentHash>),
    /// Sidecar displaced content whenever its kind or content hash differs from
    /// the incoming entry, even if it matches `last_synced_content`. Used for
    /// conflict applies (`SidecarThenApply` and `CasReject`).
    AlwaysIfDiffers,
}

/// Queues the slave binary owns and the core cannot see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    pub connected: bool,
    pub parked: usize,
    pub sending: usize,
    pub work_depth: usize,
}

impl LinkState {
    pub fn offline(work_depth: usize) -> Self {
        Self {
            connected: false,
            parked: 0,
            sending: 0,
            work_depth,
        }
    }
}

pub struct Slave {
    cfg: LoadedSlave,
    store: RedbStorage,
    checkouts: HashMap<String, Checkout>,
    pending_downloads: HashMap<ContentHash, PendingDownload>,
    pending_uploads: HashMap<ContentHash, Vec<PendingUpload>>,
    master_has_blobs: HashSet<ContentHash>,
    next_transfer_id: u64,
    denied_centrals: HashSet<CanonicalPath>,
    crawl: Crawl,
    hashing: HashSet<HashKey>,
    pending_hash: Vec<HashNeed>,
    next_hash_gen: u64,
    active_hash_gen: HashMap<HashKey, u64>,
    status: StatusLedger,
    subscribed: bool,
    safe_mode: bool,
}

impl Slave {
    pub fn open(cfg: LoadedSlave, store: RedbStorage) -> Result<Self, SlaveError> {
        Self::open_with_mode(cfg, store, false)
    }

    pub fn open_with_mode(
        cfg: LoadedSlave,
        store: RedbStorage,
        safe_mode: bool,
    ) -> Result<Self, SlaveError> {
        let mut checkouts = HashMap::new();
        for loaded in cfg.checkouts() {
            let local = apply::prepare_root(loaded.local())?;
            let synced_seq = store.synced_seq(loaded.id()).map_err(SlaveError::index)?;
            checkouts.insert(
                loaded.id().as_str().to_string(),
                Checkout::new(
                    loaded.id().clone(),
                    loaded.central().clone(),
                    local,
                    synced_seq,
                ),
            );
        }
        reject_resolved_overlap(&checkouts)?;
        let mut slave = Self {
            cfg,
            store,
            checkouts,
            pending_downloads: HashMap::new(),
            pending_uploads: HashMap::new(),
            master_has_blobs: HashSet::new(),
            next_transfer_id: 1,
            denied_centrals: HashSet::new(),
            crawl: Crawl::default(),
            hashing: HashSet::new(),
            pending_hash: Vec::new(),
            next_hash_gen: 1,
            active_hash_gen: HashMap::new(),
            status: StatusLedger::default(),
            subscribed: false,
            safe_mode,
        };
        if !safe_mode {
            for id in slave.sorted_checkout_ids() {
                let ck = slave.checkout(&id)?.id.clone();
                let has_saved = slave
                    .store
                    .saved_plan(&ck)
                    .map_err(SlaveError::index)?
                    .is_some();
                if !has_saved
                    && slave
                        .store
                        .get_dir_node(&ck, &CanonicalPath::root())
                        .map_err(SlaveError::index)?
                        .is_none()
                {
                    slave.rescan(&id)?;
                }
            }
        }
        Ok(slave)
    }

    pub fn is_safe_mode(&self) -> bool {
        self.safe_mode
    }

    pub fn is_held(&self, checkout_id: &str) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.plan_gate.is_held())
    }

    pub fn is_checkout_live(&self, checkout_id: &str) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.plan_gate.is_live())
    }

    /// True once every checkout has finished computing its `--safe` preview plan.
    pub fn safe_plans_ready(&self) -> bool {
        !self.checkouts.is_empty()
            && self
                .checkouts
                .values()
                .all(|ck| ck.plan_gate.is_held())
    }

    /// Return the current held/saved plans (for `--safe` output or `GetPlan` control requests).
    pub fn plans(&self, checkout_id: Option<&str>) -> Vec<SyncPlan> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if checkout_id.is_some_and(|want| want != id) {
                continue;
            }
            if let Some(ck) = self.checkouts.get(&id) {
                if let PlanGate::Held { plan } = &ck.plan_gate {
                    out.push(plan.clone());
                } else if let Ok(Some(saved)) = self.store.saved_plan(&ck.id) {
                    out.push(SyncPlan {
                        checkout_id: id,
                        master_seq: saved.master_seq,
                        plan_hash: saved.plan_hash,
                        entries: saved.entries,
                        fingerprints: saved.fingerprints,
                    });
                }
            }
        }
        out
    }

    /// Compute an exact, read-only [`SyncPlan`] for `checkout_id` by diffing
    /// live local disk state, `last_synced` / `base_seq`, and `master_changes`.
    fn compute_plan(
        &self,
        checkout_id: &str,
        master_changes: &[ChangeEntry],
        master_seq: u64,
        is_snapshot: bool,
    ) -> Result<SyncPlan, SlaveError> {
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
        let last_synced_rows: BTreeMap<CanonicalPath, LastSyncedRow> = read_txn
            .range_last_synced(&ck, &central)
            .map_err(SlaveError::index)?
            .into_iter()
            .collect();
        let indexed_rows: BTreeMap<CanonicalPath, FileMetadata> = read_txn
            .range_meta(&ck, &central)
            .map_err(SlaveError::index)?
            .into_iter()
            .collect();
        drop(read_txn);

        let mut live_map: BTreeMap<CanonicalPath, FileMetadata> = BTreeMap::new();
        crate::crawl::walk_children(
            &local,
            &central,
            &central,
            false,
            false,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child, child_host| {
                if is_reserved(&central, &child) {
                    return Ok(false);
                }
                match meta::collect_from_path(&child_host).map_err(SlaveError::io(&child_host))? {
                    Some(found) => {
                        let is_dir = found.is_dir();
                        live_map.insert(child, found);
                        Ok(is_dir)
                    }
                    None => Ok(false),
                }
            },
        )?;

        let mut changes_by_path: BTreeMap<CanonicalPath, &ChangeEntry> = BTreeMap::new();
        for entry in master_changes {
            if !central.covers(&entry.path) || is_reserved(&central, &entry.path) {
                continue;
            }
            match changes_by_path.get(&entry.path) {
                Some(prev) if prev.seq > entry.seq => {}
                _ => {
                    changes_by_path.insert(entry.path.clone(), entry);
                }
            }
        }

        let mut all_paths: BTreeSet<CanonicalPath> = BTreeSet::new();
        all_paths.extend(changes_by_path.keys().cloned());
        all_paths.extend(live_map.keys().cloned());
        all_paths.extend(indexed_rows.keys().cloned());
        all_paths.extend(last_synced_rows.keys().cloned());
        all_paths.remove(&central);

        let mut entries: Vec<PlanEntry> = Vec::new();
        let mut fingerprints: BTreeMap<CanonicalPath, Option<LocalFingerprint>> = BTreeMap::new();

        for path in all_paths {
            if is_reserved(&central, &path) {
                continue;
            }
            let live = live_map.get(&path);
            let base = last_synced_rows.get(&path);
            let remote = changes_by_path.get(&path).copied();

            let action: Option<PlanAction> = match remote {
                Some(entry) => match &entry.kind {
                    ChangeKind::Deleted => match live {
                        None => None,
                        Some(l) => {
                            let unchanged = base.is_some_and(|b| {
                                b.node == file_node(l)
                                    || b.content_hash == Some(l.content_hash())
                            }) || l.is_dir();
                            Some(if unchanged {
                                PlanAction::DeleteLocal
                            } else {
                                PlanAction::Conflict
                            })
                        }
                    },
                    ChangeKind::Present(m) => {
                        let master_unchanged = is_snapshot
                            && base.is_some_and(|b| {
                                b.node == file_node(m)
                                    && b.base_seq.is_none_or(|bs| entry.seq <= bs)
                            });
                        if master_unchanged {
                            match live {
                                None => Some(PlanAction::PushDelete),
                                Some(l) if file_node(l) == file_node(m) => None,
                                Some(_) => Some(PlanAction::PushEdit),
                            }
                        } else if live == Some(m) {
                            None
                        } else if let Some(l) = live {
                            match decide_incoming_with_base(
                                Some(l),
                                base.map(|b| b.node),
                                base.and_then(|b| b.meta.as_ref()),
                                m,
                                true,
                            ) {
                                ReplicaAction::NoopRefresh => None,
                                ReplicaAction::ApplyMetaOnly => Some(PlanAction::UpdateMode),
                                ReplicaAction::DeferToLocalContent => Some(PlanAction::PushEdit),
                                ReplicaAction::Apply => Some(PlanAction::Pull),
                                ReplicaAction::SidecarThenApply => Some(PlanAction::Conflict),
                            }
                        } else {
                            Some(PlanAction::Pull)
                        }
                    }
                },
                None if is_snapshot => match (live, base) {
                    (Some(l), Some(b)) if b.node == file_node(l) => Some(PlanAction::DeleteLocal),
                    (Some(_), _) => Some(PlanAction::PushEdit),
                    (None, _) => None,
                },
                None => match (live, base) {
                    (Some(_), None) => Some(PlanAction::PushEdit),
                    (Some(l), Some(b)) if b.node != file_node(l) => Some(PlanAction::PushEdit),
                    (None, Some(_)) => Some(PlanAction::PushDelete),
                    _ => None,
                },
            };

            if let Some(action) = action {
                let host = self.host_for(checkout_id, &path)?;
                let fp = LocalFingerprint::observe(&host).map_err(SlaveError::io(&host))?;
                fingerprints.insert(path.clone(), fp);
                entries.push(PlanEntry { path, action });
            }
        }

        Ok(SyncPlan::build(
            checkout_id.to_string(),
            master_seq,
            entries,
            fingerprints,
        ))
    }

    pub(super) fn alloc_transfer_id(&mut self) -> TransferId {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        TransferId(id)
    }

    pub(super) fn alloc_hash_gen(&mut self) -> u64 {
        let generation = self.next_hash_gen;
        self.next_hash_gen = self.next_hash_gen.wrapping_add(1).max(1);
        generation
    }

    fn invalidate_hash_matching(&mut self, mut pred: impl FnMut(&HashKey) -> bool) {
        if self.active_hash_gen.is_empty() && self.pending_hash.is_empty() {
            return;
        }
        let mut dropped: Vec<(String, CanonicalPath)> = Vec::new();
        self.active_hash_gen.retain(|key, _| {
            if pred(key) {
                self.hashing.remove(key);
                if let HashKey::Checkout { id, path } = key {
                    dropped.push((id.clone(), path.clone()));
                }
                false
            } else {
                true
            }
        });
        self.pending_hash.retain(|need| {
            if pred(&need.key) {
                self.hashing.remove(&need.key);
                if let HashKey::Checkout { id, path } = &need.key {
                    dropped.push((id.clone(), path.clone()));
                }
                false
            } else {
                true
            }
        });
        for (id, path) in dropped {
            if let Some(ck) = self.checkouts.get_mut(&id) {
                ck.cycle.end_hashing(&path);
            }
            self.crawl.clear_awaiting_hash(&id, &path);
        }
    }

    pub(super) fn invalidate_hash_for_write(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        is_dir: bool,
    ) {
        self.invalidate_hash_matching(|key| match key {
            HashKey::Checkout { id, path: p } if id == checkout_id => {
                if is_dir {
                    p.covers(path)
                } else {
                    crate::path::prefixes_overlap(path, p)
                }
            }
            _ => false,
        });
    }

    pub(super) fn invalidate_hash_prefix(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.invalidate_hash_matching(|key| match key {
            HashKey::Checkout { id, path: p } if id == checkout_id => {
                crate::path::prefixes_overlap(prefix, p)
            }
            _ => false,
        });
    }

    pub(super) fn invalidate_hash_checkout(&mut self, checkout_id: &str) {
        self.invalidate_hash_matching(
            |key| matches!(key, HashKey::Checkout { id, .. } if id == checkout_id),
        );
    }

    pub(super) fn invalidate_all_hashes(&mut self) {
        self.active_hash_gen.clear();
        self.hashing.clear();
        self.pending_hash.clear();
    }

    pub fn pin_check(&self, peer: [u8; 32]) -> Result<(), Reply> {
        if self.cfg.pins_master().iter().any(|pin| pin == &peer) {
            Ok(())
        } else {
            Err(Reply::Hangup {
                reason: "master pin miss".into(),
            })
        }
    }

    /// Clear all session-scoped in-flight state (crawl walks/pages, hashing
    /// queues, pending bulk/pull/rename state) so disconnecting mid-rescan or
    /// mid-hash never wedges a later session.
    pub fn reset_session_state(&mut self) {
        self.subscribed = false;
        self.clear_all_inflight();
        self.crawl.clear();
        self.invalidate_all_hashes();
        for checkout in self.checkouts.values_mut() {
            checkout.changes_in_flight = false;
            checkout.known_master_seq = 0;
            checkout.snapshot = None;
            checkout.pending_root_report = false;
            checkout.last_snapshot_seq = None;
        }
    }

    pub fn subscribe(&mut self) -> ProtocolMessage {
        self.reset_session_state();
        let msg = self.subscribe_message();
        self.status.outbound(None, &msg);
        msg
    }

    fn subscribe_message(&self) -> ProtocolMessage {
        ProtocolMessage::Subscribe {
            slave_id: self.cfg.slave_id().into(),
            checkouts: self
                .cfg
                .checkouts()
                .iter()
                .filter(|checkout| !self.denied_centrals.contains(checkout.central()))
                .map(|checkout| {
                    let id = checkout.id().as_str();
                    let case_insensitive = self
                        .checkouts
                        .get(id)
                        .map(|c| c.case_insensitive)
                        .unwrap_or_else(|| is_case_insensitive_path(checkout.local()));
                    CheckoutRef {
                        id: id.into(),
                        central: checkout.central().clone(),
                        case_insensitive,
                    }
                })
                .collect(),
        }
    }

    pub fn slave_id(&self) -> &str {
        self.cfg.slave_id()
    }

    pub fn tune(&self) -> &Tune {
        self.cfg.tune()
    }

    pub fn has_checkout(&self, id: &str) -> bool {
        self.checkouts.contains_key(id)
    }

    pub fn checkout_local(&self, id: &str) -> Option<&std::path::Path> {
        self.checkouts.get(id).map(|c| c.local.as_path())
    }

    pub fn storage(&self) -> RedbStorage {
        self.store.clone()
    }

    pub fn checkout_case_insensitive(&self, id: &str) -> Option<bool> {
        self.checkouts.get(id).map(|c| c.case_insensitive)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_checkout_case_insensitive(
        &mut self,
        id: &str,
        case_insensitive: bool,
    ) -> Result<(), SlaveError> {
        let checkout = self
            .checkouts
            .get_mut(id)
            .ok_or_else(|| SlaveError::UnknownCheckout(id.into()))?;
        checkout.case_insensitive = case_insensitive;
        Ok(())
    }

    pub fn master_addr(&self) -> &str {
        self.cfg.master_addr()
    }

    pub fn transport(&self) -> crate::config::TransportKind {
        self.cfg.transport()
    }

    pub fn pins_master(&self) -> &[[u8; 32]] {
        self.cfg.pins_master()
    }

    pub fn watched_checkouts(&self) -> Vec<(String, PathBuf, CanonicalPath)> {
        self.checkouts
            .iter()
            .map(|(id, checkout)| (id.clone(), checkout.local.clone(), checkout.central.clone()))
            .collect()
    }

    pub fn watcher_debounce_ms(&self) -> u64 {
        self.cfg.watcher_debounce_ms()
    }

    pub fn rescan_interval_seconds(&self) -> u64 {
        self.cfg.rescan_interval_seconds()
    }

    pub fn status_interval_seconds(&self) -> u64 {
        self.cfg.status_interval_seconds()
    }

    pub fn take_status(&mut self, link: LinkState) -> SlaveStatus {
        let queues = self.queue_snapshot(&link);
        self.status.take_slave(link.connected, queues)
    }

    fn queue_snapshot(&self, link: &LinkState) -> Queues {
        let pending_downloads: usize = self
            .pending_downloads
            .values()
            .map(|dl| dl.waiters.len())
            .sum();
        let pending_uploads: usize = self.pending_uploads.values().map(Vec::len).sum();
        Queues {
            pending: pending_downloads + pending_uploads,
            pending_renames: self
                .checkouts
                .values()
                .map(|ck| ck.cycle.in_flight_renames())
                .sum(),
            parked: link.parked,
            sending: link.sending,
            work: link.work_depth,
            ..Queues::default()
        }
    }

    pub fn control_socket(&self) -> &std::path::Path {
        self.cfg.control_socket()
    }

    pub fn path_snapshot(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<crate::control::PathIndexSnapshot, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        crate::control::PathIndexSnapshot::read(&self.store, &ck, path).map_err(SlaveError::index)
    }

    pub fn control_socket_mode(&self) -> u32 {
        self.cfg.control_socket_mode()
    }

    fn write_index(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        leaf: Option<&FileMetadata>,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        self.write_indexes(
            ck,
            [index::LeafChange {
                path,
                meta: leaf,
                last_synced,
            }],
        )
    }

    fn write_indexes<'a>(
        &mut self,
        ck: &CheckoutId,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
    ) -> Result<(), SlaveError> {
        let checkout_id = ck.as_str().to_string();
        let target = self
            .checkouts
            .get(&checkout_id)
            .map(|c| (c.local.clone(), c.central.clone()));
        self.write_indexes_with_stats(ck, changes, |path| {
            let (local, central) = target.as_ref()?;
            let rel = strip_central(central, path).ok()?;
            let host = resolve_disk_spelling(local, &rel)
                .unwrap_or_else(|_| canonical_to_host(local, &rel));
            meta::StatFingerprint::from_path(&host).ok().flatten()
        })
    }

    pub(super) fn write_indexes_with_stats<'a>(
        &mut self,
        ck: &CheckoutId,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
        stat_for: impl Fn(&CanonicalPath) -> Option<meta::StatFingerprint>,
    ) -> Result<(), SlaveError> {
        let changes: Vec<index::LeafChange<'a>> = changes.into_iter().collect();
        index::commit_leaves_with_stats(&self.store, ck, changes.iter().copied(), stat_for)
            .map_err(SlaveError::index)?;
        let checkout_id = ck.as_str();
        for change in &changes {
            match change.meta {
                Some(meta) => self.invalidate_hash_for_write(checkout_id, change.path, meta.is_dir()),
                None => self.invalidate_hash_prefix(checkout_id, change.path),
            }
        }
        Ok(())
    }

    fn rename_index(
        &mut self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: &FileMetadata,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        index::rename_subtree(&self.store, ck, from, to, to_new, last_synced)
            .map_err(SlaveError::index)?;
        let checkout_id = ck.as_str();
        self.invalidate_hash_prefix(checkout_id, from);
        self.invalidate_hash_prefix(checkout_id, to);
        Ok(())
    }

    pub fn note_status_error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        self.status.error(slave, reason);
    }

    fn record_reply(&mut self, reply: &Reply) {
        match reply {
            Reply::Send(msgs) => {
                for msg in msgs {
                    self.status.outbound(None, msg);
                }
            }
            Reply::Hangup { reason } => {
                self.status.error(None, format!("hangup:{reason}"));
            }
            Reply::Bulk(xfer) => self.status.bulk_out(None, xfer.body.len() as u64),
        }
    }

    pub fn log_level(&self) -> &str {
        self.cfg.log_level()
    }

    pub fn reload(&mut self, next: LoadedSlave) -> Result<SlaveReload, SlaveError> {
        let plan = self.cfg.plan_reload(&next)?;

        let mut next_locals: HashMap<String, PathBuf> = self
            .checkouts
            .iter()
            .filter(|(id, _)| !plan.removed.iter().any(|removed| removed == *id))
            .map(|(id, checkout)| (id.clone(), checkout.local.clone()))
            .collect();
        let mut added: Vec<(String, Checkout)> = Vec::new();
        for id in &plan.added {
            let loaded = next
                .checkout(id)
                .ok_or_else(|| SlaveError::UnknownCheckout(id.clone()))?;
            let configured = loaded.local().to_path_buf();
            fs::create_dir_all(&configured).map_err(SlaveError::io(&configured))?;
            let local = fs::canonicalize(&configured).map_err(SlaveError::io(&configured))?;
            next_locals.insert(id.clone(), local.clone());
            let synced_seq = self
                .store
                .synced_seq(loaded.id())
                .map_err(SlaveError::index)?;
            added.push((
                id.clone(),
                Checkout::new(
                    loaded.id().clone(),
                    loaded.central().clone(),
                    local,
                    synced_seq,
                ),
            ));
        }
        reject_resolved_locals(&next_locals)?;
        for (_, checkout) in &added {
            apply::wipe_tmp(&checkout.local)?;
        }

        for id in &plan.removed {
            if let Some(checkout) = self.checkouts.remove(id) {
                self.store
                    .delete_checkout(&checkout.id)
                    .map_err(SlaveError::index)?;
            }
            self.drop_pending_checkout(id);
            self.crawl.drop_checkout(id);
            self.invalidate_hash_checkout(id);
        }
        for (id, checkout) in added {
            self.checkouts.insert(id, checkout);
        }

        let pins_changed = self.cfg.pins_master() != next.pins_master();
        self.cfg = next;
        if plan.resubscribe || pins_changed {
            self.denied_centrals.clear();
            self.reset_session_state();
        }
        Ok(plan)
    }

    pub fn handle(&mut self, msg: ProtocolMessage) -> Result<Reply, SlaveError> {
        match self.step(msg)? {
            SlaveStep::Reply(reply) => Ok(reply),
            SlaveStep::FulfillBulk { job, .. } => {
                let reply = self.run_fulfill_sync(job)?;
                self.record_reply(&reply);
                Ok(reply)
            }
        }
    }

    /// Execute one inbound control message under the actor, returning any
    /// off-actor disk work explicitly as a [`SlaveStep`].
    pub fn step(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        self.status.inbound(None, &msg);
        let step = self.step_message(msg)?;
        match &step {
            SlaveStep::Reply(reply) => self.record_reply(reply),
            SlaveStep::FulfillBulk { .. } => {}
        }
        Ok(step)
    }

    fn step_message(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        match self.step_message_inner(msg) {
            Err(SlaveError::UnknownCheckout(_)) => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            other => other,
        }
    }

    fn step_message_inner(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        match msg {
            ProtocolMessage::SubscribeAck { master_seq, .. } => {
                Ok(SlaveStep::Reply(self.on_subscribe_ack(master_seq)?))
            }
            ProtocolMessage::ChangesAvailable { master_seq } => {
                Ok(SlaveStep::Reply(self.on_changes_available(master_seq)?))
            }
            ProtocolMessage::ChangesResponse {
                checkout_id,
                entries,
                next_seq,
                master_seq,
                truncated,
            } => self.on_changes_response(checkout_id, entries, next_seq, master_seq, truncated),
            ProtocolMessage::SubscribeReject {
                reason,
                denied_centrals,
            } => Ok(SlaveStep::Reply(
                self.on_subscribe_reject(reason, denied_centrals)?,
            )),
            ProtocolMessage::RootAck {
                checkout_id,
                path,
                matched,
                master_root,
                seq,
            } => Ok(SlaveStep::Reply(self.on_root_ack(
                &checkout_id,
                path,
                matched,
                master_root,
                seq,
            )?)),
            ProtocolMessage::FileAnnounce {
                transfer_id: _,
                checkout_id,
                path,
                new,
                basis,
                basis_meta: _,
                base_seq,
                authoritative: _,
            } => self.on_announce(checkout_id, path, new, basis, base_seq),
            ProtocolMessage::Delete {
                transfer_id: _,
                checkout_id,
                path,
                basis,
                base_seq: _,
                authoritative: _,
            } => Ok(SlaveStep::Reply(self.on_delete(
                checkout_id,
                path,
                basis,
            )?)),
            ProtocolMessage::Rename {
                transfer_id,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
                base_seq: _,
            } => self.on_rename(transfer_id, checkout_id, from, to, from_basis, to_new),
            ProtocolMessage::TransferResult(result) => self.on_transfer_result(result),
            ProtocolMessage::Disconnect { reason } => {
                self.reset_session_state();
                Ok(SlaveStep::Reply(Reply::Hangup { reason }))
            }
            ProtocolMessage::Error { .. } => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            ProtocolMessage::BlobManifest {
                content_hash,
                size,
                chunks,
            } => Ok(SlaveStep::Reply(
                self.on_blob_manifest(content_hash, size, chunks)?,
            )),
            ProtocolMessage::NeedChunks {
                content_hash,
                missing,
            } => self.on_need_chunks(content_hash, missing),
            ProtocolMessage::BlobReady { content_hash } => {
                Ok(SlaveStep::Reply(self.on_blob_ready(content_hash)?))
            }
            ProtocolMessage::BlobMissing { content_hash } => {
                Ok(SlaveStep::Reply(self.on_blob_missing(content_hash)?))
            }
            other => Ok(SlaveStep::Reply(Reply::Send(vec![
                ProtocolMessage::error("unsupported", format!("{other:?}")),
            ]))),
        }
    }

    pub fn meta(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_meta(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub fn meta_row(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<crate::storage::MetaRow>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_meta_row(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub fn last_synced(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileNode>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_last_synced(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    fn last_synced_content(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<ContentHash>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_last_synced_content(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn last_synced_meta(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_last_synced_meta(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn last_synced_row(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .begin_read()
            .map_err(SlaveError::index)?
            .get_last_synced_row(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn last_synced_base_seq(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<u64>, SlaveError> {
        Ok(self.last_synced_row(checkout_id, path)?.and_then(|r| r.base_seq))
    }

    pub fn synced_seq(&self, checkout_id: &str) -> Result<u64, SlaveError> {
        Ok(self.checkout(checkout_id)?.synced_seq)
    }

    fn on_changes_available(&mut self, master_seq: u64) -> Result<Reply, SlaveError> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if let Some(ck) = self.checkouts.get_mut(&id) {
                ck.known_master_seq = ck.known_master_seq.max(master_seq);
            }
            if let Some(msg) = self.maybe_request_changes(&id) {
                out.push(msg);
            }
        }
        Ok(Reply::Send(out))
    }

    fn on_changes_response(
        &mut self,
        checkout_id: String,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
        master_seq: u64,
        truncated: bool,
    ) -> Result<SlaveStep, SlaveError> {
        if !self.checkouts.contains_key(&checkout_id) {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        {
            let ck = self.checkouts.get_mut(&checkout_id).unwrap();
            ck.changes_in_flight = false;
            ck.known_master_seq = ck.known_master_seq.max(master_seq);
        }

        // Handle `--safe` previewing and saved-plan verification before applying anything.
        match &self.checkouts.get(&checkout_id).unwrap().plan_gate {
            PlanGate::Held { .. } => return Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            PlanGate::Previewing { .. } | PlanGate::VerifyingSaved { .. } => {
                if truncated {
                    let ck = self.checkouts.get_mut(&checkout_id).unwrap();
                    if let PlanGate::Previewing { collected, master_seq: ms }
                    | PlanGate::VerifyingSaved { collected, master_seq: ms, .. } = &mut ck.plan_gate
                    {
                        collected.clear();
                        *ms = master_seq;
                    }
                    return Ok(SlaveStep::Reply(Reply::Send(vec![self.start_snapshot(
                        &checkout_id,
                        master_seq,
                        true,
                    )])));
                }
                let more_pages = {
                    let ck = self.checkouts.get_mut(&checkout_id).unwrap();
                    if let Some(snap) = ck.snapshot.as_mut() {
                        debug_assert!(snap.safe_only);
                        snap.target_seq = snap.target_seq.max(master_seq);
                        for entry in &entries {
                            match &entry.kind {
                                ChangeKind::Present(_) => {
                                    snap.seen.insert(entry.path.clone());
                                }
                                ChangeKind::Deleted => {
                                    snap.seen.remove(&entry.path);
                                }
                            }
                        }
                    }
                    if let PlanGate::Previewing { collected, master_seq: ms }
                    | PlanGate::VerifyingSaved { collected, master_seq: ms, .. } = &mut ck.plan_gate
                    {
                        collected.extend(entries);
                        *ms = master_seq;
                    }
                    let more = next_seq < master_seq
                        || ck.snapshot.as_ref().is_some_and(|s| next_seq < s.target_seq);
                    if more {
                        ck.changes_in_flight = true;
                    }
                    more
                };
                if more_pages {
                    return Ok(SlaveStep::Reply(Reply::Send(vec![
                        ProtocolMessage::GetChanges {
                            checkout_id,
                            since_seq: next_seq,
                            limit: CHANGE_FEED_PAGE_SIZE,
                        },
                    ])));
                }
                return self.finish_plan_gate(&checkout_id, next_seq, master_seq);
            }
            PlanGate::Live => {}
        }

        if truncated {
            let msg = self.start_snapshot(&checkout_id, master_seq, false);
            return Ok(SlaveStep::Reply(Reply::Send(vec![msg])));
        }

        if self
            .checkouts
            .get(&checkout_id)
            .is_some_and(|ck| ck.snapshot.as_ref().is_some_and(|s| !s.safe_only))
        {
            return self.apply_snapshot_page(checkout_id, entries, next_seq, master_seq);
        }

        self.apply_change_entries(checkout_id, entries, next_seq)
    }

    pub(super) fn finish_plan_gate(
        &mut self,
        checkout_id: &str,
        next_seq: u64,
        master_seq: u64,
    ) -> Result<SlaveStep, SlaveError> {
        let snapshot = self
            .checkouts
            .get_mut(checkout_id)
            .and_then(|ck| ck.snapshot.take());
        let is_snapshot = snapshot.is_some();
        let prev = std::mem::replace(
            &mut self.checkouts.get_mut(checkout_id).unwrap().plan_gate,
            PlanGate::Live,
        );
        match prev {
            PlanGate::Previewing {
                collected,
                master_seq: ms,
            } => {
                let plan =
                    self.compute_plan(checkout_id, &collected, ms.max(master_seq), is_snapshot)?;
                let ck_id = self.checkout(checkout_id)?.id.clone();
                self.store
                    .set_saved_plan(&ck_id, &plan.to_saved())
                    .map_err(SlaveError::index)?;
                self.checkouts.get_mut(checkout_id).unwrap().plan_gate = PlanGate::Held { plan };
                Ok(SlaveStep::Reply(Reply::Send(Vec::new())))
            }
            PlanGate::VerifyingSaved {
                saved,
                collected,
                master_seq: ms,
            } => {
                let eff_seq = ms.max(master_seq);
                let fresh = self.compute_plan(checkout_id, &collected, eff_seq, is_snapshot)?;
                let ck_id = self.checkout(checkout_id)?.id.clone();
                if saved.matches(&fresh) {
                    self.store
                        .clear_saved_plan(&ck_id)
                        .map_err(SlaveError::index)?;
                    self.checkouts.get_mut(checkout_id).unwrap().plan_gate = PlanGate::Live;
                    self.start_rescan(checkout_id)?;
                    let crawl_plan = self.step_crawl(crate::crawl::STEP_BUDGET)?;
                    self.pending_hash.extend(crawl_plan.hash);
                    let mut out = Vec::new();
                    let apply_step = if is_snapshot {
                        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                            ck.snapshot = Some(SnapshotState {
                                seen: HashSet::new(),
                                absent_synced: Vec::new(),
                                target_seq: eff_seq,
                                safe_only: false,
                            });
                        }
                        self.apply_snapshot_page(
                            checkout_id.to_string(),
                            collected,
                            eff_seq,
                            eff_seq,
                        )?
                    } else {
                        self.apply_change_entries(
                            checkout_id.to_string(),
                            collected,
                            next_seq,
                        )?
                    };
                    match apply_step {
                        SlaveStep::Reply(Reply::Send(msgs)) => out.extend(msgs),
                        other => return Ok(other),
                    }
                    out.extend(crawl_plan.send);
                    Ok(SlaveStep::Reply(Reply::Send(out)))
                } else {
                    log::warn!(
                        "checkout {checkout_id}: state changed since --safe preview; staying held\n{}",
                        fresh.format_report()
                    );
                    self.store
                        .set_saved_plan(&ck_id, &fresh.to_saved())
                        .map_err(SlaveError::index)?;
                    self.checkouts.get_mut(checkout_id).unwrap().plan_gate =
                        PlanGate::Held { plan: fresh };
                    Ok(SlaveStep::Reply(Reply::Send(Vec::new())))
                }
            }
            other => {
                self.checkouts.get_mut(checkout_id).unwrap().plan_gate = other;
                Ok(SlaveStep::Reply(Reply::Send(Vec::new())))
            }
        }
    }

    fn apply_change_entries(
        &mut self,
        checkout_id: String,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
    ) -> Result<SlaveStep, SlaveError> {
        let mut out = match self.apply_change_batch(&checkout_id, entries, false)? {
            Ok(msgs) => msgs,
            Err(reason) => return Ok(SlaveStep::Reply(Reply::Hangup { reason })),
        };
        if let Some(ck) = self.checkouts.get_mut(&checkout_id) {
            if next_seq > ck.synced_seq {
                ck.synced_seq = next_seq;
                self.store
                    .set_synced_seq(&ck.id, next_seq)
                    .map_err(SlaveError::index)?;
            }
        }
        if let Some(req) = self.maybe_request_changes(&checkout_id) {
            out.push(req);
        } else {
            self.maybe_emit_root_report(&checkout_id, &mut out)?;
        }
        Ok(SlaveStep::Reply(Reply::Send(out)))
    }

    pub(super) fn on_announce(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
        incoming_seq: Option<u64>,
    ) -> Result<SlaveStep, SlaveError> {
        if self.reserved_inbound(&checkout_id, &path)? {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        let indexed = self.meta(&checkout_id, &path)?;
        let last_synced_meta = self.last_synced_meta(&checkout_id, &path)?;
        let live_obs = self.observe_live(&checkout_id, &path)?;
        if matches!(live_obs, Observation::Unreadable) {
            return Err(self.unreadable_err(&checkout_id, &path)?);
        }
        let current = live_obs.as_meta();
        let effective_basis = if incoming_seq.is_some() && basis.is_none() {
            self.last_synced(&checkout_id, &path)?
        } else {
            basis
        };
        let keep_strict_descendants = new.is_dir();
        match decide_incoming_with_base(
            current,
            effective_basis,
            last_synced_meta.as_ref(),
            &new,
            true,
        ) {
            ReplicaAction::NoopRefresh => {
                self.drop_pending_checkout_path(&checkout_id, &path);
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                if indexed.as_ref() != Some(&new) {
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    self.index_ancestors(&checkout_id, &path, index::LastSynced::AdoptLeaf)?;
                    self.write_index(&ck, &path, Some(&new), index::LastSynced::AdoptLeaf)?;
                }
                self.write_last_synced_seq(
                    &checkout_id,
                    &path,
                    Some(file_node(&new)),
                    Some(new.content_hash()),
                    Some(&new),
                    incoming_seq,
                )?;
                self.invalidate_hash_for_write(&checkout_id, &path, new.is_dir());
                Ok(SlaveStep::Reply(Reply::Send(
                    self.advance_cycles_to_pending()?,
                )))
            }
            ReplicaAction::ApplyMetaOnly => {
                self.drop_pending_checkout_path(&checkout_id, &path);
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                if self.apply_meta(&checkout_id, &path, &new)? {
                    if incoming_seq.is_some() {
                        self.write_last_synced_seq(
                            &checkout_id,
                            &path,
                            Some(file_node(&new)),
                            Some(new.content_hash()),
                            Some(&new),
                            incoming_seq,
                        )?;
                    }
                    Ok(SlaveStep::Reply(Reply::Send(
                        self.advance_cycles_to_pending()?,
                    )))
                } else {
                    // Local entry changed concurrently before metadata could be updated;
                    // fall back to full verified replacement with conflict preservation.
                    self.apply_new(
                        &checkout_id,
                        path,
                        new,
                        SidecarPolicy::AlwaysIfDiffers,
                        incoming_seq,
                    )
                }
            }
            ReplicaAction::DeferToLocalContent => {
                self.mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
                let out = self.advance_cycles_to_pending()?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            ReplicaAction::SidecarThenApply => {
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                self.apply_new(
                    &checkout_id,
                    path,
                    new,
                    SidecarPolicy::AlwaysIfDiffers,
                    incoming_seq,
                )
            }
            ReplicaAction::Apply => {
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                let policy = SidecarPolicy::IfChangedFrom(
                    current.and_then(|meta| meta.content().map(|(_, hash)| hash)),
                );
                self.apply_new(&checkout_id, path, new, policy, incoming_seq)
            }
        }
    }

    pub(super) fn on_delete(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<Reply, SlaveError> {
        if self.reserved_inbound(&checkout_id, &path)? {
            return Ok(Reply::Send(Vec::new()));
        }
        self.clear_pending_under(&checkout_id, &path);
        self.clear_dirty_for_path(&checkout_id, &path, false);
        let indexed = self.meta(&checkout_id, &path)?;
        let last_synced = self.last_synced(&checkout_id, &path)?;
        let last_content = self.last_synced_content(&checkout_id, &path)?;
        let (local, relative) = self.checkout_target(&checkout_id, &path)?;
        let applied = match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceRemove { recursive: true },
        ) {
            Ok(apply::MutationResult::Applied(applied)) => applied,
            Ok(apply::MutationResult::Diverged(_)) => {
                unreachable!("recursive ForceRemove never diverges")
            }
            Err(apply::ApplyError::EscapesRoot) => {
                // An ancestor is a local symlink, so `path` does not exist under it on disk.
                if indexed.is_some() {
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    self.write_index(&ck, &path, None, index::LastSynced::AdoptLeaf)?;
                } else {
                    self.write_last_synced(&checkout_id, &path, None, None, None)?;
                    self.invalidate_hash_prefix(&checkout_id, &path);
                }
                return Ok(Reply::Send(self.advance_cycles_to_pending()?));
            }
            Err(err) => return Err(err.into()),
        };
        if let Some(old) = applied.old() {
            match old.observe().map_err(SlaveError::io(old.tmp_path()))? {
                Observation::Absent => {}
                Observation::Unreadable => return Err(self.unreadable_err(&checkout_id, &path)?),
                Observation::Present(verified) => match decide_master_won_delete(
                    Some(verified.as_meta()),
                    basis,
                    last_synced,
                    last_content,
                ) {
                    DeleteAction::AlreadyGone => {}
                    DeleteAction::SidecarThenRemove => {
                        let sidecar =
                            conflict_sidecar_path(&local, &path, &verified.content_hash());
                        apply::write_sidecar(old.tmp_path(), &sidecar, verified.kind())?;
                    }
                    DeleteAction::Remove => {
                        if verified.is_dir() {
                            self.sidecar_dir_tree(&checkout_id, &path, old.tmp_path())?;
                        }
                    }
                },
            }
            let ck = self.checkout(&checkout_id)?.id.clone();
            self.write_index(&ck, &path, None, index::LastSynced::AdoptLeaf)?;
        } else if indexed.is_some() {
            let ck = self.checkout(&checkout_id)?.id.clone();
            self.write_index(&ck, &path, None, index::LastSynced::AdoptLeaf)?;
        } else {
            self.write_last_synced(&checkout_id, &path, None, None, None)?;
            self.invalidate_hash_prefix(&checkout_id, &path);
        }
        Ok(Reply::Send(self.advance_cycles_to_pending()?))
    }

    fn on_transfer_result(&mut self, result: TransferResult) -> Result<SlaveStep, SlaveError> {
        let TransferResult {
            id,
            checkout_id,
            path,
            outcome,
            master_seq,
        } = result;

        // Outbound operation settlement.
        let op = self.take_in_flight_op(&checkout_id, id);

        match outcome {
            TransferOutcome::Accepted(node) => {
                let base_seq = (master_seq > 0).then_some(master_seq);
                let accepted_ck = match op {
                    Some((claim_ck, InFlightOp::Rename { from, to })) => {
                        self.write_last_synced(&claim_ck, &from, None, None, None)?;
                        let matched_local = match node {
                            Some(accepted) => self
                                .meta(&claim_ck, &to)?
                                .filter(|local| file_node(local) == accepted),
                            None => None,
                        };
                        self.write_last_synced_seq(
                            &claim_ck,
                            &to,
                            node,
                            matched_local.as_ref().map(FileMetadata::content_hash),
                            matched_local.as_ref(),
                            base_seq,
                        )?;
                        Some(claim_ck)
                    }
                    Some((
                        claim_ck,
                        InFlightOp::Announce {
                            path: claim_path, ..
                        }
                        | InFlightOp::Delete {
                            path: claim_path, ..
                        },
                    )) => {
                        let matched_local = match node {
                            Some(accepted) => self
                                .meta(&claim_ck, &claim_path)?
                                .filter(|local| file_node(local) == accepted),
                            None => None,
                        };
                        self.write_last_synced_seq(
                            &claim_ck,
                            &claim_path,
                            node,
                            matched_local.as_ref().map(FileMetadata::content_hash),
                            matched_local.as_ref(),
                            base_seq,
                        )?;
                        Some(claim_ck)
                    }
                    None => {
                        if self.checkouts.contains_key(&checkout_id) {
                            let matched_local = match node {
                                Some(accepted) => self
                                    .meta(&checkout_id, &path)?
                                    .filter(|local| file_node(local) == accepted),
                                None => None,
                            };
                            self.write_last_synced_seq(
                                &checkout_id,
                                &path,
                                node,
                                matched_local.as_ref().map(FileMetadata::content_hash),
                                matched_local.as_ref(),
                                base_seq,
                            )?;
                            Some(checkout_id.clone())
                        } else {
                            None
                        }
                    }
                };
                let mut out = self.advance_cycles_to_pending()?;
                if let Some(ck_name) = accepted_ck {
                    if master_seq > 0 {
                        if let Some(ck) = self.checkouts.get_mut(&ck_name) {
                            ck.known_master_seq = ck.known_master_seq.max(master_seq);
                            if master_seq == ck.synced_seq.saturating_add(1)
                                && !ck.changes_in_flight
                                && ck.snapshot.is_none()
                            {
                                ck.synced_seq = master_seq;
                                self.store
                                    .set_synced_seq(&ck.id, master_seq)
                                    .map_err(SlaveError::index)?;
                            }
                        }
                        if let Some(req) = self.maybe_request_changes(&ck_name) {
                            out.push(req);
                        }
                    }
                    self.maybe_emit_root_report(&ck_name, &mut out)?;
                }
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferOutcome::Rejected(current) => {
                if !self.checkouts.contains_key(&checkout_id) {
                    return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
                }
                let mut preserve_recreated = false;
                match op.as_ref().map(|(_, inner)| inner) {
                    Some(InFlightOp::Rename { from, to }) => {
                        match self.undo_rename_disk(&checkout_id, from, to) {
                            Ok(true) => {
                                let moved = self.meta(&checkout_id, to)?;
                                let ck = self.checkout(&checkout_id)?.id.clone();
                                if let Some(moved) = moved {
                                    self.index_ancestors(
                                        &checkout_id,
                                        from,
                                        index::LastSynced::Keep,
                                    )?;
                                    self.rename_index(
                                        &ck,
                                        to,
                                        from,
                                        &moved,
                                        index::LastSynced::Keep,
                                    )?;
                                } else {
                                    self.write_index(&ck, to, None, index::LastSynced::Keep)?;
                                }
                            }
                            Ok(false) => {
                                if path == *from {
                                    let host = self.host_for(&checkout_id, from)?;
                                    if current.is_none()
                                        && meta::still_present(&host)
                                            .map_err(SlaveError::io(&host))?
                                    {
                                        preserve_recreated = true;
                                    } else if let Observation::Present(live) =
                                        meta::observe_path(&host).map_err(SlaveError::io(&host))?
                                    {
                                        let ck = self.checkout(&checkout_id)?.id.clone();
                                        self.index_ancestors(
                                            &checkout_id,
                                            from,
                                            index::LastSynced::Keep,
                                        )?;
                                        self.write_index(
                                            &ck,
                                            from,
                                            Some(live.as_meta()),
                                            index::LastSynced::Keep,
                                        )?;
                                    }
                                }
                            }
                            Err(_) => {
                                if path != *to {
                                    self.remove_path_with_policy(
                                        &checkout_id,
                                        to,
                                        SidecarPolicy::AlwaysIfDiffers,
                                    )?;
                                }
                            }
                        }
                    }
                    Some(InFlightOp::Delete { .. }) => {
                        if current.is_none() {
                            let host = self.host_for(&checkout_id, &path)?;
                            if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                                preserve_recreated = true;
                            }
                        }
                    }
                    Some(InFlightOp::Announce { .. }) | None => {}
                }
                if preserve_recreated {
                    self.write_last_synced(&checkout_id, &path, None, None, None)?;
                    self.mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
                    let out = self.advance_cycles_to_pending()?;
                    return Ok(SlaveStep::Reply(Reply::Send(out)));
                }
                let keep_strict_descendants = current.as_ref().is_some_and(FileMetadata::is_dir);
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                let step = match current {
                    None => {
                        self.remove_path_with_policy(
                            &checkout_id,
                            &path,
                            SidecarPolicy::AlwaysIfDiffers,
                        )?;
                        SlaveStep::Reply(Reply::Send(Vec::new()))
                    }
                    Some(winner) => self.apply_new(
                        &checkout_id,
                        path,
                        winner,
                        SidecarPolicy::AlwaysIfDiffers,
                        None,
                    )?,
                };
                let mut pumped = self.advance_cycles_to_pending()?;
                self.maybe_emit_root_report(&checkout_id, &mut pumped)?;
                if pumped.is_empty() {
                    return Ok(step);
                }
                Ok(match step {
                    SlaveStep::Reply(Reply::Send(mut msgs)) => {
                        msgs.extend(pumped);
                        SlaveStep::Reply(Reply::Send(msgs))
                    }
                    other => other,
                })
            }
            TransferOutcome::Failed(failure) => {
                if failure == TransferFailure::MissingBlob && self.checkouts.contains_key(&checkout_id) {
                    self.master_has_blobs.clear();
                    self.mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
                }
                let mut out = self.advance_cycles_to_pending()?;
                self.maybe_emit_root_report(&checkout_id, &mut out)?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
        }
    }

    pub(super) fn apply_new(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        incoming_seq: Option<u64>,
    ) -> Result<SlaveStep, SlaveError> {
        match new.kind() {
            EntryKind::Dir => Ok(SlaveStep::Reply(self.finish_apply(
                checkout_id,
                path,
                new,
                &[],
                sidecar_policy,
                incoming_seq,
            )?)),
            EntryKind::File | EntryKind::Symlink => {
                if new.size() == 0 {
                    return Ok(SlaveStep::Reply(self.finish_apply(
                        checkout_id,
                        path,
                        new,
                        &[],
                        sidecar_policy,
                        incoming_seq,
                    )?));
                }
                let want_hash = new.content_hash();
                // Zero-transfer dedup: check `.arborsync-tmp/blobs/<H>` and `CONTENT_INDEX`
                // across ALL checkouts on this slave before requesting anything over the wire.
                if let Some(verified) =
                    self.stage_local_blob(checkout_id, want_hash, new.kind(), new.size())?
                {
                    self.drop_pending_checkout_path(checkout_id, &path);
                    self.install_to_checkout(
                        checkout_id,
                        &path,
                        &new,
                        apply::LiveSource::Verified(verified),
                        sidecar_policy,
                    )?;
                    if incoming_seq.is_some() {
                        self.write_last_synced_seq(
                            checkout_id,
                            &path,
                            Some(file_node(&new)),
                            Some(new.content_hash()),
                            Some(&new),
                            incoming_seq,
                        )?;
                    }
                    self.clear_dirty_for_path(checkout_id, &path, new.is_dir());
                    let mut out = self.advance_cycles_to_pending()?;
                    self.maybe_emit_root_report(checkout_id, &mut out)?;
                    return Ok(SlaveStep::Reply(Reply::Send(out)));
                }
                let is_first = self.track_pending_download(
                    checkout_id,
                    path,
                    new,
                    sidecar_policy,
                    incoming_seq,
                )?;
                let out = if is_first {
                    vec![ProtocolMessage::NeedBlob {
                        content_hash: want_hash,
                    }]
                } else {
                    Vec::new()
                };
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
        }
    }

    fn finish_apply(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        body: &[u8],
        sidecar_policy: SidecarPolicy,
        incoming_seq: Option<u64>,
    ) -> Result<Reply, SlaveError> {
        self.drop_pending_checkout_path(checkout_id, &path);
        self.install_to_checkout(
            checkout_id,
            &path,
            &new,
            apply::LiveSource::Bytes(body),
            sidecar_policy,
        )?;
        if incoming_seq.is_some() {
            self.write_last_synced_seq(
                checkout_id,
                &path,
                Some(file_node(&new)),
                Some(new.content_hash()),
                Some(&new),
                incoming_seq,
            )?;
        }
        Ok(Reply::Send(self.advance_cycles_to_pending()?))
    }

    pub(super) fn detect_on_disk_case_collision(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<String>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        if !checkout.case_insensitive {
            return Ok(None);
        }
        let relative = strip_central(&checkout.central, path)?;
        find_on_disk_case_collision(&checkout.local, &relative)
            .map_err(SlaveError::io(&checkout.local))
    }

    pub(super) fn install_to_checkout(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        source: apply::LiveSource<'_>,
        sidecar_policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        // If a local symlink or regular file sits at an ancestor of `path` inside
        // this checkout, displace it (sidecaring unsynced content) before mutating
        // `path` so we never follow a symlink ancestor or hit `EscapesRoot`.
        let central = self.checkout(checkout_id)?.central.clone();
        let mut ancestors: Vec<CanonicalPath> = path
            .ancestors()
            .filter(|a| a != &central && central.covers(a))
            .collect();
        ancestors.reverse();
        for anc in ancestors {
            let anc_host = self.host_for(checkout_id, &anc)?;
            if let Ok(md) = fs::symlink_metadata(&anc_host) {
                if !md.file_type().is_dir() {
                    self.remove_path_with_policy(checkout_id, &anc, SidecarPolicy::AlwaysIfDiffers)?;
                }
            }
        }
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        if let Some(existing) = self.detect_on_disk_case_collision(checkout_id, path)? {
            let sidecar = conflict_sidecar_path(&local, path, &new.content_hash());
            apply::write_incoming_sidecar(&sidecar, new, source)?;
            log::warn!(
                "case-insensitive collision on checkout {}: incoming {} collides with existing '{}'; diverted to {} ({})",
                checkout_id,
                path.as_str(),
                existing,
                sidecar.display(),
                RESERVED_CONFLICTS
            );
            return Ok(());
        }
        let prepared = apply::PreparedEntry::from_source(new.clone(), source);
        let applied = match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceInstall(prepared),
        )? {
            apply::MutationResult::Applied(applied) => applied,
            apply::MutationResult::Diverged(_) => {
                unreachable!("ForceInstall with prepared content never diverges")
            }
        };
        if let Some(old) = applied.old() {
            self.preserve_displaced(
                checkout_id,
                path,
                old,
                Some(new.kind()),
                new.content_hash(),
                sidecar_policy,
            )?;
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, path, index::LastSynced::AdoptLeaf)?;
        self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf)?;
        Ok(())
    }

    pub fn note_outbound(&mut self, msg: &ProtocolMessage) {
        self.status.outbound(None, msg);
    }

    pub fn note_bulk_out(&mut self, bytes: u64) {
        self.status.bulk_out(None, bytes);
    }

    fn host_for(&self, checkout_id: &str, path: &CanonicalPath) -> Result<PathBuf, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        let relative = strip_central(&checkout.central, path)?;
        Ok(resolve_disk_spelling(&checkout.local, &relative)
            .unwrap_or_else(|_| canonical_to_host(&checkout.local, &relative)))
    }

    /// Fully observe `path` on disk without ever reusing cached hashes.
    pub(super) fn observe_live(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Observation, SlaveError> {
        if self.detect_on_disk_case_collision(checkout_id, path)?.is_some() {
            return Ok(Observation::Absent);
        }
        let host = self.host_for(checkout_id, path)?;
        meta::observe_path(&host).map_err(SlaveError::io(&host))
    }

    pub(super) fn unreadable_err(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<SlaveError, SlaveError> {
        let host = self.host_for(checkout_id, path)?;
        Ok(SlaveError::Io {
            path: host,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot verify unreadable or special local entry",
            ),
        })
    }

    /// Apply metadata in place only if the pinned disk entry still matches the
    /// expected content hash. Returns `Ok(false)` when disk diverged concurrently.
    pub(super) fn apply_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
    ) -> Result<bool, SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(new.clone())),
        )? {
            apply::MutationResult::Applied(_) => {}
            apply::MutationResult::Diverged(_) => return Ok(false),
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf)?;
        Ok(true)
    }

    pub(super) fn drop_local(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let agreed = self.last_synced_content(checkout_id, path)?;
        self.remove_path_with_policy(checkout_id, path, SidecarPolicy::IfChangedFrom(agreed))
    }

    pub(super) fn remove_path_with_policy(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        self.clear_pending_under(checkout_id, path);
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let applied = match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceRemove { recursive: true },
        ) {
            Ok(apply::MutationResult::Applied(applied)) => applied,
            Ok(apply::MutationResult::Diverged(_)) => {
                unreachable!("recursive ForceRemove never diverges")
            }
            Err(apply::ApplyError::EscapesRoot) => {
                // An ancestor is a local symlink, so `path` does not exist under it on disk.
                let ck = self.checkout(checkout_id)?.id.clone();
                self.write_index(&ck, path, None, index::LastSynced::AdoptLeaf)?;
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        if let Some(old) = applied.old() {
            self.preserve_displaced(
                checkout_id,
                path,
                old,
                None,
                ContentHash::ZERO,
                policy,
            )?;
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, path, None, index::LastSynced::AdoptLeaf)?;
        Ok(())
    }

    pub(super) fn preserve_displaced(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        old: &apply::SwappedOut,
        incoming_kind: Option<EntryKind>,
        incoming_hash: ContentHash,
        policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        let verified = match old.observe().map_err(SlaveError::io(old.tmp_path()))? {
            Observation::Absent => return Ok(()),
            Observation::Unreadable => return Err(self.unreadable_err(checkout_id, path)?),
            Observation::Present(meta) => meta,
        };
        if verified.is_dir() {
            return self.sidecar_dir_tree(checkout_id, path, old.tmp_path());
        }
        if incoming_kind == Some(verified.kind()) && verified.content_hash() == incoming_hash {
            return Ok(());
        }
        if let SidecarPolicy::IfChangedFrom(expected) = policy {
            let agreed = self.last_synced_content(checkout_id, path)?;
            if expected == Some(verified.content_hash()) || agreed == Some(verified.content_hash())
            {
                return Ok(());
            }
        }
        let local = &self.checkout(checkout_id)?.local;
        let sidecar = conflict_sidecar_path(local, path, &verified.content_hash());
        apply::write_sidecar(old.tmp_path(), &sidecar, verified.kind())?;
        Ok(())
    }

    fn sidecar_dir_tree(
        &self,
        checkout_id: &str,
        dir_path: &CanonicalPath,
        host_dir: &Path,
    ) -> Result<(), SlaveError> {
        let local = self.checkout(checkout_id)?.local.clone();
        let mut stack: Vec<(Option<CanonicalPath>, PathBuf)> =
            vec![(Some(dir_path.clone()), host_dir.to_path_buf())];
        while let Some((canon_dir, cur_host)) = stack.pop() {
            let rd = match fs::read_dir(&cur_host) {
                Ok(rd) => rd,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(SlaveError::io(&cur_host)(err)),
            };
            for entry in rd {
                let entry = entry.map_err(SlaveError::io(&cur_host))?;
                let child_host = entry.path();
                let raw_name = entry.file_name();
                let child_canon = canon_dir.as_ref().and_then(|parent| {
                    raw_name
                        .to_str()
                        .and_then(|s| crate::path::join_central(parent, s).ok())
                });
                let live = match meta::observe_path(&child_host)
                    .map_err(SlaveError::io(&child_host))?
                {
                    Observation::Absent => continue,
                    Observation::Unreadable => {
                        return Err(self.unreadable_err(
                            checkout_id,
                            child_canon.as_ref().unwrap_or(dir_path),
                        )?);
                    }
                    Observation::Present(meta) => meta,
                };
                if live.is_dir() {
                    stack.push((child_canon, child_host));
                    continue;
                }
                let synced = match &child_canon {
                    Some(c) => self.last_synced_content(checkout_id, c)? == Some(live.content_hash()),
                    None => false,
                };
                if !synced {
                    let sidecar_key = child_canon.unwrap_or_else(|| {
                        let lossy: String = raw_name
                            .to_string_lossy()
                            .chars()
                            .map(|ch| if ch == '/' || ch == '\0' { '_' } else { ch })
                            .collect();
                        crate::path::join_central(dir_path, &lossy)
                            .unwrap_or_else(|_| dir_path.clone())
                    });
                    let sidecar = conflict_sidecar_path(&local, &sidecar_key, &live.content_hash());
                    apply::write_sidecar(&child_host, &sidecar, live.kind())?;
                }
            }
        }
        Ok(())
    }

    fn write_last_synced(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        node: Option<FileNode>,
        content_hash: Option<ContentHash>,
        meta: Option<&FileMetadata>,
    ) -> Result<(), SlaveError> {
        self.write_last_synced_seq(checkout_id, path, node, content_hash, meta, None)
    }

    fn write_last_synced_seq(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        node: Option<FileNode>,
        content_hash: Option<ContentHash>,
        meta: Option<&FileMetadata>,
        base_seq: Option<u64>,
    ) -> Result<(), SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        self.store
            .write_batch(|batch| match node {
                Some(node) => batch.put_last_synced_row(
                    &ck,
                    path,
                    &LastSyncedRow {
                        node,
                        content_hash,
                        meta: meta.cloned(),
                        base_seq,
                    },
                ),
                None => batch.del_last_synced(&ck, path),
            })
            .map_err(SlaveError::index)
    }

    fn index_ancestors(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let mut missing: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for dir in ancestors {
            if !central.covers(&dir) {
                continue;
            }
            if self
                .store
                .get_meta(&ck, &dir)
                .map_err(SlaveError::index)?
                .is_some()
            {
                continue;
            }
            let relative = strip_central(&central, &dir)?;
            let host = confine_host(&local, &relative)?;
            fs::create_dir_all(&host).map_err(SlaveError::io(&host))?;
            let Some(found) = meta::collect_from_path(&host).map_err(SlaveError::io(&host))? else {
                continue;
            };
            missing.push((dir, found));
        }
        if !missing.is_empty() {
            let changes: Vec<index::LeafChange<'_>> = missing
                .iter()
                .map(|(dir, found)| index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced,
                })
                .collect();
            self.write_indexes(&ck, changes)?;
        }
        Ok(())
    }

    fn sorted_checkout_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.checkouts.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn checkout_target(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(PathBuf, CanonicalPath), SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        Ok((
            checkout.local.clone(),
            strip_central(&checkout.central, path)?,
        ))
    }

    fn checkout_id_central(
        &self,
        checkout_id: &str,
    ) -> Result<(CheckoutId, CanonicalPath), SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        Ok((checkout.id.clone(), checkout.central.clone()))
    }

    fn checkout_info(
        &self,
        checkout_id: &str,
    ) -> Result<(CheckoutId, PathBuf, CanonicalPath), SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        Ok((
            checkout.id.clone(),
            checkout.local.clone(),
            checkout.central.clone(),
        ))
    }

    fn checkout(&self, id: &str) -> Result<&Checkout, SlaveError> {
        self.checkouts
            .get(id)
            .ok_or_else(|| SlaveError::UnknownCheckout(id.into()))
    }

    fn reserved_inbound(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<bool, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        Ok(is_reserved(&central, path))
    }
}

fn reject_resolved_overlap(checkouts: &HashMap<String, Checkout>) -> Result<(), SlaveError> {
    let locals: HashMap<String, PathBuf> = checkouts
        .iter()
        .map(|(id, checkout)| (id.clone(), checkout.local.clone()))
        .collect();
    reject_resolved_locals(&locals)
}

fn reject_resolved_locals(locals: &HashMap<String, PathBuf>) -> Result<(), SlaveError> {
    let paths: Vec<&PathBuf> = locals.values().collect();
    for (i, a) in paths.iter().enumerate() {
        for b in paths.iter().skip(i + 1) {
            if local_paths_overlap(a, b) {
                return Err(ConfigError::LocalOverlap {
                    a: a.display().to_string(),
                    b: b.display().to_string(),
                }
                .into());
            }
        }
    }
    Ok(())
}

fn is_reserved(central: &CanonicalPath, path: &CanonicalPath) -> bool {
    strip_central(central, path).is_ok_and(|relative| relative.has_reserved_root_name())
}
