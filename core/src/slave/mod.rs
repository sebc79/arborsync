mod bulk;
mod local;
mod outbound;
mod reconcile;
mod recovery;
mod rename;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::apply;
use crate::bulk_tracker::BulkApplyTracker;
use crate::config::{ConfigError, LoadedSlave, ReloadError, SlaveReload};
use crate::crawl::Crawl;
use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::hashing::{HashKey, HashNeed};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Observation};
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, confine_host, conflict_sidecar_path,
    conflict_sidecar_path_raw, local_paths_overlap, strip_central,
};
use crate::protocol::{
    CheckoutRef, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};
use crate::recovery::{EpochId, RecoveryEntry, SourceRecovery};
use crate::rules::should_retry_dir_mtime_cas;
use crate::status::{Queues, SlaveStatus, StatusLedger};
use crate::storage::{CheckoutId, MutationId, RedbStorage, RedbStoreError};
use crate::transfer::{BulkTransfer, SignatureJob};
use crate::tune::Tune;

use outbound::{ClaimId, DirCasBasis, DirtyMode, OutboundState, ResolvedClaim};
use recovery::SourceState;

pub use crate::apply::{ApplyError, RollbackError};
pub use crate::crawl::{RescanStat, RescanStated};
pub use crate::transfer::FulfillJob;
pub use recovery::offline_recovery_status;

struct StagedAnnounce {
    checkout_id: String,
    ck: CheckoutId,
    path: CanonicalPath,
    found: FileMetadata,
    last_synced: Option<FileNode>,
    dirty: bool,
    claim_id: Option<ClaimId>,
}

#[derive(Debug)]
pub enum Reply {
    Send(Vec<ProtocolMessage>),
    Hangup { reason: String },
    Bulk(Box<BulkTransfer>),
}

/// Unified outcome of one inbound control message on [`Slave`].
///
/// Off-actor disk work (Copia signature generation and bulk file streaming)
/// is returned explicitly so the daemon runs it off-actor while
/// [`Slave::handle`] executes the exact same transition path inline.
#[derive(Debug)]
pub enum SlaveStep {
    Reply(Reply),
    Signature {
        job: SignatureJob,
        also_send: Vec<ProtocolMessage>,
    },
    FulfillBulk {
        job: FulfillJob,
        size: Option<u64>,
    },
}

pub type ApplyBulkPlan = apply::ApplyBulkPlan<TransferId, Reply>;
pub type ApplyBulkJob = apply::ApplyBulkJob<TransferId>;
pub type ApplyBulkOutcome = apply::ApplyBulkOutcome<TransferId>;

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
    #[error("{0}")]
    InvalidRecovery(String),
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
    DeleteAction, RenameAction, ReplicaAction, decide_incoming, decide_master_won_delete,
    decide_rename,
};

struct Checkout {
    id: CheckoutId,
    central: CanonicalPath,
    local: PathBuf,
    source_state: SourceState,
    recovery_fences: Vec<RecoveryEntry>,
    quarantined_prefixes: HashSet<CanonicalPath>,
    no_sidecar_prefixes: HashSet<CanonicalPath>,
    last_reported_convergence: HashMap<(CanonicalPath, EpochId), Option<SubtreeRoot>>,
}

impl Checkout {
    fn new(
        id: CheckoutId,
        central: CanonicalPath,
        local: PathBuf,
        source_recovery: Option<SourceRecovery>,
    ) -> Self {
        Self {
            id,
            central,
            local,
            source_state: SourceState::from_option(source_recovery),
            recovery_fences: Vec::new(),
            quarantined_prefixes: HashSet::new(),
            no_sidecar_prefixes: HashSet::new(),
            last_reported_convergence: HashMap::new(),
        }
    }

    pub(super) fn clear_source_runtime(&mut self) -> Vec<TransferId> {
        let dropped = self.source_state.clear_runtime();
        self.last_reported_convergence.clear();
        dropped
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PendingOperation {
    Inbound {
        checkout_id: String,
        path: CanonicalPath,
    },
    Announce {
        checkout_id: String,
        path: CanonicalPath,
    },
    Delete {
        checkout_id: String,
        path: CanonicalPath,
    },
    Rename {
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
    },
    Recovery {
        checkout_id: String,
        path: CanonicalPath,
    },
}

impl PendingOperation {
    fn checkout_id(&self) -> &str {
        match self {
            Self::Inbound { checkout_id, .. }
            | Self::Announce { checkout_id, .. }
            | Self::Delete { checkout_id, .. }
            | Self::Rename { checkout_id, .. }
            | Self::Recovery { checkout_id, .. } => checkout_id,
        }
    }

    fn matches(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        match self {
            Self::Inbound {
                checkout_id: ck,
                path: p,
            }
            | Self::Announce {
                checkout_id: ck,
                path: p,
            }
            | Self::Delete {
                checkout_id: ck,
                path: p,
            }
            | Self::Recovery {
                checkout_id: ck,
                path: p,
            } => ck == checkout_id && p == path,
            Self::Rename {
                checkout_id: ck,
                from,
                to,
            } => ck == checkout_id && (path == from || path == to),
        }
    }

    fn is_steady_outbound(&self) -> bool {
        matches!(
            self,
            Self::Announce { .. } | Self::Delete { .. } | Self::Rename { .. }
        )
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

struct SlavePendingMeta {
    sidecar_policy: SidecarPolicy,
    claim_id: ClaimId,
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
    pending: BulkApplyTracker<TransferId, SlavePendingMeta>,
    pending_pulls: HashSet<(String, CanonicalPath)>,
    outbound: OutboundState,
    operations: HashMap<TransferId, PendingOperation>,
    next_transfer_id: u64,
    denied_centrals: HashSet<CanonicalPath>,
    crawl: Crawl,
    hashing: HashSet<HashKey>,
    pending_hash: Vec<HashNeed>,
    next_hash_gen: u64,
    active_hash_gen: HashMap<HashKey, u64>,
    status: StatusLedger,
    subscribed: bool,
}

impl Slave {
    pub fn open(cfg: LoadedSlave, store: RedbStorage) -> Result<Self, SlaveError> {
        let mut checkouts = HashMap::new();
        for loaded in cfg.checkouts() {
            let local = apply::prepare_slave_root_with_store(loaded.local(), &store)?;
            let source_recovery = store
                .source_recovery(loaded.id())
                .map_err(SlaveError::index)?;
            checkouts.insert(
                loaded.id().as_str().to_string(),
                Checkout::new(
                    loaded.id().clone(),
                    loaded.central().clone(),
                    local,
                    source_recovery,
                ),
            );
        }
        reject_resolved_overlap(&checkouts)?;
        let mut slave = Self {
            cfg,
            store,
            checkouts,
            pending: BulkApplyTracker::new(),
            pending_pulls: HashSet::new(),
            outbound: OutboundState::new(),
            operations: HashMap::new(),
            next_transfer_id: 1,
            denied_centrals: HashSet::new(),
            crawl: Crawl::default(),
            hashing: HashSet::new(),
            pending_hash: Vec::new(),
            next_hash_gen: 1,
            active_hash_gen: HashMap::new(),
            status: StatusLedger::default(),
            subscribed: false,
        };
        for id in slave.sorted_checkout_ids() {
            let ck = slave.checkout(&id)?.id.clone();
            if slave
                .store
                .get_dir_node(&ck, &CanonicalPath::root())
                .map_err(SlaveError::index)?
                .is_none()
            {
                slave.rescan(&id)?;
            }
        }
        Ok(slave)
    }

    pub(super) fn alloc_transfer_id(&mut self) -> TransferId {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        TransferId(id)
    }

    fn register_operation(&mut self, id: TransferId, op: PendingOperation) {
        debug_assert!(!id.is_none(), "cannot register TransferId::NONE");
        let prev = self.operations.insert(id, op);
        debug_assert!(prev.is_none(), "duplicate PendingOperation for {id:?}");
    }

    fn take_matching_operation(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Option<PendingOperation> {
        let matched = self
            .operations
            .get(&id)
            .is_some_and(|op| op.matches(checkout_id, path));
        if matched {
            self.operations.remove(&id)
        } else {
            None
        }
    }

    fn register_announce(
        &mut self,
        claim_id: Option<ClaimId>,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) {
        let replaced = match claim_id {
            Some(claim_id) => self.outbound.promote_staged_to_announce(
                claim_id,
                id,
                checkout_id,
                path.clone(),
                kind,
                content_hash,
            ),
            None => self.outbound.record_announce(
                id,
                checkout_id,
                path.clone(),
                kind,
                content_hash,
            ),
        };
        if let Some(old_id) = replaced {
            let removed = self.operations.remove(&old_id);
            debug_assert!(matches!(removed, Some(PendingOperation::Announce { .. })));
        }
        self.register_operation(
            id,
            PendingOperation::Announce {
                checkout_id: checkout_id.to_string(),
                path,
            },
        );
    }

    fn register_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    ) {
        for (&id, (entry_path, _)) in &remaining {
            self.register_operation(
                id,
                PendingOperation::Delete {
                    checkout_id: checkout_id.to_string(),
                    path: entry_path.clone(),
                },
            );
        }
        self.outbound.record_delete(checkout_id, root, remaining);
    }

    fn register_delete_dir_retry(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        dir_basis: DirCasBasis,
    ) {
        self.outbound
            .record_delete_dir_retry(id, checkout_id, path.clone(), dir_basis);
        self.register_operation(
            id,
            PendingOperation::Delete {
                checkout_id: checkout_id.to_string(),
                path,
            },
        );
    }

    fn register_rename(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) {
        self.outbound
            .record_rename(id, checkout_id, from.clone(), to.clone(), from_dir);
        self.register_operation(
            id,
            PendingOperation::Rename {
                checkout_id: checkout_id.to_string(),
                from,
                to,
            },
        );
    }

    fn clear_outbound_checkout(&mut self, checkout_id: &str) {
        for id in self.outbound.clear_outbound_checkout(checkout_id) {
            let removed = self.operations.remove(&id);
            debug_assert!(
                removed
                    .as_ref()
                    .is_some_and(PendingOperation::is_steady_outbound)
            );
        }
    }

    fn clear_outbound_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        for id in self.outbound.clear_under(checkout_id, prefix) {
            let removed = self.operations.remove(&id);
            debug_assert!(
                removed
                    .as_ref()
                    .is_some_and(PendingOperation::is_steady_outbound)
            );
        }
    }

    fn drop_outbound_checkout(&mut self, checkout_id: &str) {
        for id in self.outbound.drop_checkout(checkout_id) {
            self.operations.remove(&id);
        }
    }

    fn cancel_recovery_ops(&mut self, ids: impl IntoIterator<Item = TransferId>) {
        for id in ids {
            let removed = self.operations.remove(&id);
            debug_assert!(matches!(removed, Some(PendingOperation::Recovery { .. })));
        }
    }

    #[cfg(test)]
    fn assert_operation_invariants(&self) {
        self.pending.assert_index_invariants();
        let mut expected = self.outbound.transfer_operations();

        // 1. Every `self.pending` entry must match an `Inbound` entry in both
        //    `self.outbound` and `self.operations`.
        let mut inbound_in_pending = 0usize;
        for entry in self.pending.values() {
            inbound_in_pending += 1;
            assert_eq!(
                expected.get(&entry.transfer_id),
                Some(&PendingOperation::Inbound {
                    checkout_id: entry.checkout_id.clone(),
                    path: entry.path.clone(),
                }),
                "pending inbound {:?} missing or mismatched in outbound locks",
                entry.transfer_id
            );
        }
        let inbound_in_outbound = expected
            .values()
            .filter(|op| matches!(op, PendingOperation::Inbound { .. }))
            .count();
        assert_eq!(
            inbound_in_pending, inbound_in_outbound,
            "pending tracker and outbound inbound locks diverged"
        );

        // 2. Every recovery pending op in every checkout's `source_state` must
        //    appear in `self.operations` as `PendingOperation::Recovery` for that checkout.
        let mut recovery_ids: HashMap<TransferId, String> = HashMap::new();
        for (ck_id, checkout) in &self.checkouts {
            for tid in checkout.source_state.pending_ops() {
                assert!(
                    recovery_ids.insert(tid, ck_id.clone()).is_none(),
                    "duplicate recovery op {tid:?} across checkouts"
                );
                match self.operations.get(&tid) {
                    Some(PendingOperation::Recovery { checkout_id, .. })
                        if checkout_id == ck_id => {}
                    other => panic!(
                        "recovery op {tid:?} for checkout {ck_id} missing or mismatched in operations: {other:?}"
                    ),
                }
            }
        }

        // 3. Every `self.operations` entry must have a non-NONE id, an existing checkout,
        //    and match either `self.outbound` (Inbound/Announce/Delete/Rename) or
        //    `source_state.pending_ops` (Recovery).
        let mut seen_recovery = 0usize;
        for (id, op) in &self.operations {
            assert!(!id.is_none(), "TransferId::NONE registered in operations");
            assert!(
                self.checkouts.contains_key(op.checkout_id()),
                "operation {id:?} references missing checkout {}",
                op.checkout_id()
            );
            match op {
                PendingOperation::Recovery { checkout_id, .. } => {
                    assert_eq!(
                        recovery_ids.get(id).map(String::as_str),
                        Some(checkout_id.as_str()),
                        "Recovery op {id:?} not tracked in checkout {checkout_id} source_state"
                    );
                    seen_recovery += 1;
                }
                other => {
                    assert_eq!(
                        expected.remove(id).as_ref(),
                        Some(other),
                        "operation {id:?} ({other:?}) diverged from outbound locks"
                    );
                }
            }
        }
        assert_eq!(seen_recovery, recovery_ids.len());
        assert!(
            expected.is_empty(),
            "outbound locks hold transfers missing from operations: {expected:?}"
        );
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
            self.outbound.release_hashing(&id, &path);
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
                    crate::recovery::prefixes_overlap(path, p)
                }
            }
            _ => false,
        });
    }

    pub(super) fn invalidate_hash_prefix(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.invalidate_hash_matching(|key| match key {
            HashKey::Checkout { id, path: p } if id == checkout_id => {
                crate::recovery::prefixes_overlap(prefix, p)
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
    /// queues, pending bulk/pull/rename state, and unapplied restore epochs) so
    /// disconnecting mid-rescan or mid-hash never wedges a later session.
    pub fn reset_session_state(&mut self) {
        self.subscribed = false;
        self.clear_all_inflight();
        self.crawl.clear();
        self.invalidate_all_hashes();
        for checkout in self.checkouts.values_mut() {
            let _ = checkout.clear_source_runtime();
            checkout.recovery_fences.clear();
            checkout.quarantined_prefixes.clear();
            checkout.no_sidecar_prefixes.clear();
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
                .map(|checkout| CheckoutRef {
                    id: checkout.id().as_str().into(),
                    central: checkout.central().clone(),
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
        let mut status = self.status.take_slave(link.connected, queues);
        status.recovery = self.active_recovery_summary();
        status
    }

    fn queue_snapshot(&self, link: &LinkState) -> Queues {
        Queues {
            pending: self.pending.len(),
            pending_pulls: self.pending_pulls.len(),
            pending_renames: self.outbound.rename_count(),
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
        let changes: Vec<index::LeafChange<'a>> = changes.into_iter().collect();
        index::commit_leaves(&self.store, ck, changes.iter().copied()).map_err(SlaveError::index)?;
        let checkout_id = ck.as_str();
        for change in &changes {
            match change.meta {
                Some(meta) => self.invalidate_hash_for_write(checkout_id, change.path, meta.is_dir()),
                None => self.invalidate_hash_prefix(checkout_id, change.path),
            }
        }
        Ok(())
    }

    fn write_index_with_mutation(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        leaf: Option<&FileMetadata>,
        last_synced: index::LastSynced,
        mutation_id: Option<MutationId>,
    ) -> Result<(), SlaveError> {
        let change = index::LeafChange {
            path,
            meta: leaf,
            last_synced,
        };
        index::commit_leaves_with_hook(&self.store, ck, [change], |batch| {
            if let Some(id) = mutation_id {
                batch.put_committed_mutation(id)?;
            }
            Ok(())
        })
        .map_err(SlaveError::index)?;
        let checkout_id = ck.as_str();
        match leaf {
            Some(meta) => self.invalidate_hash_for_write(checkout_id, path, meta.is_dir()),
            None => self.invalidate_hash_prefix(checkout_id, path),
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
        self.rename_index_with_mutation(ck, from, to, to_new, last_synced, None)
    }

    fn rename_index_with_mutation(
        &mut self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: &FileMetadata,
        last_synced: index::LastSynced,
        mutation_id: Option<MutationId>,
    ) -> Result<(), SlaveError> {
        index::rename_subtree_with_hook(&self.store, ck, from, to, to_new, last_synced, |batch| {
            if let Some(id) = mutation_id {
                batch.put_committed_mutation(id)?;
            }
            Ok(())
        })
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
            let source_recovery = self
                .store
                .source_recovery(loaded.id())
                .map_err(SlaveError::index)?;
            added.push((
                id.clone(),
                Checkout::new(
                    loaded.id().clone(),
                    loaded.central().clone(),
                    local,
                    source_recovery,
                ),
            ));
        }
        reject_resolved_locals(&next_locals)?;
        for (_, checkout) in &added {
            apply::recover_and_wipe_tmp_with_store(
                &checkout.local,
                apply::RootRole::Slave,
                &self.store,
            )?;
        }

        for id in &plan.removed {
            if let Some(checkout) = self.checkouts.remove(id) {
                self.store
                    .delete_checkout(&checkout.id)
                    .map_err(SlaveError::index)?;
            }
            self.drop_pending_checkout(id);
            self.drop_outbound_checkout(id);
            self.operations.retain(|_, op| op.checkout_id() != id);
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
            SlaveStep::Signature { job, also_send } => {
                let host = job.host.clone();
                let mut msgs = vec![job.try_build().map_err(SlaveError::io(&host))?];
                msgs.extend(also_send);
                Ok(Reply::Send(msgs))
            }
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
            SlaveStep::Signature { job, also_send } => {
                self.status.outbound(
                    None,
                    &ProtocolMessage::SignatureRequest {
                        transfer_id: job.transfer_id,
                        checkout_id: job.checkout_id.clone(),
                        path: job.path.clone(),
                        want_hash: job.want_hash,
                        signature: Vec::new(),
                    },
                );
                for msg in also_send {
                    self.status.outbound(None, msg);
                }
            }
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
            ProtocolMessage::SubscribeAck { .. } => Ok(SlaveStep::Reply(self.on_subscribe_ack()?)),
            ProtocolMessage::RecoveryState { entries } => {
                Ok(SlaveStep::Reply(self.on_recovery_state(entries)?))
            }
            ProtocolMessage::EpochCleared {
                checkout_id,
                epochs,
            } => Ok(SlaveStep::Reply(
                self.on_epoch_cleared(&checkout_id, epochs)?,
            )),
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
                ..
            } => Ok(SlaveStep::Reply(self.on_root_ack(
                &checkout_id,
                path,
                matched,
            )?)),
            ProtocolMessage::DirListResponse {
                checkout_id,
                path,
                after,
                entries,
                more,
            } => Ok(SlaveStep::Reply(self.on_dir_list(
                checkout_id,
                path,
                after,
                entries,
                more,
            )?)),
            ProtocolMessage::FileAnnounce {
                transfer_id: _,
                checkout_id,
                path,
                new,
                basis,
            } => self.on_announce(checkout_id, path, new, basis),
            ProtocolMessage::Delete {
                transfer_id: _,
                checkout_id,
                path,
                basis,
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
            } => self.on_rename(transfer_id, checkout_id, from, to, from_basis, to_new),
            ProtocolMessage::TransferResult(result) => self.on_transfer_result(result),
            ProtocolMessage::Disconnect { reason } => {
                self.reset_session_state();
                Ok(SlaveStep::Reply(Reply::Hangup { reason }))
            }
            ProtocolMessage::Error { .. } => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            ProtocolMessage::SignatureRequest {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                signature,
            } => self.on_signature_request(transfer_id, checkout_id, path, want_hash, signature),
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

    fn on_announce(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
    ) -> Result<SlaveStep, SlaveError> {
        if self.reserved_inbound(&checkout_id, &path)? {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        let policy = self.path_policy(&checkout_id, &path);
        if policy.inbound_blocked {
            self.remove_pending_pull(&checkout_id, &path);
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        let was_pending_pull = self.remove_pending_pull(&checkout_id, &path);
        let indexed = self.meta(&checkout_id, &path)?;
        let live_obs = self.observe_live(&checkout_id, &path)?;
        if matches!(live_obs, Observation::Unreadable) && !policy.suppress_sidecar {
            return Err(self.unreadable_err(&checkout_id, &path)?);
        }
        let current = live_obs.as_meta();
        let effective_basis = if (was_pending_pull || policy.fenced_follower) && basis.is_none() {
            self.last_synced(&checkout_id, &path)?
        } else {
            basis
        };
        let keep_strict_descendants = new.is_dir();
        match decide_incoming(current, effective_basis, &new) {
            ReplicaAction::NoopRefresh => {
                self.drop_pending_checkout_path(&checkout_id, &path);
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                if indexed.as_ref() != Some(&new) {
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    self.index_ancestors(&checkout_id, &path, index::LastSynced::AdoptLeaf)?;
                    self.write_index(&ck, &path, Some(&new), index::LastSynced::AdoptLeaf)?;
                } else {
                    self.write_last_synced(
                        &checkout_id,
                        &path,
                        Some(file_node(&new)),
                        Some(new.content_hash()),
                    )?;
                    self.invalidate_hash_for_write(&checkout_id, &path, new.is_dir());
                }
                self.clear_convergence_cache(&checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
            }
            ReplicaAction::ApplyMetaOnly => {
                self.drop_pending_checkout_path(&checkout_id, &path);
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                if self.apply_meta(&checkout_id, &path, &new)? {
                    self.clear_convergence_cache(&checkout_id);
                    Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
                } else {
                    // Local entry changed concurrently before metadata could be updated;
                    // fall back to full verified replacement with conflict preservation.
                    self.apply_new(&checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers)
                }
            }
            ReplicaAction::SidecarThenApply => {
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                self.apply_new(&checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers)
            }
            ReplicaAction::Apply => {
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                let policy = SidecarPolicy::IfChangedFrom(
                    current.and_then(|meta| meta.content().map(|(_, hash)| hash)),
                );
                self.apply_new(&checkout_id, path, new, policy)
            }
        }
    }

    fn on_delete(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<Reply, SlaveError> {
        if self.reserved_inbound(&checkout_id, &path)? {
            return Ok(Reply::Send(Vec::new()));
        }
        let policy = self.path_policy(&checkout_id, &path);
        if policy.inbound_blocked {
            return Ok(Reply::Send(Vec::new()));
        }
        self.clear_pending_under(&checkout_id, &path);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &path, false);
        let indexed = self.meta(&checkout_id, &path)?;
        let last_synced = self.last_synced(&checkout_id, &path)?;
        let last_content = self.last_synced_content(&checkout_id, &path)?;
        let (local, relative) = self.checkout_target(&checkout_id, &path)?;
        let disposition = if policy.suppress_sidecar {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let validated = match apply::PreparedMutation::execute(
            &local,
            &relative,
            apply::Mutation::ForceRemove { recursive: true },
            disposition,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => unreachable!("recursive ForceRemove never diverges"),
        };
        if let Some(displaced) = validated.displaced() {
            if !policy.suppress_sidecar {
                let preserve_res = (|| -> Result<(), SlaveError> {
                    match displaced.observe().map_err(SlaveError::io(displaced.entry_path()))? {
                        Observation::Absent => Ok(()),
                        Observation::Unreadable => Err(self.unreadable_err(&checkout_id, &path)?),
                        Observation::Present(verified) => match decide_master_won_delete(
                            Some(verified.as_meta()),
                            basis,
                            last_synced,
                            last_content,
                        ) {
                            DeleteAction::AlreadyGone => Ok(()),
                            DeleteAction::SidecarThenRemove => {
                                apply::write_sidecar_hashed(
                                    displaced.entry_path(),
                                    verified.kind(),
                                    |hash| conflict_sidecar_path(&local, &path, hash),
                                )?;
                                Ok(())
                            }
                            DeleteAction::Remove => {
                                if verified.is_dir() {
                                    self.sidecar_dir_tree(
                                        &checkout_id,
                                        &path,
                                        displaced.entry_path(),
                                    )?;
                                }
                                Ok(())
                            }
                        },
                    }
                })();
                if let Err(err) = preserve_res {
                    if let Err(rb_err) = validated.rollback() {
                        log::error!("slave delete rollback failed after sidecar error ({err}): {rb_err}");
                    }
                    return Err(err);
                }
            }
            let ck = self.checkout(&checkout_id)?.id.clone();
            if let Err(err) = self.write_index_with_mutation(
                &ck,
                &path,
                None,
                index::LastSynced::AdoptLeaf,
                validated.mutation_id(),
            ) {
                if let Err(rb_err) = validated.rollback() {
                    log::error!("slave delete rollback failed after index error ({err}): {rb_err}");
                }
                return Err(err);
            }
        } else if indexed.is_some() {
            let ck = self.checkout(&checkout_id)?.id.clone();
            self.write_index(&ck, &path, None, index::LastSynced::AdoptLeaf)?;
        } else {
            self.write_last_synced(&checkout_id, &path, None, None)?;
            self.invalidate_hash_prefix(&checkout_id, &path);
        }
        validated.commit().reclaim_with_store(&self.store)?;
        self.clear_convergence_cache(&checkout_id);
        Ok(Reply::Send(self.pump_and_report()?))
    }

    fn on_transfer_result(&mut self, result: TransferResult) -> Result<SlaveStep, SlaveError> {
        let TransferResult {
            id,
            checkout_id,
            path,
            outcome,
        } = result;

        // Inbound transfers settle exclusively through `BulkApplyTracker::settle_matching`,
        // matching `(id, checkout_id, path)` and permitting only `TransferOutcome::Failed(_)`.
        if matches!(self.operations.get(&id), Some(PendingOperation::Inbound { .. })) {
            let Some(entry) = self.settle_pending_inbound(id, &checkout_id, &path, &outcome) else {
                return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
            };
            let TransferOutcome::Failed(failure) = outcome else {
                unreachable!("BulkApplyTracker::settle_matching only accepts Failed");
            };
            self.remove_pending_pull(&entry.checkout_id, &entry.path);
            let wiping = matches!(failure, TransferFailure::Wiping);
            let mut out = if wiping {
                Vec::new()
            } else {
                self.pump_outbound_to_pending()?
            };
            if wiping {
                out.extend(self.maybe_emit_convergence_reports()?);
            }
            return Ok(SlaveStep::Reply(Reply::Send(out)));
        }

        let Some(op) = self.take_matching_operation(id, &checkout_id, &path) else {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        };

        match (op, outcome) {
            (PendingOperation::Inbound { .. }, _) => {
                unreachable!("PendingOperation::Inbound settled via BulkApplyTracker::settle_matching")
            }
            (op, TransferOutcome::Accepted(node)) => {
                match op {
                    PendingOperation::Inbound { .. } => unreachable!(),
                    PendingOperation::Rename {
                        checkout_id,
                        from,
                        to,
                    } => {
                        let claim = self.outbound.take_claim_by_id(id);
                        debug_assert!(matches!(claim, ResolvedClaim::Rename { .. }));
                        self.write_last_synced(&checkout_id, &from, None, None)?;
                        self.write_accepted_last_synced(&checkout_id, &to, node)?;
                    }
                    PendingOperation::Announce { checkout_id, path } => {
                        let claim = self.outbound.take_claim_by_id(id);
                        debug_assert!(matches!(claim, ResolvedClaim::Announce { .. }));
                        self.write_accepted_last_synced(&checkout_id, &path, node)?;
                    }
                    PendingOperation::Delete { checkout_id, path } => {
                        let claim = self.outbound.take_claim_by_id(id);
                        debug_assert!(matches!(claim, ResolvedClaim::Delete { .. }));
                        self.write_accepted_last_synced(&checkout_id, &path, node)?;
                    }
                    PendingOperation::Recovery { checkout_id, path } => {
                        let was_recovery = self.note_recovery_op_finished(&checkout_id, id);
                        debug_assert!(was_recovery);
                        self.write_accepted_last_synced(&checkout_id, &path, node)?;
                    }
                }
                Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
            }
            (op, TransferOutcome::Rejected(current)) => {
                self.settle_outbound_reject(id, op, &path, current)
            }
            (op, TransferOutcome::Failed(failure)) => {
                let (checkout_id, was_recovery) = match op {
                    PendingOperation::Inbound { .. } => unreachable!(),
                    PendingOperation::Announce { checkout_id, .. }
                    | PendingOperation::Delete { checkout_id, .. }
                    | PendingOperation::Rename { checkout_id, .. } => {
                        let claim = self.outbound.take_claim_by_id(id);
                        debug_assert!(!matches!(claim, ResolvedClaim::None));
                        (checkout_id, false)
                    }
                    PendingOperation::Recovery { checkout_id, .. } => {
                        let was_recovery = self.note_recovery_op_finished(&checkout_id, id);
                        debug_assert!(was_recovery);
                        (checkout_id, was_recovery)
                    }
                };
                self.settle_outbound_failure(&checkout_id, failure, was_recovery)
            }
        }
    }

    fn write_accepted_last_synced(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        node: Option<FileNode>,
    ) -> Result<(), SlaveError> {
        let content = match node {
            Some(accepted) => self.meta(checkout_id, path)?.and_then(|local| {
                (file_node(&local) == accepted).then_some(local.content_hash())
            }),
            None => None,
        };
        self.write_last_synced(checkout_id, path, node, content)
    }

    fn settle_outbound_reject(
        &mut self,
        id: TransferId,
        op: PendingOperation,
        result_path: &CanonicalPath,
        current: Option<FileMetadata>,
    ) -> Result<SlaveStep, SlaveError> {
        let (checkout_id, target_path, claim, was_recovery) = match op {
            PendingOperation::Inbound { .. } => unreachable!(),
            PendingOperation::Announce { checkout_id, path } => {
                let claim = self.outbound.take_claim_by_id(id);
                debug_assert!(matches!(claim, ResolvedClaim::Announce { .. }));
                (checkout_id, path, claim, false)
            }
            PendingOperation::Delete { checkout_id, path } => {
                let claim = self.outbound.take_claim_by_id(id);
                debug_assert!(matches!(claim, ResolvedClaim::Delete { .. }));
                (checkout_id, path, claim, false)
            }
            PendingOperation::Rename {
                checkout_id,
                from,
                to,
            } => {
                let claim = self.outbound.take_claim_by_id(id);
                debug_assert!(matches!(claim, ResolvedClaim::Rename { .. }));
                let target_path = if *result_path == from { from } else { to };
                (checkout_id, target_path, claim, false)
            }
            PendingOperation::Recovery { checkout_id, path } => {
                let was_recovery = self.note_recovery_op_finished(&checkout_id, id);
                debug_assert!(was_recovery);
                (checkout_id, path, ResolvedClaim::None, was_recovery)
            }
        };
        if !self.checkouts.contains_key(&checkout_id)
            || self.is_inbound_blocked(&checkout_id, &target_path)
        {
            let out = if was_recovery {
                self.maybe_emit_convergence_reports()?
            } else {
                Vec::new()
            };
            return Ok(SlaveStep::Reply(Reply::Send(out)));
        }
        let mut preserve_recreated = false;
        match &claim {
            ResolvedClaim::Rename {
                from,
                to,
                from_dir,
                ..
            } => {
                if target_path == *from {
                    if let Some((prev, to_new)) = from_dir {
                        if let Some(new_basis) = should_retry_dir_mtime_cas(
                            prev.basis,
                            prev.mode,
                            prev.retried,
                            current.as_ref(),
                        ) {
                            let from_host = self.host_for(&checkout_id, from)?;
                            let to_host = self.host_for(&checkout_id, to)?;
                            let from_gone = meta::probe_presence(&from_host)
                                .map_err(SlaveError::io(&from_host))?
                                == meta::PathPresence::Gone;
                            let to_is_dir = fs::symlink_metadata(&to_host)
                                .map(|m| m.file_type().is_dir())
                                .unwrap_or(false);
                            if from_gone && to_is_dir {
                                let retry_id = self.alloc_transfer_id();
                                self.register_rename(
                                    retry_id,
                                    &checkout_id,
                                    from.clone(),
                                    to.clone(),
                                    Some((
                                        DirCasBasis {
                                            basis: new_basis,
                                            mode: prev.mode,
                                            retried: true,
                                        },
                                        to_new.clone(),
                                    )),
                                );
                                let mut msgs = vec![ProtocolMessage::Rename {
                                    transfer_id: retry_id,
                                    checkout_id,
                                    from: from.clone(),
                                    to: to.clone(),
                                    from_basis: new_basis,
                                    to_new: to_new.clone(),
                                }];
                                msgs.extend(self.pump_outbound_to_pending()?);
                                return Ok(SlaveStep::Reply(Reply::Send(msgs)));
                            }
                        }
                    }
                }
                match self.undo_rename_disk(&checkout_id, from, to) {
                    Ok(true) => {
                        let moved = self.meta(&checkout_id, to)?;
                        let ck = self.checkout(&checkout_id)?.id.clone();
                        if let Some(moved) = moved {
                            self.index_ancestors(&checkout_id, from, index::LastSynced::Keep)?;
                            self.rename_index(&ck, to, from, &moved, index::LastSynced::Keep)?;
                        } else {
                            self.write_index(&ck, to, None, index::LastSynced::Keep)?;
                        }
                    }
                    Ok(false) => {
                        if target_path == *from {
                            let host = self.host_for(&checkout_id, from)?;
                            if current.is_none()
                                && meta::still_present(&host).map_err(SlaveError::io(&host))?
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
                        if target_path != *to {
                            self.remove_path_with_policy(
                                &checkout_id,
                                to,
                                SidecarPolicy::AlwaysIfDiffers,
                            )?;
                        }
                    }
                }
            }
            ResolvedClaim::Delete { dir_basis, .. } => {
                if let Some(prev) = dir_basis {
                    if let Some(new_basis) = should_retry_dir_mtime_cas(
                        prev.basis,
                        prev.mode,
                        prev.retried,
                        current.as_ref(),
                    ) {
                        let host = self.host_for(&checkout_id, &target_path)?;
                        if !meta::still_present(&host).map_err(SlaveError::io(&host))? {
                            let retry_id = self.alloc_transfer_id();
                            self.register_delete_dir_retry(
                                retry_id,
                                &checkout_id,
                                target_path.clone(),
                                DirCasBasis {
                                    basis: new_basis,
                                    mode: prev.mode,
                                    retried: true,
                                },
                            );
                            let mut msgs = vec![ProtocolMessage::Delete {
                                transfer_id: retry_id,
                                checkout_id,
                                path: target_path,
                                basis: new_basis,
                            }];
                            msgs.extend(self.pump_outbound_to_pending()?);
                            return Ok(SlaveStep::Reply(Reply::Send(msgs)));
                        }
                    }
                }
                if current.is_none() {
                    let host = self.host_for(&checkout_id, &target_path)?;
                    if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                        preserve_recreated = true;
                    }
                }
            }
            ResolvedClaim::Announce { .. } | ResolvedClaim::None => {}
        }
        if preserve_recreated {
            self.write_last_synced(&checkout_id, &target_path, None, None)?;
            self.outbound
                .mark_dirty(&checkout_id, target_path, DirtyMode::CHANGED);
            let out = self.pump_outbound_to_pending()?;
            return Ok(SlaveStep::Reply(Reply::Send(out)));
        }
        let keep_strict_descendants = current.as_ref().is_some_and(FileMetadata::is_dir);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &target_path, keep_strict_descendants);
        let step = match current {
            None => {
                self.remove_path_with_policy(
                    &checkout_id,
                    &target_path,
                    SidecarPolicy::AlwaysIfDiffers,
                )?;
                SlaveStep::Reply(Reply::Send(Vec::new()))
            }
            Some(winner) => self.apply_new(
                &checkout_id,
                target_path,
                winner,
                SidecarPolicy::AlwaysIfDiffers,
            )?,
        };
        let pumped = self.pump_outbound_to_pending()?;
        if pumped.is_empty() {
            return Ok(step);
        }
        Ok(match step {
            SlaveStep::Reply(Reply::Send(mut msgs)) => {
                msgs.extend(pumped);
                SlaveStep::Reply(Reply::Send(msgs))
            }
            SlaveStep::Signature { job, mut also_send } => {
                also_send.extend(pumped);
                SlaveStep::Signature { job, also_send }
            }
            other => other,
        })
    }

    fn settle_outbound_failure(
        &mut self,
        checkout_id: &str,
        failure: TransferFailure,
        was_recovery: bool,
    ) -> Result<SlaveStep, SlaveError> {
        match failure {
            TransferFailure::RecoveryInProgress | TransferFailure::EpochUnapplied => {
                self.clear_outbound_checkout(checkout_id);
                self.invalidate_hash_checkout(checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(Vec::new())))
            }
            TransferFailure::Wiping => {
                let out = self.maybe_emit_convergence_reports()?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferFailure::KeepLive
            | TransferFailure::SizeMismatch { .. }
            | TransferFailure::MissingHash
            | TransferFailure::UnknownTransfer
            | TransferFailure::DirNotEmpty
            | TransferFailure::InvalidRename
            | TransferFailure::InvalidRoot
            | TransferFailure::OutsideCentral
            | TransferFailure::ReservedName
            | TransferFailure::NoSession
            | TransferFailure::UnknownCheckout
            | TransferFailure::Other { .. } => {
                let mut out = self.pump_outbound_to_pending()?;
                if was_recovery {
                    out.extend(self.maybe_emit_convergence_reports()?);
                }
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
    ) -> Result<SlaveStep, SlaveError> {
        let previous = self.meta(checkout_id, &path)?;
        match new.kind() {
            EntryKind::Dir => Ok(SlaveStep::Reply(self.finish_apply(
                checkout_id,
                path,
                new,
                &[],
                sidecar_policy,
            )?)),
            EntryKind::File | EntryKind::Symlink => {
                let host = self.host_for(checkout_id, &path)?;
                let skip_live = previous.as_ref().is_some_and(|live| live.kind() != new.kind());
                let want_hash = new.content_hash();
                let kind = new.kind();
                let transfer_id = self.alloc_transfer_id();
                self.track_pending_inbound(
                    transfer_id,
                    checkout_id,
                    path.clone(),
                    new,
                    sidecar_policy,
                );
                if skip_live || kind != EntryKind::File {
                    return Ok(SlaveStep::Reply(Reply::Send(vec![
                        ProtocolMessage::SignatureRequest {
                            transfer_id,
                            checkout_id: checkout_id.into(),
                            path,
                            want_hash,
                            signature: Vec::new(),
                        },
                    ])));
                }
                Ok(SlaveStep::Signature {
                    job: SignatureJob {
                        transfer_id,
                        checkout_id: checkout_id.into(),
                        path,
                        want_hash,
                        kind,
                        host,
                        skip_live,
                    },
                    also_send: Vec::new(),
                })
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
    ) -> Result<Reply, SlaveError> {
        self.drop_pending_checkout_path(checkout_id, &path);
        self.install_to_checkout(
            checkout_id,
            &path,
            &new,
            apply::LiveSource::Bytes(body),
            sidecar_policy,
        )?;
        self.clear_convergence_cache(checkout_id);
        Ok(Reply::Send(self.pump_and_report()?))
    }

    pub(super) fn install_to_checkout(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        source: apply::LiveSource<'_>,
        sidecar_policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let disposition = if self.suppress_sidecar(checkout_id, path) {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let prepared = apply::PreparedEntry::from_source(new.clone(), source);
        let validated = match apply::PreparedMutation::execute(
            &local,
            &relative,
            apply::Mutation::ForceInstall(prepared),
            disposition,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => {
                unreachable!("ForceInstall with prepared content never diverges")
            }
        };
        if let Some(displaced) = validated.displaced() {
            if let Err(err) = self.preserve_displaced(
                checkout_id,
                path,
                displaced,
                Some(new.kind()),
                new.content_hash(),
                sidecar_policy,
            ) {
                if let Err(rb_err) = validated.rollback() {
                    log::error!("slave install rollback failed after sidecar error ({err}): {rb_err}");
                }
                return Err(err);
            }
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        let db_res = self
            .index_ancestors(checkout_id, path, index::LastSynced::AdoptLeaf)
            .and_then(|()| {
                self.write_index_with_mutation(
                    &ck,
                    path,
                    Some(new),
                    index::LastSynced::AdoptLeaf,
                    validated.mutation_id(),
                )
            });
        if let Err(err) = db_res {
            if let Err(rb_err) = validated.rollback() {
                log::error!("slave install rollback failed after index error ({err}): {rb_err}");
            }
            return Err(err);
        }
        validated.commit().reclaim_with_store(&self.store)?;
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
        Ok(canonical_to_host(&checkout.local, &relative))
    }

    /// Fully observe `path` on disk without ever reusing cached hashes.
    pub(super) fn observe_live(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Observation, SlaveError> {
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
    fn apply_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
    ) -> Result<bool, SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let validated = match apply::PreparedMutation::execute(
            &local,
            &relative,
            apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(new.clone())),
            apply::DisplacedDisposition::DisposableTrash,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => return Ok(false),
        };
        let ck = self.checkout(checkout_id)?.id.clone();
        if let Err(err) = self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf) {
            if let Err(rb_err) = validated.rollback() {
                log::error!("slave apply_meta rollback failed after index error ({err}): {rb_err}");
            }
            return Err(err);
        }
        validated.commit().reclaim_with_store(&self.store)?;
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

    pub(super) fn sidecar_diverged(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, path) {
            return Ok(());
        }
        let agreed = self.last_synced_content(checkout_id, path)?;
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let host = canonical_to_host(&local, &relative);
        let live = match meta::observe_path(&host).map_err(SlaveError::io(&host))? {
            Observation::Absent => return Ok(()),
            Observation::Unreadable => return Err(self.unreadable_err(checkout_id, path)?),
            Observation::Present(meta) => meta,
        };
        if live.is_dir() {
            return self.sidecar_dir_tree(checkout_id, path, &host);
        }
        if agreed == Some(live.content_hash()) {
            return Ok(());
        }
        apply::write_sidecar_hashed(&host, live.kind(), |hash| {
            conflict_sidecar_path(&local, path, hash)
        })?;
        Ok(())
    }

    pub(super) fn remove_path_with_policy(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        self.clear_pending_under(checkout_id, path);
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let disposition = if self.suppress_sidecar(checkout_id, path) {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let validated = match apply::PreparedMutation::execute(
            &local,
            &relative,
            apply::Mutation::ForceRemove { recursive: true },
            disposition,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => unreachable!("recursive ForceRemove never diverges"),
        };
        if let Some(displaced) = validated.displaced() {
            if let Err(err) = self.preserve_displaced(
                checkout_id,
                path,
                displaced,
                None,
                ContentHash::ZERO,
                policy,
            ) {
                if let Err(rb_err) = validated.rollback() {
                    log::error!(
                        "slave remove rollback failed after sidecar error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        if let Err(err) = self.write_index_with_mutation(
            &ck,
            path,
            None,
            index::LastSynced::AdoptLeaf,
            validated.mutation_id(),
        ) {
            if let Err(rb_err) = validated.rollback() {
                log::error!("slave remove rollback failed after index error ({err}): {rb_err}");
            }
            return Err(err);
        }
        validated.commit().reclaim_with_store(&self.store)?;
        Ok(())
    }

    pub(super) fn preserve_displaced(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        displaced: &apply::DisplacedEntry,
        incoming_kind: Option<EntryKind>,
        incoming_hash: ContentHash,
        policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, path) {
            return Ok(());
        }
        let verified = match displaced
            .observe()
            .map_err(SlaveError::io(displaced.entry_path()))?
        {
            Observation::Absent => return Ok(()),
            Observation::Unreadable => return Err(self.unreadable_err(checkout_id, path)?),
            Observation::Present(meta) => meta,
        };
        if verified.is_dir() {
            return self.sidecar_dir_tree(checkout_id, path, displaced.entry_path());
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
        apply::write_sidecar_hashed(displaced.entry_path(), verified.kind(), |hash| {
            conflict_sidecar_path(local, path, hash)
        })?;
        Ok(())
    }

    fn sidecar_dir_tree(
        &self,
        checkout_id: &str,
        dir_path: &CanonicalPath,
        host_dir: &Path,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, dir_path) {
            return Ok(());
        }
        let checkout = self.checkout(checkout_id)?;
        let local = checkout.local.clone();
        let at_checkout_root = dir_path == &checkout.central;
        apply::walk_raw_dir_tree(
            host_dir,
            dir_path,
            at_checkout_root,
            false,
            |p, err| SlaveError::io(p)(err),
            |canonical_opt, rel_raw, child_host| {
                let live = match meta::observe_path(child_host)
                    .map_err(SlaveError::io(child_host))?
                {
                    Observation::Absent => return Ok(false),
                    Observation::Unreadable => {
                        return Err(match canonical_opt {
                            Some(child) => self.unreadable_err(checkout_id, child)?,
                            None => SlaveError::Io {
                                path: child_host.to_path_buf(),
                                source: io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "cannot verify unreadable or special local entry",
                                ),
                            },
                        });
                    }
                    Observation::Present(meta) => meta,
                };
                if live.is_dir() {
                    return Ok(true);
                }
                if let Some(child) = canonical_opt {
                    if self.last_synced_content(checkout_id, child)? != Some(live.content_hash()) {
                        apply::write_sidecar_hashed(child_host, live.kind(), |hash| {
                            conflict_sidecar_path(&local, child, hash)
                        })?;
                    }
                } else {
                    // Non-UTF-8 paths can never be synced (`CanonicalPath` is UTF-8), so
                    // every non-UTF-8 file/symlink is guaranteed local-only unsynced data.
                    let segs: Vec<&[u8]> = rel_raw.iter().map(Vec::as_slice).collect();
                    apply::write_sidecar_hashed(child_host, live.kind(), |hash| {
                        conflict_sidecar_path_raw(&local, dir_path, &segs, hash)
                    })?;
                }
                Ok(false)
            },
        )
    }

    fn write_last_synced(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        node: Option<FileNode>,
        content_hash: Option<ContentHash>,
    ) -> Result<(), SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        self.store
            .write_batch(|batch| match node {
                Some(node) => batch.put_last_synced(&ck, path, node, content_hash),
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

    fn checkout_mut(&mut self, id: &str) -> Result<&mut Checkout, SlaveError> {
        self.checkouts
            .get_mut(id)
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::config::{CheckoutConfig, SlaveConfig, TransportKind};
    use crate::keys::format_hex_key;
    use crate::protocol::{BulkEncoding, BulkHeader};
    use crate::recovery::WireRecoveryKind;
    use crate::tune::TuneSpec;
    use crate::watch::LocalEvent;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).expect("valid canonical path")
    }

    fn open_test_slave(dir: &Path, checkouts: &[(&str, &str, PathBuf)]) -> Slave {
        let cfg = SlaveConfig {
            slave_id: "unit-slave".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: dir.join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11; 32])],
            db_path: dir.join("cache.redb").to_string_lossy().into_owned(),
            log_level: "debug".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 0,
            control_socket: None,
            control_socket_mode: None,
            checkouts: checkouts
                .iter()
                .map(|(id, central, local)| CheckoutConfig {
                    id: (*id).into(),
                    central: (*central).into(),
                    local: local.to_string_lossy().into_owned(),
                })
                .collect(),
            tune: TuneSpec::default(),
        };
        let toml_path = dir.join("slave.toml");
        fs::write(&toml_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&toml_path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = LoadedSlave::load(&toml_path).unwrap();
        Slave::open(loaded, RedbStorage::in_memory().unwrap()).unwrap()
    }

    #[test]
    fn pending_operation_registry_stays_synced_across_all_lifecycles_and_cancellations() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let docs_dir = tmp.path().join("docs");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();
        let mut slave = open_test_slave(
            tmp.path(),
            &[("src", "/src", src_dir.clone()), ("docs", "/docs", docs_dir.clone())],
        );
        slave.assert_operation_invariants();

        // 1. Announce + dir-mtime Delete retry + multi-path subtree Delete.
        fs::create_dir_all(src_dir.join("d")).unwrap();
        fs::write(src_dir.join("d/a.txt"), b"hello").unwrap();
        let out = slave
            .note_local_batch(
                "src",
                [
                    LocalEvent::Changed(p("/src/d")),
                    LocalEvent::Changed(p("/src/d/a.txt")),
                ],
            )
            .unwrap();
        slave.assert_operation_invariants();
        assert_eq!(out.len(), 2);
        for msg in out {
            let ProtocolMessage::FileAnnounce {
                transfer_id,
                checkout_id,
                path,
                new,
                ..
            } = msg
            else {
                panic!("expected FileAnnounce, got {msg:?}");
            };
            slave
                .handle(ProtocolMessage::transfer_accepted(
                    transfer_id,
                    checkout_id,
                    path,
                    Some(file_node(&new)),
                ))
                .unwrap();
            slave.assert_operation_invariants();
        }
        assert!(slave.operations.is_empty());

        // Subtree delete produces 2 TransferIds under one Delete claim; dir-mtime CAS retry registers a 3rd.
        let dir_meta = slave.meta("src", &p("/src/d")).unwrap().unwrap();
        fs::remove_dir_all(src_dir.join("d")).unwrap();
        let del_msgs = slave
            .note_local("src", LocalEvent::Removed(p("/src/d")))
            .unwrap();
        slave.assert_operation_invariants();
        assert_eq!(del_msgs.len(), 2);
        let (child_id, dir_id) = match (&del_msgs[0], &del_msgs[1]) {
            (
                ProtocolMessage::Delete { transfer_id: cid, path: cp, .. },
                ProtocolMessage::Delete { transfer_id: did, path: dp, .. },
            ) if cp == &p("/src/d/a.txt") && dp == &p("/src/d") => (*cid, *did),
            other => panic!("expected child then dir Delete, got {other:?}"),
        };
        slave
            .handle(ProtocolMessage::transfer_accepted(
                child_id,
                "src",
                p("/src/d/a.txt"),
                None,
            ))
            .unwrap();
        slave.assert_operation_invariants();

        // Trigger dir-mtime CAS retry on /src/d delete.
        let newer_dir = FileMetadata::directory(dir_meta.mtime_ns() + 10_000, dir_meta.mode());
        let Reply::Send(retry_msgs) = slave
            .handle(ProtocolMessage::transfer_rejected(
                dir_id,
                "src",
                p("/src/d"),
                Some(newer_dir),
            ))
            .unwrap()
        else {
            panic!("expected retry Delete");
        };
        slave.assert_operation_invariants();
        let retry_del_id = match &retry_msgs[..] {
            [ProtocolMessage::Delete { transfer_id, path, .. }] if path == &p("/src/d") => {
                *transfer_id
            }
            other => panic!("expected retry Delete, got {other:?}"),
        };
        assert_ne!(retry_del_id, dir_id);
        slave
            .handle(ProtocolMessage::transfer_accepted(
                retry_del_id,
                "src",
                p("/src/d"),
                None,
            ))
            .unwrap();
        slave.assert_operation_invariants();
        assert!(slave.operations.is_empty());

        // 2. Rename + dir-mtime Rename retry.
        fs::create_dir_all(src_dir.join("r1")).unwrap();
        let r_out = slave
            .note_local("src", LocalEvent::Changed(p("/src/r1")))
            .unwrap();
        let ProtocolMessage::FileAnnounce {
            transfer_id: r_ann_id,
            new: r_meta,
            ..
        } = &r_out[0]
        else {
            panic!("expected dir FileAnnounce");
        };
        slave
            .handle(ProtocolMessage::transfer_accepted(
                *r_ann_id,
                "src",
                p("/src/r1"),
                Some(file_node(r_meta)),
            ))
            .unwrap();
        fs::rename(src_dir.join("r1"), src_dir.join("r2")).unwrap();
        let ren_out = slave
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/r1"),
                    to: p("/src/r2"),
                },
            )
            .unwrap();
        slave.assert_operation_invariants();
        let ren_id = match &ren_out[..] {
            [ProtocolMessage::Rename { transfer_id, .. }] => *transfer_id,
            other => panic!("expected Rename, got {other:?}"),
        };
        let newer_r = FileMetadata::directory(r_meta.mtime_ns() + 20_000, r_meta.mode());
        let Reply::Send(ren_retry) = slave
            .handle(ProtocolMessage::transfer_rejected(
                ren_id,
                "src",
                p("/src/r1"),
                Some(newer_r),
            ))
            .unwrap()
        else {
            panic!("expected retry Rename");
        };
        slave.assert_operation_invariants();
        let retry_ren_id = match &ren_retry[..] {
            [ProtocolMessage::Rename { transfer_id, .. }] => *transfer_id,
            other => panic!("expected retry Rename, got {other:?}"),
        };
        slave
            .handle(ProtocolMessage::transfer_accepted(
                retry_ren_id,
                "src",
                p("/src/r2"),
                Some(file_node(r_meta)),
            ))
            .unwrap();
        slave.assert_operation_invariants();
        assert!(slave.operations.is_empty());

        // 3. Recovery op registration + epoch switch / abort / clear_outbound_checkout / reload removal.
        let (_, _) = slave
            .arm_source_recovery("src", Some(p("/src")), Some("rec-unit0001".into()))
            .unwrap();
        slave.assert_operation_invariants();
        let ep1 = EpochId::from_bytes([0x11; 16]);
        slave
            .handle(ProtocolMessage::RecoveryState {
                entries: vec![RecoveryEntry::recovering(
                    p("/src"),
                    ep1,
                    1,
                    Some("src".into()),
                )],
            })
            .unwrap();
        slave.assert_operation_invariants();

        // Write a file while active recovery source -> emits RecoveryPush and registers Recovery op.
        fs::write(src_dir.join("rec.txt"), b"rec-v1").unwrap();
        let rec_msgs = slave
            .note_local("src", LocalEvent::Changed(p("/src/rec.txt")))
            .unwrap();
        slave.assert_operation_invariants();
        let rec_id = match &rec_msgs[..] {
            [ProtocolMessage::RecoveryPush { transfer_id, .. }] => *transfer_id,
            other => panic!("expected RecoveryPush, got {other:?}"),
        };
        assert!(matches!(
            slave.operations.get(&rec_id),
            Some(PendingOperation::Recovery { checkout_id, path })
                if checkout_id == "src" && path == &p("/src/rec.txt")
        ));

        // Switching to a new epoch drops prior epoch's Recovery op cleanly from operations.
        let ep2 = EpochId::from_bytes([0x22; 16]);
        slave
            .handle(ProtocolMessage::RecoveryState {
                entries: vec![RecoveryEntry::recovering(
                    p("/src"),
                    ep2,
                    2,
                    Some("src".into()),
                )],
            })
            .unwrap();
        slave.assert_operation_invariants();
        assert!(!slave.operations.contains_key(&rec_id));

        // Start an inbound transfer on docs and an outbound announce on docs, then trigger RecoveryInProgress.
        let incoming = FileMetadata::file(4, 1_700_000_000_000, 0o100644, meta::hash_bytes(b"body"));
        let Reply::Send(in_msgs) = slave
            .handle(ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "docs".into(),
                path: p("/docs/in.txt"),
                new: incoming.clone(),
                basis: None,
            })
            .unwrap()
        else {
            panic!("expected SignatureRequest");
        };
        let in_id = match &in_msgs[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        fs::write(docs_dir.join("out1.txt"), b"o1").unwrap();
        fs::write(docs_dir.join("out2.txt"), b"o2").unwrap();
        let out_msgs = slave
            .note_local_batch(
                "docs",
                [
                    LocalEvent::Changed(p("/docs/out1.txt")),
                    LocalEvent::Changed(p("/docs/out2.txt")),
                ],
            )
            .unwrap();
        slave.assert_operation_invariants();
        assert_eq!(out_msgs.len(), 2);
        let (o1_id, o1_path) = match &out_msgs[0] {
            ProtocolMessage::FileAnnounce {
                transfer_id, path, ..
            } => (*transfer_id, path.clone()),
            other => panic!("expected FileAnnounce, got {other:?}"),
        };
        let o2_id = match &out_msgs[1] {
            ProtocolMessage::FileAnnounce { transfer_id, .. } => *transfer_id,
            other => panic!("expected FileAnnounce, got {other:?}"),
        };
        // RecoveryInProgress on o1 clears ALL steady outbound ops on docs (including o2), while keeping inbound in_id.
        slave
            .handle(ProtocolMessage::transfer_failed(
                o1_id,
                "docs",
                o1_path,
                TransferFailure::RecoveryInProgress,
            ))
            .unwrap();
        slave.assert_operation_invariants();
        assert!(!slave.operations.contains_key(&o1_id));
        assert!(!slave.operations.contains_key(&o2_id));
        assert!(slave.operations.contains_key(&in_id));

        // Mismatched checkout/path and disallowed Accepted/Rejected on live inbound op must be no-ops.
        for bogus in [
            ProtocolMessage::transfer_failed(
                in_id,
                "src",
                p("/docs/in.txt"),
                TransferFailure::MissingHash,
            ),
            ProtocolMessage::transfer_failed(
                in_id,
                "docs",
                p("/docs/other.txt"),
                TransferFailure::MissingHash,
            ),
            ProtocolMessage::transfer_accepted(in_id, "docs", p("/docs/in.txt"), None),
            ProtocolMessage::transfer_rejected(in_id, "docs", p("/docs/in.txt"), None),
        ] {
            let Reply::Send(msgs) = slave.handle(bogus).unwrap() else {
                panic!("expected Reply::Send");
            };
            assert!(msgs.is_empty());
            slave.assert_operation_invariants();
            assert!(slave.operations.contains_key(&in_id));
            assert!(slave.pending.get(&in_id).is_some());
        }

        // Local terminal bulk failure (KeepLive) removes inbound op cleanly.
        let corrupt_hdr = BulkHeader {
            transfer_id: in_id,
            checkout_id: "docs".into(),
            path: p("/docs/in.txt"),
            want_hash: incoming.content_hash(),
            encoding: BulkEncoding::Whole,
            size: 3,
        };
        slave.apply_bulk(corrupt_hdr.clone(), b"bad").unwrap();
        slave.assert_operation_invariants();
        assert!(slave.operations.contains_key(&in_id));
        slave.apply_bulk(corrupt_hdr, b"bad").unwrap();
        slave.assert_operation_invariants();
        assert!(!slave.operations.contains_key(&in_id));

        // Abort active recovery epoch and verify invariants + empty operations.
        slave
            .handle(ProtocolMessage::RecoveryState {
                entries: vec![RecoveryEntry {
                    prefix: p("/src"),
                    epoch_id: ep2,
                    seq: 2,
                    kind: WireRecoveryKind::Aborted,
                }],
            })
            .unwrap();
        slave.assert_operation_invariants();
        assert!(slave.operations.is_empty());

        // Reload removing a checkout drops any active operations for that checkout cleanly.
        fs::write(docs_dir.join("drop.txt"), b"bye").unwrap();
        let drop_msgs = slave
            .note_local("docs", LocalEvent::Changed(p("/docs/drop.txt")))
            .unwrap();
        assert_eq!(drop_msgs.len(), 1);
        slave.assert_operation_invariants();
        let next_cfg_path = tmp.path().join("slave-next.toml");
        let next_cfg = SlaveConfig {
            slave_id: "unit-slave".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: tmp.path().join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11; 32])],
            db_path: tmp.path().join("cache.redb").to_string_lossy().into_owned(),
            log_level: "debug".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 0,
            control_socket: None,
            control_socket_mode: None,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        fs::write(&next_cfg_path, next_cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&next_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        slave
            .reload(LoadedSlave::load(&next_cfg_path).unwrap())
            .unwrap();
        slave.assert_operation_invariants();
        assert!(slave.operations.is_empty());
    }
}
