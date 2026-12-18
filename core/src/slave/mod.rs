mod bulk;
mod local;
mod operations;
mod outbound;
mod reconcile;
mod recovery;
mod rename;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::apply;
use crate::config::{ConfigError, LoadedSlave, ReloadError, SlaveReload};
use crate::crawl::Crawl;
use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::hashing::{HashKey, HashNeed};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Observation};
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, conflict_sidecar_path, conflict_sidecar_path_raw, local_paths_overlap, strip_central,
};
use crate::protocol::{
    CheckoutRef, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};
use crate::recovery::{EpochId, RecoveryEntry, SourceRecovery};
use crate::rules::should_retry_dir_mtime_cas;
use crate::status::{Queues, SlaveStatus, StatusLedger};
use crate::storage::{
    CheckoutId, CheckoutWatermark, IndexedMeta, JournalSettlement, PendingDelete, PendingRename,
    RedbStorage, RedbStoreError, RetryOutcome, SubtreeFallback, VerificationPolicy,
    VerificationReceipt, VerificationScopes,
};
use crate::transfer::{BulkTransfer, SignatureJob};
use crate::tune::Tune;

use local::PlannedBatch;
use operations::{
    DirCasBasis, EphemeralClaimId, FailureDisposition, MetaJobGuard, OperationRegistry,
    RecoveryDependency, ReleaseDisposition, SettledOperation, SettlementCommit,
    classify_failure_disposition,
};
use outbound::{DirtyMode, PersistedCoverage};
use recovery::SourceState;

pub use crate::apply::{ApplyError, BulkJobId, RollbackError};
pub use crate::crawl::{RescanStat, RescanStated};
pub use crate::transfer::FulfillJob;
pub use recovery::offline_recovery_status;

struct StagedAnnounce {
    checkout_id: String,
    ck: CheckoutId,
    path: CanonicalPath,
    found: FileMetadata,
    last_synced: Option<FileNode>,
    /// Local `redb` `meta` differs from `found` and must be updated.
    update_index: bool,
    /// Master must be notified (`FileAnnounce` or `RecoveryPush`).
    notify_master: bool,
    claim_id: Option<EphemeralClaimId>,
}

struct SettlementContext<'a> {
    store: &'a RedbStorage,
    checkouts: &'a HashMap<String, Checkout>,
}

impl<'a> SettlementContext<'a> {
    fn checkout(&self, id: &str) -> Result<&'a Checkout, SlaveError> {
        self.checkouts
            .get(id)
            .ok_or_else(|| SlaveError::UnknownCheckout(id.into()))
    }

    fn checkout_id_central(&self, id: &str) -> Result<(CheckoutId, CanonicalPath), SlaveError> {
        let checkout = self.checkout(id)?;
        Ok((checkout.id.clone(), checkout.central.clone()))
    }

    fn checkout_fs(&self, id: &str) -> Result<meta::RootedFs<'a>, SlaveError> {
        let checkout = self.checkout(id)?;
        Ok(meta::RootedFs::from_handle(
            &checkout.root_handle,
            &checkout.central,
        ))
    }

    fn meta(&self, id: &str, path: &CanonicalPath) -> Result<Option<FileMetadata>, SlaveError> {
        let checkout = self.checkout(id)?;
        self.store
            .get_meta(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    fn mark_unresolved(&self, id: &str, path: &CanonicalPath) -> Result<(), SlaveError> {
        let Some(checkout) = self.checkouts.get(id) else {
            return Ok(());
        };
        self.store
            .mark_hash_unverified(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    fn is_inbound_blocked(&self, id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(id)
            .is_some_and(|ck| ck.path_policy(path).inbound_blocked)
    }
}

enum RenameFallbackOutcome {
    Superseded,
    Complete(Vec<PendingDelete>),
    RequiresReconciliation,
}

enum RenameRejectSettlement {
    Retry {
        retry_op: PendingRename,
        new_basis: FileNode,
        mode: u32,
    },
    Fallback(RenameFallbackOutcome),
    Settled {
        settled: bool,
        from_present: bool,
        pre_from_obs: Option<Observation>,
    },
}

enum DeleteRejectSettlement {
    Retry {
        retry_op: PendingDelete,
        new_basis: FileNode,
        mode: u32,
    },
    Settled {
        settled: bool,
        target_presence: meta::PathPresence,
    },
}

enum InvalidRenameRetirement {
    Superseded,
    Retired {
        fallback_deletes: Vec<PendingDelete>,
        needs_rescan: bool,
    },
}

enum RejectedPostAction {
    Rename {
        checkout_id: String,
        target_path: CanonicalPath,
        current: Option<FileMetadata>,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
        outcome: Box<RenameRejectSettlement>,
    },
    Delete {
        checkout_id: String,
        target_path: CanonicalPath,
        current: Option<FileMetadata>,
        outcome: DeleteRejectSettlement,
    },
    Announce {
        checkout_id: String,
        target_path: CanonicalPath,
        current: Option<FileMetadata>,
    },
}

enum TransferPostAction {
    NoOp,
    InboundFailed {
        checkout_id: String,
        path: CanonicalPath,
        failure: TransferFailure,
    },
    AcceptedDurable {
        watermark_checkout: Option<String>,
    },
    AcceptedEphemeral {
        checkout_id: String,
        path: CanonicalPath,
        node: Option<FileNode>,
        is_recovery: bool,
    },
    Rejected(Box<RejectedPostAction>),
    FailedAwaitSubscription {
        checkout_id: String,
        was_recovery: bool,
    },
    FailedAwaitRecovery {
        checkout_id: String,
        was_recovery: bool,
    },
    FailedRetireRename {
        checkout_id: String,
        central: CanonicalPath,
        from: CanonicalPath,
        to: CanonicalPath,
        from_presence: meta::PathPresence,
        retirement: InvalidRenameRetirement,
    },
    FailedRetireDelete {
        checkout_id: String,
        path: CanonicalPath,
        failure: TransferFailure,
        central: CanonicalPath,
        settlement: JournalSettlement<PendingDelete>,
    },
    FailedRetireEphemeral {
        checkout_id: String,
        was_recovery: bool,
    },
    FailedDefer {
        checkout_id: String,
        failure: TransferFailure,
        was_recovery: bool,
    },
}

#[derive(Debug)]
pub enum Reply {
    Send(Vec<ProtocolMessage>),
    Hangup { reason: String },
    Bulk(Box<BulkTransfer>),
}

/// Off-actor read-only verification job for an in-place regular-file metadata
/// update (e.g. cold-start `CasReject` or unbased `FileAnnounce` whose local
/// bytes already match central).
#[derive(Debug)]
pub struct ApplyMetaJob {
    job_id: u64,
    target: meta::RootedTarget,
    want_size: u64,
    want_hash: ContentHash,
    guard: MetaJobGuard,
}

impl ApplyMetaJob {
    pub fn run(self) -> ApplyMetaOutcome {
        let result = apply::verify_regular_file_for_meta(
            &self.target,
            self.want_size,
            self.want_hash,
        );
        ApplyMetaOutcome {
            job_id: self.job_id,
            result,
            guard: self.guard,
        }
    }
}

/// Result of running an [`ApplyMetaJob`] off-actor, returned to
/// [`Slave::finish_apply_meta`] for atomic metadata update and index commit.
#[derive(Debug)]
pub struct ApplyMetaOutcome {
    job_id: u64,
    result: Result<apply::VerifyMetaResult, apply::ApplyError>,
    guard: MetaJobGuard,
}

/// Unified outcome of one inbound control message on [`Slave`].
///
/// Off-actor disk work (Copia signature generation, in-place regular-file
/// content verification for metadata-only updates, and bulk file streaming)
/// is returned explicitly so the daemon runs it off-actor while
/// [`Slave::handle`] executes the exact same transition path inline.
#[derive(Debug)]
pub enum SlaveStep {
    Reply(Reply),
    Signature {
        job: SignatureJob,
        also_send: Vec<ProtocolMessage>,
    },
    ApplyMeta {
        job: ApplyMetaJob,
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

impl From<meta::RootedFsError> for SlaveError {
    fn from(err: meta::RootedFsError) -> Self {
        match err {
            meta::RootedFsError::Path(err) => Self::Path(err),
            meta::RootedFsError::Io { path, source } => Self::Io { path, source },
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
    root_handle: meta::RootHandle,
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
        root_handle: meta::RootHandle,
        source_recovery: Option<SourceRecovery>,
    ) -> Self {
        Self {
            id,
            central,
            local,
            root_handle,
            source_state: SourceState::from_option(source_recovery),
            recovery_fences: Vec::new(),
            quarantined_prefixes: HashSet::new(),
            no_sidecar_prefixes: HashSet::new(),
            last_reported_convergence: HashMap::new(),
        }
    }

    pub(super) fn clear_source_runtime(&mut self) {
        self.source_state.clear_runtime();
        self.last_reported_convergence.clear();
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InstallOutcome {
    /// Installed entry verified live on disk and committed to redb.
    Applied,
    /// Installed entry diverged concurrently before redb commit; index and
    /// `last_synced` were NOT updated, safe rollback preserved the concurrent
    /// local change, and `path` was marked dirty for forced re-observation.
    Diverged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RemoveOutcome {
    /// Entry verified absent on disk and cleared in redb.
    Removed,
    /// A concurrent local creation occupied `path` before redb commit; stale
    /// index and `last_synced` rows were cleared, safe rollback preserved the
    /// recreated entry, and `path` was marked dirty for forced re-observation.
    Diverged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncMetaOutcome {
    Applied,
    /// Disk diverged before metadata update; fall back to full replacement
    /// with conflict preservation.
    FallbackToApplyNew,
    /// Installed entry diverged before DB commit; index was NOT updated, safe
    /// rollback ran, and `path` was marked dirty for forced re-observation.
    CommitDiverged,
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

const OP_WATERMARK_BATCH: u64 = 64;

pub struct Slave {
    cfg: LoadedSlave,
    store: RedbStorage,
    checkouts: HashMap<String, Checkout>,
    outbound: OperationRegistry,
    next_transfer_id: u64,
    denied_centrals: HashSet<CanonicalPath>,
    crawl: Crawl,
    hashing: HashSet<HashKey>,
    pending_hash: Vec<HashNeed>,
    next_hash_gen: u64,
    active_hash_gen: HashMap<HashKey, u64>,
    status: StatusLedger,
    subscribed: bool,
    last_reported_watermark: HashMap<String, CheckoutWatermark>,
}

impl Slave {
    pub fn open(cfg: LoadedSlave, store: RedbStorage) -> Result<Self, SlaveError> {
        let mut checkouts = HashMap::new();
        for loaded in cfg.checkouts() {
            let local = apply::prepare_slave_root_with_store(loaded.local(), &store)?;
            let root_handle = meta::RootHandle::open(&local).map_err(SlaveError::io(&local))?;
            let source_recovery = store
                .source_recovery(loaded.id())
                .map_err(SlaveError::index)?;
            checkouts.insert(
                loaded.id().as_str().to_string(),
                Checkout::new(
                    loaded.id().clone(),
                    loaded.central().clone(),
                    local,
                    root_handle,
                    source_recovery,
                ),
            );
        }
        reject_resolved_overlap(&checkouts)?;
        let mut slave = Self {
            cfg,
            store,
            checkouts,
            outbound: OperationRegistry::new(),
            next_transfer_id: 1,
            denied_centrals: HashSet::new(),
            crawl: Crawl::default(),
            hashing: HashSet::new(),
            pending_hash: Vec::new(),
            next_hash_gen: 1,
            active_hash_gen: HashMap::new(),
            status: StatusLedger::default(),
            subscribed: false,
            last_reported_watermark: HashMap::new(),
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

    pub(super) fn checkout_fs(&self, checkout_id: &str) -> Result<meta::RootedFs<'_>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        Ok(meta::RootedFs::from_handle(
            &checkout.root_handle,
            &checkout.central,
        ))
    }

    #[cfg(test)]
    fn assert_operation_invariants(&self) {
        self.outbound.assert_invariants();
        for checkout_id in self.outbound.claim_checkouts() {
            assert!(
                self.checkouts.contains_key(checkout_id),
                "operation references missing checkout {checkout_id}"
            );
        }
        for (checkout_id, tid, epoch_id, _) in self.outbound.recovery_ops() {
            let checkout = self
                .checkouts
                .get(checkout_id)
                .expect("recovery op checkout exists");
            let active = checkout
                .source_state
                .active_epoch()
                .map(|(_, ep)| ep.id);
            assert_eq!(
                active,
                Some(epoch_id),
                "recovery op {tid:?} epoch {epoch_id:?} diverged from checkout {checkout_id} active epoch {active:?}"
            );
        }
        for walk in self.crawl.rescans() {
            for path in &walk.awaiting_hash {
                assert!(
                    self.outbound.has_hashing(&walk.checkout_id, path),
                    "rescan walk for {} awaits hash for {} without active Hashing claim",
                    walk.checkout_id,
                    path.as_str()
                );
            }
            for path in self.outbound.active_hashing_paths(&walk.checkout_id) {
                if walk.central.covers(&path) {
                    assert!(
                        walk.awaiting_hash.contains(&path),
                        "active Hashing claim for {} {} missing from rescan awaiting_hash",
                        walk.checkout_id,
                        path.as_str()
                    );
                    assert!(
                        !walk.found.contains_key(&path),
                        "active Hashing claim for {} {} still present in rescan found",
                        walk.checkout_id,
                        path.as_str()
                    );
                }
            }
        }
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
        self.crawl.clear_all_awaiting_hashes();
    }

    pub(super) fn indexed_meta(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<IndexedMeta, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_indexed_meta(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn is_unresolved(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<bool, SlaveError> {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return Ok(false);
        };
        self.store
            .is_hash_unverified(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn mark_unresolved(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return Ok(());
        };
        self.store
            .mark_hash_unverified(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    #[allow(dead_code)]
    pub(super) fn mark_unresolved_best_effort(&self, checkout_id: &str, path: &CanonicalPath) {
        if let Err(err) = self.mark_unresolved(checkout_id, path) {
            log::warn!(
                "persist unresolved hash for {checkout_id} {}: {err}",
                path.as_str()
            );
        }
    }

    pub(super) fn clear_unresolved(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return Ok(());
        };
        self.store
            .clear_hash_unverified(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn clear_unresolved_prefix(
        &self,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return Ok(());
        };
        self.store
            .clear_hash_unverified_prefix(&checkout.id, prefix)
            .map_err(SlaveError::index)
    }

    pub(super) fn clear_unresolved_checkout(&self, checkout_id: &str) -> Result<(), SlaveError> {
        self.store
            .clear_hash_unverified_checkout(&CheckoutId::new(checkout_id))
            .map_err(SlaveError::index)
    }

    /// Persist all in-flight hash jobs and forced dirty-rehash obligations to
    /// `UNVERIFIED_HASHES` in a single atomic `redb` write transaction before
    /// discarding session-scoped in-memory queues (session reset, reconnect,
    /// `SubscribeAck`, rescan abort, or recovery preemption).
    pub(super) fn persist_in_flight_obligations(
        &self,
        filter_checkout: Option<&str>,
    ) -> Result<(), SlaveError> {
        let mut seen: HashSet<(CheckoutId, CanonicalPath)> = HashSet::new();
        let mut entries: Vec<(CheckoutId, CanonicalPath)> = Vec::new();
        let mut push_if_covered = |id: &str, path: &CanonicalPath| {
            if filter_checkout.is_some_and(|f| f != id) {
                return;
            }
            let Some(checkout) = self.checkouts.get(id) else {
                return;
            };
            if !checkout.central.covers(path) {
                return;
            }
            let pair = (checkout.id.clone(), path.clone());
            if seen.insert(pair.clone()) {
                entries.push(pair);
            }
        };

        for key in self
            .active_hash_gen
            .keys()
            .chain(self.hashing.iter())
            .chain(self.pending_hash.iter().map(|need| &need.key))
        {
            if let HashKey::Checkout { id, path } = key {
                push_if_covered(id, path);
            }
        }

        for (id, path, force_subtree) in self.outbound.forced_dirty_paths(filter_checkout) {
            let Some(checkout) = self.checkouts.get(&id) else {
                continue;
            };
            if checkout.central.covers(&path) {
                let pair = (checkout.id.clone(), path.clone());
                if seen.insert(pair.clone()) {
                    entries.push(pair);
                }
            }
            if force_subtree {
                for (desc_path, meta) in self
                    .store
                    .range_meta(&checkout.id, &path)
                    .map_err(SlaveError::index)?
                {
                    if meta.is_file() && checkout.central.covers(&desc_path) {
                        let pair = (checkout.id.clone(), desc_path);
                        if seen.insert(pair.clone()) {
                            entries.push(pair);
                        }
                    }
                }
            }
        }

        self.store
            .mark_hashes_unverified_multi(entries)
            .map_err(SlaveError::index)
    }

    /// Unified handler for [`apply::CommitOutcome::Diverged`] on any slave
    /// checkout mutation: persists unverified-hash markers for each affected
    /// path and its indexed regular-file descendants, invalidates any in-flight
    /// hash jobs under each affected path, forces an uncached subtree
    /// reconciliation (`DirtyMode::FORCED_SUBTREE` -> `force_rehash = true`,
    /// `force_subtree = true`, propagating uncached rehashing and vanished
    /// indexed descendant discovery across the entire subtree), and clears the
    /// checkout's convergence cache so the next pump / root report immediately
    /// reconciles actual disk state.
    pub(super) fn on_commit_diverged(&mut self, checkout_id: &str, paths: &[&CanonicalPath]) {
        let receipt = if let Some(checkout) = self.checkouts.get(checkout_id) {
            let ck = checkout.id.clone();
            let central = checkout.central.clone();
            let mut scopes = VerificationScopes::default();
            for path in paths {
                if central.covers(path) && !is_reserved(&central, path) {
                    scopes.add_subtree((*path).clone());
                }
            }
            let policy = VerificationPolicy::for_root(central);
            match scopes.persist_for_checkout(&self.store, &ck, policy) {
                Ok(receipt) => Some((ck, receipt)),
                Err(err) => {
                    log::warn!(
                        "persist unresolved hashes on commit divergence {checkout_id}: {err}"
                    );
                    None
                }
            }
        } else {
            None
        };
        for path in paths {
            self.invalidate_hash_prefix(checkout_id, path);
            let dirty_mode = match &receipt {
                Some((ck, r)) => DirtyMode::FORCED_SUBTREE
                    .with_persisted(PersistedCoverage::from_receipt(r, ck, path)),
                None => DirtyMode::FORCED_SUBTREE,
            };
            self.outbound
                .mark_dirty(checkout_id, (*path).clone(), dirty_mode);
        }
        self.clear_convergence_cache(checkout_id);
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
        if let Err(err) = self.persist_in_flight_obligations(None) {
            log::warn!("persist unresolved hashes on session reset: {err}");
        }
        self.subscribed = false;
        self.last_reported_watermark.clear();
        self.outbound.clear_session();
        self.crawl.clear();
        self.invalidate_all_hashes();
        for checkout in self.checkouts.values_mut() {
            checkout.clear_source_runtime();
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

    fn subscribe_message(&mut self) -> ProtocolMessage {
        let mut checkouts = Vec::new();
        let mut reported = HashMap::new();
        for checkout in self
            .cfg
            .checkouts()
            .iter()
            .filter(|checkout| !self.denied_centrals.contains(checkout.central()))
        {
            let wm = match self.store.checkout_op_watermark(checkout.id()) {
                Ok(wm) => wm,
                Err(err) => {
                    log::warn!(
                        "read checkout {} op watermark failed; reporting unverified watermark: {err}",
                        checkout.id().as_str()
                    );
                    CheckoutWatermark::UNVERIFIED
                }
            };
            reported.insert(checkout.id().as_str().to_string(), wm);
            checkouts.push(CheckoutRef {
                id: checkout.id().as_str().into(),
                central: checkout.central().clone(),
                op_generation: wm.generation,
                settled_op_seq: wm.settled_seq,
                legacy_ops_settled: wm.legacy_ops_settled,
            });
        }
        self.last_reported_watermark = reported;
        ProtocolMessage::Subscribe {
            slave_id: self.cfg.slave_id().into(),
            checkouts,
        }
    }

    pub(super) fn maybe_emit_op_watermark(
        &mut self,
        checkout_id: &str,
        force: bool,
    ) -> Result<Option<ProtocolMessage>, SlaveError> {
        if !self.subscribed {
            return Ok(None);
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        let wm = self
            .store
            .checkout_op_watermark(&ck)
            .map_err(SlaveError::index)?;
        let prev = self.last_reported_watermark.get(checkout_id).copied();
        if prev == Some(wm) {
            return Ok(None);
        }
        let legacy_just_settled = wm.legacy_ops_settled
            && matches!(
                prev,
                Some(CheckoutWatermark {
                    legacy_ops_settled: false,
                    ..
                })
            );
        if !legacy_just_settled && (wm.generation == 0 || wm.settled_seq == 0) {
            return Ok(None);
        }
        let should_emit = force
            || legacy_just_settled
            || match prev {
                None | Some(CheckoutWatermark { generation: 0, .. }) => {
                    wm.settled_seq >= OP_WATERMARK_BATCH
                }
                Some(prev) => {
                    prev.generation != wm.generation
                        || wm.settled_seq.saturating_sub(prev.settled_seq) >= OP_WATERMARK_BATCH
                }
            };
        if !should_emit {
            return Ok(None);
        }
        self.last_reported_watermark.insert(checkout_id.into(), wm);
        Ok(Some(ProtocolMessage::OpWatermark {
            checkout_id: checkout_id.into(),
            generation: wm.generation,
            settled_seq: wm.settled_seq,
            legacy_ops_settled: wm.legacy_ops_settled,
        }))
    }

    /// Best-effort post-publish `OpWatermark` emission. Never fails after
    /// outbound claims have already been published; storage read errors are
    /// logged so published protocol messages cannot be discarded and strand
    /// registered claims.
    fn append_op_watermark_best_effort(
        &mut self,
        checkout_id: &str,
        out: &mut Vec<ProtocolMessage>,
    ) {
        match self.maybe_emit_op_watermark(checkout_id, false) {
            Ok(Some(wm)) => out.push(wm),
            Ok(None) => {}
            Err(err) => {
                log::warn!(
                    "emit op watermark for {checkout_id} after batch publish failed: {err}"
                );
            }
        }
    }

    /// Single final publication boundary for a `PlannedBatch` with optional
    /// best-effort `OpWatermark` bookkeeping. Once `publish_planned_batch`
    /// succeeds and registers live claims, this method cannot fail before
    /// returning the outbound messages.
    fn finalize_planned_batch(
        &mut self,
        batch: PlannedBatch,
        watermark_checkout: Option<&str>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        let mut out = plan.send;
        if let Some(checkout_id) = watermark_checkout {
            self.append_op_watermark_best_effort(checkout_id, &mut out);
        }
        Ok(out)
    }

    pub fn flush_op_watermarks(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if let Some(msg) = self.maybe_emit_op_watermark(&id, true)? {
                self.status.outbound(None, &msg);
                out.push(msg);
            }
        }
        Ok(out)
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
            pending: self.outbound.pending_inbound_count(),
            pending_pulls: self.outbound.pending_pull_count(),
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
                Some(meta) => {
                    self.invalidate_hash_for_write(checkout_id, change.path, meta.is_dir());
                }
                None => {
                    self.invalidate_hash_prefix(checkout_id, change.path);
                }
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
    ) -> Result<VerificationReceipt, SlaveError> {
        let checkout_id = ck.as_str();
        let central = self.checkout(checkout_id)?.central.clone();
        let policy = VerificationPolicy::for_root(central);
        let ((), receipt) = index::rename_subtree_verified(
            &self.store,
            ck,
            from,
            to,
            to_new,
            &[],
            last_synced,
            index::RenameVerification::MarkDestinationFiles,
            policy,
            |_| Ok(()),
        )
        .map_err(SlaveError::index)?;
        self.invalidate_hash_prefix(checkout_id, from);
        self.invalidate_hash_prefix(checkout_id, to);
        Ok(receipt.expect("MarkDestinationFiles always mints a VerificationReceipt"))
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
            let root_handle = meta::RootHandle::open(&local).map_err(SlaveError::io(&local))?;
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
                    root_handle,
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
            self.outbound.drop_checkout(id);
            self.crawl.drop_checkout(id);
            self.invalidate_hash_checkout(id);
            self.clear_unresolved_checkout(id)?;
            self.last_reported_watermark.remove(id);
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
        let step = self.step(msg)?;
        self.finish_step_sync(step)
    }

    fn finish_step_sync(&mut self, step: SlaveStep) -> Result<Reply, SlaveError> {
        match step {
            SlaveStep::Reply(reply) => Ok(reply),
            SlaveStep::Signature { job, also_send } => {
                let host = job.host.clone();
                let mut msgs = vec![job.try_build().map_err(SlaveError::io(&host))?];
                msgs.extend(also_send);
                Ok(Reply::Send(msgs))
            }
            SlaveStep::ApplyMeta { job, also_send } => {
                let outcome = job.run();
                let next = self.finish_apply_meta(outcome)?;
                let mut reply = self.finish_step_sync(next)?;
                if !also_send.is_empty() {
                    if let Reply::Send(msgs) = &mut reply {
                        msgs.extend(also_send);
                    }
                }
                Ok(reply)
            }
            SlaveStep::FulfillBulk { job, .. } => {
                let reply = self.run_fulfill_sync(job)?;
                self.record_reply(&reply);
                Ok(reply)
            }
        }
    }

    fn record_step(&mut self, step: &SlaveStep) {
        match step {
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
            SlaveStep::ApplyMeta { also_send, .. } => {
                for msg in also_send {
                    self.status.outbound(None, msg);
                }
            }
            SlaveStep::FulfillBulk { .. } => {}
        }
    }

    /// Execute one inbound control message under the actor, returning any
    /// off-actor disk work explicitly as a [`SlaveStep`].
    pub fn step(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        self.status.inbound(None, &msg);
        let step = self.step_message(msg)?;
        self.record_step(&step);
        Ok(step)
    }

    /// Reap any `InboundMeta` claims whose off-actor [`ApplyMetaJob`] or
    /// [`ApplyMetaOutcome`] was dropped before [`Self::finish_apply_meta`],
    /// freeing their `CheckoutLockTrie` locks and pumping any newly unblocked
    /// outbound work.
    pub fn reap_dead_inbound_meta(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.outbound.reap_dead_inbound_meta();
        if !self.outbound.needs_pump() {
            return Ok(Vec::new());
        }
        let msgs = self.pump_and_report()?;
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        Ok(msgs)
    }

    /// Complete an off-actor [`ApplyMetaJob`] under the actor, applying
    /// metadata in place if the file still matches or falling back to a bulk
    /// transfer if bytes diverged.
    pub fn finish_apply_meta(
        &mut self,
        outcome: ApplyMetaOutcome,
    ) -> Result<SlaveStep, SlaveError> {
        let step = self.finish_apply_meta_inner(outcome)?;
        self.record_step(&step);
        Ok(step)
    }

    fn finish_apply_meta_inner(
        &mut self,
        outcome: ApplyMetaOutcome,
    ) -> Result<SlaveStep, SlaveError> {
        let ApplyMetaOutcome {
            job_id,
            result,
            mut guard,
        } = outcome;
        guard.disarm();
        self.outbound.reap_dead_inbound_meta();
        let finished = self.outbound.finish_inbound_meta(job_id);
        drop(guard);
        let Some(finished) = finished else {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        };
        if !self.checkouts.contains_key(&finished.checkout_id) {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        if self.is_inbound_blocked(&finished.checkout_id, &finished.path) {
            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
        }
        match result? {
            apply::VerifyMetaResult::Unreadable => {
                if finished.fail_on_unreadable
                    && !self.suppress_sidecar(&finished.checkout_id, &finished.path)
                {
                    return Err(self.unreadable_err(&finished.checkout_id, &finished.path)?);
                }
                self.apply_new(
                    &finished.checkout_id,
                    finished.path,
                    finished.new,
                    finished.sidecar_policy,
                )
            }
            apply::VerifyMetaResult::Diverged => self.apply_new(
                &finished.checkout_id,
                finished.path,
                finished.new,
                finished.sidecar_policy,
            ),
            apply::VerifyMetaResult::Matched(verified) => {
                let FileMetadata::File(file_meta) = finished.new else {
                    unreachable!("ApplyMetaJob is only created for regular files");
                };
                let target = self.checkout_rooted_target(&finished.checkout_id, &finished.path)?;
                let validated = match apply::apply_verified_file_meta_in_place(
                    &target,
                    *verified,
                    file_meta,
                )? {
                    apply::TxOutcome::Ready(validated) => validated,
                    apply::TxOutcome::Diverged(_) => {
                        return self.apply_new(
                            &finished.checkout_id,
                            finished.path,
                            finished.new,
                            finished.sidecar_policy,
                        );
                    }
                };
                let outcome = self.commit_validated_meta(
                    &finished.checkout_id,
                    &finished.path,
                    &finished.new,
                    validated,
                )?;
                if outcome == SyncMetaOutcome::Applied {
                    self.outbound
                        .clear_dirty_for_path(&finished.checkout_id, &finished.path, false);
                }
                self.clear_convergence_cache(&finished.checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
            }
        }
    }

    fn step_message(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        match self.step_message_inner(msg) {
            Err(SlaveError::UnknownCheckout(_)) => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            other => other,
        }
    }

    fn step_message_inner(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        self.outbound.reap_dead_inbound_meta();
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
                op_id: _,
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
                op_id: _,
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
            self.outbound.remove_inbound_pull(&checkout_id, &path);
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        let was_pending_pull = self.outbound.remove_inbound_pull(&checkout_id, &path);
        let effective_basis = if (was_pending_pull || policy.fenced_follower) && basis.is_none() {
            self.last_synced(&checkout_id, &path)?
        } else {
            basis
        };
        let keep_strict_descendants = new.is_dir();
        if effective_basis.is_none() && new.is_file() {
            return self.on_unbased_file_announce(
                &checkout_id,
                path,
                new,
                !policy.suppress_sidecar,
            );
        }
        let indexed = self.meta(&checkout_id, &path)?;
        let live_obs = self.observe_live(&checkout_id, &path)?;
        if matches!(live_obs, Observation::Unreadable) && !policy.suppress_sidecar {
            return Err(self.unreadable_err(&checkout_id, &path)?);
        }
        let current = live_obs.as_meta();
        match decide_incoming(current, effective_basis, &new) {
            ReplicaAction::NoopRefresh => {
                self.outbound.drop_inbound_at_path(&checkout_id, &path);
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                if indexed.as_ref() != Some(&new) {
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    self.index_ancestors(&checkout_id, &path, index::LastSynced::AdoptLeaf)?;
                    self.write_index(&ck, &path, Some(&new), index::LastSynced::AdoptLeaf)?;
                } else {
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    self.store
                        .write_batch(|batch| {
                            batch.put_last_synced(
                                &ck,
                                &path,
                                file_node(&new),
                                Some(new.content_hash()),
                            )?;
                            if new.is_dir() {
                                batch.clear_hash_unverified(&ck, &path)?;
                            } else {
                                batch.clear_hash_unverified_prefix(&ck, &path)?;
                            }
                            batch.cancel_pending_for_replacement(&ck, &path, new.is_dir())
                        })
                        .map_err(SlaveError::index)?;
                    self.invalidate_hash_for_write(&checkout_id, &path, new.is_dir());
                }
                self.clear_convergence_cache(&checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
            }
            ReplicaAction::ApplyMetaOnly => {
                self.outbound.drop_inbound_at_path(&checkout_id, &path);
                self.outbound
                    .clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                match self.apply_meta(&checkout_id, &path, &new)? {
                    SyncMetaOutcome::Applied | SyncMetaOutcome::CommitDiverged => {
                        self.clear_convergence_cache(&checkout_id);
                        Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
                    }
                    SyncMetaOutcome::FallbackToApplyNew => {
                        // Local entry changed concurrently before metadata could be updated;
                        // fall back to full verified replacement with conflict preservation.
                        self.apply_new(&checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers)
                    }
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
                if current
                    .is_some_and(|c| c.kind() == new.kind() && c.content_hash() == new.content_hash())
                {
                    self.outbound.drop_inbound_at_path(&checkout_id, &path);
                    match self.apply_meta(&checkout_id, &path, &new)? {
                        SyncMetaOutcome::Applied | SyncMetaOutcome::CommitDiverged => {
                            self.clear_convergence_cache(&checkout_id);
                            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
                        }
                        SyncMetaOutcome::FallbackToApplyNew => {}
                    }
                }
                let policy = SidecarPolicy::IfChangedFrom(
                    current.and_then(|meta| meta.content().map(|(_, hash)| hash)),
                );
                self.apply_new(&checkout_id, path, new, policy)
            }
        }
    }

    fn on_unbased_file_announce(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        fail_on_unreadable: bool,
    ) -> Result<SlaveStep, SlaveError> {
        match self.checkout_fs(checkout_id)?.inspect_target(&path)? {
            meta::TargetState::Missing => {
                self.outbound.clear_dirty_for_path(checkout_id, &path, false);
                self.apply_new(checkout_id, path, new, SidecarPolicy::IfChangedFrom(None))
            }
            meta::TargetState::Unreadable => {
                if fail_on_unreadable {
                    return Err(self.unreadable_err(checkout_id, &path)?);
                }
                self.outbound.clear_dirty_for_path(checkout_id, &path, false);
                self.apply_new(checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers)
            }
            meta::TargetState::Present(_) => {
                self.outbound.clear_dirty_for_path(checkout_id, &path, false);
                self.apply_file_meta_or_new(
                    checkout_id,
                    path,
                    new,
                    SidecarPolicy::AlwaysIfDiffers,
                    fail_on_unreadable,
                )
            }
            meta::TargetState::Obstructed(obstructing_ancestor) => {
                self.on_obstructed_target(checkout_id, &path, obstructing_ancestor)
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
        self.outbound.clear_inbound_under(&checkout_id, &path);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &path, false);
        let indexed = self.meta(&checkout_id, &path)?;
        let last_synced = self.last_synced(&checkout_id, &path)?;
        let last_content = self.last_synced_content(&checkout_id, &path)?;
        let target = self.checkout_rooted_target(&checkout_id, &path)?;
        let disposition = if policy.suppress_sidecar {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let validated = match apply::PreparedMutation::execute(
            &target,
            apply::Mutation::ForceRemove { recursive: true },
            disposition,
            None,
        ) {
            Ok(apply::TxOutcome::Ready(validated)) => validated,
            Ok(apply::TxOutcome::Diverged(_)) => {
                unreachable!("recursive ForceRemove never diverges")
            }
            Err(apply::ApplyError::EscapesRoot)
                if self.checkout_fs(&checkout_id)?.probe_presence(&path)?
                    == meta::PathPresence::Gone =>
            {
                let ck = self.checkout(&checkout_id)?.id.clone();
                if indexed.is_some() {
                    index::commit_leaves(
                        &self.store,
                        &ck,
                        [index::LeafChange {
                            path: &path,
                            meta: None,
                            last_synced: index::LastSynced::AdoptLeaf,
                        }],
                    )
                    .map_err(SlaveError::index)?;
                } else {
                    self.store
                        .write_batch(|batch| {
                            batch.del_last_synced(&ck, &path)?;
                            batch.clear_hash_unverified_prefix(&ck, &path)?;
                            batch.cancel_pending_subtree(&ck, &path)
                        })
                        .map_err(SlaveError::index)?;
                }
                self.invalidate_hash_prefix(&checkout_id, &path);
                self.clear_convergence_cache(&checkout_id);
                return Ok(Reply::Send(self.pump_and_report()?));
            }
            Err(err) => return Err(err.into()),
        };
        let ck = self.checkout(&checkout_id)?.id.clone();
        let had_displaced = validated.displaced().is_some();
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
                                let root_handle = target.root_handle();
                                apply::write_sidecar_hashed(
                                    root_handle,
                                    displaced.entry_path(),
                                    verified.kind(),
                                    |hash| {
                                        conflict_sidecar_path(
                                            root_handle.display_root(),
                                            &path,
                                            hash,
                                        )
                                    },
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
                        log::error!(
                            "slave delete rollback failed after sidecar error ({err}): {rb_err}"
                        );
                    }
                    return Err(err);
                }
            }
        }
        let committed = match validated.commit_with(|mutation_id, obs| {
            debug_assert_eq!(obs, apply::InstalledObservation::Removed);
            if had_displaced || indexed.is_some() {
                index::commit_leaves_with_hook(
                    &self.store,
                    &ck,
                    [index::LeafChange {
                        path: &path,
                        meta: None,
                        last_synced: index::LastSynced::AdoptLeaf,
                    }],
                    |batch| {
                        if let Some(id) = mutation_id {
                            batch.put_committed_mutation(id)?;
                        }
                        Ok(())
                    },
                )
                .map_err(SlaveError::index)
            } else {
                self.store
                    .write_batch(|batch| {
                        batch.del_last_synced(&ck, &path)?;
                        batch.clear_hash_unverified_prefix(&ck, &path)?;
                        batch.cancel_pending_subtree(&ck, &path)?;
                        if let Some(id) = mutation_id {
                            batch.put_committed_mutation(id)?;
                        }
                        Ok(())
                    })
                    .map_err(SlaveError::index)
            }
        }) {
            Ok(apply::CommitOutcome::Committed(committed, ())) => committed,
            Ok(apply::CommitOutcome::Diverged) => {
                index::commit_leaves(
                    &self.store,
                    &ck,
                    [index::LeafChange {
                        path: &path,
                        meta: None,
                        last_synced: index::LastSynced::AdoptLeaf,
                    }],
                )
                .map_err(SlaveError::index)?;
                self.on_commit_diverged(&checkout_id, &[&path]);
                return Ok(Reply::Send(self.pump_and_report()?));
            }
            Err(err) => return Err(err.into_error_logged("slave delete")),
        };
        self.invalidate_hash_prefix(&checkout_id, &path);
        committed.reclaim_with_store(&self.store)?;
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

        let Self {
            outbound,
            store,
            checkouts,
            ..
        } = self;
        let ctx = SettlementContext { store, checkouts };
        let Some(post_action) = outbound.settle_transfer_scoped(
            id,
            &checkout_id,
            &path,
            &outcome,
            |settled| Self::run_transfer_settlement(&ctx, settled, &path, &outcome),
        )?
        else {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        };

        self.finish_transfer_settlement(post_action)
    }

    fn run_transfer_settlement(
        ctx: &SettlementContext<'_>,
        settled: SettledOperation,
        result_path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Result<SettlementCommit<TransferPostAction>, SlaveError> {
        match (settled, outcome) {
            (SettledOperation::Inbound { checkout_id, path }, TransferOutcome::Failed(failure)) => {
                Ok(SettlementCommit::Ephemeral(
                    TransferPostAction::InboundFailed {
                        checkout_id,
                        path,
                        failure: failure.clone(),
                    },
                ))
            }
            (SettledOperation::Inbound { .. }, _) => {
                unreachable!("InboundTransfer settles exclusively on TransferOutcome::Failed")
            }
            (settled, TransferOutcome::Accepted(node)) => {
                let node = *node;
                match settled {
                    SettledOperation::Inbound { .. } => unreachable!(),
                    SettledOperation::Rename {
                        checkout_id,
                        op_id,
                        from,
                        to,
                        ..
                    } => {
                        debug_assert!(
                            node.is_some(),
                            "Rename must settle with Some(expected_to_node)"
                        );
                        let ck = ctx.checkout(&checkout_id)?.id.clone();
                        let to_content = match node {
                            Some(accepted) => ctx.meta(&checkout_id, &to)?.and_then(|local| {
                                (file_node(&local) == accepted).then_some(local.content_hash())
                            }),
                            None => None,
                        };
                        let settlement = ctx
                            .store
                            .write_batch(|batch| {
                                let settlement = batch.settle_pending_rename(&ck, &from, op_id)?;
                                if settlement.is_settled() {
                                    batch.del_last_synced(&ck, &from)?;
                                    if let Some(accepted) = node {
                                        batch.put_last_synced(&ck, &to, accepted, to_content)?;
                                    }
                                }
                                Ok(settlement)
                            })
                            .map_err(SlaveError::index)?;
                        Ok(SettlementCommit::Durable {
                            disposition: ReleaseDisposition::Settled,
                            value: TransferPostAction::AcceptedDurable {
                                watermark_checkout: settlement.is_settled().then_some(checkout_id),
                            },
                        })
                    }
                    SettledOperation::Announce { checkout_id, path } => {
                        debug_assert!(
                            node.is_some(),
                            "Announce must settle with Some(expected_node)"
                        );
                        Ok(SettlementCommit::Ephemeral(
                            TransferPostAction::AcceptedEphemeral {
                                checkout_id,
                                path,
                                node,
                                is_recovery: false,
                            },
                        ))
                    }
                    SettledOperation::Delete {
                        checkout_id,
                        op_id,
                        path,
                        ..
                    } => {
                        debug_assert!(node.is_none(), "Delete must settle with None");
                        let ck = ctx.checkout(&checkout_id)?.id.clone();
                        let settlement = ctx
                            .store
                            .write_batch(|batch| {
                                let settlement = batch.settle_pending_delete(&ck, &path, op_id)?;
                                if settlement.is_settled() {
                                    batch.del_last_synced(&ck, &path)?;
                                }
                                Ok(settlement)
                            })
                            .map_err(SlaveError::index)?;
                        Ok(SettlementCommit::Durable {
                            disposition: ReleaseDisposition::Settled,
                            value: TransferPostAction::AcceptedDurable {
                                watermark_checkout: settlement.is_settled().then_some(checkout_id),
                            },
                        })
                    }
                    SettledOperation::RecoveryPush {
                        checkout_id, path, ..
                    } => {
                        debug_assert!(
                            node.is_some(),
                            "RecoveryPush must settle with Some(expected_node)"
                        );
                        Ok(SettlementCommit::Ephemeral(
                            TransferPostAction::AcceptedEphemeral {
                                checkout_id,
                                path,
                                node,
                                is_recovery: true,
                            },
                        ))
                    }
                    SettledOperation::RecoveryDelete {
                        checkout_id, path, ..
                    } => {
                        debug_assert!(node.is_none(), "RecoveryDelete must settle with None");
                        Ok(SettlementCommit::Ephemeral(
                            TransferPostAction::AcceptedEphemeral {
                                checkout_id,
                                path,
                                node: None,
                                is_recovery: true,
                            },
                        ))
                    }
                }
            }
            (settled, TransferOutcome::Rejected(current)) => {
                Self::run_outbound_reject_settlement(ctx, settled, result_path, current.clone())
            }
            (settled, TransferOutcome::Failed(failure)) => {
                Self::run_outbound_failure_settlement(ctx, settled, failure.clone())
            }
        }
    }

    fn run_outbound_reject_settlement(
        ctx: &SettlementContext<'_>,
        settled: SettledOperation,
        result_path: &CanonicalPath,
        current: Option<FileMetadata>,
    ) -> Result<SettlementCommit<TransferPostAction>, SlaveError> {
        let (checkout_id, target_path) = match &settled {
            SettledOperation::Inbound { .. }
            | SettledOperation::RecoveryPush { .. }
            | SettledOperation::RecoveryDelete { .. } => {
                unreachable!(
                    "only steady outbound operations can settle on TransferOutcome::Rejected"
                )
            }
            SettledOperation::Announce { checkout_id, path }
            | SettledOperation::Delete {
                checkout_id, path, ..
            } => (checkout_id.clone(), path.clone()),
            SettledOperation::Rename {
                checkout_id,
                from,
                to,
                ..
            } => {
                let target_path = if result_path == from {
                    from.clone()
                } else {
                    to.clone()
                };
                (checkout_id.clone(), target_path)
            }
        };
        if !ctx.checkouts.contains_key(&checkout_id) {
            return Ok(match settled {
                SettledOperation::Delete { .. } | SettledOperation::Rename { .. } => {
                    SettlementCommit::Durable {
                        disposition: ReleaseDisposition::Superseded,
                        value: TransferPostAction::NoOp,
                    }
                }
                _ => SettlementCommit::Ephemeral(TransferPostAction::NoOp),
            });
        }
        if ctx.is_inbound_blocked(&checkout_id, &target_path) {
            return Ok(match settled {
                SettledOperation::Delete { path, .. } => SettlementCommit::Durable {
                    disposition: ReleaseDisposition::AwaitRecovery(RecoveryDependency::Entry(path)),
                    value: TransferPostAction::NoOp,
                },
                SettledOperation::Rename { from, to, .. } => SettlementCommit::Durable {
                    disposition: ReleaseDisposition::AwaitRecovery(RecoveryDependency::Rename {
                        from,
                        to,
                    }),
                    value: TransferPostAction::NoOp,
                },
                _ => SettlementCommit::Ephemeral(TransferPostAction::NoOp),
            });
        }

        match settled {
            SettledOperation::Rename {
                op_id,
                from,
                to,
                from_dir,
                ..
            } => {
                let (from_presence, to_presence, to_is_dir, pre_from_obs) = {
                    let fs = ctx.checkout_fs(&checkout_id)?;
                    let from_p = fs.probe_presence(&from)?;
                    let to_p = fs.probe_presence(&to)?;
                    let to_dir = if target_path == from && from_dir.is_some() {
                        fs.is_live_dir(&to)?
                    } else {
                        false
                    };
                    let from_obs = if target_path == from
                        && current.is_some()
                        && from_p == meta::PathPresence::Here
                    {
                        Some(fs.observe(&from)?)
                    } else {
                        None
                    };
                    (from_p, to_p, to_dir, from_obs)
                };
                if from_presence == meta::PathPresence::Unreadable
                    || matches!(pre_from_obs, Some(Observation::Unreadable))
                {
                    ctx.mark_unresolved(&checkout_id, &from)?;
                }
                if to_presence == meta::PathPresence::Unreadable {
                    ctx.mark_unresolved(&checkout_id, &to)?;
                }
                let from_gone = from_presence == meta::PathPresence::Gone;
                let from_present = !from_gone;
                let to_present = to_presence != meta::PathPresence::Gone;

                if target_path == from {
                    if let Some((ref prev, _)) = from_dir {
                        if let Some(new_basis) = should_retry_dir_mtime_cas(
                            prev.basis,
                            prev.mode,
                            prev.retried,
                            current.as_ref(),
                        ) {
                            if from_gone && to_is_dir {
                                let ck = ctx.checkout(&checkout_id)?.id.clone();
                                let retry_outcome = ctx
                                    .store
                                    .write_batch(|tx| {
                                        tx.replace_rejected_rename(&ck, &from, op_id, new_basis)
                                    })
                                    .map_err(SlaveError::index)?;
                                if let RetryOutcome::Persisted(retry_op) = retry_outcome {
                                    let mode = prev.mode;
                                    return Ok(SettlementCommit::Durable {
                                        disposition: ReleaseDisposition::Settled,
                                        value: TransferPostAction::Rejected(Box::new(
                                            RejectedPostAction::Rename {
                                                checkout_id,
                                                target_path,
                                                current,
                                                from,
                                                to,
                                                from_dir,
                                                outcome: Box::new(RenameRejectSettlement::Retry {
                                                    retry_op,
                                                    new_basis,
                                                    mode,
                                                }),
                                            },
                                        )),
                                    });
                                }
                            }
                        }
                    }
                }

                let outcome = if !from_present && !to_present {
                    let ck = ctx.checkout(&checkout_id)?.id.clone();
                    let fallback = ctx
                        .store
                        .write_batch(|tx| {
                            let JournalSettlement::Settled(pending) =
                                tx.settle_pending_rename(&ck, &from, op_id)?
                            else {
                                return Ok(RenameFallbackOutcome::Superseded);
                            };
                            index::apply_leaves_in_batch(
                                tx,
                                &ck,
                                &[index::LeafChange {
                                    path: &to,
                                    meta: None,
                                    last_synced: index::LastSynced::AdoptLeaf,
                                }],
                                &[],
                            )?;
                            match pending.fallback() {
                                SubtreeFallback::Complete(specs) => {
                                    let mut dels = Vec::with_capacity(specs.len());
                                    for spec in &specs {
                                        let del = tx.enqueue_pending_delete(
                                            &ck,
                                            spec.path().clone(),
                                            spec.basis(),
                                        )?;
                                        dels.push(del);
                                    }
                                    Ok(RenameFallbackOutcome::Complete(dels))
                                }
                                SubtreeFallback::RequiresReconciliation => {
                                    Ok(RenameFallbackOutcome::RequiresReconciliation)
                                }
                            }
                        })
                        .map_err(SlaveError::index)?;
                    RenameRejectSettlement::Fallback(fallback)
                } else {
                    let ck = ctx.checkout(&checkout_id)?.id.clone();
                    let settlement = ctx
                        .store
                        .settle_pending_rename_if_present(&ck, &from, op_id)
                        .map_err(SlaveError::index)?;
                    RenameRejectSettlement::Settled {
                        settled: settlement.is_settled(),
                        from_present,
                        pre_from_obs,
                    }
                };
                Ok(SettlementCommit::Durable {
                    disposition: ReleaseDisposition::Settled,
                    value: TransferPostAction::Rejected(Box::new(RejectedPostAction::Rename {
                        checkout_id,
                        target_path,
                        current,
                        from,
                        to,
                        from_dir,
                        outcome: Box::new(outcome),
                    })),
                })
            }
            SettledOperation::Delete {
                op_id, dir_basis, ..
            } => {
                let target_presence = ctx
                    .checkout_fs(&checkout_id)?
                    .probe_presence(&target_path)?;
                if target_presence == meta::PathPresence::Unreadable {
                    ctx.mark_unresolved(&checkout_id, &target_path)?;
                }
                if let Some(prev) = dir_basis {
                    if let Some(new_basis) = should_retry_dir_mtime_cas(
                        prev.basis,
                        prev.mode,
                        prev.retried,
                        current.as_ref(),
                    ) {
                        if target_presence == meta::PathPresence::Gone {
                            let ck = ctx.checkout(&checkout_id)?.id.clone();
                            let retry_outcome = ctx
                                .store
                                .write_batch(|tx| {
                                    tx.replace_rejected_delete(&ck, &target_path, op_id, new_basis)
                                })
                                .map_err(SlaveError::index)?;
                            if let RetryOutcome::Persisted(retry_op) = retry_outcome {
                                return Ok(SettlementCommit::Durable {
                                    disposition: ReleaseDisposition::Settled,
                                    value: TransferPostAction::Rejected(Box::new(
                                        RejectedPostAction::Delete {
                                            checkout_id,
                                            target_path,
                                            current,
                                            outcome: DeleteRejectSettlement::Retry {
                                                retry_op,
                                                new_basis,
                                                mode: prev.mode,
                                            },
                                        },
                                    )),
                                });
                            }
                        }
                    }
                }
                let ck = ctx.checkout(&checkout_id)?.id.clone();
                let settlement = ctx
                    .store
                    .settle_pending_delete_if_present(&ck, &target_path, op_id)
                    .map_err(SlaveError::index)?;
                Ok(SettlementCommit::Durable {
                    disposition: ReleaseDisposition::Settled,
                    value: TransferPostAction::Rejected(Box::new(RejectedPostAction::Delete {
                        checkout_id,
                        target_path,
                        current,
                        outcome: DeleteRejectSettlement::Settled {
                            settled: settlement.is_settled(),
                            target_presence,
                        },
                    })),
                })
            }
            SettledOperation::Announce { .. } => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::Rejected(Box::new(RejectedPostAction::Announce {
                    checkout_id,
                    target_path,
                    current,
                })),
            )),
            SettledOperation::RecoveryPush { .. }
            | SettledOperation::RecoveryDelete { .. }
            | SettledOperation::Inbound { .. } => {
                unreachable!(
                    "only steady outbound operations can settle on TransferOutcome::Rejected"
                )
            }
        }
    }

    fn run_outbound_failure_settlement(
        ctx: &SettlementContext<'_>,
        settled: SettledOperation,
        failure: TransferFailure,
    ) -> Result<SettlementCommit<TransferPostAction>, SlaveError> {
        let disposition = classify_failure_disposition(&failure);
        match (disposition, settled) {
            (_, SettledOperation::Inbound { .. }) => unreachable!(),
            (FailureDisposition::AwaitSubscription, SettledOperation::Delete { checkout_id, .. })
            | (
                FailureDisposition::AwaitSubscription,
                SettledOperation::Rename { checkout_id, .. },
            ) => Ok(SettlementCommit::Durable {
                disposition: ReleaseDisposition::AwaitSubscription,
                value: TransferPostAction::FailedAwaitSubscription {
                    checkout_id,
                    was_recovery: false,
                },
            }),
            (FailureDisposition::AwaitSubscription, SettledOperation::Announce { checkout_id, .. }) => {
                Ok(SettlementCommit::Ephemeral(
                    TransferPostAction::FailedAwaitSubscription {
                        checkout_id,
                        was_recovery: false,
                    },
                ))
            }
            (
                FailureDisposition::AwaitSubscription,
                SettledOperation::RecoveryPush { checkout_id, .. }
                | SettledOperation::RecoveryDelete { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedAwaitSubscription {
                    checkout_id,
                    was_recovery: true,
                },
            )),
            (
                FailureDisposition::AwaitRecovery,
                SettledOperation::Delete {
                    checkout_id, path, ..
                },
            ) => Ok(SettlementCommit::Durable {
                disposition: ReleaseDisposition::AwaitRecovery(RecoveryDependency::Entry(path)),
                value: TransferPostAction::FailedAwaitRecovery {
                    checkout_id,
                    was_recovery: false,
                },
            }),
            (
                FailureDisposition::AwaitRecovery,
                SettledOperation::Rename {
                    checkout_id,
                    from,
                    to,
                    ..
                },
            ) => Ok(SettlementCommit::Durable {
                disposition: ReleaseDisposition::AwaitRecovery(RecoveryDependency::Rename {
                    from,
                    to,
                }),
                value: TransferPostAction::FailedAwaitRecovery {
                    checkout_id,
                    was_recovery: false,
                },
            }),
            (FailureDisposition::AwaitRecovery, SettledOperation::Announce { checkout_id, .. }) => {
                Ok(SettlementCommit::Ephemeral(
                    TransferPostAction::FailedAwaitRecovery {
                        checkout_id,
                        was_recovery: false,
                    },
                ))
            }
            (
                FailureDisposition::AwaitRecovery,
                SettledOperation::RecoveryPush { checkout_id, .. }
                | SettledOperation::RecoveryDelete { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedAwaitRecovery {
                    checkout_id,
                    was_recovery: true,
                },
            )),
            (
                FailureDisposition::RetireAndReconcile,
                SettledOperation::Rename {
                    checkout_id,
                    op_id,
                    from,
                    to,
                    ..
                },
            ) => {
                let (ck, central) = ctx.checkout_id_central(&checkout_id)?;
                let from_presence = if central.covers(&from) {
                    let presence = ctx.checkout_fs(&checkout_id)?.probe_presence(&from)?;
                    if presence == meta::PathPresence::Unreadable {
                        ctx.mark_unresolved(&checkout_id, &from)?;
                    }
                    presence
                } else {
                    meta::PathPresence::Gone
                };
                let retirement = ctx
                    .store
                    .write_batch(|tx| {
                        let JournalSettlement::Settled(pending) =
                            tx.settle_pending_rename(&ck, &from, op_id)?
                        else {
                            return Ok(InvalidRenameRetirement::Superseded);
                        };
                        let mut fallback_deletes = Vec::new();
                        let mut needs_rescan = false;
                        if failure == TransferFailure::InvalidRename
                            && from_presence == meta::PathPresence::Gone
                            && from.as_str() != "/"
                            && central.covers(&from)
                            && !is_reserved(&central, &from)
                        {
                            match pending.fallback() {
                                SubtreeFallback::Complete(specs) => {
                                    for spec in specs {
                                        let sp = spec.path();
                                        if sp.as_str() != "/"
                                            && central.covers(sp)
                                            && !is_reserved(&central, sp)
                                        {
                                            let del = tx.enqueue_pending_delete(
                                                &ck,
                                                sp.clone(),
                                                spec.basis(),
                                            )?;
                                            fallback_deletes.push(del);
                                        }
                                    }
                                }
                                SubtreeFallback::RequiresReconciliation => {
                                    needs_rescan = true;
                                }
                            }
                        }
                        Ok(InvalidRenameRetirement::Retired {
                            fallback_deletes,
                            needs_rescan,
                        })
                    })
                    .map_err(SlaveError::index)?;
                Ok(SettlementCommit::Durable {
                    disposition: ReleaseDisposition::Settled,
                    value: TransferPostAction::FailedRetireRename {
                        checkout_id,
                        central,
                        from,
                        to,
                        from_presence,
                        retirement,
                    },
                })
            }
            (
                FailureDisposition::RetireAndReconcile,
                SettledOperation::Delete {
                    checkout_id,
                    op_id,
                    path,
                    ..
                },
            ) => {
                let (ck, central) = ctx.checkout_id_central(&checkout_id)?;
                let settlement = ctx
                    .store
                    .write_batch(|tx| tx.settle_pending_delete(&ck, &path, op_id))
                    .map_err(SlaveError::index)?;
                Ok(SettlementCommit::Durable {
                    disposition: ReleaseDisposition::Settled,
                    value: TransferPostAction::FailedRetireDelete {
                        checkout_id,
                        path,
                        failure,
                        central,
                        settlement,
                    },
                })
            }
            (
                FailureDisposition::RetireAndReconcile,
                SettledOperation::Announce { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedRetireEphemeral {
                    checkout_id,
                    was_recovery: false,
                },
            )),
            (
                FailureDisposition::RetireAndReconcile,
                SettledOperation::RecoveryPush { checkout_id, .. }
                | SettledOperation::RecoveryDelete { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedRetireEphemeral {
                    checkout_id,
                    was_recovery: true,
                },
            )),
            (
                FailureDisposition::DeferForReconciliation,
                SettledOperation::Delete { checkout_id, .. }
                | SettledOperation::Rename { checkout_id, .. },
            ) => Ok(SettlementCommit::Durable {
                disposition: ReleaseDisposition::DeferForReconciliation,
                value: TransferPostAction::FailedDefer {
                    checkout_id,
                    failure,
                    was_recovery: false,
                },
            }),
            (
                FailureDisposition::DeferForReconciliation,
                SettledOperation::Announce { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedDefer {
                    checkout_id,
                    failure,
                    was_recovery: false,
                },
            )),
            (
                FailureDisposition::DeferForReconciliation,
                SettledOperation::RecoveryPush { checkout_id, .. }
                | SettledOperation::RecoveryDelete { checkout_id, .. },
            ) => Ok(SettlementCommit::Ephemeral(
                TransferPostAction::FailedDefer {
                    checkout_id,
                    failure,
                    was_recovery: true,
                },
            )),
        }
    }

    fn finish_transfer_settlement(
        &mut self,
        action: TransferPostAction,
    ) -> Result<SlaveStep, SlaveError> {
        match action {
            TransferPostAction::NoOp => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            TransferPostAction::InboundFailed {
                checkout_id,
                path,
                failure,
            } => {
                self.outbound.remove_inbound_pull(&checkout_id, &path);
                let wiping = matches!(failure, TransferFailure::Wiping);
                let mut out = if wiping {
                    Vec::new()
                } else {
                    self.pump_outbound_to_pending()?
                };
                if wiping {
                    out.extend(self.maybe_emit_convergence_reports()?);
                }
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::AcceptedDurable { watermark_checkout } => {
                let mut out = self.pump_and_report()?;
                if let Some(ck_id) = watermark_checkout {
                    self.append_op_watermark_best_effort(&ck_id, &mut out);
                }
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::AcceptedEphemeral {
                checkout_id,
                path,
                node,
                is_recovery,
            } => {
                if is_recovery {
                    self.clear_convergence_cache(&checkout_id);
                }
                self.write_accepted_last_synced(&checkout_id, &path, node)?;
                let out = self.pump_and_report()?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::Rejected(rejected) => self.finish_outbound_reject(*rejected),
            TransferPostAction::FailedAwaitSubscription {
                checkout_id,
                was_recovery,
            } => {
                if was_recovery {
                    self.clear_convergence_cache(&checkout_id);
                }
                let mut batch = self.pump_outbound_batch(None)?;
                if was_recovery {
                    batch.check_convergence = true;
                }
                let out = self.finalize_planned_batch(batch, None)?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::FailedAwaitRecovery {
                checkout_id,
                was_recovery,
            } => {
                if was_recovery {
                    self.clear_convergence_cache(&checkout_id);
                }
                self.persist_in_flight_obligations(Some(&checkout_id))?;
                self.outbound.clear_outbound_checkout(&checkout_id);
                self.invalidate_hash_checkout(&checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(Vec::new())))
            }
            TransferPostAction::FailedRetireRename {
                checkout_id,
                central,
                from,
                to,
                from_presence,
                retirement,
            } => {
                let (settled_rename, fallback_deletes, needs_rescan) = match retirement {
                    InvalidRenameRetirement::Superseded => (false, Vec::new(), false),
                    InvalidRenameRetirement::Retired {
                        fallback_deletes,
                        needs_rescan,
                    } => (true, fallback_deletes, needs_rescan),
                };
                self.clear_convergence_cache(&checkout_id);
                let mut batch = PlannedBatch::default();
                let res = (|| -> Result<(), SlaveError> {
                    let _ = self.schedule_committed_deletes_into(
                        &checkout_id,
                        fallback_deletes,
                        &mut batch,
                    )?;
                    if needs_rescan {
                        self.start_rescan(&checkout_id)?;
                        self.step_crawl_into(crate::crawl::STEP_BUDGET, &mut batch)?;
                    }
                    if central.covers(&to) && !is_reserved(&central, &to) && to.as_str() != "/" {
                        self.outbound
                            .mark_dirty(&checkout_id, to, DirtyMode::FORCED_SUBTREE);
                    }
                    if from_presence == meta::PathPresence::Here
                        && central.covers(&from)
                        && !is_reserved(&central, &from)
                        && from.as_str() != "/"
                    {
                        self.outbound
                            .mark_dirty(&checkout_id, from, DirtyMode::FORCED_SUBTREE);
                    }
                    self.pump_outbound_batch_into(None, &mut batch)?;
                    Ok(())
                })();
                if let Err(err) = res {
                    self.rollback_planned_batch(batch);
                    return Err(err);
                }
                let out = self.finalize_planned_batch(
                    batch,
                    settled_rename.then_some(checkout_id.as_str()),
                )?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::FailedRetireDelete {
                checkout_id,
                path,
                failure,
                central,
                settlement,
            } => {
                self.clear_convergence_cache(&checkout_id);
                let batch = if failure == TransferFailure::DirNotEmpty {
                    let mut batch = self.pump_outbound_batch(None)?;
                    if central.covers(&path) && !is_reserved(&central, &path) {
                        batch
                            .plan
                            .send
                            .push(reconcile::dir_list_request(&checkout_id, path));
                    }
                    batch
                } else {
                    if central.covers(&path)
                        && !is_reserved(&central, &path)
                        && path.as_str() != "/"
                    {
                        self.outbound
                            .mark_dirty(&checkout_id, path, DirtyMode::FORCED_SUBTREE);
                    }
                    self.pump_outbound_batch(None)?
                };
                let out = self.finalize_planned_batch(
                    batch,
                    settlement.is_settled().then_some(checkout_id.as_str()),
                )?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::FailedRetireEphemeral {
                checkout_id,
                was_recovery,
            } => {
                if was_recovery {
                    self.clear_convergence_cache(&checkout_id);
                }
                let mut batch = self.pump_outbound_batch(None)?;
                if was_recovery {
                    batch.check_convergence = true;
                }
                let out = self.finalize_planned_batch(batch, None)?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            TransferPostAction::FailedDefer {
                checkout_id,
                failure,
                was_recovery,
            } => {
                if was_recovery {
                    self.clear_convergence_cache(&checkout_id);
                }
                if matches!(failure, TransferFailure::Wiping) {
                    let out = self.maybe_emit_convergence_reports()?;
                    return Ok(SlaveStep::Reply(Reply::Send(out)));
                }
                let mut batch = self.pump_outbound_batch(None)?;
                if was_recovery {
                    batch.check_convergence = true;
                }
                let out = self.finalize_planned_batch(batch, None)?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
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

    fn finish_outbound_reject(
        &mut self,
        rejected: RejectedPostAction,
    ) -> Result<SlaveStep, SlaveError> {
        let mut preserve_recreated = false;
        let mut undone_reconcile_from: Option<CanonicalPath> = None;
        let (checkout_id, target_path, current, settled_durable) = match rejected {
            RejectedPostAction::Rename {
                checkout_id,
                target_path,
                current,
                from,
                to,
                from_dir,
                outcome,
            } => {
                match *outcome {
                    RenameRejectSettlement::Retry {
                        retry_op,
                        new_basis,
                        mode,
                    } => {
                        let retry_id = self.alloc_transfer_id();
                        let retry_claim = self.outbound.record_rename(
                            retry_id,
                            retry_op.op_id(),
                            &checkout_id,
                            from.clone(),
                            to.clone(),
                            retry_op.expected_to_node(),
                            Some((
                                DirCasBasis {
                                    basis: new_basis,
                                    mode,
                                    retried: true,
                                },
                                retry_op.to_payload().to_wire_metadata(),
                            )),
                        );
                        let mut batch = PlannedBatch::default();
                        batch.push_durable_claim(retry_claim);
                        batch
                            .plan
                            .send
                            .push(retry_op.to_wire_message(retry_id, &checkout_id));
                        return self.publish_retry_batch(&checkout_id, batch);
                    }
                    RenameRejectSettlement::Fallback(fallback) => match fallback {
                        RenameFallbackOutcome::Superseded => {
                            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
                        }
                        RenameFallbackOutcome::Complete(fallback_deletes) => {
                            self.invalidate_hash_prefix(&checkout_id, &from);
                            self.invalidate_hash_prefix(&checkout_id, &to);
                            self.clear_convergence_cache(&checkout_id);
                            self.outbound.clear_dirty_for_path(&checkout_id, &to, false);

                            let mut batch = PlannedBatch::default();
                            self.emit_pending_deletes_into(
                                &checkout_id,
                                fallback_deletes,
                                &mut batch,
                            );

                            if target_path == to {
                                if let Some(winner) = current {
                                    let step = match self.apply_new(
                                        &checkout_id,
                                        to.clone(),
                                        winner,
                                        SidecarPolicy::AlwaysIfDiffers,
                                    ) {
                                        Ok(step) => step,
                                        Err(err) => {
                                            self.rollback_planned_batch(batch);
                                            return Err(err);
                                        }
                                    };
                                    let pumped = match self.pump_outbound_batch(None) {
                                        Ok(pumped) => pumped,
                                        Err(err) => {
                                            self.rollback_planned_batch(batch);
                                            return Err(err);
                                        }
                                    };
                                    batch.extend_from(pumped);
                                    let out =
                                        self.finalize_planned_batch(batch, Some(&checkout_id))?;
                                    return Ok(prepend_step_messages(out, step));
                                }
                            }

                            match self.pump_outbound_batch(None) {
                                Ok(pumped) => {
                                    batch.extend_from(pumped);
                                    batch.check_convergence = true;
                                    let out =
                                        self.finalize_planned_batch(batch, Some(&checkout_id))?;
                                    return Ok(SlaveStep::Reply(Reply::Send(out)));
                                }
                                Err(err) => {
                                    self.rollback_planned_batch(batch);
                                    return Err(err);
                                }
                            }
                        }
                        RenameFallbackOutcome::RequiresReconciliation => {
                            self.invalidate_hash_prefix(&checkout_id, &from);
                            self.invalidate_hash_prefix(&checkout_id, &to);
                            self.clear_convergence_cache(&checkout_id);
                            self.start_rescan(&checkout_id)?;
                            self.schedule_rename_rediscovery(
                                &checkout_id,
                                [from.clone(), to.clone()],
                            );
                        }
                    },
                    RenameRejectSettlement::Settled {
                        settled,
                        from_present,
                        pre_from_obs,
                    } => {
                        if !settled {
                            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
                        }
                        match self.undo_rename_disk(&checkout_id, &from, &to) {
                            Ok(true) => {
                                let moved = self.meta(&checkout_id, &to)?;
                                if moved.as_ref().is_some_and(|m| m.is_dir() || m.is_file())
                                    || from_dir.is_some()
                                {
                                    undone_reconcile_from = Some(from.clone());
                                }
                                let ck = self.checkout(&checkout_id)?.id.clone();
                                if let Some(moved) = moved {
                                    self.index_ancestors(
                                        &checkout_id,
                                        &from,
                                        index::LastSynced::Keep,
                                    )?;
                                    let _receipt = self.rename_index(
                                        &ck,
                                        &to,
                                        &from,
                                        &moved,
                                        index::LastSynced::Keep,
                                    )?;
                                } else {
                                    self.write_index(&ck, &to, None, index::LastSynced::Keep)?;
                                }
                            }
                            Ok(false) => {
                                if target_path == from {
                                    if current.is_none() && from_present {
                                        preserve_recreated = true;
                                    } else if let Some(Observation::Present(live)) = pre_from_obs {
                                        let ck = self.checkout(&checkout_id)?.id.clone();
                                        self.index_ancestors(
                                            &checkout_id,
                                            &from,
                                            index::LastSynced::Keep,
                                        )?;
                                        self.write_index(
                                            &ck,
                                            &from,
                                            Some(live.as_meta()),
                                            index::LastSynced::Keep,
                                        )?;
                                    }
                                }
                            }
                            Err(_) => {
                                if target_path != to {
                                    let _ = self.remove_path_with_policy(
                                        &checkout_id,
                                        &to,
                                        SidecarPolicy::AlwaysIfDiffers,
                                    )?;
                                }
                            }
                        }
                    }
                }
                (checkout_id, target_path, current, true)
            }
            RejectedPostAction::Delete {
                checkout_id,
                target_path,
                current,
                outcome,
            } => {
                match outcome {
                    DeleteRejectSettlement::Retry {
                        retry_op,
                        new_basis,
                        mode,
                    } => {
                        let retry_id = self.alloc_transfer_id();
                        let handle = self.outbound.record_delete_dir_retry(
                            retry_id,
                            &checkout_id,
                            target_path.clone(),
                            retry_op.op_id(),
                            DirCasBasis {
                                basis: new_basis,
                                mode,
                                retried: true,
                            },
                        );
                        let mut batch = PlannedBatch::default();
                        batch.push_claim_handle(handle);
                        batch
                            .plan
                            .send
                            .push(retry_op.to_wire_message(retry_id, &checkout_id));
                        return self.publish_retry_batch(&checkout_id, batch);
                    }
                    DeleteRejectSettlement::Settled {
                        settled,
                        target_presence,
                    } => {
                        if !settled {
                            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
                        }
                        if current.is_none()
                            && matches!(
                                target_presence,
                                meta::PathPresence::Here | meta::PathPresence::Unreadable
                            )
                        {
                            preserve_recreated = true;
                        }
                    }
                }
                (checkout_id, target_path, current, true)
            }
            RejectedPostAction::Announce {
                checkout_id,
                target_path,
                current,
            } => (checkout_id, target_path, current, false),
        };
        if preserve_recreated {
            self.write_last_synced(&checkout_id, &target_path, None, None)?;
            self.outbound
                .mark_dirty(&checkout_id, target_path, DirtyMode::FORCED_SUBTREE);
            let mut out = self.pump_outbound_to_pending()?;
            if settled_durable {
                self.append_op_watermark_best_effort(&checkout_id, &mut out);
            }
            return Ok(SlaveStep::Reply(Reply::Send(out)));
        }
        let keep_strict_descendants = current.as_ref().is_some_and(FileMetadata::is_dir);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &target_path, keep_strict_descendants);
        let step = match current {
            None => {
                let _ = self.remove_path_with_policy(
                    &checkout_id,
                    &target_path,
                    SidecarPolicy::AlwaysIfDiffers,
                )?;
                SlaveStep::Reply(Reply::Send(Vec::new()))
            }
            Some(winner) => self.apply_winner_or_meta(
                &checkout_id,
                target_path.clone(),
                winner,
                SidecarPolicy::AlwaysIfDiffers,
                false,
            )?,
        };
        if let Some(from) = undone_reconcile_from {
            if target_path != from || keep_strict_descendants {
                self.schedule_rename_rediscovery(&checkout_id, [from]);
            }
        }
        let mut pumped = self.pump_outbound_to_pending()?;
        if settled_durable {
            self.append_op_watermark_best_effort(&checkout_id, &mut pumped);
        }
        Ok(append_step_messages(step, pumped))
    }

    fn publish_retry_batch(
        &mut self,
        checkout_id: &str,
        mut batch: PlannedBatch,
    ) -> Result<SlaveStep, SlaveError> {
        match self.pump_outbound_batch(None) {
            Ok(pumped) => {
                batch.extend_from(pumped);
                let out = self.finalize_planned_batch(batch, Some(checkout_id))?;
                Ok(SlaveStep::Reply(Reply::Send(out)))
            }
            Err(err) => {
                self.rollback_planned_batch(batch);
                Err(err)
            }
        }
    }

    fn on_obstructed_target(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        obstructing_ancestor: CanonicalPath,
    ) -> Result<SlaveStep, SlaveError> {
        self.outbound.drop_inbound_at_path(checkout_id, path);
        self.clear_convergence_cache(checkout_id);
        self.outbound
            .mark_dirty(checkout_id, obstructing_ancestor, DirtyMode::FORCED_SUBTREE);
        Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
    }

    fn apply_winner_or_meta(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        fail_on_unreadable: bool,
    ) -> Result<SlaveStep, SlaveError> {
        match new {
            FileMetadata::File(_) => self.apply_file_meta_or_new(
                checkout_id,
                path,
                new,
                sidecar_policy,
                fail_on_unreadable,
            ),
            FileMetadata::Dir(_) | FileMetadata::Symlink(_) => {
                if self.outbound.reuse_matching_inbound_transfer(
                    checkout_id,
                    &path,
                    &new,
                    sidecar_policy,
                ) {
                    return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
                }
                if let meta::TargetState::Obstructed(obstructing_ancestor) =
                    self.checkout_fs(checkout_id)?.inspect_target(&path)?
                {
                    return self.on_obstructed_target(checkout_id, &path, obstructing_ancestor);
                }
                match self.apply_meta(checkout_id, &path, &new)? {
                    SyncMetaOutcome::Applied | SyncMetaOutcome::CommitDiverged => {
                        self.outbound.drop_inbound_at_path(checkout_id, &path);
                        self.clear_convergence_cache(checkout_id);
                        Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
                    }
                    SyncMetaOutcome::FallbackToApplyNew => {
                        self.apply_new(checkout_id, path, new, sidecar_policy)
                    }
                }
            }
        }
    }

    fn apply_file_meta_or_new(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        fail_on_unreadable: bool,
    ) -> Result<SlaveStep, SlaveError> {
        let FileMetadata::File(file_meta) = new else {
            unreachable!("apply_file_meta_or_new only handles regular files");
        };
        if self.outbound.reuse_matching_inbound_transfer(
            checkout_id,
            &path,
            &new,
            sidecar_policy,
        ) || self.outbound.reuse_matching_inbound_meta(
            checkout_id,
            &path,
            &new,
            sidecar_policy,
            fail_on_unreadable,
        ) {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        match self.checkout_fs(checkout_id)?.inspect_target(&path)? {
            meta::TargetState::Present(st)
                if st.is_file() && st.len() == file_meta.size() =>
            {
                let target = self.checkout_rooted_target(checkout_id, &path)?;
                let (job_id, _claim_id, guard) = self.outbound.track_inbound_meta(
                    checkout_id,
                    path,
                    new,
                    sidecar_policy,
                    fail_on_unreadable,
                );
                Ok(SlaveStep::ApplyMeta {
                    job: ApplyMetaJob {
                        job_id,
                        target,
                        want_size: file_meta.size(),
                        want_hash: file_meta.content_hash(),
                        guard,
                    },
                    also_send: Vec::new(),
                })
            }
            meta::TargetState::Present(st) => {
                if fail_on_unreadable {
                    if !st.is_file() && !st.is_dir() && !st.is_symlink() {
                        return Err(self.unreadable_err(checkout_id, &path)?);
                    }
                    if st.is_file()
                        && matches!(
                            self.checkout_fs(checkout_id)?.check_regular_readable(&path),
                            Ok(false)
                        )
                    {
                        return Err(self.unreadable_err(checkout_id, &path)?);
                    }
                }
                self.apply_new(checkout_id, path, new, sidecar_policy)
            }
            meta::TargetState::Missing => self.apply_new(checkout_id, path, new, sidecar_policy),
            meta::TargetState::Unreadable => {
                if fail_on_unreadable {
                    return Err(self.unreadable_err(checkout_id, &path)?);
                }
                self.apply_new(checkout_id, path, new, sidecar_policy)
            }
            meta::TargetState::Obstructed(obstructing_ancestor) => {
                self.on_obstructed_target(checkout_id, &path, obstructing_ancestor)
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
        if let meta::TargetState::Obstructed(obstructing_ancestor) =
            self.checkout_fs(checkout_id)?.inspect_target(&path)?
        {
            return self.on_obstructed_target(checkout_id, &path, obstructing_ancestor);
        }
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
                if self.outbound.reuse_matching_inbound_transfer(
                    checkout_id,
                    &path,
                    &new,
                    sidecar_policy,
                ) {
                    return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
                }
                let host = self.host_for(checkout_id, &path)?;
                let skip_live = previous.as_ref().is_some_and(|live| live.kind() != new.kind());
                let want_hash = new.content_hash();
                let kind = new.kind();
                let transfer_id = self.alloc_transfer_id();
                self.outbound.track_inbound_transfer(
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
        self.outbound.drop_inbound_at_path(checkout_id, &path);
        let _outcome = self.install_to_checkout(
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
    ) -> Result<InstallOutcome, SlaveError> {
        let target = self.checkout_rooted_target(checkout_id, path)?;
        let disposition = if self.suppress_sidecar(checkout_id, path) {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let prepared = apply::PreparedEntry::from_source(new.clone(), source);
        let validated = match apply::PreparedMutation::execute(
            &target,
            apply::Mutation::ForceInstall(prepared),
            disposition,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => {
                unreachable!("ForceInstall with prepared content never diverges")
            }
        };
        let ck = self.checkout(checkout_id)?.id.clone();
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
                    log::error!(
                        "slave install rollback failed after pre-commit error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
        let (committed, missing_ancestors) = match validated.commit_with(|mutation_id, obs| {
            debug_assert!(if new.is_dir() {
                matches!(obs, apply::InstalledObservation::Dir(_))
            } else {
                matches!(obs, apply::InstalledObservation::Leaf)
            });
            let missing_ancestors = self.collect_missing_ancestors(checkout_id, path)?;
            let mut changes: Vec<index::LeafChange<'_>> =
                Vec::with_capacity(missing_ancestors.len() + 1);
            for (dir, found) in &missing_ancestors {
                changes.push(index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }
            changes.push(index::LeafChange {
                path,
                meta: Some(new),
                last_synced: index::LastSynced::AdoptLeaf,
            });
            index::commit_leaves_with_hook(
                &self.store,
                &ck,
                changes.iter().copied(),
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    Ok(())
                },
            )
            .map_err(SlaveError::index)?;
            Ok(missing_ancestors)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, missing_ancestors)) => {
                (committed, missing_ancestors)
            }
            Ok(apply::CommitOutcome::Diverged) => {
                self.on_commit_diverged(checkout_id, &[path]);
                return Ok(InstallOutcome::Diverged);
            }
            Err(err) => return Err(err.into_error_logged("slave install")),
        };
        for (dir, found) in &missing_ancestors {
            self.invalidate_hash_for_write(checkout_id, dir, found.is_dir());
        }
        self.invalidate_hash_for_write(checkout_id, path, new.is_dir());
        committed.reclaim_with_store(&self.store)?;
        Ok(InstallOutcome::Applied)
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
        Ok(self.checkout_fs(checkout_id)?.observe(path)?)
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
    /// expected content hash.
    fn apply_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
    ) -> Result<SyncMetaOutcome, SlaveError> {
        let target = self.checkout_rooted_target(checkout_id, path)?;
        let validated = match apply::PreparedMutation::execute(
            &target,
            apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(new.clone())),
            apply::DisplacedDisposition::DisposableTrash,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(_) => return Ok(SyncMetaOutcome::FallbackToApplyNew),
        };
        self.commit_validated_meta(checkout_id, path, new, validated)
    }

    fn commit_validated_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        validated: apply::ValidatedMutation,
    ) -> Result<SyncMetaOutcome, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        let (committed, missing_ancestors) = match validated.commit_with(|mutation_id, _obs| {
            let missing_ancestors = self.collect_missing_ancestors(checkout_id, path)?;
            let mut changes: Vec<index::LeafChange<'_>> =
                Vec::with_capacity(missing_ancestors.len() + 1);
            for (dir, found) in &missing_ancestors {
                changes.push(index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced: index::LastSynced::AdoptLeaf,
                });
            }
            changes.push(index::LeafChange {
                path,
                meta: Some(new),
                last_synced: index::LastSynced::AdoptLeaf,
            });
            index::commit_leaves_with_hook(
                &self.store,
                &ck,
                changes.iter().copied(),
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    Ok(())
                },
            )
            .map_err(SlaveError::index)?;
            Ok(missing_ancestors)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, missing_ancestors)) => {
                (committed, missing_ancestors)
            }
            Ok(apply::CommitOutcome::Diverged) => {
                self.on_commit_diverged(checkout_id, &[path]);
                return Ok(SyncMetaOutcome::CommitDiverged);
            }
            Err(err) => return Err(err.into_error_logged("slave apply_meta")),
        };
        for (dir, found) in &missing_ancestors {
            self.invalidate_hash_for_write(checkout_id, dir, found.is_dir());
        }
        self.invalidate_hash_for_write(checkout_id, path, new.is_dir());
        committed.reclaim_with_store(&self.store)?;
        self.status.apply_ok(None);
        Ok(SyncMetaOutcome::Applied)
    }

    pub(super) fn drop_local(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<RemoveOutcome, SlaveError> {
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
        let target = self.checkout_rooted_target(checkout_id, path)?;
        let root_handle = target.root_handle();
        let host = target.display_path();
        let live = match self.observe_live(checkout_id, path)? {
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
        apply::write_sidecar_hashed(root_handle, &host, live.kind(), |hash| {
            conflict_sidecar_path(root_handle.display_root(), path, hash)
        })?;
        Ok(())
    }

    pub(super) fn remove_path_with_policy(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        policy: SidecarPolicy,
    ) -> Result<RemoveOutcome, SlaveError> {
        self.outbound.clear_inbound_under(checkout_id, path);
        let target = self.checkout_rooted_target(checkout_id, path)?;
        let disposition = if self.suppress_sidecar(checkout_id, path) {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: path.clone(),
            }
        };
        let validated = match apply::PreparedMutation::execute(
            &target,
            apply::Mutation::ForceRemove { recursive: true },
            disposition,
            None,
        ) {
            Ok(apply::TxOutcome::Ready(validated)) => validated,
            Ok(apply::TxOutcome::Diverged(_)) => {
                unreachable!("recursive ForceRemove never diverges")
            }
            Err(apply::ApplyError::EscapesRoot)
                if self.checkout_fs(checkout_id)?.probe_presence(path)?
                    == meta::PathPresence::Gone =>
            {
                let ck = self.checkout(checkout_id)?.id.clone();
                index::commit_leaves(
                    &self.store,
                    &ck,
                    [index::LeafChange {
                        path,
                        meta: None,
                        last_synced: index::LastSynced::AdoptLeaf,
                    }],
                )
                .map_err(SlaveError::index)?;
                self.invalidate_hash_prefix(checkout_id, path);
                return Ok(RemoveOutcome::Removed);
            }
            Err(err) => return Err(err.into()),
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
        let committed = match validated.commit_with(|mutation_id, obs| {
            debug_assert_eq!(obs, apply::InstalledObservation::Removed);
            index::commit_leaves_with_hook(
                &self.store,
                &ck,
                [index::LeafChange {
                    path,
                    meta: None,
                    last_synced: index::LastSynced::AdoptLeaf,
                }],
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    Ok(())
                },
            )
            .map_err(SlaveError::index)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, ())) => committed,
            Ok(apply::CommitOutcome::Diverged) => {
                index::commit_leaves(
                    &self.store,
                    &ck,
                    [index::LeafChange {
                        path,
                        meta: None,
                        last_synced: index::LastSynced::AdoptLeaf,
                    }],
                )
                .map_err(SlaveError::index)?;
                self.on_commit_diverged(checkout_id, &[path]);
                return Ok(RemoveOutcome::Diverged);
            }
            Err(err) => return Err(err.into_error_logged("slave remove")),
        };
        self.invalidate_hash_prefix(checkout_id, path);
        committed.reclaim_with_store(&self.store)?;
        Ok(RemoveOutcome::Removed)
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
        let root_handle = &self.checkout(checkout_id)?.root_handle;
        root_handle
            .verify_live_root()
            .map_err(SlaveError::io(root_handle.display_root()))?;
        let local = root_handle.display_root();
        apply::write_sidecar_hashed(root_handle, displaced.entry_path(), verified.kind(), |hash| {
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
        let root_handle = &checkout.root_handle;
        root_handle
            .verify_live_root()
            .map_err(SlaveError::io(root_handle.display_root()))?;
        let local = root_handle.display_root().to_path_buf();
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
                        apply::write_sidecar_hashed(root_handle, child_host, live.kind(), |hash| {
                            conflict_sidecar_path(&local, child, hash)
                        })?;
                    }
                } else {
                    // Non-UTF-8 paths can never be synced (`CanonicalPath` is UTF-8), so
                    // every non-UTF-8 file/symlink is guaranteed local-only unsynced data.
                    let segs: Vec<&[u8]> = rel_raw.iter().map(Vec::as_slice).collect();
                    apply::write_sidecar_hashed(root_handle, child_host, live.kind(), |hash| {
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

    pub(super) fn collect_missing_ancestors(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, SlaveError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let fs = self.checkout_fs(checkout_id)?;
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
            if let meta::TargetState::Present(st) = fs.inspect_target(&dir)? {
                if st.is_dir() {
                    missing.push((dir, FileMetadata::directory(st.mtime_ns(), st.mode())));
                }
            }
        }
        Ok(missing)
    }

    fn index_ancestors(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let fs = self.checkout_fs(checkout_id)?;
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
            match fs.inspect_target(&dir)? {
                meta::TargetState::Present(st) if st.is_dir() => {
                    missing.push((dir, FileMetadata::directory(st.mtime_ns(), st.mode())));
                }
                meta::TargetState::Present(_) => {
                    if let Observation::Present(found) = fs.observe(&dir)? {
                        missing.push((dir, found.into_inner()));
                    }
                }
                meta::TargetState::Missing => {
                    let target = fs.target(&dir)?;
                    let default_dir = meta::DirMetadata::new(0, 0o040755);
                    if let apply::TxOutcome::Ready(validated) = apply::PreparedMutation::execute(
                        &target,
                        apply::Mutation::Create(apply::PreparedEntry::Dir(default_dir)),
                        apply::DisplacedDisposition::DisposableTrash,
                        None,
                    )? {
                        if let Ok(apply::CommitOutcome::Committed(committed, ())) =
                            validated.commit_with(|_, _| Ok::<_, SlaveError>(()))
                        {
                            committed.reclaim_with_store(&self.store)?;
                        }
                    }
                    if let meta::TargetState::Present(st) = fs.inspect_target(&dir)? {
                        if st.is_dir() {
                            missing.push((dir, FileMetadata::directory(st.mtime_ns(), st.mode())));
                        }
                    }
                }
                meta::TargetState::Obstructed(_) | meta::TargetState::Unreadable => {}
            }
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

    pub(super) fn checkout_rooted_target(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<meta::RootedTarget, SlaveError> {
        Ok(self.checkout_fs(checkout_id)?.target(path)?)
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

pub(super) fn append_step_messages(step: SlaveStep, extra: Vec<ProtocolMessage>) -> SlaveStep {
    if extra.is_empty() {
        return step;
    }
    match step {
        SlaveStep::Reply(Reply::Send(mut msgs)) => {
            msgs.extend(extra);
            SlaveStep::Reply(Reply::Send(msgs))
        }
        SlaveStep::Signature { job, mut also_send } => {
            also_send.extend(extra);
            SlaveStep::Signature { job, also_send }
        }
        SlaveStep::ApplyMeta { job, mut also_send } => {
            also_send.extend(extra);
            SlaveStep::ApplyMeta { job, also_send }
        }
        other => other,
    }
}

pub(super) fn prepend_step_messages(
    mut prefix: Vec<ProtocolMessage>,
    step: SlaveStep,
) -> SlaveStep {
    if prefix.is_empty() {
        return step;
    }
    match step {
        SlaveStep::Reply(Reply::Send(msgs)) => {
            prefix.extend(msgs);
            SlaveStep::Reply(Reply::Send(prefix))
        }
        SlaveStep::Signature { job, also_send } => {
            prefix.extend(also_send);
            SlaveStep::Signature {
                job,
                also_send: prefix,
            }
        }
        SlaveStep::ApplyMeta { job, also_send } => {
            prefix.extend(also_send);
            SlaveStep::ApplyMeta {
                job,
                also_send: prefix,
            }
        }
        other => other,
    }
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
        assert_eq!(slave.outbound.transfer_count(), 0);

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
        assert_eq!(slave.outbound.transfer_count(), 0);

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
        let (retry_ren_id, retry_to_new) = match &ren_retry[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                to_new,
                ..
            }] => (*transfer_id, to_new.clone()),
            other => panic!("expected retry Rename, got {other:?}"),
        };
        slave
            .handle(ProtocolMessage::transfer_accepted(
                retry_ren_id,
                "src",
                p("/src/r2"),
                Some(file_node(&retry_to_new)),
            ))
            .unwrap();
        slave.assert_operation_invariants();
        assert_eq!(slave.outbound.transfer_count(), 0);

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
        assert!(slave.outbound.contains_transfer(rec_id));
        assert_eq!(slave.outbound.pending_recovery_count("src"), 1);

        // Switching to a new epoch drops prior epoch's Recovery op cleanly from the registry.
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
        assert!(!slave.outbound.contains_transfer(rec_id));
        assert_eq!(slave.outbound.pending_recovery_count("src"), 0);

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
        assert!(!slave.outbound.contains_transfer(o1_id));
        assert!(!slave.outbound.contains_transfer(o2_id));
        assert!(slave.outbound.contains_transfer(in_id));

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
            assert!(slave.outbound.contains_transfer(in_id));
            assert_eq!(slave.outbound.pending_inbound_count(), 1);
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
        assert!(slave.outbound.contains_transfer(in_id));
        slave.apply_bulk(corrupt_hdr, b"bad").unwrap();
        slave.assert_operation_invariants();
        assert!(!slave.outbound.contains_transfer(in_id));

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
        assert_eq!(slave.outbound.transfer_count(), 0);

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
        assert_eq!(slave.outbound.transfer_count(), 0);
    }

    #[test]
    fn slave_overlapping_inbound_bulk_jobs_preserve_invariants_across_commit_and_keep_live() {
        use std::io::Write;
        use crate::meta::hash_bytes;
        use crate::protocol::{BulkEncoding, BulkHeader, TransferFailure, TransferOutcome, TransferResult};
        use crate::test_support::mem_store;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let cfg_path = tmp.path().join("slave.toml");
        let cfg = SlaveConfig {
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
        fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();
        slave.assert_operation_invariants();

        // 1. Overlapping jobs: job 1 commits, late job 2 fails -> silent empty ack, invariants hold.
        let body1 = b"slave-overlap-ok";
        let meta1 = FileMetadata::file(body1.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(body1));
        let Reply::Send(msgs1) = slave
            .handle(ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/a.txt"),
                new: meta1.clone(),
                basis: None,
            })
            .unwrap()
        else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id1, .. }] = msgs1.as_slice() else {
            panic!("expected SignatureRequest");
        };
        let hdr1 = BulkHeader {
            transfer_id: *id1,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            want_hash: meta1.content_hash(),
            encoding: BulkEncoding::Whole,
            size: body1.len() as u64,
        };
        let ApplyBulkPlan::Reconstruct(job1_bad) = slave.prepare_apply_bulk(hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let mut st1 = job1_bad.open_stage().unwrap();
        st1.write_all(b"wrong").unwrap();
        let late_fail1 = job1_bad.complete_whole(st1);
        slave.assert_operation_invariants();

        assert!(matches!(
            slave.apply_bulk(hdr1, body1).unwrap(),
            Reply::Send(ref v) if v.is_empty()
        ));
        slave.assert_operation_invariants();
        assert!(!slave.outbound.contains_transfer(*id1));

        assert!(matches!(
            slave.finish_apply_bulk(late_fail1).unwrap(),
            Reply::Send(ref v) if v.is_empty()
        ));
        slave.assert_operation_invariants();

        // 2. Overlapping jobs reaching terminal KeepLive -> late Failed and Ready replay KeepLive.
        let body2 = b"slave-overlap-keeplive";
        let meta2 = FileMetadata::file(body2.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(body2));
        let Reply::Send(msgs2) = slave
            .handle(ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/b.txt"),
                new: meta2.clone(),
                basis: None,
            })
            .unwrap()
        else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id2, .. }] = msgs2.as_slice() else {
            panic!("expected SignatureRequest");
        };
        let hdr2 = BulkHeader {
            transfer_id: *id2,
            checkout_id: "src".into(),
            path: p("/src/b.txt"),
            want_hash: meta2.content_hash(),
            encoding: BulkEncoding::Whole,
            size: body2.len() as u64,
        };
        let ApplyBulkPlan::Reconstruct(j_late_fail) =
            slave.prepare_apply_bulk(hdr2.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let ApplyBulkPlan::Reconstruct(j_late_ready) =
            slave.prepare_apply_bulk(hdr2.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let mut st2 = j_late_fail.open_stage().unwrap();
        st2.write_all(b"wrong-late").unwrap();
        let out_late_fail = j_late_fail.complete_whole(st2);
        let out_late_ready = j_late_ready.run_slice(body2).unwrap();

        // First bad bulk -> Retry.
        assert!(matches!(
            slave.apply_bulk(hdr2.clone(), b"bad1").unwrap(),
            Reply::Send(ref v) if matches!(v.as_slice(), [ProtocolMessage::SignatureRequest { transfer_id, .. }] if transfer_id == id2)
        ));
        slave.assert_operation_invariants();

        // Second bad bulk -> KeepLive terminal failure, releases claim & records completed failure.
        assert!(matches!(
            slave.apply_bulk(hdr2, b"bad2").unwrap(),
            Reply::Send(ref v) if matches!(
                v.as_slice(),
                [ProtocolMessage::TransferResult(TransferResult {
                    id,
                    outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                    ..
                })] if id == id2
            )
        ));
        slave.assert_operation_invariants();
        assert!(!slave.outbound.contains_transfer(*id2));

        for late in [out_late_fail, out_late_ready] {
            assert!(matches!(
                slave.finish_apply_bulk(late).unwrap(),
                Reply::Send(ref v) if matches!(
                    v.as_slice(),
                    [ProtocolMessage::TransferResult(TransferResult {
                        id,
                        outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                        ..
                    })] if id == id2
                )
            ));
            slave.assert_operation_invariants();
        }
    }

    #[test]
    fn slave_cancel_apply_job_decrements_only_own_registration_across_overlapping_inbound_jobs() {
        use std::io::Write;

        use crate::meta::hash_bytes;
        use crate::protocol::{BulkEncoding, BulkHeader};
        use crate::test_support::mem_store;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let cfg_path = tmp.path().join("slave.toml");
        let cfg = SlaveConfig {
            slave_id: "dev-alice".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: tmp.path().join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11u8; 32])],
            db_path: tmp.path().join("slave.redb").to_string_lossy().into_owned(),
            control_socket: None,
            control_socket_mode: None,
            log_level: "info".into(),
            max_checkouts_per_slave: 16,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 5,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();
        slave.assert_operation_invariants();

        let body1 = b"slave-cancel-v1";
        let meta1 =
            FileMetadata::file(body1.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(body1));
        let Reply::Send(msgs1) = slave
            .handle(ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/item.txt"),
                new: meta1.clone(),
                basis: None,
            })
            .unwrap()
        else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id1, .. }] = msgs1.as_slice() else {
            panic!("expected SignatureRequest");
        };
        let id1 = *id1;
        let hdr1 = BulkHeader {
            transfer_id: id1,
            checkout_id: "src".into(),
            path: p("/src/item.txt"),
            want_hash: meta1.content_hash(),
            encoding: BulkEncoding::Whole,
            size: body1.len() as u64,
        };

        // Prepare two overlapping inbound jobs on id1.
        let ApplyBulkPlan::Reconstruct(job1) = slave.prepare_apply_bulk(hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job1");
        };
        let ApplyBulkPlan::Reconstruct(job2) = slave.prepare_apply_bulk(hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job2");
        };
        let j1 = job1.job_id();
        let j2 = job2.job_id();
        assert_ne!(j1, j2);
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 2);
        slave.assert_operation_invariants();

        // Cancelling job1 twice decrements only once (2 -> 1); job2 remains registered.
        drop(job1);
        slave.cancel_apply_job(id1, j1);
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 1);
        slave.cancel_apply_job(id1, j1);
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 1);
        slave.assert_operation_invariants();

        // Start a third job, then fail job2 with Retry -> only job2 is removed (2 -> 1).
        let ApplyBulkPlan::Reconstruct(job3) = slave.prepare_apply_bulk(hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job3");
        };
        let j3 = job3.job_id();
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 2);
        let mut st2 = job2.open_stage().unwrap();
        st2.write_all(b"corrupt").unwrap();
        let fail2 = job2.complete_whole(st2);
        assert!(matches!(
            slave.finish_apply_bulk(fail2).unwrap(),
            Reply::Send(ref v) if matches!(v.as_slice(), [ProtocolMessage::SignatureRequest { transfer_id, .. }] if *transfer_id == id1)
        ));
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 1);
        slave.assert_operation_invariants();

        // Supersede the same slot with a newer announce; stale cancel of j3 must not touch the new entry.
        let body2 = b"slave-cancel-v2";
        let meta2 =
            FileMetadata::file(body2.len() as u64, 1_700_000_000_001, 0o100644, hash_bytes(body2));
        let Reply::Send(msgs2) = slave
            .handle(ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/item.txt"),
                new: meta2.clone(),
                basis: None,
            })
            .unwrap()
        else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id2, .. }] = msgs2.as_slice() else {
            panic!("expected SignatureRequest");
        };
        let id2 = *id2;
        assert_ne!(id1, id2);
        let hdr2 = BulkHeader {
            transfer_id: id2,
            checkout_id: "src".into(),
            path: p("/src/item.txt"),
            want_hash: meta2.content_hash(),
            encoding: BulkEncoding::Whole,
            size: body2.len() as u64,
        };
        let ApplyBulkPlan::Reconstruct(new_job) = slave.prepare_apply_bulk(hdr2).unwrap() else {
            panic!("expected Reconstruct for new_job");
        };
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 0);
        assert_eq!(slave.outbound.inbound_active_job_count(id2), 1);
        drop(job3);
        slave.cancel_apply_job(id1, j3);
        slave.cancel_apply_job(id2, j3);
        assert_eq!(slave.outbound.inbound_active_job_count(id2), 1);
        slave.assert_operation_invariants();

        // Committing new_job installs v2 and clears active job count cleanly.
        let outcome = new_job.run_slice(body2).unwrap();
        assert!(matches!(
            slave.finish_apply_bulk(outcome).unwrap(),
            Reply::Send(ref v) if v.is_empty()
        ));
        assert_eq!(slave.outbound.inbound_active_job_count(id2), 0);
        assert_eq!(fs::read(src_dir.join("item.txt")).unwrap(), body2);
        slave.assert_operation_invariants();
    }

    #[test]
    fn slave_reused_transfer_id_generation_isolation_and_raii_io_error_release() {
        use std::io::Write;

        use crate::meta::hash_bytes;
        use crate::path::RESERVED_TMP;
        use crate::protocol::{BulkEncoding, BulkHeader};
        use crate::test_support::mem_store;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let cfg_path = tmp.path().join("slave.toml");
        let cfg = SlaveConfig {
            slave_id: "dev-alice".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: tmp.path().join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11u8; 32])],
            db_path: tmp.path().join("slave.redb").to_string_lossy().into_owned(),
            control_socket: None,
            control_socket_mode: None,
            log_level: "info".into(),
            max_checkouts_per_slave: 16,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 5,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();

        let body = b"slave-reused-tid-body";
        let meta =
            FileMetadata::file(body.len() as u64, 1_700_000_000_000, 0o100644, hash_bytes(body));
        let announce_msg = || ProtocolMessage::FileAnnounce {
            transfer_id: TransferId::NONE,
            checkout_id: "src".into(),
            path: p("/src/reused.txt"),
            new: meta.clone(),
            basis: None,
        };

        // Session 1: allocate TransferId(1), prepare three failed outcomes under gen=1.
        let Reply::Send(msgs1) = slave.handle(announce_msg()).unwrap() else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id1, .. }] = msgs1.as_slice() else {
            panic!("expected SignatureRequest");
        };
        let id1 = *id1;
        let hdr = BulkHeader {
            transfer_id: id1,
            checkout_id: "src".into(),
            path: p("/src/reused.txt"),
            want_hash: meta.content_hash(),
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        let make_bad = |s: &mut Slave| {
            let ApplyBulkPlan::Reconstruct(job) = s.prepare_apply_bulk(hdr.clone()).unwrap() else {
                panic!("expected Reconstruct");
            };
            let mut st = job.open_stage().unwrap();
            st.write_all(b"corrupt").unwrap();
            job.complete_whole(st)
        };
        let old_fail_1 = make_bad(&mut slave);
        let old_fail_2 = make_bad(&mut slave);
        let old_fail_after_commit = make_bad(&mut slave);
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 3);

        // Disconnect and simulate TransferId(1) wrap/reuse in Session 2 (exact same TransferId,
        // checkout, path, and want_hash, but fresh PendingGen!).
        slave.reset_session_state();
        slave.next_transfer_id = id1.0;
        let Reply::Send(msgs2) = slave.handle(announce_msg()).unwrap() else {
            panic!("expected Reply::Send");
        };
        let [ProtocolMessage::SignatureRequest { transfer_id: id2, .. }] = msgs2.as_slice() else {
            panic!("expected SignatureRequest");
        };
        assert_eq!(*id2, id1);

        // Stale gen=1 failures MUST return Failed(UnknownTransfer) and MUST NOT touch gen=2.
        for stale in [old_fail_1, old_fail_2] {
            assert!(matches!(
                slave.finish_apply_bulk(stale).unwrap(),
                Reply::Send(ref v) if matches!(
                    v.as_slice(),
                    [ProtocolMessage::TransferResult(TransferResult {
                        id,
                        outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                        ..
                    })] if *id == id1
                )
            ));
            assert!(slave.outbound.contains_transfer(id1));
            slave.assert_operation_invariants();
        }

        // Dropping a prepared job without cancel_apply_job immediately drops active count to 0.
        let ApplyBulkPlan::Reconstruct(dropped_job) = slave.prepare_apply_bulk(hdr.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 1);
        drop(dropped_job);
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 0);

        // Staging I/O error inside Slave::apply_bulk also releases active job count to 0.
        let tmp_blocker = src_dir.join(RESERVED_TMP);
        if tmp_blocker.is_dir() {
            fs::remove_dir_all(&tmp_blocker).unwrap();
        }
        fs::write(&tmp_blocker, b"blocker").unwrap();
        assert!(slave.apply_bulk(hdr.clone(), body).is_err());
        assert_eq!(slave.outbound.inbound_active_job_count(id1), 0);
        slave.assert_operation_invariants();
        fs::remove_file(&tmp_blocker).unwrap();

        // Session 2 commits cleanly under gen=2.
        assert!(matches!(
            slave.apply_bulk(hdr, body).unwrap(),
            Reply::Send(ref v) if v.is_empty()
        ));
        assert_eq!(fs::read(src_dir.join("reused.txt")).unwrap(), body);

        // Stale gen=1 failure delivered AFTER gen=2 commits MUST return Failed(UnknownTransfer),
        // never replaying gen=2's silent Applied ack!
        assert!(matches!(
            slave.finish_apply_bulk(old_fail_after_commit).unwrap(),
            Reply::Send(ref v) if matches!(
                v.as_slice(),
                [ProtocolMessage::TransferResult(TransferResult {
                    id,
                    outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                    ..
                })] if *id == id1
            )
        ));
        slave.assert_operation_invariants();
    }

    #[test]
    fn index_only_revert_releases_staged_claims_and_unblocks_dirty_descendants() {
        use std::os::unix::fs::symlink;

        use crate::meta::hash_bytes;
        use crate::test_support::mem_store;
        use crate::watch::LocalEvent;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let cfg_path = tmp.path().join("slave.toml");
        let cfg = SlaveConfig {
            slave_id: "dev-alice".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: tmp.path().join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11u8; 32])],
            db_path: tmp.path().join("slave.redb").to_string_lossy().into_owned(),
            control_socket: None,
            control_socket_mode: None,
            log_level: "info".into(),
            max_checkouts_per_slave: 16,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 5,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();

        // 1. Seed symlink `/src/s` -> "old-target" and settle it so last_synced == symlink("old-target").
        let link_host = src_dir.join("s");
        symlink("old-target", &link_host).unwrap();
        let created = slave
            .note_local("src", LocalEvent::Changed(p("/src/s")))
            .unwrap();
        let (tid1, old_link) = match created.as_slice() {
            [ProtocolMessage::FileAnnounce {
                transfer_id, new, ..
            }] => (*transfer_id, new.clone()),
            other => panic!("expected FileAnnounce for symlink, got {other:?}"),
        };
        let _ = slave
            .handle(ProtocolMessage::transfer_accepted(
                tid1,
                "src",
                p("/src/s"),
                Some(file_node(&old_link)),
            ))
            .unwrap();
        assert!(slave.outbound.is_empty());
        slave.assert_operation_invariants();

        // 2. Replace symlink with dir `/src/s` containing `/src/s/child`, announce, then fail both.
        fs::remove_file(&link_host).unwrap();
        fs::create_dir(&link_host).unwrap();
        fs::write(link_host.join("child"), b"temp").unwrap();
        let dir_msgs = slave
            .note_local("src", LocalEvent::Changed(p("/src/s")))
            .unwrap();
        for msg in &dir_msgs {
            if let ProtocolMessage::FileAnnounce {
                transfer_id, path, ..
            } = msg
            {
                let _ = slave
                    .handle(ProtocolMessage::transfer_failed(
                        *transfer_id,
                        "src",
                        path.clone(),
                        TransferFailure::KeepLive,
                    ))
                    .unwrap();
            }
        }
        assert!(slave.outbound.is_empty());
        assert!(slave.meta("src", &p("/src/s")).unwrap().unwrap().is_dir());
        assert!(slave.meta("src", &p("/src/s/child")).unwrap().is_some());

        // 3. Revert `/src/s` back to the original symlink (matching mtime via old_link or re-syncing
        //    last_synced): on unix symlink mtime is creation time, so seed exact last_synced from
        //    the recreated symlink first, or test with file forced-rehash + symlink replacement!
        fs::remove_dir_all(&link_host).unwrap();
        symlink("old-target", &link_host).unwrap();
        let reverted_link = meta::collect_from_path(&link_host).unwrap().unwrap();
        // Set `last_synced` to match `reverted_link` (simulating a filesystem/mtime-preserved revert).
        slave
            .write_last_synced(
                "src",
                &p("/src/s"),
                Some(file_node(&reverted_link)),
                Some(reverted_link.content_hash()),
            )
            .unwrap();

        // Deliver BOTH `/src/s` and `/src/s/child` in a single batch so `/src/s` acquires a transient
        // `Staged` Subtree lock that initially blocks `/src/s/child`, then releases on `!notify_master`.
        let batch_msgs = slave
            .note_local_batch(
                "src",
                [
                    LocalEvent::Changed(p("/src/s")),
                    LocalEvent::Changed(p("/src/s/child")),
                ],
            )
            .unwrap();
        assert!(
            batch_msgs.is_empty(),
            "index-only symlink revert + absent child must emit no messages: {batch_msgs:?}"
        );
        assert_eq!(slave.meta("src", &p("/src/s")).unwrap(), Some(reverted_link));
        assert_eq!(slave.meta("src", &p("/src/s/child")).unwrap(), None);
        assert!(
            slave.outbound.is_empty(),
            "no Staged claims may linger after index-only commit"
        );
        assert!(
            slave.outbound.dirty.is_empty(),
            "dirty descendant blocked only by transient Staged claim must be re-pumped, not stranded"
        );
        slave.assert_operation_invariants();

        // 4. Also verify forced-hash index-only revert leaves zero lingering claims.
        let file_host = src_dir.join("f");
        fs::write(&file_host, b"old").unwrap();
        let old_md = fs::symlink_metadata(&file_host).unwrap();
        let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
        let f_created = slave
            .note_local("src", LocalEvent::Changed(p("/src/f")))
            .unwrap();
        let (ftid1, old_file) = match f_created.as_slice() {
            [ProtocolMessage::FileAnnounce {
                transfer_id, new, ..
            }] => (*transfer_id, new.clone()),
            other => panic!("expected FileAnnounce for file, got {other:?}"),
        };
        let _ = slave
            .handle(ProtocolMessage::transfer_accepted(
                ftid1,
                "src",
                p("/src/f"),
                Some(file_node(&old_file)),
            ))
            .unwrap();

        fs::write(&file_host, b"new").unwrap();
        filetime::set_file_mtime(&file_host, old_mtime).unwrap();
        let f_edited = slave
            .note_local("src", LocalEvent::Changed(p("/src/f")))
            .unwrap();
        let ftid2 = match f_edited.as_slice() {
            [ProtocolMessage::FileAnnounce { transfer_id, .. }] => *transfer_id,
            other => panic!("expected FileAnnounce for edit, got {other:?}"),
        };
        fs::write(&file_host, b"old").unwrap();
        filetime::set_file_mtime(&file_host, old_mtime).unwrap();
        assert!(
            slave
                .on_outbound_fulfill_aborted(ftid2, "src", &p("/src/f"), hash_bytes(b"new"))
                .unwrap()
                .is_empty()
        );
        let drained = slave.drain_hashes().unwrap();
        assert!(drained.is_empty(), "expected no redundant announce: {drained:?}");
        assert_eq!(slave.meta("src", &p("/src/f")).unwrap(), Some(old_file));
        assert!(slave.outbound.is_empty());
        assert!(slave.outbound.dirty.is_empty());
        slave.assert_operation_invariants();
    }

    #[test]
    fn finalize_planned_batch_and_watermark_helper_preserve_published_messages_and_claims() {
        use crate::test_support::mem_store;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let cfg_path = tmp.path().join("slave.toml");
        let cfg = SlaveConfig {
            slave_id: "dev-test".into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: tmp.path().join("slave.key").to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&[0x11u8; 32])],
            db_path: tmp.path().join("slave.redb").to_string_lossy().into_owned(),
            control_socket: None,
            control_socket_mode: None,
            log_level: "info".into(),
            max_checkouts_per_slave: 16,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 5,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = LoadedSlave::load(&cfg_path).unwrap();
        let mut slave = Slave::open(loaded, mem_store()).unwrap();
        let _ = slave.subscribe();
        let _ = slave
            .handle(ProtocolMessage::SubscribeAck {
                checkouts: Vec::new(),
            })
            .unwrap();
        let _ = slave.crawl_step().unwrap();

        // 1. Seed a file so we can register a live `FileAnnounce` claim in a PlannedBatch.
        let file_host = src_dir.join("a.txt");
        fs::write(&file_host, b"v1").unwrap();
        let mut batch = PlannedBatch::default();
        let ann_tid = slave.alloc_transfer_id();
        let ann_meta = meta::collect_from_path(&file_host).unwrap().unwrap();
        let claim = slave.outbound.register_announce(
            None,
            ann_tid,
            "src",
            p("/src/a.txt"),
            ann_meta.kind(),
            ann_meta.content_hash(),
            file_node(&ann_meta),
        );
        batch.push_ephemeral_claim(claim);
        batch.plan.send.push(ProtocolMessage::FileAnnounce {
            transfer_id: ann_tid,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: ann_meta.clone(),
            basis: None,
        });

        // Force `maybe_emit_op_watermark` to return an Err (unknown checkout id)
        // AFTER `publish_planned_batch` has already published the live claim!
        // `finalize_planned_batch` MUST swallow the post-publish watermark error
        // and STILL return the published `FileAnnounce` with the registered claim intact.
        let published = slave
            .finalize_planned_batch(batch, Some("nonexistent-checkout"))
            .expect("post-publish watermark error must not unwind published batch");
        assert!(
            published.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { transfer_id, path, .. }
                    if *transfer_id == ann_tid && path == &p("/src/a.txt")
            )),
            "published FileAnnounce must be preserved despite watermark error: {published:?}"
        );
        assert!(
            !slave.outbound.is_empty(),
            "registered claim must remain tracked and match returned message"
        );
        slave.assert_operation_invariants();

        // Settle the announce so outbound returns clean.
        let _ = slave
            .handle(ProtocolMessage::transfer_accepted(
                ann_tid,
                "src",
                p("/src/a.txt"),
                Some(file_node(&ann_meta)),
            ))
            .unwrap();
        assert!(slave.outbound.is_empty());

        // 2. Now advance the durable checkout watermark past `OP_WATERMARK_BATCH`
        //    so `finalize_planned_batch(..., Some("src"))` appends `OpWatermark`
        //    right alongside a published outbound message.
        let ck = slave.checkout("src").unwrap().id.clone();
        let dummy_basis = crate::storage::DurableDeleteBasis::Leaf(file_node(&ann_meta));
        for i in 0..OP_WATERMARK_BATCH {
            let dp = p(&format!("/src/settled-{i}"));
            let del = slave
                .store
                .write_batch(|tx| tx.enqueue_pending_delete(&ck, dp.clone(), dummy_basis))
                .unwrap();
            let _ = slave
                .store
                .write_batch(|tx| tx.settle_pending_delete(&ck, &dp, del.op_id()))
                .unwrap();
        }
        let mut batch2 = PlannedBatch::default();
        batch2
            .plan
            .send
            .push(reconcile::dir_list_request("src", p("/src")));
        let out2 = slave
            .finalize_planned_batch(batch2, Some("src"))
            .expect("finalize_planned_batch with valid watermark");
        assert!(
            out2.iter()
                .any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src"))),
            "expected published DirListRequest in output: {out2:?}"
        );
        assert!(
            out2.iter().any(|m| matches!(
                m,
                ProtocolMessage::OpWatermark {
                    checkout_id,
                    settled_seq,
                    ..
                } if checkout_id == "src" && *settled_seq >= OP_WATERMARK_BATCH
            )),
            "expected OpWatermark appended after published batch: {out2:?}"
        );
        slave.assert_operation_invariants();
    }
}
