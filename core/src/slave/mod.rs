mod bulk;
mod local;
mod reconcile;
mod recovery;
mod rename;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::apply;
use crate::bottleneck::{Stage, Wait, Waiting};
use crate::bulk_tracker::BulkApplyTracker;
use crate::config::{ConfigError, LoadedSlave, ReloadError, SlaveReload};
use crate::crawl::Crawl;
use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::hashing::{HashKey, HashNeed};
use crate::index;
use crate::inflight::Inflight;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, confine_host, conflict_sidecar_path,
    local_paths_overlap, strip_central,
};
use crate::peers::{self, PeerView, QueueDepth};
use crate::protocol::{CheckoutRef, ProtocolMessage, RestoreEpoch};
use crate::recovery::{EpochId, RecoveryEntry, SourceRecovery, prefixes_overlap};
use crate::status::{Queues, SlaveStatus, StatusLedger};
use crate::storage::{CheckoutId, RedbStorage};
use crate::transfer::{BulkTransfer, SignatureJob};
use crate::tune::Tune;
use crate::watch::LocalEvent;

pub use crate::apply::{ApplyError, ContentBytes, ContentHook, MemoryContent, WholeFileLater};
pub use crate::crawl::{RescanStat, RescanStated};
pub use bulk::{fulfill_from_host, prepare_fulfill_from_host};

pub fn serve_peers(
    socket: PathBuf,
    mode: u32,
    rx: tokio::sync::watch::Receiver<PeerView>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    peers::serve_peers(socket, mode, rx)
}

struct StagedAnnounce {
    checkout_id: String,
    ck: CheckoutId,
    path: CanonicalPath,
    found: FileMetadata,
    last_synced: Option<FileNode>,
    dirty: bool,
}

#[derive(Debug)]
pub enum Reply {
    Send(Vec<ProtocolMessage>),
    Hangup { reason: String },
    Bulk(BulkTransfer),
}

pub(super) struct PendingRename {
    pub(super) to: CanonicalPath,
    pub(super) from_accepted: bool,
    pub(super) to_accepted: bool,
    pub(super) deferred: Vec<LocalEvent>,
}

pub(super) fn push_unique_event(events: &mut Vec<LocalEvent>, event: LocalEvent) {
    if !events.contains(&event) {
        events.push(event);
    }
}

pub enum HandlePlan {
    Reply(Reply),
    Signature {
        job: SignatureJob,
        also_send: Vec<ProtocolMessage>,
    },
}

pub type ApplyBulkPlan = apply::ApplyBulkPlan<(String, CanonicalPath), Reply>;
pub type ApplyBulkJob = apply::ApplyBulkJob<(String, CanonicalPath)>;
pub type ApplyBulkOutcome = apply::ApplyBulkOutcome<(String, CanonicalPath)>;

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
    Index(Box<dyn std::error::Error + Send + Sync>),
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
    fn index<E: std::error::Error + Send + Sync + 'static>(err: E) -> Self {
        Self::Index(Box::new(err))
    }

    fn io(path: &std::path::Path) -> impl Fn(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaAction {
    Apply,
    NoopRefresh,
    SidecarThenApply,
    ApplyMetaOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteAction {
    AlreadyGone,
    Remove,
    SidecarThenRemove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameAction {
    Apply,
    NoopRefresh,
    SidecarThenApply,
    CreateAtTo,
}

pub fn decide_incoming(
    local: Option<&FileMetadata>,
    basis: Option<FileNode>,
    new: &FileMetadata,
) -> ReplicaAction {
    let Some(local) = local else {
        return ReplicaAction::Apply;
    };
    let live = file_node(local);
    if live == file_node(new) {
        return ReplicaAction::NoopRefresh;
    }
    if basis == Some(live) {
        return ReplicaAction::Apply;
    }
    if local.kind != new.kind {
        return ReplicaAction::SidecarThenApply;
    }
    if local.content_hash != new.content_hash {
        return ReplicaAction::SidecarThenApply;
    }
    ReplicaAction::ApplyMetaOnly
}

pub fn decide_master_won_delete(
    local: Option<&FileMetadata>,
    basis: FileNode,
    last_synced: Option<FileNode>,
    last_content: Option<ContentHash>,
) -> DeleteAction {
    let Some(local) = local else {
        return DeleteAction::AlreadyGone;
    };
    let live = file_node(local);
    if live == basis || last_synced == Some(live) {
        return DeleteAction::Remove;
    }
    if local.kind == EntryKind::Dir {
        return DeleteAction::Remove;
    }
    if last_content == Some(local.content_hash) {
        return DeleteAction::Remove;
    }
    DeleteAction::SidecarThenRemove
}

pub fn decide_rename(
    from_local: Option<&FileMetadata>,
    to_local: Option<&FileMetadata>,
    from_basis: FileNode,
    last_synced_from: Option<FileNode>,
    to_new: &FileMetadata,
) -> RenameAction {
    match from_local {
        None if to_local.is_some_and(|local| file_node(local) == file_node(to_new)) => {
            RenameAction::NoopRefresh
        }
        None => RenameAction::CreateAtTo,
        Some(from) => {
            let live = file_node(from);
            if live == from_basis || last_synced_from == Some(live) {
                RenameAction::Apply
            } else if from.kind == EntryKind::Dir {
                RenameAction::Apply
            } else {
                RenameAction::SidecarThenApply
            }
        }
    }
}

struct Checkout {
    id: CheckoutId,
    central: CanonicalPath,
    local: PathBuf,
    inflight: Inflight,
    unapplied_epochs: Vec<RestoreEpoch>,
    source_recovery: Option<SourceRecovery>,
    active_source_epoch: Option<(EpochId, u64)>,
    source_rescan_ready: bool,
    pending_recovery_ops: HashSet<CanonicalPath>,
    recovery_fences: Vec<RecoveryEntry>,
    quarantined_prefixes: HashSet<CanonicalPath>,
    no_sidecar_prefixes: HashSet<CanonicalPath>,
    preview_walk: Option<recovery::ActivePreview>,
    last_reported_convergence: HashMap<(CanonicalPath, EpochId), Option<SubtreeRoot>>,
}

struct SlavePendingMeta {
    accepted_content: Option<ContentHash>,
}

/// Queues the slave binary owns and the core cannot see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    pub connected: bool,
    pub waits: Vec<Wait>,
    pub work_depth: usize,
}

impl LinkState {
    pub fn offline(work_depth: usize) -> Self {
        Self {
            connected: false,
            waits: Vec::new(),
            work_depth,
        }
    }
}

pub struct Slave<C: ContentHook> {
    cfg: LoadedSlave,
    store: RedbStorage,
    bodies: C,
    checkouts: HashMap<String, Checkout>,
    pending: BulkApplyTracker<(String, CanonicalPath), SlavePendingMeta>,
    pending_pulls: Waiting<(String, CanonicalPath), ()>,
    pending_renames: Waiting<(String, CanonicalPath), PendingRename>,
    pending_deletes: HashMap<(String, CanonicalPath), Vec<LocalEvent>>,
    pending_dir_announces: HashMap<(String, CanonicalPath), Vec<LocalEvent>>,
    denied_centrals: HashSet<CanonicalPath>,
    crawl: Crawl,
    hashing: Waiting<HashKey, ()>,
    pending_hash: Vec<HashNeed>,
    dirs: HashMap<CheckoutId, index::DirChildren>,
    status: StatusLedger,
    subscribed: bool,
    served: PeerView,
    served_tx: Option<tokio::sync::watch::Sender<PeerView>>,
}

impl<C: ContentHook> Slave<C> {
    pub fn open(cfg: LoadedSlave, store: RedbStorage, bodies: C) -> Result<Self, SlaveError> {
        let debounce = Duration::from_millis(cfg.watcher_debounce_ms());
        let mut checkouts = HashMap::new();
        for loaded in cfg.checkouts() {
            let local = apply::prepare_root(loaded.local())?;
            let source_recovery = store
                .source_recovery(loaded.id())
                .map_err(SlaveError::index)?;
            checkouts.insert(
                loaded.id().as_str().to_string(),
                Checkout {
                    id: loaded.id().clone(),
                    central: loaded.central().clone(),
                    local,
                    inflight: Inflight::new(debounce),
                    unapplied_epochs: Vec::new(),
                    source_recovery,
                    active_source_epoch: None,
                    source_rescan_ready: false,
                    pending_recovery_ops: HashSet::new(),
                    recovery_fences: Vec::new(),
                    quarantined_prefixes: HashSet::new(),
                    no_sidecar_prefixes: HashSet::new(),
                    preview_walk: None,
                    last_reported_convergence: HashMap::new(),
                },
            );
        }
        reject_resolved_overlap(&checkouts)?;
        let mut slave = Self {
            cfg,
            store,
            bodies,
            checkouts,
            pending: BulkApplyTracker::new(),
            pending_pulls: Waiting::new(Stage::Reconcile),
            pending_renames: Waiting::new(Stage::Reconcile),
            pending_deletes: HashMap::new(),
            pending_dir_announces: HashMap::new(),
            denied_centrals: HashSet::new(),
            crawl: Crawl::default(),
            hashing: Waiting::new(Stage::Hashing),
            pending_hash: Vec::new(),
            dirs: HashMap::new(),
            status: StatusLedger::default(),
            subscribed: false,
            served: PeerView::Waiting,
            served_tx: None,
        };
        for id in slave.sorted_checkout_ids() {
            let ck = slave.checkout(&id)?.id.clone();
            if index::root_is_dirty(&slave.store, &ck).map_err(SlaveError::index)? {
                slave.rescan(&id)?;
                if index::repair_dir_nodes(&slave.store, &ck, &CanonicalPath::root())
                    .map_err(SlaveError::index)?
                {
                    slave.dirs.remove(&ck);
                }
            }
        }
        Ok(slave)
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
        self.pending.clear();
        self.pending_pulls.clear();
        self.clear_all_pending_outbound();
        self.crawl.clear();
        self.hashing.clear();
        self.pending_hash.clear();
        for checkout in self.checkouts.values_mut() {
            checkout.unapplied_epochs.clear();
            checkout.active_source_epoch = None;
            checkout.source_rescan_ready = false;
            checkout.pending_recovery_ops.clear();
            checkout.recovery_fences.clear();
            checkout.quarantined_prefixes.clear();
            checkout.no_sidecar_prefixes.clear();
            checkout.preview_walk = None;
            checkout.last_reported_convergence.clear();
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
        let mut waits: Vec<Wait> = [
            self.pending.oldest(),
            self.pending_pulls.oldest(),
            self.pending_renames.oldest(),
            self.hashing.oldest(),
        ]
        .into_iter()
        .flatten()
        .collect();
        waits.extend(link.waits);
        let mut status = self.status.take_slave(link.connected, queues, &waits);
        status.recovery = self.active_recovery_summary();
        status
    }

    fn queue_snapshot(&self, link: &LinkState) -> Queues {
        let depth = |stage| {
            link.waits
                .iter()
                .find(|wait| wait.stage == stage)
                .map_or(0, |wait| wait.depth)
        };
        Queues {
            pending: self.pending.len(),
            pending_pulls: self.pending_pulls.len(),
            pending_renames: self.pending_renames.len(),
            parked: depth(Stage::FulfillParked),
            sending: depth(Stage::FulfillRead),
            work: link.work_depth,
            ..Queues::default()
        }
    }

    pub fn sample_report(&mut self, link: LinkState, seq: u64) -> (peers::Pace, QueueDepth) {
        let queues = self.queue_snapshot(&link);
        let (flow, errors) = self.status.report_delta();
        let report = peers::self_report(seq, &flow, &queues, errors);
        (report.pace, report.depth)
    }

    pub fn set_served_peers(&mut self, view: PeerView) {
        self.served = view.clone();
        if let Some(tx) = &self.served_tx {
            let _ = tx.send(view);
        }
    }

    pub fn served_peers(&self) -> PeerView {
        self.served.clone()
    }

    pub fn bind_served_peers(&mut self, tx: tokio::sync::watch::Sender<PeerView>) {
        let _ = tx.send(self.served.clone());
        self.served_tx = Some(tx);
    }

    pub fn peer_socket(&self) -> &std::path::Path {
        self.cfg.peer_socket()
    }

    pub fn peer_socket_mode(&self) -> u32 {
        self.cfg.peer_socket_mode()
    }

    pub fn control_socket(&self) -> &std::path::Path {
        self.cfg.control_socket()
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
        index::commit_leaves_with(
            &self.store,
            ck,
            changes,
            self.dirs.entry(ck.clone()).or_default(),
        )
        .map_err(SlaveError::index)
    }

    fn rename_index(
        &mut self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: &FileMetadata,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        index::rename_subtree_with(
            &self.store,
            ck,
            from,
            to,
            to_new,
            last_synced,
            self.dirs.entry(ck.clone()).or_default(),
        )
        .map_err(SlaveError::index)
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
        let debounce = Duration::from_millis(next.watcher_debounce_ms());
        let debounce_changed = next.watcher_debounce_ms() != self.cfg.watcher_debounce_ms();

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
                Checkout {
                    id: loaded.id().clone(),
                    central: loaded.central().clone(),
                    local,
                    inflight: Inflight::new(debounce),
                    unapplied_epochs: Vec::new(),
                    source_recovery,
                    active_source_epoch: None,
                    source_rescan_ready: false,
                    pending_recovery_ops: HashSet::new(),
                    recovery_fences: Vec::new(),
                    quarantined_prefixes: HashSet::new(),
                    no_sidecar_prefixes: HashSet::new(),
                    preview_walk: None,
                    last_reported_convergence: HashMap::new(),
                },
            ));
        }
        reject_resolved_locals(&next_locals)?;
        for (_, checkout) in &added {
            apply::wipe_tmp(&checkout.local)?;
        }

        for id in &plan.removed {
            if let Some(checkout) = self.checkouts.remove(id) {
                self.dirs.remove(&checkout.id);
                self.store
                    .delete_checkout(&checkout.id)
                    .map_err(SlaveError::index)?;
            }
            self.pending.retain(|(checkout, _), _| checkout != id);
            self.pending_pulls.retain(|(checkout, _), _| checkout != id);
            self.retain_pending_outbound_not_checkout(id);
            self.crawl.drop_checkout(id);
            self.hashing
                .retain(|key, _| !matches!(key, HashKey::Checkout { id: cid, .. } if cid == id));
            self.pending_hash
                .retain(|need| !matches!(&need.key, HashKey::Checkout { id: cid, .. } if cid == id));
        }
        for (id, checkout) in added {
            self.checkouts.insert(id, checkout);
        }
        if debounce_changed {
            for checkout in self.checkouts.values_mut() {
                checkout.inflight.set_window(debounce);
            }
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
        match self.handle_plan(msg)? {
            HandlePlan::Reply(reply) => Ok(reply),
            HandlePlan::Signature { job, also_send } => {
                let host = job.host.clone();
                let mut msgs = vec![job.try_build().map_err(SlaveError::io(&host))?];
                msgs.extend(also_send);
                Ok(Reply::Send(msgs))
            }
        }
    }

    /// Handle an inbound control message under the mutex, deferring Copia
    /// signature generation to an off-lock [`SignatureJob`] when a live basis
    /// may exist.
    pub fn handle_plan(&mut self, msg: ProtocolMessage) -> Result<HandlePlan, SlaveError> {
        self.status.inbound(None, &msg);
        let plan = self.handle_message(msg)?;
        match &plan {
            HandlePlan::Reply(reply) => self.record_reply(reply),
            HandlePlan::Signature { job, also_send } => {
                self.status.outbound(
                    None,
                    &ProtocolMessage::SignatureRequest {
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
        }
        Ok(plan)
    }

    fn handle_message(&mut self, msg: ProtocolMessage) -> Result<HandlePlan, SlaveError> {
        match self.handle_message_inner(msg) {
            Err(SlaveError::UnknownCheckout(_)) => Ok(HandlePlan::Reply(Reply::Send(Vec::new()))),
            other => other,
        }
    }

    fn handle_message_inner(&mut self, msg: ProtocolMessage) -> Result<HandlePlan, SlaveError> {
        match msg {
            ProtocolMessage::SubscribeAck { .. } => Ok(HandlePlan::Reply(self.on_subscribe_ack()?)),
            ProtocolMessage::RestoreEpochs { epochs } => {
                Ok(HandlePlan::Reply(self.on_restore_epochs(epochs)?))
            }
            ProtocolMessage::RecoveryState { entries } => {
                Ok(HandlePlan::Reply(self.on_recovery_state(entries)?))
            }
            ProtocolMessage::EpochCleared {
                checkout_id,
                epochs,
            } => Ok(HandlePlan::Reply(
                self.on_epoch_cleared(&checkout_id, epochs)?,
            )),
            ProtocolMessage::SubscribeReject {
                reason,
                denied_centrals,
            } => Ok(HandlePlan::Reply(
                self.on_subscribe_reject(reason, denied_centrals)?,
            )),
            ProtocolMessage::RootAck {
                checkout_id,
                path,
                matched,
                ..
            } => Ok(HandlePlan::Reply(
                self.on_root_ack(&checkout_id, path, matched)?,
            )),
            ProtocolMessage::DirListResponse {
                checkout_id,
                path,
                after,
                entries,
                more,
            } => Ok(HandlePlan::Reply(
                self.on_dir_list(checkout_id, path, after, entries, more)?,
            )),
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => self.on_announce(checkout_id, path, new, basis),
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            } => Ok(HandlePlan::Reply(self.on_delete(checkout_id, path, basis)?)),
            ProtocolMessage::Rename {
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            } => self.on_rename(checkout_id, from, to, from_basis, to_new),
            ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node,
            } => Ok(HandlePlan::Reply(Reply::Send(
                self.on_cas_accept(&checkout_id, &path, file_node)?,
            ))),
            ProtocolMessage::CasReject {
                checkout_id,
                path,
                current,
            } => self.on_cas_reject(checkout_id, path, current),
            ProtocolMessage::Disconnect { reason } => {
                self.reset_session_state();
                Ok(HandlePlan::Reply(Reply::Hangup { reason }))
            }
            ProtocolMessage::Error { code, message } => {
                if matches!(code.as_str(), "missing_hash" | "wiping") {
                    if let Ok(path) = CanonicalPath::parse(&message) {
                        self.clear_pending_for_path(&path);
                        self.clear_recovery_op_for_path(&path);
                        if code == "wiping" {
                            self.clear_pending_outbound_for_path(&path);
                        }
                    }
                } else if matches!(code.as_str(), "recovery_in_progress" | "epoch_unapplied") {
                    self.clear_all_pending_outbound();
                } else if code == "invalid_rename" {
                    self.pending_renames.clear();
                }
                self.status.error(None, format!("error:{code}:{message}"));
                let out = if code == "wiping" {
                    self.maybe_emit_convergence_reports()?
                } else {
                    Vec::new()
                };
                Ok(HandlePlan::Reply(Reply::Send(out)))
            }
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature,
            } => Ok(HandlePlan::Reply(self.on_signature_request(
                checkout_id,
                path,
                want_hash,
                signature,
            )?)),
            other => Ok(HandlePlan::Reply(Reply::Send(vec![ProtocolMessage::error(
                "unsupported",
                format!("{other:?}"),
            )]))),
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
    ) -> Result<HandlePlan, SlaveError> {
        if self.reserved_inbound(&checkout_id, &path)? {
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        if let Some(msgs) = self.try_handle_preview_file_announce(&checkout_id, &path, &new)? {
            return Ok(HandlePlan::Reply(Reply::Send(msgs)));
        }
        if self.is_inbound_blocked(&checkout_id, &path) {
            self.pending_pulls
                .remove(&(checkout_id.clone(), path.clone()));
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        let was_pending_pull = self
            .pending_pulls
            .remove(&(checkout_id.clone(), path.clone()))
            .is_some();
        if !new.is_valid() {
            self.pending.remove(&(checkout_id.clone(), path.clone()));
            return Ok(HandlePlan::Reply(Reply::Send(vec![ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    path.as_str()
                ),
            )])));
        }
        let indexed = self.meta(&checkout_id, &path)?;
        let current = self
            .live_meta(&checkout_id, &path, indexed.as_ref())?
            .or(indexed);
        let effective_basis = if (was_pending_pull || self.is_fenced_follower(&checkout_id, &path))
            && basis.is_none()
        {
            self.last_synced(&checkout_id, &path)?
        } else {
            basis
        };
        match decide_incoming(current.as_ref(), effective_basis, &new) {
            ReplicaAction::NoopRefresh => {
                self.pending.remove(&(checkout_id.clone(), path.clone()));
                self.write_last_synced(
                    &checkout_id,
                    &path,
                    Some(file_node(&new)),
                    Some(new.content_hash),
                )?;
                self.clear_convergence_cache(&checkout_id);
                Ok(HandlePlan::Reply(Reply::Send(
                    self.maybe_emit_convergence_reports()?,
                )))
            }
            ReplicaAction::ApplyMetaOnly => {
                self.pending.remove(&(checkout_id.clone(), path.clone()));
                self.apply_meta(&checkout_id, &path, &new, current.as_ref())?;
                self.clear_convergence_cache(&checkout_id);
                Ok(HandlePlan::Reply(Reply::Send(
                    self.maybe_emit_convergence_reports()?,
                )))
            }
            ReplicaAction::SidecarThenApply => {
                self.sidecar_local(&checkout_id, &path, current.as_ref(), new.content_hash)?;
                self.apply_new(&checkout_id, path, new)
            }
            ReplicaAction::Apply => self.apply_new(&checkout_id, path, new),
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
        if self.is_inbound_blocked(&checkout_id, &path) {
            return Ok(Reply::Send(Vec::new()));
        }
        self.clear_pending_under(&checkout_id, &path);
        let indexed = self.meta(&checkout_id, &path)?;
        let current = self
            .live_meta(&checkout_id, &path, indexed.as_ref())?
            .or(indexed);
        let last_synced = self.last_synced(&checkout_id, &path)?;
        let last_content = self.last_synced_content(&checkout_id, &path)?;
        match decide_master_won_delete(current.as_ref(), basis, last_synced, last_content) {
            DeleteAction::AlreadyGone => {
                self.write_last_synced(&checkout_id, &path, None, None)?;
                self.clear_convergence_cache(&checkout_id);
                Ok(Reply::Send(self.maybe_emit_convergence_reports()?))
            }
            DeleteAction::SidecarThenRemove => {
                self.sidecar_local(&checkout_id, &path, current.as_ref(), ContentHash::ZERO)?;
                self.remove_path(&checkout_id, &path, current.as_ref())?;
                self.clear_convergence_cache(&checkout_id);
                Ok(Reply::Send(self.maybe_emit_convergence_reports()?))
            }
            DeleteAction::Remove => {
                if current
                    .as_ref()
                    .is_some_and(|meta| meta.kind == EntryKind::Dir)
                {
                    self.sidecar_dir_contents(&checkout_id, &path)?;
                }
                self.remove_path(&checkout_id, &path, current.as_ref())?;
                self.clear_convergence_cache(&checkout_id);
                Ok(Reply::Send(self.maybe_emit_convergence_reports()?))
            }
        }
    }

    fn on_cas_accept(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        node: Option<FileNode>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let content = match node {
            Some(accepted) => self
                .meta(checkout_id, path)?
                .and_then(|local| (file_node(&local) == accepted).then_some(local.content_hash)),
            None => None,
        };
        self.write_last_synced(checkout_id, path, node, content)?;
        let mut deferred = self.complete_pending_rename(checkout_id, path, node.is_some());
        if node.is_none() {
            if let Some(events) = self
                .pending_deletes
                .remove(&(checkout_id.to_string(), path.clone()))
            {
                for ev in events {
                    push_unique_event(&mut deferred, ev);
                }
            }
        } else if let Some(events) = self
            .pending_dir_announces
            .remove(&(checkout_id.to_string(), path.clone()))
        {
            for ev in events {
                push_unique_event(&mut deferred, ev);
            }
        }
        self.note_recovery_op_finished(checkout_id, path);
        let mut out = self.replay_deferred(checkout_id, deferred)?;
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(out)
    }

    fn on_cas_reject(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        current: Option<FileMetadata>,
    ) -> Result<HandlePlan, SlaveError> {
        if self.is_inbound_blocked(&checkout_id, &path) {
            self.drop_pending_outbound_match(&checkout_id, &path);
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        if current.as_ref().is_some_and(|winner| !winner.is_valid()) {
            return Ok(HandlePlan::Reply(Reply::Send(vec![ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    path.as_str()
                ),
            )])));
        }
        let mut deferred = Vec::new();
        let mut rename_from_recreated_on_master_absent = false;
        if let Some((from, to, rename_deferred)) = self.take_pending_rename(&checkout_id, &path) {
            deferred.extend(rename_deferred);
            match self.undo_rename_disk(&checkout_id, &from, &to) {
                Ok(true) => {
                    let moved = self.meta(&checkout_id, &to)?;
                    let ck = self.checkout(&checkout_id)?.id.clone();
                    if let Some(moved) = moved {
                        self.index_ancestors(&checkout_id, &from, index::LastSynced::Keep)?;
                        self.rename_index(&ck, &to, &from, &moved, index::LastSynced::Keep)?;
                    } else {
                        self.write_index(&ck, &to, None, index::LastSynced::Keep)?;
                    }
                }
                Ok(false) => {
                    if path == from {
                        let host = self.host_for(&checkout_id, &from)?;
                        let has_recreate = deferred.iter().any(|ev| event_recreates_under(ev, &from));
                        if current.is_none()
                            && has_recreate
                            && meta::still_present(&host).map_err(SlaveError::io(&host))?
                        {
                            rename_from_recreated_on_master_absent = true;
                        } else if let Some(live) =
                            meta::collect_from_path(&host).map_err(SlaveError::io(&host))?
                        {
                            let ck = self.checkout(&checkout_id)?.id.clone();
                            self.index_ancestors(&checkout_id, &from, index::LastSynced::Keep)?;
                            self.write_index(&ck, &from, Some(&live), index::LastSynced::Keep)?;
                        }
                    }
                }
                Err(_) => {
                    if path != to {
                        let local_to = self.meta(&checkout_id, &to)?;
                        if local_to
                            .as_ref()
                            .is_some_and(|meta| meta.kind == EntryKind::Dir)
                        {
                            self.sidecar_dir_contents(&checkout_id, &to)?;
                        } else {
                            self.sidecar_local(
                                &checkout_id,
                                &to,
                                local_to.as_ref(),
                                ContentHash::ZERO,
                            )?;
                        }
                        self.remove_path(&checkout_id, &to, local_to.as_ref())?;
                    }
                }
            }
        }
        let mut delete_recreated_on_master_absent = false;
        if let Some(del_deferred) = self
            .pending_deletes
            .remove(&(checkout_id.clone(), path.clone()))
        {
            let has_recreate = del_deferred
                .iter()
                .any(|ev| event_recreates_under(ev, &path));
            if current.is_none() && has_recreate {
                let host = self.host_for(&checkout_id, &path)?;
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    delete_recreated_on_master_absent = true;
                }
            }
            for ev in del_deferred {
                push_unique_event(&mut deferred, ev);
            }
        }
        if let Some(dir_deferred) = self
            .pending_dir_announces
            .remove(&(checkout_id.clone(), path.clone()))
        {
            for ev in dir_deferred {
                push_unique_event(&mut deferred, ev);
            }
        }
        if rename_from_recreated_on_master_absent || delete_recreated_on_master_absent {
            self.write_last_synced(&checkout_id, &path, None, None)?;
            let out = self.replay_deferred(&checkout_id, deferred)?;
            return Ok(HandlePlan::Reply(Reply::Send(out)));
        }
        let indexed = self.meta(&checkout_id, &path)?;
        let local = self
            .live_meta(&checkout_id, &path, indexed.as_ref())?
            .or(indexed);
        if let (Some(local), Some(winner)) = (&local, &current) {
            self.sidecar_local(&checkout_id, &path, Some(local), winner.content_hash)?;
        } else if let Some(local) = &local {
            self.sidecar_local(&checkout_id, &path, Some(local), ContentHash::ZERO)?;
        }
        let keep_strict_descendants = current
            .as_ref()
            .is_some_and(|winner| winner.kind == EntryKind::Dir);
        let remaining_deferred: Vec<LocalEvent> = deferred
            .into_iter()
            .filter(|ev| !event_superseded_by_reject(ev, &path, keep_strict_descendants))
            .collect();
        let plan = match current {
            None => {
                if local
                    .as_ref()
                    .is_some_and(|meta| meta.kind == EntryKind::Dir)
                {
                    self.sidecar_dir_contents(&checkout_id, &path)?;
                }
                self.remove_path(&checkout_id, &path, local.as_ref())?;
                HandlePlan::Reply(Reply::Send(Vec::new()))
            }
            Some(winner) => self.apply_new(&checkout_id, path, winner)?,
        };
        if remaining_deferred.is_empty() {
            return Ok(plan);
        }
        let replayed = self.replay_deferred(&checkout_id, remaining_deferred)?;
        Ok(match plan {
            HandlePlan::Reply(Reply::Send(mut msgs)) => {
                msgs.extend(replayed);
                HandlePlan::Reply(Reply::Send(msgs))
            }
            HandlePlan::Signature { job, mut also_send } => {
                also_send.extend(replayed);
                HandlePlan::Signature { job, also_send }
            }
            other => other,
        })
    }

    fn apply_new(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
    ) -> Result<HandlePlan, SlaveError> {
        let previous = self.meta(checkout_id, &path)?;
        match new.kind {
            EntryKind::Dir => Ok(HandlePlan::Reply(
                self.finish_apply(checkout_id, path, new, &[])?,
            )),
            EntryKind::File | EntryKind::Symlink => match self.bodies.fetch(new.content_hash) {
                ContentBytes::AskSender => {
                    let accepted_content = self
                        .live_meta(checkout_id, &path, previous.as_ref())?
                        .and_then(|meta| {
                            (meta.kind != EntryKind::Dir).then_some(meta.content_hash)
                        });
                    let host = self.host_for(checkout_id, &path)?;
                    let skip_live = previous.as_ref().is_some_and(|live| live.kind != new.kind);
                    let want_hash = new.content_hash;
                    let kind = new.kind;
                    self.pending.track(
                        (checkout_id.to_string(), path.clone()),
                        checkout_id.into(),
                        path.clone(),
                        new,
                        SlavePendingMeta { accepted_content },
                        Instant::now(),
                    );
                    if skip_live || kind != EntryKind::File {
                        return Ok(HandlePlan::Reply(Reply::Send(vec![
                            ProtocolMessage::SignatureRequest {
                                checkout_id: checkout_id.into(),
                                path,
                                want_hash,
                                signature: Vec::new(),
                            },
                        ])));
                    }
                    Ok(HandlePlan::Signature {
                        job: SignatureJob {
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
                ContentBytes::Whole(body) => Ok(HandlePlan::Reply(
                    self.finish_apply(checkout_id, path, new, &body)?,
                )),
            },
        }
    }

    fn finish_apply(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        body: &[u8],
    ) -> Result<Reply, SlaveError> {
        self.pending.remove(&(checkout_id.to_string(), path.clone()));
        let previous = self.meta(checkout_id, &path)?;
        if previous
            .as_ref()
            .is_some_and(|prev| prev.kind == EntryKind::Dir)
            && new.kind != EntryKind::Dir
        {
            self.sidecar_dir_contents(checkout_id, &path)?;
        }
        self.publish_to_checkout(checkout_id, &path, &new, true, |local, relative| {
            apply::replace_live(local, relative, &new, body, previous.as_ref())
        })?;
        self.clear_convergence_cache(checkout_id);
        Ok(Reply::Send(self.maybe_emit_convergence_reports()?))
    }

    fn publish_to_checkout(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        index_ancestors: bool,
        write: impl FnOnce(&Path, &CanonicalPath) -> Result<(), ApplyError>,
    ) -> Result<(), SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        self.checkout_mut(checkout_id)?
            .inflight
            .arm(path.clone(), new.inflight_hash());
        let outcome = (|| -> Result<(), SlaveError> {
            if index_ancestors {
                self.index_ancestors(checkout_id, path, index::LastSynced::AdoptLeaf)?;
            }
            write(&local, &relative)?;
            Ok(())
        })();
        if outcome.is_err() {
            self.checkout_mut(checkout_id)?.inflight.disarm(path);
            return outcome;
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf)
    }

    pub fn note_inbound(&mut self, msg: &ProtocolMessage) {
        self.status.inbound(None, msg);
    }

    pub fn note_outbound(&mut self, msg: &ProtocolMessage) {
        self.status.outbound(None, msg);
    }

    pub fn note_bulk_out(&mut self, bytes: u64) {
        self.status.bulk_out(None, bytes);
    }

    fn host_for(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<PathBuf, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        let relative = strip_central(&checkout.central, path)?;
        Ok(canonical_to_host(&checkout.local, &relative))
    }

    fn live_meta(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        indexed: Option<&FileMetadata>,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        let host = self.host_for(checkout_id, path)?;
        meta::collect_for_rescan(&host, indexed).map_err(SlaveError::io(&host))
    }

    fn apply_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        _previous: Option<&FileMetadata>,
    ) -> Result<(), SlaveError> {
        self.publish_to_checkout(checkout_id, path, new, false, |local, relative| {
            apply::apply_meta_live(local, relative, new)
        })
    }

    fn drop_local(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        indexed: Option<&FileMetadata>,
    ) -> Result<(), SlaveError> {
        let agreed = self.last_synced_content(checkout_id, path)?;
        self.sidecar_when_live_differs(checkout_id, path, agreed)?;
        self.remove_path(checkout_id, path, indexed)
    }

    fn sidecar_diverged(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let agreed = self.last_synced_content(checkout_id, path)?;
        self.sidecar_when_live_differs(checkout_id, path, agreed)
    }

    fn sidecar_when_live_differs(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        agreed: Option<ContentHash>,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, path) {
            return Ok(());
        }
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let host = canonical_to_host(&local, &relative);
        let Some(live) = meta::collect_from_path(&host).map_err(SlaveError::io(&host))? else {
            return Ok(());
        };
        if live.kind == EntryKind::Dir {
            return self.sidecar_dir_contents(checkout_id, path);
        }
        if agreed == Some(live.content_hash) {
            return Ok(());
        }
        let sidecar = conflict_sidecar_path(&local, path, &live.content_hash);
        apply::write_sidecar(&host, &sidecar, live.kind)?;
        Ok(())
    }

    fn remove_path(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        _previous: Option<&FileMetadata>,
    ) -> Result<(), SlaveError> {
        self.clear_pending_under(checkout_id, path);
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        apply::remove_live(&local, &relative)?;
        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, path, None, index::LastSynced::AdoptLeaf)?;
        Ok(())
    }

    fn sidecar_local(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        previous: Option<&FileMetadata>,
        incoming: ContentHash,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, path) {
            return Ok(());
        }
        let Some(previous) = previous else {
            return Ok(());
        };
        let checkout = self.checkout(checkout_id)?;
        let relative = strip_central(&checkout.central, path)?;
        let live = canonical_to_host(&checkout.local, &relative);
        let sidecar = conflict_sidecar_path(&checkout.local, path, &previous.content_hash);
        match apply::sidecar_if_content_differs(&live, &sidecar, previous, incoming) {
            Ok(()) => Ok(()),
            Err(apply::ApplyError::Io {
                path: err_path,
                source,
            }) if err_path == live && source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    fn sidecar_dir_contents(
        &self,
        checkout_id: &str,
        dir_path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        if self.suppress_sidecar(checkout_id, dir_path) {
            return Ok(());
        }
        let (local, central) = {
            let checkout = self.checkout(checkout_id)?;
            (checkout.local.clone(), checkout.central.clone())
        };
        crate::crawl::walk_children(
            &local,
            &central,
            dir_path,
            true,
            true,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child, child_host| {
                let Some(live) =
                    meta::collect_from_path(&child_host).map_err(SlaveError::io(&child_host))?
                else {
                    return Ok(false);
                };
                if live.kind == EntryKind::Dir {
                    return Ok(true);
                }
                if self.last_synced_content(checkout_id, &child)? != Some(live.content_hash) {
                    let sidecar = conflict_sidecar_path(&local, &child, &live.content_hash);
                    apply::write_sidecar(&child_host, &sidecar, live.kind)?;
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
            self.write_index(&ck, &dir, Some(&found), last_synced)?;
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
        Ok((checkout.local.clone(), strip_central(&checkout.central, path)?))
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

    pub(super) fn clear_all_pending_outbound(&mut self) {
        self.pending_renames.clear();
        self.pending_deletes.clear();
        self.pending_dir_announces.clear();
    }

    pub(super) fn retain_pending_outbound_not_checkout(&mut self, checkout_id: &str) {
        self.pending_renames
            .retain(|(checkout, _), _| checkout != checkout_id);
        self.pending_deletes
            .retain(|(checkout, _), _| checkout != checkout_id);
        self.pending_dir_announces
            .retain(|(checkout, _), _| checkout != checkout_id);
    }

    pub(super) fn clear_pending_outbound_under(
        &mut self,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) {
        self.pending_renames.retain(|(cid, from), entry| {
            !(cid == checkout_id
                && (prefixes_overlap(prefix, from) || prefixes_overlap(prefix, &entry.to)))
        });
        self.pending_deletes
            .retain(|(cid, path), _| !(cid == checkout_id && prefixes_overlap(prefix, path)));
        self.pending_dir_announces
            .retain(|(cid, path), _| !(cid == checkout_id && prefixes_overlap(prefix, path)));
    }

    pub(super) fn clear_pending_outbound_for_path(&mut self, path: &CanonicalPath) {
        self.pending_renames
            .retain(|(_, from), entry| !(from == path || &entry.to == path));
        self.pending_deletes.retain(|(_, p), _| p != path);
        self.pending_dir_announces.retain(|(_, p), _| p != path);
    }

    pub(super) fn drop_pending_outbound_match(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) {
        let _ = self.take_pending_rename(checkout_id, path);
        self.pending_deletes
            .remove(&(checkout_id.to_string(), path.clone()));
        self.pending_dir_announces
            .remove(&(checkout_id.to_string(), path.clone()));
    }

    pub(super) fn defer_if_pending_outbound(
        &mut self,
        checkout_id: &str,
        event: &LocalEvent,
    ) -> bool {
        if self.defer_if_pending_rename_or_delete(checkout_id, event) {
            return true;
        }
        if let Some(key) = self
            .pending_dir_announces
            .keys()
            .find(|(ck, dir_path)| ck == checkout_id && event_overlaps_dir_announce(event, dir_path))
            .cloned()
        {
            if let Some(deferred) = self.pending_dir_announces.get_mut(&key) {
                push_unique_event(deferred, event.clone());
                return true;
            }
        }
        false
    }

    pub(super) fn defer_if_pending_rename_or_delete(
        &mut self,
        checkout_id: &str,
        event: &LocalEvent,
    ) -> bool {
        if let Some(key) = self
            .pending_renames
            .oldest_key_where(|(ck, from), entry| {
                ck == checkout_id && event_overlaps_rename(event, from, &entry.to)
            })
            .cloned()
        {
            if let Some(entry) = self.pending_renames.get_mut(&key) {
                push_unique_event(&mut entry.deferred, event.clone());
                return true;
            }
        }
        if let Some(key) = self
            .pending_deletes
            .keys()
            .find(|(ck, del_path)| ck == checkout_id && event_overlaps_delete(event, del_path))
            .cloned()
        {
            if let Some(deferred) = self.pending_deletes.get_mut(&key) {
                push_unique_event(deferred, event.clone());
                return true;
            }
        }
        false
    }

    pub(super) fn path_blocked_by_pending_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.pending_renames
            .oldest_key_where(|(ck, from), entry| {
                ck == checkout_id && (from.covers(path) || entry.to.covers(path))
            })
            .is_some()
            || self
                .pending_deletes
                .keys()
                .any(|(ck, del)| ck == checkout_id && del.covers(path))
    }
}

fn event_overlaps_rename(event: &LocalEvent, from: &CanonicalPath, to: &CanonicalPath) -> bool {
    match event {
        LocalEvent::Changed(p) | LocalEvent::Metadata(p) => from.covers(p) || to.covers(p),
        LocalEvent::Removed(p) => prefixes_overlap(p, from) || prefixes_overlap(p, to),
        LocalEvent::Renamed {
            from: ev_from,
            to: ev_to,
        } => {
            prefixes_overlap(ev_from, from)
                || prefixes_overlap(ev_from, to)
                || prefixes_overlap(ev_to, from)
                || prefixes_overlap(ev_to, to)
        }
    }
}

fn event_overlaps_delete(event: &LocalEvent, del_path: &CanonicalPath) -> bool {
    match event {
        LocalEvent::Changed(p) | LocalEvent::Metadata(p) => del_path.covers(p),
        LocalEvent::Removed(p) => prefixes_overlap(p, del_path),
        LocalEvent::Renamed { from, to } => {
            prefixes_overlap(from, del_path) || prefixes_overlap(to, del_path)
        }
    }
}

fn event_overlaps_dir_announce(event: &LocalEvent, dir_path: &CanonicalPath) -> bool {
    match event {
        LocalEvent::Changed(p) | LocalEvent::Metadata(p) => p == dir_path,
        LocalEvent::Removed(p) => p.covers(dir_path),
        LocalEvent::Renamed { from, to } => {
            prefixes_overlap(from, dir_path) || prefixes_overlap(to, dir_path)
        }
    }
}

fn event_recreates_under(event: &LocalEvent, prefix: &CanonicalPath) -> bool {
    match event {
        LocalEvent::Changed(p) | LocalEvent::Metadata(p) => prefix.covers(p),
        LocalEvent::Renamed { to, .. } => prefix.covers(to),
        LocalEvent::Removed(_) => false,
    }
}

fn event_superseded_by_reject(
    event: &LocalEvent,
    rejected_path: &CanonicalPath,
    keep_strict_descendants: bool,
) -> bool {
    let blocked = |p: &CanonicalPath| {
        if keep_strict_descendants {
            p == rejected_path
        } else {
            rejected_path.covers(p)
        }
    };
    match event {
        LocalEvent::Changed(p) | LocalEvent::Metadata(p) | LocalEvent::Removed(p) => blocked(p),
        LocalEvent::Renamed { from, to } => blocked(from) || blocked(to),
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
