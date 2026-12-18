//! One synchronous writer of the global index.
//! The binary serializes QUIC, `notify`, and rate limits into
//! [`Master::step_session`], [`Master::note_local`], and [`Master::poll`].

mod bulk;
mod local;
mod reconcile;
mod recovery;
mod rename;
mod roster;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::apply;
use crate::bulk_tracker::{BulkApplyTracker, CompletedTransferCache};
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::FileNode;
use crate::hashing::HashKey;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, PathError, canonical_to_host, confine_host, strip_central};
use crate::protocol::{
    OperationId, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};
use crate::recovery::EpochId;
use crate::rules::{DeleteFanoutRoute, route_delete_fanout};
use crate::status::{MasterStatus, PeerLive, Queues, StatusLedger};
use crate::storage::{CheckoutId, CommittedOpOutcome, IndexedMeta, RedbStorage, RedbStoreError};
use crate::transfer::{BulkTransfer, SignatureJob};
use crate::tune::Tune;

use roster::{InterestKey, NotSubscribed, Roster, Session};

pub use crate::apply::{ApplyError, BulkJobId, BulkStage, RollbackError, VerifiedContent};
pub use crate::transfer::FulfillJob;
pub use local::{
    CentralWalk, SurveyEntry, recompute_index, survey_central, survey_central_handle,
};
pub use recovery::{
    RecoveryControlError, SealVerifyJob, SealVerifyOutcome, StartRecoveryOutcome,
    StartRecoveryRequest, abort_recovery_offline, offline_recovery_status,
};
pub use roster::{CheckoutName, Origin, SlaveId};

#[derive(Debug)]
pub enum Reply {
    Send(ProtocolMessage),
    SendMany(Vec<ProtocolMessage>),
    /// Inbound control that needs no response (for example a peer `Error`).
    Quiet,
    Hangup {
        reason: String,
        rate_limit: bool,
    },
    Bulk(BulkTransfer),
}

/// Unified outcome of one inbound control message on [`Master`].
///
/// Off-actor disk work (Copia signature generation, background trash
/// reclamation, and bulk file streaming) is returned explicitly so the daemon
/// runs it off-actor while sync entrypoints ([`Master::handle`],
/// [`Master::handle_session`]) execute the exact same transition path inline.
#[derive(Debug)]
pub enum MasterStep {
    Reply(Reply),
    Signature(SignatureJob),
    /// The live entry has ALREADY been atomically moved into `.arborsync-tmp/`
    /// and parent-fsynced before the index commit and `CasAccept`. The caller
    /// only needs to remove `trash` via [`reclaim_trash`]; a crash before
    /// background cleanup cannot resurrect the path because startup wipes
    /// `.arborsync-tmp/`.
    ReclaimTrash {
        reply: ProtocolMessage,
        trash: PathBuf,
    },
    FulfillBulk {
        job: FulfillJob,
        size: Option<u64>,
    },
    /// Two-phase uncached verification of `central_root/prefix` before sealing
    /// an active recovery epoch. Must run off the actor and settle via
    /// [`Master::finish_verify_recovery_seal`].
    VerifyRecoverySeal(SealVerifyJob),
}

type PendingKey = ([u8; 32], TransferId);

pub type ApplyBulkPlan = apply::ApplyBulkPlan<PendingKey, Reply>;
pub type ApplyBulkJob = apply::ApplyBulkJob<PendingKey>;
pub type ApplyBulkOutcome = apply::ApplyBulkOutcome<PendingKey>;

#[derive(Debug, thiserror::Error)]
pub enum MasterError {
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
    #[error("central_root holds a name that is not a canonical path component: {0}")]
    BadHostName(#[from] PathError),
    #[error("finish arborsync restore before starting the master. Still replacing {0}")]
    RestoreIncomplete(String),
    #[error("{0}")]
    InvalidRecovery(String),
}

impl MasterError {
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

impl From<meta::RootedFsError> for MasterError {
    fn from(err: meta::RootedFsError) -> Self {
        match err {
            meta::RootedFsError::Path(err) => Self::BadHostName(err),
            meta::RootedFsError::Io { path, source } => Self::Io { path, source },
        }
    }
}

pub use crate::rules::{CasDecision, decide_cas};

enum Fanout {
    Announce {
        new: FileMetadata,
        basis: Option<FileNode>,
    },
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    },
}

impl Fanout {
    fn to_message(&self, checkout_id: String, path: &CanonicalPath) -> ProtocolMessage {
        match self {
            Self::Announce { new, basis } => ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id,
                path: path.clone(),
                new: new.clone(),
                basis: *basis,
            },
            Self::Rename {
                from,
                to,
                from_basis,
                to_new,
            } => ProtocolMessage::Rename {
                transfer_id: TransferId::NONE,
                op_id: None,
                checkout_id,
                from: from.clone(),
                to: to.clone(),
                from_basis: *from_basis,
                to_new: to_new.clone(),
            },
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum WriteAuthority {
    SteadyCas {
        basis: Option<FileNode>,
    },
    Recovery {
        epoch_id: EpochId,
        prefix: CanonicalPath,
    },
}

#[derive(Clone, Copy, Debug)]
enum IncomingAuthority {
    SteadyCas(Option<FileNode>),
    Recovery(EpochId),
}

struct MasterPendingMeta {
    authority: WriteAuthority,
    origin: Origin,
    previous: Option<FileMetadata>,
    reply_id: TransferId,
}

pub struct Master {
    cfg: LoadedMaster,
    store: RedbStorage,
    central_root: PathBuf,
    central_root_handle: meta::RootHandle,
    roster: Roster,
    pending: BulkApplyTracker<PendingKey, MasterPendingMeta>,
    completed_transfers: CompletedTransferCache<PendingKey, TransferResult>,
    next_transfer_id: u64,
    fulfilling: HashMap<u64, [u8; 32]>,
    next_fulfill_id: u64,
    hashing: HashSet<HashKey>,
    next_hash_gen: u64,
    active_hash_gen: HashMap<HashKey, u64>,
    status: StatusLedger,
    pending_notifies: HashMap<u64, Arc<Notify>>,
    recovery: recovery::RecoveryTracker,
}

impl Master {
    pub fn open(cfg: LoadedMaster, store: RedbStorage) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root_with_store(
            cfg.central_root(),
            apply::RootRole::Master,
            &store,
        )?;
        let central_root_handle =
            meta::RootHandle::open(&central_root).map_err(MasterError::io(&central_root))?;
        let recovery = recovery::RecoveryTracker::load(&store)?;

        let mut master = Self {
            cfg,
            store,
            central_root,
            central_root_handle,
            roster: Roster::default(),
            pending: BulkApplyTracker::new(),
            completed_transfers: CompletedTransferCache::new(),
            next_transfer_id: 1,
            fulfilling: HashMap::new(),
            next_fulfill_id: 0,
            hashing: HashSet::new(),
            next_hash_gen: 1,
            active_hash_gen: HashMap::new(),
            status: StatusLedger::default(),
            pending_notifies: HashMap::new(),
            recovery,
        };
        let replacing = master
            .store
            .replacing_prefixes()
            .map_err(MasterError::index)?;
        if !replacing.is_empty() {
            let names = replacing
                .iter()
                .map(|path| path.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(MasterError::RestoreIncomplete(names));
        }
        // Resolve any recovery write intent left by a crash between disk
        // mutation and index commit before surveying the rest of central.
        master.resolve_recovery_intents()?;
        master.seed_active_recovery_observations()?;
        // A clean directory hash still names files the disk has lost. Surveying
        // on open drops those rows so the next reconcile can copy them back.
        master.rescan()?;
        Ok(master)
    }

    fn alloc_transfer_id(&mut self) -> TransferId {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        TransferId(id)
    }

    pub(super) fn alloc_hash_gen(&mut self) -> u64 {
        let generation = self.next_hash_gen;
        self.next_hash_gen = self.next_hash_gen.wrapping_add(1).max(1);
        generation
    }

    pub(super) fn central_fs(&self) -> meta::RootedFs<'_> {
        meta::RootedFs::at_handle(&self.central_root_handle)
    }

    pub fn central_root_handle(&self) -> meta::RootHandle {
        self.central_root_handle.clone()
    }

    pub(super) fn invalidate_hash_for_write(&mut self, path: &CanonicalPath, is_dir: bool) {
        self.active_hash_gen.retain(|key, _| match key {
            HashKey::Central(p) => {
                let overlaps = if is_dir {
                    p.covers(path)
                } else {
                    crate::recovery::prefixes_overlap(path, p)
                };
                if overlaps {
                    self.hashing.remove(key);
                }
                !overlaps
            }
            HashKey::Checkout { .. } => true,
        });
    }

    pub(super) fn invalidate_hash_prefix(&mut self, prefix: &CanonicalPath) {
        self.active_hash_gen.retain(|key, _| match key {
            HashKey::Central(p) => {
                let overlaps = crate::recovery::prefixes_overlap(prefix, p);
                if overlaps {
                    self.hashing.remove(key);
                }
                !overlaps
            }
            HashKey::Checkout { .. } => true,
        });
    }

    pub(super) fn indexed_meta(&self, path: &CanonicalPath) -> Result<IndexedMeta, MasterError> {
        self.store
            .get_indexed_meta(&CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    pub(super) fn is_unresolved(&self, path: &CanonicalPath) -> Result<bool, MasterError> {
        self.store
            .is_hash_unverified(&CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    pub(super) fn clear_unresolved(&self, path: &CanonicalPath) -> Result<(), MasterError> {
        self.store
            .clear_hash_unverified(&CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    pub(super) fn clear_unresolved_prefix(
        &self,
        prefix: &CanonicalPath,
    ) -> Result<(), MasterError> {
        self.store
            .clear_hash_unverified_prefix(&CheckoutId::master(), prefix)
            .map_err(MasterError::index)
    }

    pub fn handle(&mut self, peer: [u8; 32], msg: ProtocolMessage) -> Result<Reply, MasterError> {
        self.handle_with_session(None, peer, msg)
    }

    pub fn handle_session(
        &mut self,
        session_id: u64,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<Reply, MasterError> {
        self.handle_with_session(Some(session_id), peer, msg)
    }

    /// Execute one inbound control message under the actor, returning any
    /// off-actor disk work explicitly as a [`MasterStep`].
    pub fn step_session(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<MasterStep, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(slave.as_deref(), &msg);
        let step = self.step_message(session_id, peer, msg)?;
        match &step {
            MasterStep::Reply(reply) => self.record_reply(slave.as_deref(), reply),
            MasterStep::Signature(job) => {
                self.status.outbound(
                    slave.as_deref(),
                    &ProtocolMessage::SignatureRequest {
                        transfer_id: job.transfer_id,
                        checkout_id: job.checkout_id.clone(),
                        path: job.path.clone(),
                        want_hash: job.want_hash,
                        signature: Vec::new(),
                    },
                );
            }
            MasterStep::ReclaimTrash { reply, .. } => {
                self.status.outbound(slave.as_deref(), reply);
            }
            MasterStep::FulfillBulk { .. } | MasterStep::VerifyRecoverySeal(_) => {}
        }
        Ok(step)
    }

    fn handle_with_session(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<Reply, MasterError> {
        match self.step_session(session_id, peer, msg)? {
            MasterStep::Reply(reply) => Ok(reply),
            MasterStep::Signature(job) => {
                let host = job.host.clone();
                Ok(Reply::Send(job.try_build().map_err(MasterError::io(&host))?))
            }
            MasterStep::ReclaimTrash { reply, trash } => {
                apply::remove_trash(&trash)?;
                Ok(Reply::Send(reply))
            }
            MasterStep::FulfillBulk { job, .. } => {
                let host = job.host.clone();
                let reply = match job.into_bulk_or_control().map_err(MasterError::io(&host))? {
                    Ok(xfer) => Reply::Bulk(xfer),
                    Err(msg) => Reply::Send(msg),
                };
                let slave = self.status_slave(&peer);
                self.record_reply(slave.as_deref(), &reply);
                Ok(reply)
            }
            MasterStep::VerifyRecoverySeal(job) => {
                let outcome = job.run()?;
                self.finish_verify_recovery_seal(outcome)
            }
        }
    }

    fn step_message(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<MasterStep, MasterError> {
        if self.cfg.acl_for_public_key(&peer).is_none() {
            return Ok(MasterStep::Reply(Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            }));
        }
        match msg {
            ProtocolMessage::Subscribe {
                slave_id,
                checkouts,
            } => {
                if let Some(acl) = self.cfg.acl_for_public_key(&peer) {
                    if acl.id() != slave_id {
                        return Ok(MasterStep::Reply(Reply::Hangup {
                            reason: format!("slave_id {slave_id} is not bound to this key"),
                            rate_limit: true,
                        }));
                    }
                }
                Ok(MasterStep::Reply(
                    self.on_subscribe(session_id, peer, slave_id, checkouts)?,
                ))
            }
            ProtocolMessage::FileAnnounce {
                transfer_id,
                checkout_id,
                path,
                new,
                basis,
            } => self.on_announce(
                peer,
                transfer_id,
                checkout_id,
                path,
                new,
                IncomingAuthority::SteadyCas(basis),
            ),
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                checkout_id,
                path,
                basis,
            } => self.on_delete(
                peer,
                transfer_id,
                op_id,
                checkout_id,
                path,
                IncomingAuthority::SteadyCas(Some(basis)),
                false,
            ),
            ProtocolMessage::Rename {
                transfer_id,
                op_id,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            } => Ok(MasterStep::Reply(self.on_rename(
                peer,
                transfer_id,
                op_id,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            )?)),
            ProtocolMessage::Disconnect { .. } => {
                match session_id {
                    Some(id) => self.detach_session(id, peer),
                    None => self.disconnect(peer),
                }
                Ok(MasterStep::Reply(Reply::Hangup {
                    reason: "peer disconnect".into(),
                    rate_limit: false,
                }))
            }
            ProtocolMessage::TransferResult(result) => {
                if !result.id.is_none() {
                    let key = (peer, result.id);
                    self.pending.settle_matching(
                        &key,
                        &result.checkout_id,
                        &result.path,
                        &result.outcome,
                    );
                }
                Ok(MasterStep::Reply(Reply::Quiet))
            }
            ProtocolMessage::Error { .. } => Ok(MasterStep::Reply(Reply::Quiet)),
            ProtocolMessage::SignatureRequest {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                signature,
            } => self.on_signature_request(
                peer,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                signature,
            ),
            ProtocolMessage::RootReport {
                checkout_id,
                path,
                root,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_root_report(
                peer,
                checkout_id,
                path,
                root,
            )?))),
            ProtocolMessage::DirListRequest {
                checkout_id,
                path,
                after,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_dir_list(
                peer,
                checkout_id,
                path,
                after,
            )?))),
            ProtocolMessage::EpochReport { checkouts, claims } => Ok(MasterStep::Reply(
                self.on_epoch_report(peer, checkouts, claims)?,
            )),
            ProtocolMessage::RecoveryPush {
                transfer_id,
                checkout_id,
                epoch_id,
                path,
                new,
            } => self.on_announce(
                peer,
                transfer_id,
                checkout_id,
                path,
                new,
                IncomingAuthority::Recovery(epoch_id),
            ),
            ProtocolMessage::RecoveryDelete {
                transfer_id,
                checkout_id,
                epoch_id,
                path,
                recursive,
            } => self.on_delete(
                peer,
                transfer_id,
                None,
                checkout_id,
                path,
                IncomingAuthority::Recovery(epoch_id),
                recursive,
            ),
            ProtocolMessage::RecoveryRootReport {
                checkout_id,
                epoch_id,
                path,
                root,
                rescan_complete,
            } => self.on_recovery_root_report(
                peer,
                checkout_id,
                epoch_id,
                path,
                root,
                rescan_complete,
            ),
            ProtocolMessage::OpWatermark {
                checkout_id,
                generation,
                settled_seq,
                legacy_ops_settled,
            } => {
                let checkout = CheckoutName::new(&checkout_id);
                if let Ok(session) = self.live_checkout(&peer, &checkout) {
                    if generation != 0 && settled_seq != 0 {
                        self.store
                            .reclaim_committed_operations(
                                session.slave.as_str(),
                                checkout.as_str(),
                                generation,
                                settled_seq,
                            )
                            .map_err(MasterError::index)?;
                    }
                    if legacy_ops_settled {
                        self.store
                            .reclaim_legacy_committed_operations(
                                session.slave.as_str(),
                                checkout.as_str(),
                            )
                            .map_err(MasterError::index)?;
                    }
                }
                Ok(MasterStep::Reply(Reply::Quiet))
            }
            other => Ok(MasterStep::Reply(Reply::Send(ProtocolMessage::error(
                "unsupported",
                format!("{other:?}"),
            )))),
        }
    }

    pub fn tune(&self) -> &Tune {
        self.cfg.tune()
    }

    pub fn disconnect(&mut self, peer: [u8; 32]) {
        if let Some(slave_id) = self.roster.slave_of(&peer).cloned() {
            self.recovery.on_slave_disconnected(&slave_id);
        }
        self.roster.disconnect_peer(&peer);
        self.drop_pending(peer);
    }

    /// Detach a session by its unique connection `session_id`.
    ///
    /// Always drops any pending pre-subscribe notifies armed for `session_id`,
    /// and only disconnects `peer` (and drops its pending transfers) if
    /// `session_id` is still the live session owning `peer` in the roster.
    /// An older replaced session finishing after a newer session has already
    /// subscribed will leave the newer session's roster entry, pending
    /// transfers, and notifies intact.
    pub fn detach_session(&mut self, session_id: u64, peer: [u8; 32]) {
        self.pending_notifies.remove(&session_id);
        if self.roster.session_id(&peer) == Some(session_id) {
            self.disconnect(peer);
        }
    }

    pub fn poll(&mut self, peer: [u8; 32]) -> Vec<ProtocolMessage> {
        let msgs = self.roster.take_outbox(&peer);
        let slave = self.status_slave(&peer);
        self.status.flushed(slave.as_deref(), msgs.len() as u64);
        msgs
    }

    /// Drain only high-priority recovery control frames (never dropped on
    /// backpressure and delivered even while fan-out is paused).
    pub fn poll_priority(&mut self, peer: [u8; 32]) -> Vec<ProtocolMessage> {
        let msgs = self.roster.take_priority(&peer);
        let slave = self.status_slave(&peer);
        for msg in &msgs {
            self.status.outbound(slave.as_deref(), msg);
        }
        msgs
    }

    pub fn set_writable(&mut self, peer: [u8; 32], writable: bool) {
        let dropped = self.roster.set_writable(&peer, writable);
        let slave = self.status_slave(&peer);
        self.status.fanout_dropped(slave.as_deref(), dropped);
    }

    pub fn central_root(&self) -> &std::path::Path {
        &self.central_root
    }

    pub fn transport(&self) -> crate::config::MasterTransport {
        self.cfg.transport()
    }

    pub fn control_socket(&self) -> &std::path::Path {
        self.cfg.control_socket()
    }

    pub fn path_snapshot(
        &self,
        path: &CanonicalPath,
    ) -> Result<crate::control::PathIndexSnapshot, MasterError> {
        crate::control::PathIndexSnapshot::read(&self.store, &CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    pub fn control_socket_mode(&self) -> u32 {
        self.cfg.control_socket_mode()
    }

    pub fn storage_handle(&self) -> RedbStorage {
        self.store.clone()
    }

    pub fn authorize_peer(&self, peer: &[u8; 32]) -> Option<&str> {
        self.cfg.acl_for_public_key(peer).map(|acl| acl.id())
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

    pub fn reask_interval(&self) -> Duration {
        match self.cfg.status_interval_seconds() {
            0 => Duration::from_secs(5),
            seconds => Duration::from_secs(seconds),
        }
    }

    pub fn take_status(&mut self) -> MasterStatus {
        let live = self
            .roster
            .by_slave
            .iter()
            .map(|(id, session)| {
                let pending = self.pending.len_for_scope(&session.peer);
                PeerLive {
                    slave_id: id.as_str().to_string(),
                    checkouts: session.checkouts.len(),
                    queues: Queues {
                        outbox: session.outbox.len(),
                        pending,
                        writable: session.writable,
                        ..Queues::default()
                    },
                }
            })
            .collect();
        let mut status = self.status.take_master(live);
        status.recovery = self.active_recovery_summary();
        status
    }

    pub fn note_status_error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        self.status.error(slave, reason);
    }

    pub fn note_bulk_out(&mut self, peer: [u8; 32], bytes: u64) {
        let slave = self.status_slave(&peer);
        self.status.bulk_out(slave.as_deref(), bytes);
    }

    pub fn note_outbound(&mut self, peer: [u8; 32], msg: &ProtocolMessage) {
        let slave = self.status_slave(&peer);
        self.status.outbound(slave.as_deref(), msg);
    }

    pub fn begin_fulfill(&mut self, peer: [u8; 32]) -> u64 {
        let id = self.next_fulfill_id;
        self.next_fulfill_id = self.next_fulfill_id.wrapping_add(1);
        self.fulfilling.insert(id, peer);
        id
    }

    pub fn end_fulfill(&mut self, id: u64) {
        self.fulfilling.remove(&id);
    }

    fn status_slave(&self, peer: &[u8; 32]) -> Option<String> {
        self.cfg
            .acl_for_public_key(peer)
            .map(|acl| acl.id().to_string())
            .or_else(|| self.roster.slave_of(peer).map(|id| id.as_str().to_string()))
    }

    fn record_reply(&mut self, slave: Option<&str>, reply: &Reply) {
        match reply {
            Reply::Send(msg) => self.status.outbound(slave, msg),
            Reply::SendMany(msgs) => {
                for msg in msgs {
                    self.status.outbound(slave, msg);
                }
            }
            Reply::Quiet => {}
            Reply::Hangup { reason, .. } => {
                self.status.error(slave, format!("hangup:{reason}"));
            }
            Reply::Bulk(xfer) => self.status.bulk_out(slave, xfer.body.len() as u64),
        }
    }

    pub fn log_level(&self) -> &str {
        self.cfg.log_level()
    }

    pub fn reload(&mut self, next: LoadedMaster) -> Result<MasterReload, ReloadError> {
        let mut plan = self.cfg.plan_reload(&next)?;
        self.cfg = next;
        let live: Vec<_> = self
            .roster
            .by_slave
            .iter()
            .map(|(id, session)| {
                (
                    id.clone(),
                    session.peer,
                    session
                        .checkouts
                        .iter()
                        .map(|(checkout, central)| (checkout.clone(), central.clone()))
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let mut drop_peers = Vec::new();
        for (slave, peer, checkouts) in live {
            if self.authorize_peer(&peer).is_none() {
                self.recovery.on_slave_disconnected(&slave);
                drop_peers.push(peer);
                plan.drop_slave_ids.push(slave.as_str().to_string());
                self.roster.forget(&slave);
                self.drop_pending(peer);
                continue;
            }
            for (checkout, central) in checkouts {
                if !self
                    .cfg
                    .acl_for_id(slave.as_str())
                    .is_some_and(|acl| acl.allows_central(&central))
                {
                    self.recovery.on_checkout_dropped(&slave, &checkout);
                    self.roster.drop_checkout(&slave, &checkout);
                    self.drop_pending_checkout(peer, checkout.as_str());
                }
            }
        }
        plan.drop_peers = drop_peers;
        plan.drop_slave_ids.sort();
        plan.drop_slave_ids.dedup();
        Ok(plan)
    }

    pub fn arm_session_notifies(&mut self, session_id: u64, outbox: Arc<Notify>) {
        self.pending_notifies.insert(session_id, outbox);
    }

    pub fn pending_notify_count(&self) -> usize {
        self.pending_notifies.len()
    }

    pub fn session_generation(&self, peer: &[u8; 32]) -> Option<u64> {
        self.roster.generation(peer)
    }

    pub fn max_connections(&self) -> u32 {
        self.cfg.max_connections()
    }

    pub fn meta(&self, path: &CanonicalPath) -> Result<Option<FileMetadata>, MasterError> {
        self.store
            .get_meta(&CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    fn dir_has_children(&self, path: &CanonicalPath) -> Result<bool, MasterError> {
        index::dir_has_children(&self.store, &CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    fn on_announce(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        incoming: IncomingAuthority,
    ) -> Result<MasterStep, MasterError> {
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &checkout_id, &path, true) {
                Ok(pair) => pair,
                Err(failure) => {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_failed(transfer_id, checkout_id, path, failure),
                    )));
                }
            };
        let authority =
            match self.authorize_write_failure(&session.slave, &checkout, &path, incoming) {
                Ok(auth) => auth,
                Err(failure) => {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_failed(transfer_id, checkout_id, path, failure),
                    )));
                }
            };
        if path.as_str() == "/" && !new.is_dir() {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    path,
                    TransferFailure::InvalidRoot,
                ),
            )));
        }

        let current = self.meta(&path)?;
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let mut meta_only_update = false;
        let mut disk_skip_live = false;
        match &authority {
            WriteAuthority::SteadyCas { basis } => {
                if let Some(reject) = self.check_cas_replace(
                    transfer_id,
                    &checkout_id,
                    &path,
                    current.as_ref(),
                    *basis,
                    new.kind(),
                )? {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::TransferResult(reject),
                    )));
                }
            }
            WriteAuthority::Recovery { prefix, .. } => {
                if current.as_ref() == Some(&new) {
                    if let Ok(host) = confine_host(&self.central_root, &path) {
                        match meta::observe_path(&host).map_err(MasterError::io(&host))? {
                            meta::Observation::Present(verified)
                                if apply::ExpectedEntry::from_meta(&new).matches(&verified) =>
                            {
                                let recovery_ancestors =
                                    self.collect_recovery_ancestors(prefix, &path, &[])?;
                                self.invalidate_hash_for_write(&path, new.is_dir());
                                if new.is_dir() {
                                    self.clear_unresolved(&path)?;
                                } else {
                                    self.clear_unresolved_prefix(&path)?;
                                }
                                self.record_recovery_write(
                                    prefix,
                                    &path,
                                    verified.as_meta(),
                                    &recovery_ancestors,
                                );
                                return Ok(MasterStep::Reply(Reply::Send(
                                    ProtocolMessage::transfer_accepted(
                                        transfer_id,
                                        checkout_id,
                                        path,
                                        Some(file_node(&new)),
                                    ),
                                )));
                            }
                            meta::Observation::Present(verified) => {
                                if verified.kind() != new.kind() {
                                    disk_skip_live = true;
                                } else if new.content().is_some()
                                    && verified.content() == new.content()
                                {
                                    meta_only_update = true;
                                }
                            }
                            meta::Observation::Absent => {}
                            meta::Observation::Unreadable => {
                                disk_skip_live = true;
                            }
                        }
                    } else {
                        disk_skip_live = true;
                    }
                } else if let Some((size, content_hash)) = new.content() {
                    if current.as_ref().is_some_and(|live| {
                        live.kind() == new.kind() && live.content() == Some((size, content_hash))
                    }) {
                        if let Ok(host) = confine_host(&self.central_root, &path) {
                            match meta::observe_path(&host).map_err(MasterError::io(&host))? {
                                meta::Observation::Present(verified)
                                    if verified.kind() == new.kind()
                                        && verified.content() == Some((size, content_hash)) =>
                                {
                                    meta_only_update = true;
                                }
                                meta::Observation::Present(verified)
                                    if verified.kind() != new.kind() =>
                                {
                                    disk_skip_live = true;
                                }
                                meta::Observation::Unreadable => {
                                    disk_skip_live = true;
                                }
                                meta::Observation::Present(_) | meta::Observation::Absent => {}
                            }
                        } else {
                            disk_skip_live = true;
                        }
                    }
                }
            }
        }

        let dir_or_meta_mutation = if meta_only_update {
            Some(apply::Mutation::ForceInstall(
                apply::PreparedEntry::MetaOnly(new.clone()),
            ))
        } else {
            new.as_dir().map(|dir_meta| match &authority {
                WriteAuthority::SteadyCas { basis: None } => {
                    apply::Mutation::Create(apply::PreparedEntry::Dir(dir_meta))
                }
                WriteAuthority::SteadyCas { basis: Some(_) } => apply::Mutation::Replace {
                    expected: apply::ExpectedEntry::from_meta(
                        current
                            .as_ref()
                            .expect("SteadyCas replace has indexed current"),
                    ),
                    new: apply::PreparedEntry::Dir(dir_meta),
                },
                WriteAuthority::Recovery { .. } => {
                    apply::Mutation::ForceInstall(apply::PreparedEntry::Dir(dir_meta))
                }
            })
        };
        if let Some(mutation) = dir_or_meta_mutation {
            self.drop_pending_peer_checkout_path(peer, &checkout_id, &path);
            let disposition = match &authority {
                WriteAuthority::SteadyCas { .. } => apply::DisplacedDisposition::RestoreIfMissing,
                WriteAuthority::Recovery { .. } => apply::DisplacedDisposition::DisposableTrash,
            };
            let wrote_intent = self.persist_recovery_intent_if_clean(&authority, &path)?;
            let target = self.central_fs().target(&path)?;
            let applied = match apply::PreparedMutation::execute(
                &target,
                mutation,
                disposition,
                None,
            )? {
                apply::TxOutcome::Ready(validated) => Some(validated),
                apply::TxOutcome::Diverged(obs) => {
                    self.clear_recovery_intent_if_clean(&authority, wrote_intent)?;
                    if meta_only_update {
                        None
                    } else {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_rejected(
                                transfer_id,
                                checkout_id,
                                path,
                                obs.into_meta(),
                            ),
                        )));
                    }
                }
            };
            if let Some(validated) = applied {
                let committed_node = file_node(&new);
                match self.commit_applied_write(
                    validated,
                    &origin,
                    &path,
                    &new,
                    current.as_ref(),
                    &authority,
                )? {
                    Some(committed) => {
                        committed.reclaim_with_store(&self.store)?;
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_accepted(
                                transfer_id,
                                checkout_id,
                                path,
                                Some(committed_node),
                            ),
                        )));
                    }
                    None => {
                        self.clear_recovery_intent_if_clean(&authority, wrote_intent)?;
                        return Ok(MasterStep::Reply(Reply::Send(match &authority {
                            WriteAuthority::SteadyCas { .. } => {
                                let observed = self.observe_central_for_reject(&path)?;
                                ProtocolMessage::transfer_rejected(
                                    transfer_id,
                                    checkout_id,
                                    path,
                                    observed,
                                )
                            }
                            WriteAuthority::Recovery { .. } => ProtocolMessage::transfer_failed(
                                transfer_id,
                                checkout_id,
                                path,
                                TransferFailure::Other {
                                    code: "concurrent_change".into(),
                                    message: "central target changed concurrently before commit"
                                        .into(),
                                },
                            ),
                        })));
                    }
                }
            }
        }

        let host = canonical_to_host(&self.central_root, &path);
        let skip_live =
            disk_skip_live || current.as_ref().is_some_and(|live| live.kind() != new.kind());
        let want_hash = new.content_hash();
        let kind = new.kind();
        self.drop_pending_peer_checkout_path(peer, &checkout_id, &path);
        let pull_id = if !transfer_id.is_none() && self.pending.get(&(peer, transfer_id)).is_none()
        {
            transfer_id
        } else {
            self.alloc_transfer_id()
        };
        self.completed_transfers.remove(&(peer, pull_id));
        self.pending.track(
            (peer, pull_id),
            pull_id,
            checkout_id.clone(),
            path.clone(),
            new,
            MasterPendingMeta {
                authority,
                origin,
                previous: current,
                reply_id: transfer_id,
            },
            Instant::now(),
        );
        if skip_live || kind != EntryKind::File {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::SignatureRequest {
                    transfer_id: pull_id,
                    checkout_id,
                    path,
                    want_hash,
                    signature: Vec::new(),
                },
            )));
        }
        Ok(MasterStep::Signature(SignatureJob {
            transfer_id: pull_id,
            checkout_id,
            path,
            want_hash,
            kind,
            host,
            skip_live,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn on_delete(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        path: CanonicalPath,
        incoming: IncomingAuthority,
        recursive: bool,
    ) -> Result<MasterStep, MasterError> {
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &checkout_id, &path, true) {
                Ok(pair) => pair,
                Err(failure) => {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_failed(transfer_id, checkout_id, path, failure),
                    )));
                }
            };
        let authority =
            match self.authorize_write_failure(&session.slave, &checkout, &path, incoming) {
                Ok(auth) => auth,
                Err(failure) => {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_failed(transfer_id, checkout_id, path, failure),
                    )));
                }
            };
        if path.as_str() == "/" {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    path,
                    TransferFailure::InvalidRoot,
                ),
            )));
        }
        if let Some(op_id) = op_id {
            if let Some(CommittedOpOutcome::DeleteAccepted { path: rec_path }) = self
                .store
                .get_committed_operation(session.slave.as_str(), checkout.as_str(), op_id)
                .map_err(MasterError::index)?
            {
                if rec_path == path {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_accepted(transfer_id, checkout_id, path, None),
                    )));
                }
            }
        }
        match authority {
            WriteAuthority::SteadyCas { .. } => {
                self.drop_pending_peer_checkout_under(peer, &checkout_id, &path);
            }
            WriteAuthority::Recovery { .. } => self.drop_pending_under(&path),
        }
        let current = self.meta(&path)?;
        let previous = match authority {
            WriteAuthority::SteadyCas { basis } => {
                if let CasDecision::Reject { current } = decide_cas(current.as_ref(), basis, None) {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_rejected(transfer_id, checkout_id, path, current),
                    )));
                }
                if current.as_ref().is_some_and(FileMetadata::is_dir)
                    && self.dir_has_children(&path)?
                {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_rejected(transfer_id, checkout_id, path, current),
                    )));
                }
                Some(current.expect("delete CAS accepted a live path"))
            }
            WriteAuthority::Recovery { ref prefix, .. } => {
                if let Some(previous) = current {
                    if previous.is_dir() && !recursive && self.dir_has_children(&path)? {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_failed(
                                transfer_id,
                                checkout_id,
                                path,
                                TransferFailure::DirNotEmpty,
                            ),
                        )));
                    }
                    Some(previous)
                } else {
                    let has_indexed_children = self.dir_has_children(&path)?;
                    if !recursive && has_indexed_children {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_failed(
                                transfer_id,
                                checkout_id,
                                path,
                                TransferFailure::DirNotEmpty,
                            ),
                        )));
                    }
                    if !has_indexed_children
                        && self.central_fs().probe_presence(&path)? == meta::PathPresence::Gone
                    {
                        self.invalidate_hash_prefix(&path);
                        self.clear_unresolved_prefix(&path)?;
                        self.recovery.record_remove(prefix, &path);
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_accepted(
                                transfer_id,
                                checkout_id,
                                path,
                                None,
                            ),
                        )));
                    }
                    None
                }
            }
        };
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let mutation = match &authority {
            WriteAuthority::SteadyCas { .. } => apply::Mutation::Remove {
                expected: apply::ExpectedEntry::from_meta(
                    previous
                        .as_ref()
                        .expect("SteadyCas delete has indexed previous"),
                ),
            },
            WriteAuthority::Recovery { .. } => apply::Mutation::ForceRemove { recursive },
        };
        let disposition = match &authority {
            WriteAuthority::SteadyCas { .. } => apply::DisplacedDisposition::RestoreIfMissing,
            WriteAuthority::Recovery { .. } => apply::DisplacedDisposition::DisposableTrash,
        };
        let wrote_intent = self.persist_recovery_intent_if_clean(&authority, &path)?;
        let target = self.central_fs().target(&path)?;
        let validated = match apply::PreparedMutation::execute(
            &target,
            mutation,
            disposition,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(obs) => {
                self.clear_recovery_intent_if_clean(&authority, wrote_intent)?;
                return Ok(MasterStep::Reply(Reply::Send(match &authority {
                    WriteAuthority::SteadyCas { .. } => ProtocolMessage::transfer_rejected(
                        transfer_id,
                        checkout_id,
                        path,
                        obs.into_meta(),
                    ),
                    WriteAuthority::Recovery { .. } => ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        TransferFailure::DirNotEmpty,
                    ),
                })));
            }
        };
        let committed = match self.commit_applied_remove(
            validated,
            &origin,
            op_id,
            &path,
            previous.as_ref(),
            &authority,
        )? {
            Some(committed) => committed,
            None => {
                self.clear_recovery_intent_if_clean(&authority, wrote_intent)?;
                return Ok(MasterStep::Reply(Reply::Send(match &authority {
                    WriteAuthority::SteadyCas { .. } => {
                        let observed = self.observe_central_for_reject(&path)?;
                        ProtocolMessage::transfer_rejected(
                            transfer_id,
                            checkout_id,
                            path,
                            observed,
                        )
                    }
                    WriteAuthority::Recovery { .. } => ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        TransferFailure::Other {
                            code: "concurrent_change".into(),
                            message: "central target changed concurrently before commit".into(),
                        },
                    ),
                })));
            }
        };
        let trash = committed.into_trash_path_with_store(&self.store)?;
        let accept = ProtocolMessage::transfer_accepted(transfer_id, checkout_id, path, None);
        Ok(match trash {
            Some(trash) => MasterStep::ReclaimTrash {
                reply: accept,
                trash,
            },
            None => MasterStep::Reply(Reply::Send(accept)),
        })
    }

    fn has_descendant_delete_interest(&self, origin: &Origin, path: &CanonicalPath) -> bool {
        self.roster.interested_under(path).iter().any(|key| {
            !origin.committed(key)
                && self.roster.central_of(key).is_some_and(|central| {
                    route_delete_fanout(central, path) == DeleteFanoutRoute::DeleteDescendants
                })
        })
    }

    pub(super) fn observe_central_for_reject(
        &self,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, MasterError> {
        match confine_host(&self.central_root, path) {
            Ok(host) => Ok(meta::observe_path(&host)
                .map_err(MasterError::io(&host))?
                .into_present()
                .map(meta::VerifiedMetadata::into_inner)),
            Err(_) => Ok(None),
        }
    }

    pub(super) fn commit_applied_write(
        &mut self,
        validated: apply::ValidatedMutation,
        origin: &Origin,
        path: &CanonicalPath,
        new: &FileMetadata,
        previous: Option<&FileMetadata>,
        authority: &WriteAuthority,
    ) -> Result<Option<apply::CommittedMutation>, MasterError> {
        let (committed, (missing_ancestors, extra_recovery_ancestors, updated_mark)) =
            match validated.commit_with(|mutation_id, _obs| {
                let missing_ancestors = self.collect_missing_ancestors(path)?;
                let extra_recovery_ancestors = match authority {
                    WriteAuthority::Recovery { prefix, .. } => {
                        self.collect_recovery_ancestors(prefix, path, &missing_ancestors)?
                    }
                    WriteAuthority::SteadyCas { .. } => Vec::new(),
                };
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
                let updated_mark = index::commit_leaves_with_hook(
                    &self.store,
                    &CheckoutId::master(),
                    changes.iter().copied(),
                    |batch| {
                        if let Some(id) = mutation_id {
                            batch.put_committed_mutation(id)?;
                        }
                        match authority {
                            WriteAuthority::Recovery { epoch_id, prefix } => {
                                batch.bump_recovery_writes_and_clear_intent(prefix, *epoch_id)
                            }
                            WriteAuthority::SteadyCas { .. } => Ok(None),
                        }
                    },
                )
                .map_err(MasterError::index)?;
                Ok((missing_ancestors, extra_recovery_ancestors, updated_mark))
            }) {
                Ok(apply::CommitOutcome::Committed(committed, state)) => (committed, state),
                Ok(apply::CommitOutcome::Diverged) => {
                    self.note_central_change(path);
                    return Ok(None);
                }
                Err(err) => return Err(err.into_error_logged("master write")),
            };

        for (dir, found) in &missing_ancestors {
            self.invalidate_hash_for_write(dir, found.is_dir());
        }
        self.invalidate_hash_for_write(path, new.is_dir());
        self.note_central_change(path);
        if let WriteAuthority::Recovery { prefix, .. } = authority {
            if let Some(mark) = updated_mark {
                self.recovery.marks.insert(prefix.clone(), mark);
            }
            self.record_recovery_write(prefix, path, new, &missing_ancestors);
            if !extra_recovery_ancestors.is_empty() {
                self.record_recovery_write(prefix, path, new, &extra_recovery_ancestors);
            }
        }
        let payload = Fanout::Announce {
            new: new.clone(),
            basis: previous.map(file_node),
        };
        self.fanout(origin, path, &payload);
        Ok(Some(committed))
    }

    fn prepare_remove_fanout(
        &self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: Option<&FileMetadata>,
    ) -> Result<PreparedRemoveFanout, MasterError> {
        match previous {
            Some(prev) => {
                let keys = self.delete_interest_keys(path, prev.is_dir());
                let need_descendants =
                    prev.is_dir() && self.has_descendant_delete_interest(origin, path);
                let descendants = if need_descendants {
                    let mut entries = self
                        .store
                        .range_meta(&CheckoutId::master(), path)
                        .map_err(MasterError::index)?;
                    entries.sort_by(|(a, _), (b, _)| {
                        b.depth().cmp(&a.depth()).then_with(|| a.cmp(b))
                    });
                    entries
                } else {
                    Vec::new()
                };
                Ok(PreparedRemoveFanout { keys, descendants })
            }
            None => Ok(PreparedRemoveFanout {
                keys: Vec::new(),
                descendants: Vec::new(),
            }),
        }
    }

    fn finish_remove_commit(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: Option<&FileMetadata>,
        authority: &WriteAuthority,
        updated_mark: Option<crate::recovery::MasterRecoveryMark>,
        fanout: &PreparedRemoveFanout,
    ) {
        self.invalidate_hash_prefix(path);
        self.drop_pending_under(path);
        self.note_central_change(path);
        if let WriteAuthority::Recovery { prefix, .. } = authority {
            if let Some(mark) = updated_mark {
                self.recovery.marks.insert(prefix.clone(), mark);
            }
            self.recovery.record_remove(prefix, path);
        }
        if let Some(prev) = previous {
            self.fanout_remove(origin, path, prev, &fanout.keys, &fanout.descendants);
        }
    }

    fn commit_applied_remove(
        &mut self,
        validated: apply::ValidatedMutation,
        origin: &Origin,
        op_id: Option<OperationId>,
        path: &CanonicalPath,
        previous: Option<&FileMetadata>,
        authority: &WriteAuthority,
    ) -> Result<Option<apply::CommittedMutation>, MasterError> {
        let fanout = match self.prepare_remove_fanout(origin, path, previous) {
            Ok(fanout) => fanout,
            Err(err) => {
                if let Err(rb_err) = validated.rollback() {
                    log::error!("master delete rollback failed after {err}: {rb_err}");
                }
                return Err(err);
            }
        };

        let (committed, updated_mark) = match validated.commit_with(|mutation_id, obs| {
            debug_assert_eq!(obs, apply::InstalledObservation::Removed);
            index::commit_leaves_with_hook(
                &self.store,
                &CheckoutId::master(),
                [index::LeafChange {
                    path,
                    meta: None,
                    last_synced: index::LastSynced::AdoptLeaf,
                }],
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    if let Origin::Slave { slave, checkout } = origin {
                        if let Some(op_id) = op_id {
                            batch.put_committed_operation(
                                slave.as_str(),
                                checkout.as_str(),
                                op_id,
                                &CommittedOpOutcome::DeleteAccepted { path: path.clone() },
                            )?;
                        }
                    }
                    match authority {
                        WriteAuthority::Recovery { epoch_id, prefix } => {
                            batch.bump_recovery_writes_and_clear_intent(prefix, *epoch_id)
                        }
                        WriteAuthority::SteadyCas { .. } => Ok(None),
                    }
                },
            )
            .map_err(MasterError::index)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, updated_mark)) => {
                (committed, updated_mark)
            }
            Ok(apply::CommitOutcome::Diverged) => {
                self.note_central_change(path);
                return Ok(None);
            }
            Err(err) => return Err(err.into_error_logged("master delete")),
        };

        self.finish_remove_commit(origin, path, previous, authority, updated_mark, &fanout);
        Ok(Some(committed))
    }

    fn delete_interest_keys(&self, path: &CanonicalPath, is_dir: bool) -> Vec<InterestKey> {
        let mut keys = self.roster.interested(path);
        if is_dir {
            let mut seen: HashSet<InterestKey> = keys.iter().cloned().collect();
            for key in self.roster.interested_under(path) {
                if seen.insert(key.clone()) {
                    keys.push(key);
                }
            }
        }
        keys
    }

    fn fanout_remove(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: &FileMetadata,
        keys: &[InterestKey],
        descendants: &[(CanonicalPath, FileMetadata)],
    ) {
        let basis = file_node(previous);
        for key in keys {
            if origin.committed(key) {
                continue;
            }
            let Some(central) = self.roster.central_of(key).cloned() else {
                continue;
            };
            let checkout_id = key.checkout.as_str().to_string();
            match route_delete_fanout(&central, path) {
                DeleteFanoutRoute::DeletePath => {
                    self.roster.push(
                        key,
                        ProtocolMessage::Delete {
                            transfer_id: TransferId::NONE,
                            op_id: None,
                            checkout_id,
                            path: path.clone(),
                            basis,
                        },
                    );
                }
                DeleteFanoutRoute::DeleteDescendants => {
                    if previous.is_dir() {
                        for (entry_path, entry_meta) in descendants {
                            if central.covers(entry_path)
                                && entry_path != &central
                                && !path_is_reserved(&central, entry_path)
                            {
                                self.roster.push(
                                    key,
                                    ProtocolMessage::Delete {
                                        transfer_id: TransferId::NONE,
                                        op_id: None,
                                        checkout_id: checkout_id.clone(),
                                        path: entry_path.clone(),
                                        basis: file_node(entry_meta),
                                    },
                                );
                            }
                        }
                    }
                }
                DeleteFanoutRoute::Skip => {}
            }
        }
    }

    fn authorize_write_failure(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        path: &CanonicalPath,
        incoming: IncomingAuthority,
    ) -> Result<WriteAuthority, TransferFailure> {
        match incoming {
            IncomingAuthority::SteadyCas(basis) => {
                if let Some(failure) = self.check_steady_write_failure(slave, checkout, &[path]) {
                    return Err(failure);
                }
                Ok(WriteAuthority::SteadyCas { basis })
            }
            IncomingAuthority::Recovery(epoch_id) => {
                let prefix =
                    self.check_recovery_source_write_failure(slave, checkout, epoch_id, path)?;
                Ok(WriteAuthority::Recovery { epoch_id, prefix })
            }
        }
    }

    fn recheck_authority_failure(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        path: &CanonicalPath,
        authority: &WriteAuthority,
    ) -> Result<(), TransferFailure> {
        let incoming = match authority {
            WriteAuthority::SteadyCas { basis } => IncomingAuthority::SteadyCas(*basis),
            WriteAuthority::Recovery { epoch_id, .. } => IncomingAuthority::Recovery(*epoch_id),
        };
        self.authorize_write_failure(slave, checkout, path, incoming)
            .map(|_| ())
    }

    fn check_session_path_failure(
        &self,
        peer: &[u8; 32],
        checkout_id: &str,
        path: &CanonicalPath,
        check_reserved: bool,
    ) -> Result<(Session, CheckoutName), TransferFailure> {
        let checkout = CheckoutName::new(checkout_id);
        let session = self
            .live_checkout(peer, &checkout)
            .map_err(NotSubscribed::into_failure)?;
        if !session.central.covers(path) {
            return Err(TransferFailure::OutsideCentral);
        }
        if check_reserved && path_is_reserved(&session.central, path) {
            return Err(TransferFailure::ReservedName);
        }
        Ok((session, checkout))
    }

    #[allow(clippy::result_large_err)]
    fn check_session_path(
        &self,
        peer: &[u8; 32],
        checkout_id: &str,
        path: &CanonicalPath,
        check_reserved: bool,
    ) -> Result<(Session, CheckoutName), ProtocolMessage> {
        let checkout = CheckoutName::new(checkout_id);
        let session = self
            .live_checkout(peer, &checkout)
            .map_err(|r| r.into_error(&checkout))?;
        if !session.central.covers(path) {
            return Err(ProtocolMessage::error(
                "outside_central",
                format!("{} is not under the subscribed central", path.as_str()),
            ));
        }
        if check_reserved && path_is_reserved(&session.central, path) {
            return Err(ProtocolMessage::error("reserved_name", path.as_str()));
        }
        Ok((session, checkout))
    }

    fn check_cas_replace(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        current: Option<&FileMetadata>,
        basis: Option<FileNode>,
        new_kind: EntryKind,
    ) -> Result<Option<TransferResult>, MasterError> {
        if let CasDecision::Reject { current } = decide_cas(current, basis, Some(new_kind)) {
            return Ok(Some(TransferResult {
                id: transfer_id,
                checkout_id: checkout_id.into(),
                path: path.clone(),
                outcome: TransferOutcome::Rejected(current),
            }));
        }
        if current.is_some_and(FileMetadata::is_dir)
            && new_kind != EntryKind::Dir
            && self.dir_has_children(path)?
        {
            return Ok(Some(TransferResult {
                id: transfer_id,
                checkout_id: checkout_id.into(),
                path: path.clone(),
                outcome: TransferOutcome::Rejected(current.cloned()),
            }));
        }
        if self.has_non_dir_ancestor(path)? {
            return Ok(Some(TransferResult {
                id: transfer_id,
                checkout_id: checkout_id.into(),
                path: path.clone(),
                outcome: TransferOutcome::Rejected(current.cloned()),
            }));
        }
        Ok(None)
    }

    pub(super) fn has_non_dir_ancestor(&self, path: &CanonicalPath) -> Result<bool, MasterError> {
        for anc in path.ancestors() {
            if anc.as_str() == "/" {
                continue;
            }
            if self.meta(&anc)?.is_some_and(|m| !m.is_dir()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn live_checkout(
        &self,
        peer: &[u8; 32],
        checkout: &CheckoutName,
    ) -> Result<Session, NotSubscribed> {
        let Some(slave) = self.roster.slave_of(peer).cloned() else {
            return Err(NotSubscribed::NoSession);
        };
        let Some(central) = self.roster.checkout_central(peer, checkout).cloned() else {
            return Err(NotSubscribed::UnknownCheckout);
        };
        Ok(Session { slave, central })
    }

    fn write_index(
        &mut self,
        path: &CanonicalPath,
        leaf: Option<&FileMetadata>,
        last_synced: index::LastSynced,
    ) -> Result<(), MasterError> {
        self.write_indexes([index::LeafChange {
            path,
            meta: leaf,
            last_synced,
        }])
    }

    fn write_indexes<'a>(
        &mut self,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
    ) -> Result<(), MasterError> {
        let changes: Vec<index::LeafChange<'a>> = changes.into_iter().collect();
        index::commit_leaves(&self.store, &CheckoutId::master(), changes.iter().copied())
            .map_err(MasterError::index)?;
        for change in &changes {
            match change.meta {
                Some(meta) => {
                    self.invalidate_hash_for_write(change.path, meta.is_dir());
                }
                None => {
                    self.invalidate_hash_prefix(change.path);
                }
            }
        }
        Ok(())
    }

    fn fanout(&mut self, origin: &Origin, path: &CanonicalPath, payload: &Fanout) {
        for key in self.roster.interested(path) {
            if origin.committed(&key) {
                continue;
            }
            let checkout_id = key.checkout.as_str().to_string();
            self.roster
                .push(&key, payload.to_message(checkout_id, path));
        }
    }

    fn commit(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        new: Option<&FileMetadata>,
        previous: Option<&FileMetadata>,
    ) -> Result<(), MasterError> {
        match (new, previous) {
            (Some(new), previous) => {
                self.write_index(path, Some(new), index::LastSynced::AdoptLeaf)?;
                self.note_central_change(path);
                let payload = Fanout::Announce {
                    new: new.clone(),
                    basis: previous.map(file_node),
                };
                self.fanout(origin, path, &payload);
                Ok(())
            }
            (None, Some(previous)) => {
                let fanout = self.prepare_remove_fanout(origin, path, Some(previous))?;
                index::commit_leaves(
                    &self.store,
                    &CheckoutId::master(),
                    [index::LeafChange {
                        path,
                        meta: None,
                        last_synced: index::LastSynced::AdoptLeaf,
                    }],
                )
                .map_err(MasterError::index)?;
                self.finish_remove_commit(
                    origin,
                    path,
                    Some(previous),
                    &WriteAuthority::SteadyCas { basis: None },
                    None,
                    &fanout,
                );
                Ok(())
            }
            (None, None) => {
                self.drop_pending_under(path);
                self.note_central_change(path);
                self.write_index(path, None, index::LastSynced::AdoptLeaf)
            }
        }
    }

    pub(super) fn collect_missing_ancestors(
        &self,
        path: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, MasterError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let mut missing: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for dir in ancestors {
            if self.meta(&dir)?.is_some() {
                continue;
            }
            let host = confine_host(&self.central_root, &dir)?;
            let Some(found) = meta::collect_dir_metadata(&host).map_err(MasterError::io(&host))?
            else {
                continue;
            };
            missing.push((dir, found.into_file_metadata()));
        }
        Ok(missing)
    }

    fn index_ancestors(&mut self, path: &CanonicalPath) -> Result<(), MasterError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let mut missing: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for dir in ancestors {
            if self.meta(&dir)?.is_some() {
                continue;
            }
            let host = confine_host(&self.central_root, &dir)?;
            fs::create_dir_all(&host).map_err(MasterError::io(&host))?;
            let Some(found) = meta::collect_from_path(&host).map_err(MasterError::io(&host))?
            else {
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
                    last_synced: index::LastSynced::AdoptLeaf,
                })
                .collect();
            self.write_indexes(changes)?;
        }
        Ok(())
    }

}

struct PreparedRemoveFanout {
    keys: Vec<InterestKey>,
    descendants: Vec<(CanonicalPath, FileMetadata)>,
}

pub fn reclaim_trash(trash: &Path) -> Result<(), MasterError> {
    apply::remove_trash(trash)?;
    Ok(())
}

fn path_is_reserved(central: &CanonicalPath, path: &CanonicalPath) -> bool {
    path.has_reserved_root_name()
        || strip_central(central, path).is_ok_and(|relative| relative.has_reserved_root_name())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SlaveAcl;
    use crate::keys::format_hex_key;
    use crate::merkle::{DirChild, dir_node, empty_dir_node};
    use crate::path::EntryName;
    use crate::test_support::{SyncSandbox, mem_store};

    #[test]
    fn recompute_index_repairs_a_dir_node_when_the_root_matches_stale_child() {
        let sandbox = SyncSandbox::new();
        let hello = sandbox.central_root().join("src/hello.txt");
        std::fs::create_dir_all(hello.parent().unwrap()).unwrap();
        std::fs::write(&hello, b"hello").unwrap();
        let src = CanonicalPath::parse("/src").unwrap();

        let store = mem_store();
        let ck = CheckoutId::master();
        let cfg_path = sandbox.write_master_config(vec![SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&[0xA1; 32])],
            allowed_prefixes: vec!["/src".into()],
        }]);
        let master = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
        assert!(!recompute_index(&store).unwrap());
        let good = master.store.get_dir_node(&ck, &src).unwrap().unwrap();
        drop(master);

        let stale = empty_dir_node();
        let root = dir_node(&[DirChild::Directory {
            name: EntryName::parse("src").unwrap(),
            node: stale,
        }]);
        store
            .write_batch(|batch| {
                batch.put_dir_node(&ck, &src, stale)?;
                batch.put_dir_node(&ck, &CanonicalPath::root(), root)?;
                Ok(())
            })
            .unwrap();

        assert!(recompute_index(&store).unwrap());
        assert_eq!(store.get_dir_node(&ck, &src).unwrap(), Some(good));
        assert!(!recompute_index(&store).unwrap());
    }

    #[test]
    fn master_pending_and_active_bulks_invariants_hold_across_slot_replace_and_drops() {
        use crate::test_support::{
            ALICE, BACKUP, announce, file_meta, p, subscribe, whole_header_id,
        };

        let sandbox = SyncSandbox::new();
        let cfg_path = sandbox.write_master_config(vec![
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
        let mut master =
            Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap();
        master.assert_pending_invariants();

        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        master
            .handle(
                BACKUP,
                subscribe("backup-1", &[("bak", "/"), ("bak2", "/src")]),
            )
            .unwrap();

        let extract_id = |reply: Reply| match reply {
            Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };

        let id_a1 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/x.txt", file_meta(b"a-v1"), None))
                .unwrap(),
        );
        let id_b1 = extract_id(
            master
                .handle(BACKUP, announce("bak", "/src/x.txt", file_meta(b"b-1"), None))
                .unwrap(),
        );
        let id_b2 = extract_id(
            master
                .handle(BACKUP, announce("bak2", "/src/x.txt", file_meta(b"b-2"), None))
                .unwrap(),
        );
        master.assert_pending_invariants();

        // Put ALICE's id_a1 into active job tracking, then supersede it on the same slot.
        let plan = master
            .prepare_apply_bulk(ALICE, whole_header_id(id_a1, "src", "/src/x.txt", b"a-v1"))
            .unwrap();
        assert!(matches!(plan, ApplyBulkPlan::Reconstruct(_)));
        assert!(master.pending.has_active_jobs(&(ALICE, id_a1)));
        assert_eq!(master.pending.active_job_count(&(ALICE, id_a1)), 1);
        master.assert_pending_invariants();

        let id_a2 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/x.txt", file_meta(b"a-v2"), None))
                .unwrap(),
        );
        assert_ne!(id_a1, id_a2);
        assert!(master.pending.get(&(ALICE, id_a1)).is_none());
        assert!(!master.pending.has_active_jobs(&(ALICE, id_a1)));
        assert!(master.pending.get(&(ALICE, id_a2)).is_some());
        assert!(master.pending.get(&(BACKUP, id_b1)).is_some());
        assert!(master.pending.get(&(BACKUP, id_b2)).is_some());
        master.assert_pending_invariants();

        // plan_reask_idle for BACKUP touches only BACKUP's 2 pending rows.
        let future = Instant::now() + Duration::from_secs(60);
        let reasks = master.plan_reask_idle(BACKUP, future);
        assert_eq!(reasks.len(), 2);
        master.assert_pending_invariants();

        // drop_pending_checkout drops only the named checkout for that peer.
        master.drop_pending_checkout(BACKUP, "bak");
        assert!(master.pending.get(&(BACKUP, id_b1)).is_none());
        assert!(master.pending.get(&(BACKUP, id_b2)).is_some());
        assert!(master.pending.get(&(ALICE, id_a2)).is_some());
        master.assert_pending_invariants();

        // drop_pending drops only BACKUP's remaining entries.
        master.drop_pending(BACKUP);
        assert!(master.pending.get(&(BACKUP, id_b2)).is_none());
        assert!(master.pending.get(&(ALICE, id_a2)).is_some());
        master.assert_pending_invariants();

        // drop_pending_under clears ALICE's remaining entry.
        master.drop_pending_under(&p("/src"));
        assert_eq!(master.pending.len(), 0);
        assert_eq!(master.pending.total_active_jobs(), 0);
        master.assert_pending_invariants();
    }

    #[test]
    fn master_transfer_result_settlement_validates_and_preserves_active_bulks_invariants() {
        use crate::protocol::{TransferOutcome, TransferResult};
        use crate::test_support::{
            ALICE, BACKUP, announce, file_meta, p, subscribe, whole_header_id,
        };

        let sandbox = SyncSandbox::new();
        let cfg_path = sandbox.write_master_config(vec![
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
        let mut master =
            Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap();
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        master
            .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
            .unwrap();

        let extract_id = |reply: Reply| match reply {
            Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };

        let id1 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/x", file_meta(b"payload-1"), None))
                .unwrap(),
        );
        let plan = master
            .prepare_apply_bulk(ALICE, whole_header_id(id1, "src", "/src/x", b"payload-1"))
            .unwrap();
        let ApplyBulkPlan::Reconstruct(job1) = plan else {
            panic!("expected Reconstruct");
        };
        assert!(master.pending.get(&(ALICE, id1)).is_some());
        assert!(master.pending.has_active_jobs(&(ALICE, id1)));
        assert_eq!(master.pending.active_job_count(&(ALICE, id1)), 1);
        master.assert_pending_invariants();

        // Wrong path, wrong checkout, wrong peer, Accepted, Rejected all leave pending + active jobs untouched.
        for (sender, result) in [
            (
                ALICE,
                TransferResult {
                    id: id1,
                    checkout_id: "src".into(),
                    path: p("/src/other"),
                    outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                },
            ),
            (
                ALICE,
                TransferResult {
                    id: id1,
                    checkout_id: "bak".into(),
                    path: p("/src/x"),
                    outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                },
            ),
            (
                BACKUP,
                TransferResult {
                    id: id1,
                    checkout_id: "src".into(),
                    path: p("/src/x"),
                    outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                },
            ),
            (
                ALICE,
                TransferResult {
                    id: id1,
                    checkout_id: "src".into(),
                    path: p("/src/x"),
                    outcome: TransferOutcome::Accepted(None),
                },
            ),
            (
                ALICE,
                TransferResult {
                    id: id1,
                    checkout_id: "src".into(),
                    path: p("/src/x"),
                    outcome: TransferOutcome::Rejected(None),
                },
            ),
        ] {
            let reply = master
                .handle(sender, ProtocolMessage::TransferResult(result))
                .unwrap();
            assert!(matches!(reply, Reply::Quiet));
            assert!(master.pending.get(&(ALICE, id1)).is_some());
            assert!(master.pending.has_active_jobs(&(ALICE, id1)));
            assert_eq!(master.pending.active_job_count(&(ALICE, id1)), 1);
            master.assert_pending_invariants();
        }

        // Real bulk finishes cleanly and commits.
        let outcome1 = job1.run_slice(b"payload-1").unwrap();
        let done = master.finish_apply_bulk(ALICE, outcome1).unwrap();
        assert!(matches!(
            done,
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(_),
                ..
            }))
        ));
        assert!(master.pending.get(&(ALICE, id1)).is_none());
        assert!(!master.pending.has_active_jobs(&(ALICE, id1)));
        master.assert_pending_invariants();

        // Matching Failed(MissingHash) settles pending entry and active jobs cleanly.
        let id2 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/y", file_meta(b"payload-2"), None))
                .unwrap(),
        );
        let plan2 = master
            .prepare_apply_bulk(ALICE, whole_header_id(id2, "src", "/src/y", b"payload-2"))
            .unwrap();
        assert!(matches!(plan2, ApplyBulkPlan::Reconstruct(_)));
        assert!(master.pending.has_active_jobs(&(ALICE, id2)));

        let settled = master
            .handle(
                ALICE,
                ProtocolMessage::TransferResult(TransferResult {
                    id: id2,
                    checkout_id: "src".into(),
                    path: p("/src/y"),
                    outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                }),
            )
            .unwrap();
        assert!(matches!(settled, Reply::Quiet));
        assert!(master.pending.get(&(ALICE, id2)).is_none());
        assert!(!master.pending.has_active_jobs(&(ALICE, id2)));
        master.assert_pending_invariants();
    }

    #[test]
    fn master_overlapping_bulk_jobs_preserve_active_bulks_invariants_and_replay_terminal_outcome() {
        use std::io::Write;
        use crate::protocol::{TransferOutcome, TransferResult};
        use crate::test_support::{ALICE, announce, file_meta, subscribe, whole_header_id};

        let sandbox = SyncSandbox::new();
        let cfg_path = sandbox.write_master_config(vec![SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        }]);
        let mut master =
            Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap();
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        let extract_id = |reply: Reply| match reply {
            Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };

        // 1. Overlapping jobs: job 1 finishes Retry, job 3 starts, job 2 commits, job 3 fails late.
        let body1 = b"overlap-commit";
        let id1 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/a.txt", file_meta(body1), None))
                .unwrap(),
        );
        let hdr1 = whole_header_id(id1, "src", "/src/a.txt", body1);
        let ApplyBulkPlan::Reconstruct(job1) =
            master.prepare_apply_bulk(ALICE, hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job1");
        };
        let ApplyBulkPlan::Reconstruct(job2) =
            master.prepare_apply_bulk(ALICE, hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job2");
        };
        assert!(master.pending.has_active_jobs(&(ALICE, id1)));
        assert_eq!(master.pending.active_job_count(&(ALICE, id1)), 2);
        master.assert_pending_invariants();

        // Job 1 fails first -> Retry; removes ONLY job 1 from active_jobs while
        // keeping job 2 registered (count 2 -> 1), so plan_reask_idle stays empty.
        let mut st1 = job1.open_stage().unwrap();
        st1.write_all(b"corrupt-1").unwrap();
        let fail1 = job1.complete_whole(st1);
        assert!(matches!(
            master.finish_apply_bulk(ALICE, fail1).unwrap(),
            Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) if transfer_id == id1
        ));
        assert!(master.pending.get(&(ALICE, id1)).is_some_and(|e| e.retried));
        assert!(master.pending.has_active_jobs(&(ALICE, id1)));
        assert_eq!(master.pending.active_job_count(&(ALICE, id1)), 1);
        let future = Instant::now() + Duration::from_secs(60);
        assert!(master.plan_reask_idle(ALICE, future).is_empty());
        master.assert_pending_invariants();

        // Job 3 starts for the retry -> active_job_count rises to 2 (job 2 + job 3).
        let ApplyBulkPlan::Reconstruct(job3) =
            master.prepare_apply_bulk(ALICE, hdr1.clone()).unwrap()
        else {
            panic!("expected Reconstruct for job3");
        };
        assert!(master.pending.has_active_jobs(&(ALICE, id1)));
        assert_eq!(master.pending.active_job_count(&(ALICE, id1)), 2);
        master.assert_pending_invariants();

        // Job 2 finishes with Ready -> commits, clearing pending entry and all active jobs!
        let ok2 = job2.run_slice(body1).unwrap();
        assert!(matches!(
            master.finish_apply_bulk(ALICE, ok2).unwrap(),
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(Some(_)),
                ..
            }))
        ));
        assert!(master.pending.get(&(ALICE, id1)).is_none());
        assert!(!master.pending.has_active_jobs(&(ALICE, id1)));
        assert_eq!(master.pending.total_active_jobs(), 0);
        master.assert_pending_invariants();

        // Late job 3 fails -> replays Accepted (not UnknownTransfer), invariants remain intact.
        let mut st3 = job3.open_stage().unwrap();
        st3.write_all(b"corrupt-3").unwrap();
        let fail3 = job3.complete_whole(st3);
        assert!(matches!(
            master.finish_apply_bulk(ALICE, fail3).unwrap(),
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(Some(_)),
                ..
            }))
        ));
        assert_eq!(master.pending.total_active_jobs(), 0);
        master.assert_pending_invariants();

        // 2. Overlapping jobs reaching terminal KeepLive -> late Ready and Failed both replay KeepLive.
        let body2 = b"overlap-keeplive";
        let id2 = extract_id(
            master
                .handle(ALICE, announce("src", "/src/b.txt", file_meta(body2), None))
                .unwrap(),
        );
        let hdr2 = whole_header_id(id2, "src", "/src/b.txt", body2);
        let ApplyBulkPlan::Reconstruct(kjob_fail1) =
            master.prepare_apply_bulk(ALICE, hdr2.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let ApplyBulkPlan::Reconstruct(kjob_fail2) =
            master.prepare_apply_bulk(ALICE, hdr2.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let ApplyBulkPlan::Reconstruct(kjob_late_fail) =
            master.prepare_apply_bulk(ALICE, hdr2.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let ApplyBulkPlan::Reconstruct(kjob_late_ready) =
            master.prepare_apply_bulk(ALICE, hdr2).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        assert_eq!(master.pending.active_job_count(&(ALICE, id2)), 4);
        master.assert_pending_invariants();

        let bad_outcome = |job: ApplyBulkJob| {
            let mut st = job.open_stage().unwrap();
            st.write_all(b"wrong").unwrap();
            job.complete_whole(st)
        };
        let out_f1 = bad_outcome(kjob_fail1);
        let out_f2 = bad_outcome(kjob_fail2);
        let out_late_fail = bad_outcome(kjob_late_fail);
        let out_late_ready = kjob_late_ready.run_slice(body2).unwrap();

        assert!(matches!(
            master.finish_apply_bulk(ALICE, out_f1).unwrap(),
            Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) if transfer_id == id2
        ));
        assert_eq!(master.pending.active_job_count(&(ALICE, id2)), 3);
        master.assert_pending_invariants();

        assert!(matches!(
            master.finish_apply_bulk(ALICE, out_f2).unwrap(),
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                ..
            }))
        ));
        assert!(master.pending.get(&(ALICE, id2)).is_none());
        assert!(!master.pending.has_active_jobs(&(ALICE, id2)));
        master.assert_pending_invariants();

        for late in [out_late_fail, out_late_ready] {
            assert!(matches!(
                master.finish_apply_bulk(ALICE, late).unwrap(),
                Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                    ..
                }))
            ));
            master.assert_pending_invariants();
        }
        assert_eq!(master.pending.total_active_jobs(), 0);
    }

    #[test]
    fn master_raii_drop_and_sync_io_error_release_active_jobs_and_prune_dead_entries() {
        use crate::path::RESERVED_TMP;
        use crate::test_support::{ALICE, announce, file_meta, subscribe, whole_header_id};

        let sandbox = SyncSandbox::new();
        let cfg_path = sandbox.write_master_config(vec![SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        }]);
        let mut master =
            Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap();
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        let body = b"master-raii-and-io-err";
        let Reply::Send(ProtocolMessage::SignatureRequest {
            transfer_id: id, ..
        }) = master
            .handle(ALICE, announce("src", "/src/r.txt", file_meta(body), None))
            .unwrap()
        else {
            panic!("expected SignatureRequest");
        };
        let hdr = whole_header_id(id, "src", "/src/r.txt", body);

        // 1. Dropping ApplyBulkJob without cancel_apply_job immediately releases liveness.
        let ApplyBulkPlan::Reconstruct(job) = master.prepare_apply_bulk(ALICE, hdr.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        assert_eq!(master.pending.active_job_count(&(ALICE, id)), 1);
        drop(job);
        assert_eq!(master.pending.active_job_count(&(ALICE, id)), 0);
        assert!(!master.pending.has_active_jobs(&(ALICE, id)));
        let future = Instant::now() + Duration::from_secs(60);
        assert_eq!(master.plan_reask_idle(ALICE, future).len(), 1);
        master.assert_pending_invariants();

        // 2. Master::apply_bulk staging I/O error releases active job immediately.
        let tmp = sandbox.central_root().join(RESERVED_TMP);
        if tmp.is_dir() {
            fs::remove_dir_all(&tmp).unwrap();
        }
        fs::write(&tmp, b"blocker").unwrap();
        assert!(master.apply_bulk(ALICE, hdr, body).is_err());
        assert_eq!(master.pending.active_job_count(&(ALICE, id)), 0);
        assert_eq!(master.pending.total_active_jobs(), 0);
        assert!(!master.pending.has_active_jobs(&(ALICE, id)));
        master.assert_pending_invariants();
        fs::remove_file(&tmp).unwrap();
    }
}
