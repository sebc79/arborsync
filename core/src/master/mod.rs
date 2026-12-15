//! One synchronous writer of the global index.
//! The binary serializes QUIC, `notify`, and rate limits into
//! [`Master::handle`], [`Master::prepare_delete`], [`Master::note_local`],
//! and [`Master::poll`].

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
use crate::bulk_tracker::BulkApplyTracker;
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::{ContentHash, FileNode};
use crate::hashing::HashKey;
use crate::index;
use crate::inflight::Inflight;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, PathError, canonical_to_host, confine_host, strip_central};
use crate::protocol::ProtocolMessage;
use crate::recovery::EpochId;
use crate::rules::{DeleteFanoutRoute, route_delete_fanout};
use crate::status::{MasterStatus, PeerLive, Queues, StatusLedger};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};
use crate::transfer::{BulkTransfer, PreparedFulfill, SignatureJob};
use crate::tune::Tune;

use roster::{InterestKey, NotSubscribed, Roster, Session};

pub use crate::apply::{ApplyError, BulkStage, VerifiedContent};
pub use local::{CentralWalk, recompute_index, survey_central};
pub use recovery::{
    RecoveryControlError, StartRecoveryOutcome, StartRecoveryRequest, abort_recovery_offline,
    offline_recovery_status,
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

/// Result of handling a slave delete or recovery delete on master.
///
/// When `Reclaim` is returned, the live entry has ALREADY been atomically moved
/// out of the live tree into `.arborsync-tmp/` and parent-fsynced before the
/// index commit and `CasAccept`. The caller only needs to remove the isolated
/// `trash` path on a background thread; a crash before background cleanup
/// completes cannot resurrect the deleted path because startup wipes
/// `.arborsync-tmp/`.
#[derive(Debug)]
pub enum PreparedDelete {
    Reply(ProtocolMessage),
    Reclaim {
        reply: ProtocolMessage,
        trash: PathBuf,
    },
}

pub enum FulfillPlan {
    BulkHost {
        host: PathBuf,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    },
    Send(ProtocolMessage),
}

pub enum AnnouncePlan {
    Reply(Reply),
    Signature(SignatureJob),
}

type PendingKey = ([u8; 32], String, CanonicalPath);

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
}

pub struct Master {
    cfg: LoadedMaster,
    store: RedbStorage,
    central_root: PathBuf,
    roster: Roster,
    inflight: Inflight,
    pending: BulkApplyTracker<PendingKey, MasterPendingMeta>,
    active_bulks: HashSet<PendingKey>,
    fulfilling: HashMap<u64, [u8; 32]>,
    next_fulfill_id: u64,
    hashing: HashSet<HashKey>,
    status: StatusLedger,
    pending_notifies: HashMap<u64, Arc<Notify>>,
    recovery: recovery::RecoveryTracker,
}

impl Master {
    pub fn open(cfg: LoadedMaster, store: RedbStorage) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root(cfg.central_root())?;
        let recovery = recovery::RecoveryTracker::load(&store)?;

        let debounce = Duration::from_millis(cfg.watcher_debounce_ms());
        let mut master = Self {
            cfg,
            store,
            central_root,
            roster: Roster::default(),
            inflight: Inflight::new(debounce),
            pending: BulkApplyTracker::new(),
            active_bulks: HashSet::new(),
            fulfilling: HashMap::new(),
            next_fulfill_id: 0,
            hashing: HashSet::new(),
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
        // A clean directory hash still names files the disk has lost. Surveying
        // on open drops those rows so the next reconcile can copy them back.
        master.rescan()?;
        Ok(master)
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

    fn handle_with_session(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<Reply, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(slave.as_deref(), &msg);
        let reply = self.handle_message(session_id, peer, msg)?;
        self.record_reply(slave.as_deref(), &reply);
        Ok(reply)
    }

    fn handle_message(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<Reply, MasterError> {
        if self.cfg.acl_for_public_key(&peer).is_none() {
            return Ok(Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            });
        }
        match msg {
            ProtocolMessage::Subscribe {
                slave_id,
                checkouts,
            } => {
                if let Some(acl) = self.cfg.acl_for_public_key(&peer) {
                    if acl.id() != slave_id {
                        return Ok(Reply::Hangup {
                            reason: format!("slave_id {slave_id} is not bound to this key"),
                            rate_limit: true,
                        });
                    }
                }
                self.on_subscribe(session_id, peer, slave_id, checkouts)
            }
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => Ok(Reply::Send(self.on_announce(
                peer,
                checkout_id,
                path,
                new,
                IncomingAuthority::SteadyCas(basis),
            )?)),
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            } => Ok(Reply::Send(self.on_delete(
                peer,
                checkout_id,
                path,
                IncomingAuthority::SteadyCas(Some(basis)),
                false,
            )?)),
            ProtocolMessage::Rename {
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            } => self.on_rename(peer, checkout_id, from, to, from_basis, to_new),
            ProtocolMessage::Disconnect { .. } => {
                match session_id {
                    Some(id) => self.detach_session(id, peer),
                    None => self.disconnect(peer),
                }
                Ok(Reply::Hangup {
                    reason: "peer disconnect".into(),
                    rate_limit: false,
                })
            }
            ProtocolMessage::Error { code, message } => {
                if matches!(code.as_str(), "missing_hash" | "wiping") {
                    if let Ok(path) = CanonicalPath::parse(&message) {
                        self.drop_pending_peer_path(peer, &path);
                    }
                }
                let slave = self.status_slave(&peer);
                self.status
                    .error(slave.as_deref(), format!("error:{code}:{message}"));
                Ok(Reply::Quiet)
            }
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature,
            } => self
                .plan_fulfill_inner(peer, checkout_id, path, want_hash, signature)?
                .run(),
            ProtocolMessage::RootReport {
                checkout_id,
                path,
                root,
            } => Ok(Reply::Send(self.on_root_report(
                peer,
                checkout_id,
                path,
                root,
            )?)),
            ProtocolMessage::DirListRequest {
                checkout_id,
                path,
                after,
            } => Ok(Reply::Send(self.on_dir_list(
                peer,
                checkout_id,
                path,
                after,
            )?)),
            ProtocolMessage::EpochReport { checkouts, claims } => {
                self.on_epoch_report(peer, checkouts, claims)
            }
            ProtocolMessage::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
                new,
            } => Ok(Reply::Send(self.on_announce(
                peer,
                checkout_id,
                path,
                new,
                IncomingAuthority::Recovery(epoch_id),
            )?)),
            ProtocolMessage::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
                recursive,
            } => Ok(Reply::Send(self.on_delete(
                peer,
                checkout_id,
                path,
                IncomingAuthority::Recovery(epoch_id),
                recursive,
            )?)),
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
            other => Ok(Reply::Send(ProtocolMessage::error(
                "unsupported",
                format!("{other:?}"),
            ))),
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

    /// The id of a peer that has subscribed, which is the only peer a gauge can
    /// belong to. Unlike `status_slave`, an ACL row alone is not enough.
    fn live_slave_id(&self, peer: &[u8; 32]) -> Option<String> {
        self.roster.slave_of(peer).map(|id| id.as_str().to_string())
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
                let pending = self
                    .pending
                    .keys()
                    .filter(|key| key.0 == session.peer)
                    .count();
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
        let debounce_changed = next.watcher_debounce_ms() != self.cfg.watcher_debounce_ms();
        self.cfg = next;
        if debounce_changed {
            self.inflight
                .set_window(Duration::from_millis(self.cfg.watcher_debounce_ms()));
        }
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

    /// Handle `FileAnnounce` or `RecoveryPush` under the mutex, deferring Copia
    /// signature generation to an off-lock [`SignatureJob`] when a live basis exists.
    pub fn plan_announce(
        &mut self,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<AnnouncePlan, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(slave.as_deref(), &msg);
        if self.cfg.acl_for_public_key(&peer).is_none() {
            let reply = Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            };
            self.record_reply(slave.as_deref(), &reply);
            return Ok(AnnouncePlan::Reply(reply));
        }
        let (checkout_id, path, new, incoming) = match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => (checkout_id, path, new, IncomingAuthority::SteadyCas(basis)),
            ProtocolMessage::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
                new,
            } => (checkout_id, path, new, IncomingAuthority::Recovery(epoch_id)),
            other => {
                let reply = Reply::Send(ProtocolMessage::error("unsupported", format!("{other:?}")));
                self.record_reply(slave.as_deref(), &reply);
                return Ok(AnnouncePlan::Reply(reply));
            }
        };
        let plan = self.on_announce_plan(peer, checkout_id, path, new, incoming)?;
        match &plan {
            AnnouncePlan::Reply(reply) => self.record_reply(slave.as_deref(), reply),
            AnnouncePlan::Signature(job) => {
                self.status.outbound(
                    slave.as_deref(),
                    &ProtocolMessage::SignatureRequest {
                        checkout_id: job.checkout_id.clone(),
                        path: job.path.clone(),
                        want_hash: job.want_hash,
                        signature: Vec::new(),
                    },
                );
            }
        }
        Ok(plan)
    }

    fn on_announce(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        incoming: IncomingAuthority,
    ) -> Result<ProtocolMessage, MasterError> {
        match self.on_announce_plan(peer, checkout_id, path, new, incoming)? {
            AnnouncePlan::Reply(Reply::Send(msg)) => Ok(msg),
            AnnouncePlan::Reply(_) => unreachable!("on_announce_plan only produces Reply::Send"),
            AnnouncePlan::Signature(job) => {
                let host = job.host.clone();
                job.try_build().map_err(MasterError::io(&host))
            }
        }
    }

    fn on_announce_plan(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        incoming: IncomingAuthority,
    ) -> Result<AnnouncePlan, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(AnnouncePlan::Reply(Reply::Send(msg))),
        };
        let authority = match self.authorize_write(&session.slave, &checkout, &path, incoming) {
            Ok(auth) => auth,
            Err(msg) => return Ok(AnnouncePlan::Reply(Reply::Send(msg))),
        };
        if path.as_str() == "/" && !new.is_dir() {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ))));
        }

        let current = self.meta(&path)?;
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let mut meta_only_update = false;
        match &authority {
            WriteAuthority::SteadyCas { basis } => {
                if let Some(reject) =
                    self.check_cas_replace(&checkout_id, &path, current.as_ref(), *basis, new.kind())?
                {
                    return Ok(AnnouncePlan::Reply(Reply::Send(reject)));
                }
            }
            WriteAuthority::Recovery { .. } => {
                if current.as_ref() == Some(&new) {
                    return Ok(AnnouncePlan::Reply(Reply::Send(
                        ProtocolMessage::CasAccept {
                            checkout_id,
                            path,
                            file_node: Some(file_node(&new)),
                        },
                    )));
                }
                if let Some((size, content_hash)) = new.content() {
                    if current.as_ref().is_some_and(|live| {
                        live.kind() == new.kind() && live.content() == Some((size, content_hash))
                    }) {
                        let host = canonical_to_host(&self.central_root, &path);
                        meta_only_update = apply::content_matches(&host, content_hash)
                            .map_err(MasterError::io(&host))?;
                    }
                }
            }
        }

        if meta_only_update || new.is_dir() {
            self.pending
                .remove(&(peer, checkout_id.clone(), path.clone()));
            self.publish_with(&path, &new, |root| {
                if meta_only_update {
                    apply::apply_meta_live(root, &path, &new)
                } else {
                    apply::install_live(
                        root,
                        &path,
                        &new,
                        current.as_ref(),
                        apply::LiveSource::Bytes(&[]),
                        None,
                    )
                }
            })?;
            let committed = file_node(&new);
            self.commit(&origin, &path, Some(&new), current.as_ref())?;
            if let WriteAuthority::Recovery { ref prefix, .. } = authority {
                self.bump_recovery_writes(prefix)?;
            }
            return Ok(AnnouncePlan::Reply(Reply::Send(
                ProtocolMessage::CasAccept {
                    checkout_id,
                    path,
                    file_node: Some(committed),
                },
            )));
        }

        let host = canonical_to_host(&self.central_root, &path);
        let skip_live = current.as_ref().is_some_and(|live| live.kind() != new.kind());
        let want_hash = new.content_hash();
        let kind = new.kind();
        self.pending.track(
            (peer, checkout_id.clone(), path.clone()),
            checkout_id.clone(),
            path.clone(),
            new,
            MasterPendingMeta {
                authority,
                origin,
                previous: current,
            },
            Instant::now(),
        );
        if skip_live || kind != EntryKind::File {
            return Ok(AnnouncePlan::Reply(Reply::Send(
                ProtocolMessage::SignatureRequest {
                    checkout_id,
                    path,
                    want_hash,
                    signature: Vec::new(),
                },
            )));
        }
        Ok(AnnouncePlan::Signature(SignatureJob {
            checkout_id,
            path,
            want_hash,
            kind,
            host,
            skip_live,
        }))
    }

    fn on_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        incoming: IncomingAuthority,
        recursive: bool,
    ) -> Result<ProtocolMessage, MasterError> {
        match self.run_delete(peer, checkout_id, path, incoming, recursive)? {
            PreparedDelete::Reply(msg) => Ok(msg),
            PreparedDelete::Reclaim { reply, trash } => {
                apply::remove_trash(&trash)?;
                Ok(reply)
            }
        }
    }

    /// Atomically move the live entry into `.arborsync-tmp/` (crash-durable before
    /// the index commit), commit the delete, and return any isolated trash path
    /// for asynchronous reclamation via [`reclaim_trash`].
    pub fn prepare_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<PreparedDelete, MasterError> {
        self.prepare_delete_msg(
            peer,
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            },
        )
    }

    /// Handle `Delete` or `RecoveryDelete` with off-actor trash reclamation.
    pub fn prepare_delete_msg(
        &mut self,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> Result<PreparedDelete, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(slave.as_deref(), &msg);
        let (checkout_id, path, incoming, recursive) = match msg {
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            } => (
                checkout_id,
                path,
                IncomingAuthority::SteadyCas(Some(basis)),
                false,
            ),
            ProtocolMessage::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
                recursive,
            } => (
                checkout_id,
                path,
                IncomingAuthority::Recovery(epoch_id),
                recursive,
            ),
            other => {
                let err = ProtocolMessage::error("unsupported", format!("{other:?}"));
                self.record_reply(slave.as_deref(), &Reply::Send(err.clone()));
                return Ok(PreparedDelete::Reply(err));
            }
        };
        let prepared = self.run_delete(peer, checkout_id, path, incoming, recursive)?;
        let reply = match &prepared {
            PreparedDelete::Reply(msg) | PreparedDelete::Reclaim { reply: msg, .. } => msg.clone(),
        };
        self.record_reply(slave.as_deref(), &Reply::Send(reply));
        Ok(prepared)
    }

    fn run_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        incoming: IncomingAuthority,
        recursive: bool,
    ) -> Result<PreparedDelete, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(PreparedDelete::Reply(msg)),
        };
        let authority = match self.authorize_write(&session.slave, &checkout, &path, incoming) {
            Ok(auth) => auth,
            Err(msg) => return Ok(PreparedDelete::Reply(msg)),
        };
        if path.as_str() == "/" {
            return Ok(PreparedDelete::Reply(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            )));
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
                    return Ok(PreparedDelete::Reply(ProtocolMessage::CasReject {
                        checkout_id,
                        path,
                        current,
                    }));
                }
                if current.as_ref().is_some_and(FileMetadata::is_dir)
                    && self.dir_has_children(&path)?
                {
                    return Ok(PreparedDelete::Reply(ProtocolMessage::CasReject {
                        checkout_id,
                        path,
                        current,
                    }));
                }
                current.expect("delete CAS accepted a live path")
            }
            WriteAuthority::Recovery { .. } => {
                let Some(previous) = current else {
                    return Ok(PreparedDelete::Reply(ProtocolMessage::CasAccept {
                        checkout_id,
                        path,
                        file_node: None,
                    }));
                };
                if previous.is_dir() && !recursive && self.dir_has_children(&path)? {
                    return Ok(PreparedDelete::Reply(ProtocolMessage::error(
                        "dir_not_empty",
                        path.as_str(),
                    )));
                }
                previous
            }
        };
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let trash = apply::trash_live(&self.central_root, &path)?;
        let committed = self
            .commit_remove(&origin, &path, &previous)
            .and_then(|()| match &authority {
                WriteAuthority::Recovery { prefix, .. } => self.bump_recovery_writes(prefix),
                WriteAuthority::SteadyCas { .. } => Ok(()),
            });
        if let Err(err) = committed {
            if let Some(trash) = trash.as_deref() {
                apply::restore_trash(&self.central_root, &path, trash);
            }
            return Err(err);
        }
        let accept = ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: None,
        };
        Ok(match trash {
            Some(trash) => PreparedDelete::Reclaim {
                reply: accept,
                trash,
            },
            None => PreparedDelete::Reply(accept),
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

    fn commit_remove(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: &FileMetadata,
    ) -> Result<(), MasterError> {
        self.drop_pending_under(path);
        let keys = self.delete_interest_keys(path, previous.is_dir());
        let need_descendants =
            previous.is_dir() && self.has_descendant_delete_interest(origin, path);
        let descendants = if need_descendants {
            let mut entries = self
                .store
                .range_meta(&CheckoutId::master(), path)
                .map_err(MasterError::index)?;
            entries.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            Vec::new()
        };

        self.write_index(path, None, index::LastSynced::AdoptLeaf)?;
        self.fanout_remove(origin, path, previous, &keys, &descendants);
        Ok(())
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

    #[allow(clippy::result_large_err)]
    fn authorize_write(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        path: &CanonicalPath,
        incoming: IncomingAuthority,
    ) -> Result<WriteAuthority, ProtocolMessage> {
        match incoming {
            IncomingAuthority::SteadyCas(basis) => {
                if let Some(msg) = self.check_steady_write(slave, checkout, &[path]) {
                    return Err(msg);
                }
                Ok(WriteAuthority::SteadyCas { basis })
            }
            IncomingAuthority::Recovery(epoch_id) => {
                let prefix = self.check_recovery_source_write(slave, checkout, epoch_id, path)?;
                Ok(WriteAuthority::Recovery { epoch_id, prefix })
            }
        }
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn recheck_authority(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        path: &CanonicalPath,
        authority: &WriteAuthority,
    ) -> Result<(), ProtocolMessage> {
        let incoming = match authority {
            WriteAuthority::SteadyCas { basis } => IncomingAuthority::SteadyCas(*basis),
            WriteAuthority::Recovery { epoch_id, .. } => IncomingAuthority::Recovery(*epoch_id),
        };
        self.authorize_write(slave, checkout, path, incoming)
            .map(|_| ())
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
        checkout_id: &str,
        path: &CanonicalPath,
        current: Option<&FileMetadata>,
        basis: Option<FileNode>,
        new_kind: EntryKind,
    ) -> Result<Option<ProtocolMessage>, MasterError> {
        if let CasDecision::Reject { current } = decide_cas(current, basis, Some(new_kind)) {
            return Ok(Some(ProtocolMessage::CasReject {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                current,
            }));
        }
        if current.is_some_and(FileMetadata::is_dir)
            && new_kind != EntryKind::Dir
            && self.dir_has_children(path)?
        {
            return Ok(Some(ProtocolMessage::CasReject {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                current: current.cloned(),
            }));
        }
        if self.has_non_dir_ancestor(path)? {
            return Ok(Some(ProtocolMessage::CasReject {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                current: current.cloned(),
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
        index::commit_leaves(&self.store, &CheckoutId::master(), changes)
            .map_err(MasterError::index)
    }

    fn rename_index(
        &mut self,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: &FileMetadata,
        last_synced: index::LastSynced,
    ) -> Result<(), MasterError> {
        index::rename_subtree(
            &self.store,
            &CheckoutId::master(),
            from,
            to,
            to_new,
            last_synced,
        )
        .map_err(MasterError::index)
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
                let payload = Fanout::Announce {
                    new: new.clone(),
                    basis: previous.map(file_node),
                };
                self.fanout(origin, path, &payload);
                Ok(())
            }
            (None, Some(previous)) => self.commit_remove(origin, path, previous),
            (None, None) => {
                self.drop_pending_under(path);
                self.write_index(path, None, index::LastSynced::AdoptLeaf)
            }
        }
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

    fn publish_with(
        &mut self,
        path: &CanonicalPath,
        new: &FileMetadata,
        write: impl FnOnce(&Path) -> Result<(), ApplyError>,
    ) -> Result<(), MasterError> {
        self.inflight.arm(path.clone(), new.inflight_hash());
        let outcome = self
            .index_ancestors(path)
            .and_then(|()| write(&self.central_root).map_err(MasterError::from));
        if outcome.is_err() {
            self.inflight.disarm(path);
        }
        outcome
    }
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
    fn open_repairs_a_dir_node_when_the_root_still_matches() {
        let sandbox = SyncSandbox::new();
        let hello = sandbox.central_root().join("src/hello.txt");
        std::fs::create_dir_all(hello.parent().unwrap()).unwrap();
        std::fs::write(&hello, b"hello").unwrap();
        let src_host = hello.parent().unwrap();
        let src_meta = meta::collect_from_path(src_host).unwrap().unwrap();
        let file_meta = meta::collect_from_path(&hello).unwrap().unwrap();
        let src = CanonicalPath::parse("/src").unwrap();
        let file_path = CanonicalPath::parse("/src/hello.txt").unwrap();

        let store = mem_store();
        let ck = CheckoutId::master();
        index::commit_leaf(
            &store,
            &ck,
            &src,
            Some(&src_meta),
            index::LastSynced::AdoptLeaf,
        )
        .unwrap();
        index::commit_leaf(
            &store,
            &ck,
            &file_path,
            Some(&file_meta),
            index::LastSynced::AdoptLeaf,
        )
        .unwrap();
        let good = store.get_dir_node(&ck, &src).unwrap().unwrap();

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
        assert!(!index::root_is_dirty(&store, &ck).unwrap());

        let cfg_path = sandbox.write_master_config(vec![SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&[0xA1; 32])],
            allowed_prefixes: vec!["/src".into()],
        }]);
        let master = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        assert_eq!(master.store.get_dir_node(&ck, &src).unwrap(), Some(good));
    }
}
