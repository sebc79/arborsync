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

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::apply;
use crate::bottleneck::{Gauge, Stage, Waiting};
use crate::bulk_tracker::BulkApplyTracker;
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::{ContentHash, FileNode};
use crate::hashing::HashKey;
use crate::index;
use crate::inflight::Inflight;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, PathError, canonical_to_host, confine_host, strip_central};
use crate::peers::{self, Pace, PeerName, PeerView, QueueDepth};
use crate::protocol::ProtocolMessage;
use crate::recovery::EpochId;
use crate::status::{MasterStatus, PeerLive, Queues, StatusLedger};
use crate::storage::{CheckoutId, RedbStorage};
use crate::transfer::{BulkTransfer, PreparedFulfill, SignatureJob};
use crate::tune::Tune;
use crate::watch::LocalEvent;

use roster::{NotSubscribed, Roster, Session, SessionNotifies};

pub use crate::apply::{
    ApplyError, BulkStage, ContentBytes, ContentHook, MemoryContent, VerifiedContent,
    WholeFileLater,
};
pub use local::{CentralWalk, recompute_index, survey_central};
pub use recovery::{RecoveryControlError, StartRecoveryOutcome, StartRecoveryRequest};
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

/// `Reclaim` means the index commit and `CasAccept` already happened. The
/// caller deletes the live tree, then [`Master::finish_wipe`].
#[derive(Debug)]
pub enum PreparedDelete {
    Reply(ProtocolMessage),
    Later {
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    },
    LaterRecovery {
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    },
    Reclaim {
        reply: ProtocolMessage,
        root: PathBuf,
        path: CanonicalPath,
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
    Index(Box<dyn std::error::Error + Send + Sync>),
    #[error("central_root holds a name that is not a canonical path component: {0}")]
    BadHostName(#[from] PathError),
    #[error("finish arborsync restore before starting the master. Still replacing {0}")]
    RestoreIncomplete(String),
}

impl MasterError {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasDecision {
    Accept,
    Reject { current: Option<FileMetadata> },
}

/// Pure CAS check. `new_kind` is `None` for a delete.
pub fn decide_cas(
    current: Option<&FileMetadata>,
    basis: Option<FileNode>,
    new_kind: Option<EntryKind>,
) -> CasDecision {
    let reject = || CasDecision::Reject {
        current: current.cloned(),
    };
    match (current, basis) {
        (None, None) if new_kind.is_some() => CasDecision::Accept,
        (Some(live), Some(basis)) => {
            if file_node(live) != basis {
                reject()
            } else {
                CasDecision::Accept
            }
        }
        _ => reject(),
    }
}

enum Fanout {
    Announce {
        new: FileMetadata,
        basis: Option<FileNode>,
    },
    Remove {
        basis: FileNode,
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
            Self::Remove { basis } => ProtocolMessage::Delete {
                checkout_id,
                path: path.clone(),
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

struct MasterPendingMeta {
    /// Basis from the announce. Checked again at bulk finish against the live node.
    basis: Option<FileNode>,
    origin: Origin,
    previous: Option<FileMetadata>,
    recovery_epoch: Option<(CanonicalPath, EpochId)>,
}

struct WipeSet {
    paths: Vec<CanonicalPath>,
}

impl WipeSet {
    fn overlaps(&self, path: &CanonicalPath) -> bool {
        self.paths
            .iter()
            .any(|wipe| wipe.covers(path) || path.covers(wipe))
    }

    fn covers(&self, path: &CanonicalPath) -> bool {
        self.paths.iter().any(|wipe| wipe.covers(path))
    }

    fn start(&mut self, path: CanonicalPath) {
        self.paths.push(path);
    }

    fn finish(&mut self, path: &CanonicalPath) {
        self.paths.retain(|wipe| wipe != path);
    }
}

enum DeleteClass {
    Reply(ProtocolMessage),
    Accepted {
        path: CanonicalPath,
        previous: FileMetadata,
        accept: ProtocolMessage,
        origin: Origin,
    },
}

pub struct Master<C: ContentHook> {
    cfg: LoadedMaster,
    store: RedbStorage,
    central_root: PathBuf,
    roster: Roster,
    inflight: Inflight,
    bodies: C,
    pending: BulkApplyTracker<PendingKey, MasterPendingMeta>,
    fulfilling: Waiting<u64, [u8; 32]>,
    next_fulfill_id: u64,
    hashing: Waiting<HashKey, ()>,
    dirs: index::DirChildren,
    status: StatusLedger,
    wipes: WipeSet,
    wipe_ready: Arc<Notify>,
    board: peers::PeerBoard,
    pending_notifies: HashMap<u64, SessionNotifies>,
    recovery: recovery::RecoveryTracker,
}

impl<C: ContentHook> Master<C> {
    pub fn open(cfg: LoadedMaster, store: RedbStorage, bodies: C) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root(cfg.central_root())?;
        let recovery = recovery::RecoveryTracker::load(&store)?;

        let debounce = Duration::from_millis(cfg.watcher_debounce_ms());
        let mut master = Self {
            cfg,
            store,
            central_root,
            roster: Roster::default(),
            inflight: Inflight::new(debounce),
            bodies,
            pending: BulkApplyTracker::new(),
            fulfilling: Waiting::new(Stage::FulfillRead),
            next_fulfill_id: 0,
            hashing: Waiting::new(Stage::Hashing),
            dirs: index::DirChildren::default(),
            status: StatusLedger::default(),
            wipes: WipeSet { paths: Vec::new() },
            wipe_ready: Arc::new(Notify::new()),
            board: peers::PeerBoard::default(),
            pending_notifies: HashMap::new(),
            recovery,
        };
        master.sync_board();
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
                basis,
            )?)),
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            } => Ok(Reply::Send(self.on_delete(
                peer,
                checkout_id,
                path,
                basis,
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
            } => Ok(Reply::Send(self.on_recovery_push(
                peer,
                checkout_id,
                epoch_id,
                path,
                new,
            )?)),
            ProtocolMessage::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
                recursive,
            } => Ok(Reply::Send(self.on_recovery_delete(
                peer,
                checkout_id,
                epoch_id,
                path,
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
            ProtocolMessage::RecoveryPreviewResult {
                checkout_id,
                preview_id,
                prefix,
                creates,
                replaces,
                deletes,
                sample,
            } => self.on_recovery_preview_result(
                peer,
                checkout_id,
                preview_id,
                prefix,
                creates,
                replaces,
                deletes,
                sample,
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

    /// A slave's own verdict, off the session's datagram channel. Garbage, an
    /// unknown peer, and an old sequence are all dropped in silence. Nothing
    /// here can fail a session.
    pub fn observe_gauge(&mut self, peer: [u8; 32], frame: &[u8]) {
        let Some(gauge) = Gauge::decode(frame) else {
            return;
        };
        let Some(slave) = self.live_slave_id(&peer) else {
            return;
        };
        self.status.observe_gauge(&slave, gauge, Instant::now());
    }

    pub fn disconnect(&mut self, peer: [u8; 32]) {
        if let Some(slave_id) = self.roster.slave_of(&peer).cloned() {
            self.recovery.on_slave_disconnected(&slave_id);
            self.status.forget_gauge(slave_id.as_str());
            if let Some(name) = PeerName::parse(slave_id.as_str()) {
                self.board.note_disconnect(&name);
            }
        }
        self.roster.disconnect_peer(&peer);
        self.drop_pending(peer);
        self.publish_peers(Instant::now());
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
                let oldest = self.pending.oldest_where(|key, _| key.0 == session.peer);
                let pending = oldest.as_ref().map_or(0, |wait| wait.depth);
                let fulfilling = self.fulfilling.oldest_where(|_, p| *p == session.peer);
                PeerLive {
                    slave_id: id.as_str().to_string(),
                    checkouts: session.checkouts.len(),
                    queues: Queues {
                        outbox: session.outbox.len(),
                        pending,
                        writable: session.writable,
                        ..Queues::default()
                    },
                    waits: [oldest, session.outbox.oldest(), fulfilling]
                        .into_iter()
                        .flatten()
                        .map(|wait| wait.about(id.as_str()))
                        .collect(),
                }
            })
            .collect();
        let mut status = self.status.take_master(
            live,
            self.hashing.oldest().into_iter().collect(),
            self.cfg.status_interval_seconds(),
        );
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
        self.fulfilling.insert(id, peer, Instant::now());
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
        let live: Vec<(SlaveId, [u8; 32], Vec<(CheckoutName, CanonicalPath)>)> = self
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
                        .collect(),
                )
            })
            .collect();
        let mut drop_peers = Vec::new();
        for (slave, peer, checkouts) in live {
            if self.authorize_peer(&peer).is_none() {
                self.recovery.on_slave_disconnected(&slave);
                self.status.forget_gauge(slave.as_str());
                if let Some(name) = PeerName::parse(slave.as_str()) {
                    self.board.note_disconnect(&name);
                }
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
        self.sync_board();
        self.publish_peers(Instant::now());
        Ok(plan)
    }

    pub fn arm_session_notifies(
        &mut self,
        session_id: u64,
        directory: Arc<Notify>,
        outbox: Arc<Notify>,
    ) {
        self.pending_notifies
            .insert(session_id, SessionNotifies { directory, outbox });
    }

    pub fn pending_notify_count(&self) -> usize {
        self.pending_notifies.len()
    }

    pub fn wipe_ready(&self) -> Arc<Notify> {
        Arc::clone(&self.wipe_ready)
    }

    pub fn session_generation(&self, peer: &[u8; 32]) -> Option<u64> {
        self.roster.generation(peer)
    }

    pub fn observe_peer_report(
        &mut self,
        peer: [u8; 32],
        generation: u64,
        seq: u64,
        pace: Pace,
        depth: u32,
    ) {
        let Some(id) = self.live_slave_id(&peer) else {
            return;
        };
        let Some(name) = PeerName::parse(&id) else {
            return;
        };
        let changed = self.board.observe_report(
            &name,
            generation,
            peers::SelfReport {
                seq,
                pace,
                depth: QueueDepth::from_units(depth as usize),
            },
            Instant::now(),
        );
        if changed {
            self.publish_peers(Instant::now());
        }
    }

    pub fn publish_peers(&mut self, now: Instant) {
        if self.roster.by_slave.is_empty() {
            return;
        }
        let views = self.board.views(now);
        for (id, live) in &mut self.roster.by_slave {
            let Some(name) = PeerName::parse(id.as_str()) else {
                continue;
            };
            let Some(view) = views.get(&name) else {
                continue;
            };
            if live.published.as_ref() == Some(view) {
                continue;
            }
            live.published = Some(view.clone());
            live.directory = Some(view.clone());
            live.directory_notify.notify_one();
        }
    }

    pub fn poll_peer_directory(&mut self, peer: [u8; 32]) -> Option<PeerView> {
        self.roster.take_directory(&peer)
    }

    fn sync_board(&mut self) {
        let ids: Vec<PeerName> = self
            .cfg
            .slaves()
            .iter()
            .filter_map(|acl| PeerName::parse(acl.id()))
            .collect();
        self.board.sync_acl(&ids);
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

    /// Handle `FileAnnounce` under the mutex, deferring Copia signature
    /// generation to an off-lock [`SignatureJob`] when a live basis exists.
    pub fn plan_announce(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
    ) -> Result<AnnouncePlan, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::FileAnnounce {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                new: new.clone(),
                basis,
            },
        );
        if self.cfg.acl_for_public_key(&peer).is_none() {
            let reply = Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            };
            self.record_reply(slave.as_deref(), &reply);
            return Ok(AnnouncePlan::Reply(reply));
        }
        let plan = self.on_announce_plan(peer, checkout_id, path, new, basis)?;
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
        basis: Option<FileNode>,
    ) -> Result<ProtocolMessage, MasterError> {
        match self.on_announce_plan(peer, checkout_id, path, new, basis)? {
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
        basis: Option<FileNode>,
    ) -> Result<AnnouncePlan, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(AnnouncePlan::Reply(Reply::Send(msg))),
        };
        if let Some(msg) = self.check_steady_write(&session.slave, &checkout, &[&path]) {
            return Ok(AnnouncePlan::Reply(Reply::Send(msg)));
        }
        if path.as_str() == "/" && new.kind != EntryKind::Dir {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ))));
        }
        if !new.is_valid() {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    path.as_str()
                ),
            ))));
        }
        if self.overlaps_wipe(&path) {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "wiping",
                path.as_str(),
            ))));
        }

        let current = self.meta(&path)?;
        if let Some(reject) =
            self.check_cas_replace(&checkout_id, &path, current.as_ref(), basis, new.kind)?
        {
            return Ok(AnnouncePlan::Reply(Reply::Send(reject)));
        }

        match new.kind {
            EntryKind::Dir => {
                self.pending
                    .remove(&(peer, checkout_id.clone(), path.clone()));
                self.publish_with(&path, &new, |root| {
                    apply::replace_live(root, &path, &new, &[], current.as_ref())
                })?;
            }
            EntryKind::File | EntryKind::Symlink => match self.bodies.fetch(new.content_hash) {
                ContentBytes::AskSender => {
                    let host = canonical_to_host(&self.central_root, &path);
                    let skip_live = current.as_ref().is_some_and(|live| live.kind != new.kind);
                    let want_hash = new.content_hash;
                    let kind = new.kind;
                    self.pending.track(
                        (peer, checkout_id.clone(), path.clone()),
                        checkout_id.clone(),
                        path.clone(),
                        new,
                        MasterPendingMeta {
                            basis,
                            origin: Origin::Slave {
                                slave: session.slave,
                                checkout,
                            },
                            previous: current,
                            recovery_epoch: None,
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
                    return Ok(AnnouncePlan::Signature(SignatureJob {
                        checkout_id,
                        path,
                        want_hash,
                        kind,
                        host,
                        skip_live,
                    }));
                }
                ContentBytes::Whole(body) => {
                    self.pending
                        .remove(&(peer, checkout_id.clone(), path.clone()));
                    self.publish_with(&path, &new, |root| {
                        apply::replace_live(root, &path, &new, &body, current.as_ref())
                    })?;
                }
            },
        }

        let committed = file_node(&new);
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        self.commit(&origin, &path, Some(&new), current.as_ref())?;
        Ok(AnnouncePlan::Reply(Reply::Send(
            ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node: Some(committed),
            },
        )))
    }

    fn on_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<ProtocolMessage, MasterError> {
        if self.overlaps_wipe(&path) {
            return Ok(ProtocolMessage::error("wiping", path.as_str()));
        }
        match self.classify_delete(peer, checkout_id, path, basis)? {
            DeleteClass::Reply(msg) => Ok(msg),
            DeleteClass::Accepted {
                path,
                previous,
                accept,
                origin,
            } => {
                apply::remove_live(&self.central_root, &path)?;
                self.commit(&origin, &path, None, Some(&previous))?;
                Ok(accept)
            }
        }
    }

    /// Accept a slave delete in the index and leave the live tree for the caller.
    ///
    /// `Later` means `path` overlaps a reclaim already in progress. The caller
    /// retries the same `Delete` after [`Master::finish_wipe`].
    pub fn prepare_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<PreparedDelete, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::Delete {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                basis,
            },
        );
        if self.overlaps_wipe(&path) {
            return Ok(PreparedDelete::Later {
                checkout_id,
                path,
                basis,
            });
        }
        match self.classify_delete(peer, checkout_id, path, basis)? {
            DeleteClass::Reply(msg) => {
                self.record_reply(slave.as_deref(), &Reply::Send(msg.clone()));
                Ok(PreparedDelete::Reply(msg))
            }
            DeleteClass::Accepted {
                path,
                previous,
                accept,
                origin,
            } => {
                self.wipes.start(path.clone());
                if let Err(err) = self.commit(&origin, &path, None, Some(&previous)) {
                    self.wipes.finish(&path);
                    self.wipe_ready.notify_waiters();
                    return Err(err);
                }
                self.record_reply(slave.as_deref(), &Reply::Send(accept.clone()));
                Ok(PreparedDelete::Reclaim {
                    reply: accept,
                    root: self.central_root.clone(),
                    path,
                })
            }
        }
    }

    pub fn finish_wipe(&mut self, path: &CanonicalPath) {
        self.wipes.finish(path);
        self.wipe_ready.notify_waiters();
    }

    pub fn overlaps_wipe(&self, path: &CanonicalPath) -> bool {
        self.wipes.overlaps(path)
    }

    fn inside_wipe(&self, path: &CanonicalPath) -> bool {
        self.wipes.covers(path)
    }

    fn event_inside_wipe(&self, event: &LocalEvent) -> bool {
        match event {
            LocalEvent::Changed(path) | LocalEvent::Metadata(path) | LocalEvent::Removed(path) => {
                self.inside_wipe(path)
            }
            LocalEvent::Renamed { from, to } => self.inside_wipe(from) || self.inside_wipe(to),
        }
    }

    fn classify_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    ) -> Result<DeleteClass, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(DeleteClass::Reply(msg)),
        };
        if let Some(msg) = self.check_steady_write(&session.slave, &checkout, &[&path]) {
            return Ok(DeleteClass::Reply(msg));
        }
        if path.as_str() == "/" {
            return Ok(DeleteClass::Reply(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            )));
        }
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &path);
        let current = self.meta(&path)?;
        if let CasDecision::Reject { current } = decide_cas(current.as_ref(), Some(basis), None) {
            return Ok(DeleteClass::Reply(ProtocolMessage::CasReject {
                checkout_id,
                path,
                current,
            }));
        }
        if current
            .as_ref()
            .is_some_and(|meta| meta.kind == EntryKind::Dir)
            && self.dir_has_children(&path)?
        {
            return Ok(DeleteClass::Reply(ProtocolMessage::CasReject {
                checkout_id,
                path,
                current,
            }));
        }
        let previous = current.expect("delete CAS accepted a live path");
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        Ok(DeleteClass::Accepted {
            path: path.clone(),
            previous,
            accept: ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node: None,
            },
            origin,
        })
    }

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
        if current.is_some_and(|meta| meta.kind == EntryKind::Dir)
            && new_kind != EntryKind::Dir
            && self.dir_has_children(path)?
        {
            return Ok(Some(ProtocolMessage::CasReject {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                current: current.cloned(),
            }));
        }
        Ok(None)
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
        index::commit_leaves_with(
            &self.store,
            &CheckoutId::master(),
            changes,
            &mut self.dirs,
        )
        .map_err(MasterError::index)
    }

    fn rename_index(
        &mut self,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: &FileMetadata,
        last_synced: index::LastSynced,
    ) -> Result<(), MasterError> {
        index::rename_subtree_with(
            &self.store,
            &CheckoutId::master(),
            from,
            to,
            to_new,
            last_synced,
            &mut self.dirs,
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
        if new.is_none() {
            self.drop_pending_under(path);
        }
        self.write_index(path, new, index::LastSynced::AdoptLeaf)?;

        let payload = match (new, previous) {
            (Some(new), previous) => Fanout::Announce {
                new: new.clone(),
                basis: previous.map(file_node),
            },
            (None, Some(previous)) => Fanout::Remove {
                basis: file_node(previous),
            },
            (None, None) => return Ok(()),
        };
        self.fanout(origin, path, &payload);
        Ok(())
    }

    fn index_ancestors(&mut self, path: &CanonicalPath) -> Result<(), MasterError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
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
            self.write_index(&dir, Some(&found), index::LastSynced::AdoptLeaf)?;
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

pub fn reclaim_tree(root: &Path, path: &CanonicalPath) -> Result<(), MasterError> {
    apply::remove_live(root, path)?;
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
        let mut cache = index::DirChildren::default();
        index::commit_leaf_with(
            &store,
            &ck,
            &src,
            Some(&src_meta),
            index::LastSynced::AdoptLeaf,
            &mut cache,
        )
        .unwrap();
        index::commit_leaf_with(
            &store,
            &ck,
            &file_path,
            Some(&file_meta),
            index::LastSynced::AdoptLeaf,
            &mut cache,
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
        let master = Master::open(
            LoadedMaster::load(&cfg_path).unwrap(),
            store,
            MemoryContent::new(),
        )
        .unwrap();
        assert_eq!(master.store.get_dir_node(&ck, &src).unwrap(), Some(good));
    }
}
