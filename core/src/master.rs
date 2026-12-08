//! One synchronous writer of the global index.
//! The binary serializes QUIC, `notify`, and rate limits into
//! [`Master::handle`], [`Master::prepare_delete`], [`Master::note_local`],
//! and [`Master::poll`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::apply;
use crate::bottleneck::{Gauge, Stage, Waiting};
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index;
use crate::inflight::Inflight;
use crate::keys::format_hex_key;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Inspected, PathPresence};
use crate::path::{
    CanonicalPath, EntryName, PathError, canonical_to_host, confine_host, strip_central,
};
use crate::peers::{self, Pace, PeerName, PeerView, QueueDepth};
use crate::protocol::{
    BulkHeader, CheckoutAck, CheckoutRef, ProtocolMessage, RestoreEpoch, page_dir_list,
};
use crate::status::{MasterStatus, PeerLive, Queues, StatusLedger};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};
use crate::transfer::{self, BulkTransfer};
use crate::tune::Tune;
use crate::watch::LocalEvent;

pub use crate::apply::{
    ApplyError, BulkStage, ContentBytes, ContentHook, MemoryContent, VerifiedContent,
    WholeFileLater,
};

/// Checkout id on the wire. Distinct from [`CheckoutId`], the index namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckoutName(String);

impl CheckoutName {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlaveId(String);

impl SlaveId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InterestKey {
    slave: SlaveId,
    checkout: CheckoutName,
}

#[derive(Clone, Debug)]
pub enum Origin {
    Slave {
        slave: SlaveId,
        checkout: CheckoutName,
    },
    Local,
}

impl Origin {
    fn committed(&self, key: &InterestKey) -> bool {
        match self {
            Self::Slave { slave, checkout } => slave == &key.slave && checkout == &key.checkout,
            Self::Local => false,
        }
    }
}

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

type PendingKey = ([u8; 32], String, CanonicalPath);

pub type ApplyBulkPlan = apply::ApplyBulkPlan<PendingKey, Reply>;
pub type ApplyBulkJob = apply::ApplyBulkJob<PendingKey>;
pub type ApplyBulkOutcome = apply::ApplyBulkOutcome<PendingKey>;

impl FulfillPlan {
    pub fn run(self) -> Result<Reply, MasterError> {
        match self {
            Self::Send(msg) => Ok(Reply::Send(msg)),
            Self::BulkHost {
                host,
                checkout_id,
                path,
                want_hash,
                signature,
            } => match transfer::fulfill_host(checkout_id, path, want_hash, &signature, &host)
                .map_err(MasterError::io(&host))?
            {
                transfer::FulfillOutcome::Bulk(xfer) => Ok(Reply::Bulk(xfer)),
                transfer::FulfillOutcome::Control(msg) => Ok(Reply::Send(msg)),
            },
        }
    }
}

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

struct LiveSlave {
    peer: [u8; 32],
    checkouts: HashMap<CheckoutName, CanonicalPath>,
    outbox: Waiting<u64, ProtocolMessage>,
    next_seq: u64,
    writable: bool,
    generation: u64,
    directory: Option<PeerView>,
    published: Option<PeerView>,
    directory_notify: Arc<Notify>,
}

struct Installed {
    displaced_peer: Option<[u8; 32]>,
    dropped_slave: Option<SlaveId>,
}

#[derive(Default)]
struct Roster {
    by_slave: HashMap<SlaveId, LiveSlave>,
    by_peer: HashMap<[u8; 32], SlaveId>,
    by_central: HashMap<CanonicalPath, HashSet<InterestKey>>,
    generations: HashMap<SlaveId, u64>,
}

impl Roster {
    fn install(
        &mut self,
        peer: [u8; 32],
        slave: SlaveId,
        checkouts: HashMap<CheckoutName, CanonicalPath>,
        notify: Option<Arc<Notify>>,
    ) -> Installed {
        let dropped_slave = self.by_peer.get(&peer).cloned().filter(|id| id != &slave);
        let mut generation = self
            .generations
            .get(&slave)
            .copied()
            .unwrap_or(0)
            .wrapping_add(1);
        if generation == 0 {
            generation = 1;
        }
        self.generations.insert(slave.clone(), generation);
        let reused = self
            .by_slave
            .get(&slave)
            .map(|live| Arc::clone(&live.directory_notify));
        let displaced_peer = self
            .by_slave
            .get(&slave)
            .map(|live| live.peer)
            .filter(|old| old != &peer);
        if let Some(previous) = self.by_peer.get(&peer).cloned() {
            self.forget(&previous);
        }
        self.forget(&slave);
        for (checkout, central) in &checkouts {
            self.by_central
                .entry(central.clone())
                .or_default()
                .insert(InterestKey {
                    slave: slave.clone(),
                    checkout: checkout.clone(),
                });
        }
        let directory_notify = notify.or(reused).unwrap_or_else(|| Arc::new(Notify::new()));
        self.by_peer.insert(peer, slave.clone());
        self.by_slave.insert(
            slave,
            LiveSlave {
                peer,
                checkouts,
                outbox: Waiting::new(Stage::Fanout),
                next_seq: 0,
                writable: true,
                generation,
                directory: None,
                published: None,
                directory_notify,
            },
        );
        Installed {
            displaced_peer,
            dropped_slave,
        }
    }

    fn remove_interest(
        &mut self,
        central: &CanonicalPath,
        slave: &SlaveId,
        checkout: &CheckoutName,
    ) {
        let Some(keys) = self.by_central.get_mut(central) else {
            return;
        };
        keys.remove(&InterestKey {
            slave: slave.clone(),
            checkout: checkout.clone(),
        });
        if keys.is_empty() {
            self.by_central.remove(central);
        }
    }

    fn forget(&mut self, slave: &SlaveId) {
        let Some(live) = self.by_slave.remove(slave) else {
            return;
        };
        self.by_peer.remove(&live.peer);
        for (checkout, central) in &live.checkouts {
            self.remove_interest(central, slave, checkout);
        }
    }

    fn drop_checkout(&mut self, slave: &SlaveId, checkout: &CheckoutName) {
        let Some(central) = self
            .by_slave
            .get_mut(slave)
            .and_then(|live| live.checkouts.remove(checkout))
        else {
            return;
        };
        self.remove_interest(&central, slave, checkout);
    }

    fn disconnect_peer(&mut self, peer: &[u8; 32]) {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return;
        };
        self.forget(&slave);
    }

    fn slave_of(&self, peer: &[u8; 32]) -> Option<&SlaveId> {
        self.by_peer.get(peer)
    }

    fn checkout_central(&self, peer: &[u8; 32], ck: &CheckoutName) -> Option<&CanonicalPath> {
        self.by_slave
            .get(self.by_peer.get(peer)?)?
            .checkouts
            .get(ck)
    }

    fn interested(&self, path: &CanonicalPath) -> Vec<InterestKey> {
        std::iter::once(path.clone())
            .chain(path.ancestors())
            .filter_map(|candidate| self.by_central.get(&candidate))
            .flatten()
            .cloned()
            .collect()
    }

    fn push(&mut self, key: &InterestKey, msg: ProtocolMessage) {
        let Some(live) = self.by_slave.get_mut(&key.slave) else {
            return;
        };
        if live.writable {
            live.outbox.insert(live.next_seq, msg, Instant::now());
            live.next_seq += 1;
        }
    }

    fn central_of(&self, key: &InterestKey) -> Option<&CanonicalPath> {
        self.by_slave.get(&key.slave)?.checkouts.get(&key.checkout)
    }

    fn push_peer_checkout(
        &mut self,
        peer: &[u8; 32],
        checkout: &CheckoutName,
        msg: ProtocolMessage,
    ) {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return;
        };
        self.push(
            &InterestKey {
                slave,
                checkout: checkout.clone(),
            },
            msg,
        );
    }

    fn take_outbox(&mut self, peer: &[u8; 32]) -> Vec<ProtocolMessage> {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return Vec::new();
        };
        match self.by_slave.get_mut(&slave) {
            Some(live) => live.outbox.drain_ordered(),
            None => Vec::new(),
        }
    }

    fn set_writable(&mut self, peer: &[u8; 32], writable: bool) -> u64 {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return 0;
        };
        let Some(live) = self.by_slave.get_mut(&slave) else {
            return 0;
        };
        live.writable = writable;
        if writable {
            return 0;
        }
        let dropped = live.outbox.len() as u64;
        live.outbox.clear();
        dropped
    }

    fn generation(&self, peer: &[u8; 32]) -> Option<u64> {
        let slave = self.by_peer.get(peer)?;
        Some(self.by_slave.get(slave)?.generation)
    }

    fn take_directory(&mut self, peer: &[u8; 32]) -> Option<PeerView> {
        let slave = self.by_peer.get(peer).cloned()?;
        self.by_slave.get_mut(&slave)?.directory.take()
    }
}

struct Session {
    slave: SlaveId,
    central: CanonicalPath,
}

enum NotSubscribed {
    NoSession,
    UnknownCheckout,
}

impl NotSubscribed {
    fn into_error(self, checkout: &CheckoutName) -> ProtocolMessage {
        ProtocolMessage::error(
            "not_subscribed",
            match self {
                Self::NoSession => "no live session for this key".into(),
                Self::UnknownCheckout => {
                    format!("checkout {} is not in the live set", checkout.as_str())
                }
            },
        )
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

struct PendingApply {
    peer: [u8; 32],
    checkout_id: String,
    path: CanonicalPath,
    new: FileMetadata,
    /// Basis from the announce. Checked again at bulk finish against the live node.
    basis: Option<FileNode>,
    origin: Origin,
    previous: Option<FileMetadata>,
    retried: bool,
    /// When the last `SignatureRequest` for this row went out. The origin-bytes
    /// wait keeps its original stamp; this clock only gates a re-ask.
    asked_at: Instant,
}

pub struct CentralWalk {
    pub ready: BTreeMap<CanonicalPath, FileMetadata>,
    pub needs: Vec<HashNeed>,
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
    pending: Waiting<PendingKey, PendingApply>,
    hashing: Waiting<HashKey, ()>,
    dirs: index::DirChildren,
    status: StatusLedger,
    wipes: WipeSet,
    board: peers::PeerBoard,
    pending_notifies: HashMap<[u8; 32], Arc<Notify>>,
}

impl<C: ContentHook> Master<C> {
    pub fn open(cfg: LoadedMaster, store: RedbStorage, bodies: C) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root(cfg.central_root())?;

        let debounce = Duration::from_millis(cfg.watcher_debounce_ms());
        let mut master = Self {
            cfg,
            store,
            central_root,
            roster: Roster::default(),
            inflight: Inflight::new(debounce),
            bodies,
            pending: Waiting::new(Stage::OriginBytes),
            hashing: Waiting::new(Stage::Hashing),
            dirs: index::DirChildren::default(),
            status: StatusLedger::default(),
            wipes: WipeSet { paths: Vec::new() },
            board: peers::PeerBoard::default(),
            pending_notifies: HashMap::new(),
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
        let slave = self.status_slave(&peer);
        self.status.inbound(slave.as_deref(), &msg);
        let reply = self.handle_message(peer, msg)?;
        self.record_reply(slave.as_deref(), &reply);
        Ok(reply)
    }

    fn handle_message(
        &mut self,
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
                self.on_subscribe(peer, slave_id, checkouts)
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
            } => Ok(Reply::Send(self.on_rename(
                peer,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            )?)),
            ProtocolMessage::Disconnect { .. } => {
                self.disconnect(peer);
                Ok(Reply::Hangup {
                    reason: "peer disconnect".into(),
                    rate_limit: false,
                })
            }
            ProtocolMessage::Error { code, message } => {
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
                .plan_fulfill(peer, checkout_id, path, want_hash, signature)?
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
            other => Ok(Reply::Send(ProtocolMessage::error(
                "unsupported",
                format!("{other:?}"),
            ))),
        }
    }

    pub fn apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
        body: &[u8],
    ) -> Result<Reply, MasterError> {
        self.begin_apply_bulk(peer, body.len() as u64);
        let reply = match self.prepare_apply_bulk(peer, header)? {
            ApplyBulkPlan::Done(reply) => reply,
            ApplyBulkPlan::Reconstruct(job) => {
                let outcome = job.run_slice(body)?;
                self.finish_apply_bulk(peer, outcome)?
            }
        };
        self.end_apply_bulk(peer, &reply);
        Ok(reply)
    }

    pub fn begin_apply_bulk(&mut self, peer: [u8; 32], bytes: u64) {
        let slave = self.status_slave(&peer);
        self.status.bulk_in(slave.as_deref(), bytes);
    }

    pub fn end_apply_bulk(&mut self, peer: [u8; 32], reply: &Reply) {
        let slave = self.status_slave(&peer);
        match reply {
            Reply::Send(ProtocolMessage::CasAccept { .. }) => {
                self.status.apply_ok(slave.as_deref());
            }
            Reply::Send(ProtocolMessage::Error { .. }) => {
                self.status.apply_fail(slave.as_deref());
            }
            _ => {}
        }
        self.record_reply(slave.as_deref(), reply);
    }

    /// Validate the pending apply under the mutex. A delta snapshots the live
    /// file into `.arborsync-tmp`; a whole body is streamed later, off this lock.
    pub fn prepare_apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
    ) -> Result<ApplyBulkPlan, MasterError> {
        let key = (peer, header.checkout_id.clone(), header.path.clone());
        if self.overlaps_wipe(&header.path) {
            self.pending.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::error(
                "wiping",
                header.path.as_str(),
            ))));
        }
        let Some(pending) = self.pending.get(&key) else {
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        };
        if pending.peer != peer || pending.new.content_hash != header.want_hash {
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        }
        let host = canonical_to_host(&self.central_root, &header.path);
        let kind_changed = pending
            .previous
            .as_ref()
            .is_some_and(|prev| prev.kind != pending.new.kind);
        let job = ApplyBulkJob::prepare(
            key,
            &header,
            self.central_root.clone(),
            &host,
            kind_changed,
        )?;
        Ok(ApplyBulkPlan::Reconstruct(job))
    }

    pub fn finish_apply_bulk(
        &mut self,
        peer: [u8; 32],
        outcome: ApplyBulkOutcome,
    ) -> Result<Reply, MasterError> {
        match outcome {
            ApplyBulkOutcome::Ready {
                key,
                verified,
                want_hash,
            } => {
                if self.overlaps_wipe(&key.2) {
                    self.pending.remove(&key);
                    return Ok(Reply::Send(ProtocolMessage::error("wiping", key.2.as_str())));
                }
                let Some(pending) = self.pending.get(&key) else {
                    return self.accept_if_live_matches(&key.1, &key.2, want_hash);
                };
                if pending.peer != peer || want_hash != pending.new.content_hash {
                    return self.accept_if_live_matches(&key.1, &key.2, pending.new.content_hash);
                }
                let pending = self.pending.remove(&key).expect("pending");
                let live = self.meta(&pending.path)?;
                if let Some(reject) = self.check_cas_replace(
                    &pending.checkout_id,
                    &pending.path,
                    live.as_ref(),
                    pending.basis,
                    pending.new.kind,
                )? {
                    return Ok(Reply::Send(reject));
                }
                self.publish_with(&pending.path, &pending.new, |root| {
                    apply::install_verified(
                        root,
                        &pending.path,
                        &pending.new,
                        live.as_ref(),
                        verified,
                    )
                })?;
                self.commit(
                    &pending.origin,
                    &pending.path,
                    Some(&pending.new),
                    live.as_ref(),
                )?;
                Ok(Reply::Send(ProtocolMessage::CasAccept {
                    checkout_id: pending.checkout_id,
                    path: pending.path,
                    file_node: Some(file_node(&pending.new)),
                }))
            }
            ApplyBulkOutcome::Failed { key, path } => {
                if self.overlaps_wipe(&path) {
                    self.pending.remove(&key);
                    return Ok(Reply::Send(ProtocolMessage::error("wiping", path.as_str())));
                }
                let Some(pending) = self.pending.get_mut(&key) else {
                    return Ok(Reply::Send(ProtocolMessage::error(
                        "unknown_transfer",
                        path.as_str(),
                    )));
                };
                if pending.retried {
                    self.pending.remove(&key);
                    return Ok(Reply::Send(ProtocolMessage::error(
                        "keep_live",
                        path.as_str(),
                    )));
                }
                pending.retried = true;
                pending.asked_at = Instant::now();
                Ok(Reply::Send(ProtocolMessage::SignatureRequest {
                    checkout_id: pending.checkout_id.clone(),
                    path: pending.path.clone(),
                    want_hash: pending.new.content_hash,
                    signature: Vec::new(),
                }))
            }
        }
    }

    fn accept_if_live_matches(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Reply, MasterError> {
        let host = canonical_to_host(&self.central_root, path);
        if apply::content_matches(&host, want_hash).map_err(MasterError::io(&host))? {
            let node = self.meta(path)?.as_ref().map(file_node);
            return Ok(Reply::Send(ProtocolMessage::CasAccept {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                file_node: node,
            }));
        }
        Ok(Reply::Send(ProtocolMessage::error(
            "unknown_transfer",
            path.as_str(),
        )))
    }

    pub fn tune(&self) -> &Tune {
        self.cfg.tune()
    }

    pub fn plan_local(&mut self, event: LocalEvent) -> Result<HashPlan, MasterError> {
        if self.event_inside_wipe(&event) {
            self.status.local(None);
            return Ok(HashPlan::default());
        }
        let plan = match event {
            LocalEvent::Changed(path) | LocalEvent::Metadata(path) => self.note_changed(path)?,
            LocalEvent::Removed(path) => {
                let host = canonical_to_host(&self.central_root, &path);
                if meta::still_present(&host).map_err(MasterError::io(&host))? {
                    self.note_changed(path)?
                } else {
                    self.note_removed(&path)?;
                    HashPlan::default()
                }
            }
            LocalEvent::Renamed { from, to } => self.note_renamed(from, to)?,
        };
        self.status.local(None);
        Ok(plan)
    }

    pub fn note_local(&mut self, event: LocalEvent) -> Result<(), MasterError> {
        let plan = self.plan_local(event)?;
        self.drain_plan(plan)
    }

    pub fn commit_hashed(&mut self, done: HashDone) -> Result<HashPlan, MasterError> {
        self.hashing.remove(&done.key);
        let HashKey::Central(path) = done.key else {
            return Ok(HashPlan::default());
        };
        if self.inside_wipe(&path) {
            return Ok(HashPlan::default());
        }
        match done.outcome {
            HashOutcome::File(found) => {
                if self.meta(&path)?.as_ref() == Some(&found) {
                    return Ok(HashPlan::default());
                }
                let current = self.meta(&path)?;
                if current.as_ref() != done.previous.as_ref() {
                    return self.note_changed(path);
                }
                self.note_present(path, found)?;
                Ok(HashPlan::default())
            }
            HashOutcome::Absent => {
                self.note_removed(&path)?;
                Ok(HashPlan::default())
            }
            HashOutcome::Skipped => Ok(HashPlan::default()),
            HashOutcome::Io(kind) => {
                log::warn!("hash {}: {kind}", path.as_str());
                Ok(HashPlan::default())
            }
        }
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<(), MasterError> {
        for need in plan.hash {
            self.hashing.remove(&need.key);
            let next = self.commit_hashed(need.run())?;
            self.drain_plan(next)?;
        }
        Ok(())
    }

    pub fn start_hashed(&mut self, key: &HashKey) {
        self.hashing.remove(key);
    }

    pub fn rescan(&mut self) -> Result<(), MasterError> {
        let walk = survey_central(&self.central_root, &self.store)?;
        let plan = self.adopt_survey(walk)?;
        self.drain_plan(plan)?;
        self.repair_dir_nodes()?;
        Ok(())
    }

    fn repair_dir_nodes(&mut self) -> Result<(), MasterError> {
        let changed =
            index::repair_dir_nodes(&self.store, &CheckoutId::master(), &CanonicalPath::root())
                .map_err(MasterError::index)?;
        if changed {
            self.dirs = index::DirChildren::default();
        }
        Ok(())
    }

    /// Commit a survey taken without the session mutex.
    ///
    /// A row is removed only when the path is still missing. A surveyed row is
    /// written only when a fresh stat still matches it. A file that appeared
    /// or changed while the walk ran is left for the session that wrote it.
    pub fn adopt_survey(&mut self, walk: CentralWalk) -> Result<HashPlan, MasterError> {
        self.apply_survey(&walk)?;
        let mut plan = HashPlan::default();
        for need in walk.needs {
            if !self.still_needs_hash(&need)? {
                continue;
            }
            self.hashing.insert(need.key.clone(), (), Instant::now());
            plan.hash.push(need);
        }
        self.status.rescan(None);
        Ok(plan)
    }

    fn apply_survey(&mut self, walk: &CentralWalk) -> Result<(), MasterError> {
        let indexed = self
            .store
            .range_meta(&CheckoutId::master(), &CanonicalPath::root())
            .map_err(MasterError::index)?;
        let hashing: HashSet<_> = walk
            .needs
            .iter()
            .filter_map(|need| match &need.key {
                HashKey::Central(path) => Some(path.clone()),
                HashKey::Checkout { .. } => None,
            })
            .collect();
        for (path, previous) in indexed {
            if self.inside_wipe(&path) || walk.ready.contains_key(&path) || hashing.contains(&path)
            {
                continue;
            }
            let host = canonical_to_host(&self.central_root, &path);
            if meta::probe_presence(&host).map_err(MasterError::io(&host))? != PathPresence::Gone {
                continue;
            }
            if self.meta(&path)?.is_none() {
                continue;
            }
            self.commit(&Origin::Local, &path, None, Some(&previous))?;
        }
        for (path, found) in &walk.ready {
            if self.inside_wipe(path) {
                continue;
            }
            let host = canonical_to_host(&self.central_root, path);
            match meta::probe_presence(&host).map_err(MasterError::io(&host))? {
                PathPresence::Gone => {
                    if let Some(previous) = self.meta(path)? {
                        self.commit(&Origin::Local, path, None, Some(&previous))?;
                    }
                    continue;
                }
                PathPresence::Unreadable => continue,
                PathPresence::Here => {}
            }
            let Inspected::Ready(live) =
                meta::inspect_for_hash(&host, Some(found)).map_err(MasterError::io(&host))?
            else {
                continue;
            };
            if &live != found {
                continue;
            }
            let current = self.meta(path)?;
            if current.as_ref() == Some(&live) {
                continue;
            }
            self.commit(&Origin::Local, path, Some(&live), current.as_ref())?;
        }
        Ok(())
    }

    fn still_needs_hash(&self, need: &HashNeed) -> Result<bool, MasterError> {
        let HashKey::Central(path) = &need.key else {
            return Ok(true);
        };
        if self.inside_wipe(path) {
            return Ok(false);
        }
        let host = canonical_to_host(&self.central_root, path);
        if meta::probe_presence(&host).map_err(MasterError::io(&host))? != PathPresence::Here {
            return Ok(false);
        }
        match meta::inspect_for_hash(&host, need.previous.as_ref())
            .map_err(MasterError::io(&host))?
        {
            Inspected::NeedHash(_) => Ok(true),
            Inspected::Ready(_) | Inspected::Absent | Inspected::Skipped => Ok(false),
        }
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
        if let Some(slave) = self.live_slave_id(&peer) {
            self.status.forget_gauge(&slave);
            if let Some(name) = PeerName::parse(&slave) {
                self.board.note_disconnect(&name);
            }
        }
        self.roster.disconnect_peer(&peer);
        self.drop_pending(peer);
        self.publish_peers(Instant::now());
    }

    /// Drop in-flight applies for `peer` without touching the roster.
    ///
    /// A replaced session must not call [`Self::disconnect`]: the new task may
    /// already own this peer. The old bulk is dead either way.
    pub fn drop_pending(&mut self, peer: [u8; 32]) {
        self.pending.retain(|_, row| row.peer != peer);
    }

    /// Re-send `SignatureRequest`s when this peer's gauge is fresh, idle, and
    /// the origin-bytes row is older than one status interval.
    ///
    /// A finished bulk does not clear `pending` until apply. The slave drops a
    /// second ask only while that ask is parked or in flight, so a row that
    /// outlives the send stays stuck unless the master asks again. A gauge that
    /// still names fulfill work, or no gauge at all, is left alone.
    pub fn reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<ProtocolMessage> {
        let Some(slave) = self.live_slave_id(&peer) else {
            return Vec::new();
        };
        let interval = self.cfg.status_interval_seconds();
        if !self.status.peer_idle_fulfill(&slave, now, interval) {
            return Vec::new();
        }
        let gap = match interval {
            0 => Duration::from_secs(5),
            seconds => Duration::from_secs(seconds),
        };
        let due: Vec<PendingKey> = self
            .pending
            .keys()
            .cloned()
            .filter(|key| {
                self.pending.get(key).is_some_and(|row| {
                    row.peer == peer && now.saturating_duration_since(row.asked_at) >= gap
                })
            })
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for key in due {
            let Some(row) = self.pending.get_mut(&key) else {
                continue;
            };
            row.asked_at = now;
            let kind = row.new.kind;
            let want_hash = row.new.content_hash;
            let checkout_id = row.checkout_id.clone();
            let path = row.path.clone();
            let skip_live = row.previous.as_ref().is_some_and(|live| live.kind != kind);
            let live = if skip_live {
                None
            } else {
                let host = canonical_to_host(&self.central_root, &path);
                apply::try_read_file_or_link(&host).unwrap_or_else(|err| {
                    log::warn!("reask {}: {err}", path.as_str());
                    None
                })
            };
            let msg =
                transfer::signature_request(checkout_id, path, want_hash, kind, live.as_deref());
            self.status.outbound(Some(&slave), &msg);
            out.push(msg);
        }
        if !out.is_empty() {
            log::warn!("reask idle origin_bytes slave={slave} count={}", out.len());
        }
        out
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

    pub fn set_writable(&mut self, peer: [u8; 32], writable: bool) {
        let dropped = self.roster.set_writable(&peer, writable);
        let slave = self.status_slave(&peer);
        self.status.fanout_dropped(slave.as_deref(), dropped);
    }

    pub fn central_root(&self) -> &std::path::Path {
        &self.central_root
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

    pub fn take_status(&mut self) -> MasterStatus {
        let live = self
            .roster
            .by_slave
            .iter()
            .map(|(id, session)| {
                let oldest = self.pending.oldest_where(|_, row| row.peer == session.peer);
                let pending = oldest.as_ref().map_or(0, |wait| wait.depth);
                PeerLive {
                    slave_id: id.as_str().to_string(),
                    checkouts: session.checkouts.len(),
                    queues: Queues {
                        outbox: session.outbox.len(),
                        pending,
                        writable: session.writable,
                        ..Queues::default()
                    },
                    waits: [oldest, session.outbox.oldest()]
                        .into_iter()
                        .flatten()
                        .map(|wait| wait.about(id.as_str()))
                        .collect(),
                }
            })
            .collect();
        self.status.take_master(
            live,
            self.hashing.oldest().into_iter().collect(),
            self.cfg.status_interval_seconds(),
        )
    }

    pub fn note_status_error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        self.status.error(slave, reason);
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
                if let Some(name) = PeerName::parse(slave.as_str()) {
                    self.board.note_disconnect(&name);
                }
                drop_peers.push(peer);
                plan.drop_slave_ids.push(slave.as_str().to_string());
                self.roster.forget(&slave);
                continue;
            }
            for (checkout, central) in checkouts {
                if !self
                    .cfg
                    .acl_for_id(slave.as_str())
                    .is_some_and(|acl| acl.allows_central(&central))
                {
                    self.roster.drop_checkout(&slave, &checkout);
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

    pub fn arm_directory_notify(&mut self, peer: [u8; 32], notify: Arc<Notify>) {
        self.pending_notifies.insert(peer, notify);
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
        self.sync_board();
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
        Ok(!index::list_children(&self.store, &CheckoutId::master(), path)
            .map_err(MasterError::index)?
            .is_empty())
    }

    fn on_subscribe(
        &mut self,
        peer: [u8; 32],
        slave_id: String,
        checkouts: Vec<CheckoutRef>,
    ) -> Result<Reply, MasterError> {
        let Some(acl) = self.cfg.acl_for_public_key(&peer) else {
            return Ok(Reply::Send(reject_all(&checkouts, "unknown static key")));
        };
        if checkouts.len() > self.cfg.max_checkouts_per_slave() as usize {
            return Ok(Reply::Send(reject_all(&checkouts, "too many checkouts")));
        }

        let mut live: HashMap<CheckoutName, CanonicalPath> = HashMap::new();
        let mut denied = Vec::new();
        for checkout in &checkouts {
            if !acl.allows_central(&checkout.central) {
                denied.push(checkout.central.clone());
                continue;
            }
            if live
                .insert(CheckoutName::new(&checkout.id), checkout.central.clone())
                .is_some()
            {
                return Ok(Reply::Send(reject_all(
                    &checkouts,
                    &format!("duplicate checkout id {}", checkout.id),
                )));
            }
        }
        if !denied.is_empty() {
            return Ok(Reply::Send(ProtocolMessage::SubscribeReject {
                reason: "central is outside allowed_prefixes".into(),
                denied_centrals: denied,
            }));
        }

        let slave = SlaveId::new(slave_id);
        let notify = self.pending_notifies.remove(&peer);
        let installed = self.roster.install(peer, slave.clone(), live, notify);
        if let Some(displaced) = installed.displaced_peer {
            log::info!(
                "slave {} replaced its session; {} is no longer live",
                slave.as_str(),
                format_hex_key(&displaced)
            );
        }
        if let Some(dropped) = installed.dropped_slave {
            if let Some(name) = PeerName::parse(dropped.as_str()) {
                self.board.note_disconnect(&name);
            }
        }
        if let Some(name) = PeerName::parse(slave.as_str()) {
            if let Some(generation) = self.roster.generation(&peer) {
                self.board.note_session(&name, generation, Instant::now());
            }
        }
        self.publish_peers(Instant::now());
        let mut acks = Vec::with_capacity(checkouts.len());
        for checkout in checkouts {
            acks.push(CheckoutAck {
                master_root: index::subtree_root(
                    &self.store,
                    &CheckoutId::master(),
                    &checkout.central,
                )
                .map_err(MasterError::index)?,
                id: checkout.id,
                central: checkout.central,
            });
        }
        let ack = ProtocolMessage::SubscribeAck { checkouts: acks };
        let epochs = self
            .store
            .restore_epochs()
            .map_err(MasterError::index)?
            .into_iter()
            .map(|(prefix, generation)| RestoreEpoch { prefix, generation })
            .collect::<Vec<_>>();
        if epochs.is_empty() {
            Ok(Reply::Send(ack))
        } else {
            Ok(Reply::SendMany(vec![
                ProtocolMessage::RestoreEpochs { epochs },
                ack,
            ]))
        }
    }

    fn on_announce(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
    ) -> Result<ProtocolMessage, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(msg),
        };
        if path.as_str() == "/" && new.kind != EntryKind::Dir {
            return Ok(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ));
        }
        if self.overlaps_wipe(&path) {
            return Ok(ProtocolMessage::error("wiping", path.as_str()));
        }

        let current = self.meta(&path)?;
        if let Some(reject) =
            self.check_cas_replace(&checkout_id, &path, current.as_ref(), basis, new.kind)?
        {
            return Ok(reject);
        }

        match new.kind {
            EntryKind::Dir => {
                self.publish_with(&path, &new, |root| {
                    apply::replace_live(root, &path, &new, &[], current.as_ref())
                })?;
            }
            EntryKind::File | EntryKind::Symlink => match self.bodies.fetch(new.content_hash) {
                ContentBytes::AskSender => {
                    let host = canonical_to_host(&self.central_root, &path);
                    let skip_live = current.as_ref().is_some_and(|live| live.kind != new.kind);
                    let msg = transfer::signature_request_for_host(
                        checkout_id.clone(),
                        path.clone(),
                        new.content_hash,
                        new.kind,
                        &host,
                        skip_live,
                    )
                    .map_err(MasterError::io(&host))?;
                    self.pending.insert(
                        (peer, checkout_id.clone(), path.clone()),
                        PendingApply {
                            peer,
                            checkout_id,
                            path,
                            new,
                            basis,
                            origin: Origin::Slave {
                                slave: session.slave,
                                checkout,
                            },
                            previous: current,
                            retried: false,
                            asked_at: Instant::now(),
                        },
                        Instant::now(),
                    );
                    return Ok(msg);
                }
                ContentBytes::Whole(body) => {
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
        Ok(ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: Some(committed),
        })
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
        if path.as_str() == "/" {
            return Ok(DeleteClass::Reply(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            )));
        }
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

    fn on_rename(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<ProtocolMessage, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &from, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(msg),
        };
        if !session.central.covers(&to) {
            return Ok(ProtocolMessage::error(
                "outside_central",
                format!("{} is not under the subscribed central", to.as_str()),
            ));
        }
        if self.overlaps_wipe(&from) || self.overlaps_wipe(&to) {
            return Ok(ProtocolMessage::error("wiping", from.as_str()));
        }
        for p in [&from, &to] {
            if path_is_reserved(&session.central, p) {
                return Ok(ProtocolMessage::error("reserved_name", p.as_str()));
            }
        }
        if from.as_str() == "/" || to.as_str() == "/" {
            return Ok(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ));
        }

        let current_from = self.meta(&from)?;
        let current_to = self.meta(&to)?;
        if let CasDecision::Reject { current } =
            decide_cas(current_to.as_ref(), None, Some(to_new.kind))
        {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: to,
                current,
            });
        }
        if let CasDecision::Reject { current } =
            decide_cas(current_from.as_ref(), Some(from_basis), None)
        {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current,
            });
        }
        let from_previous = current_from.expect("from CAS accepted a live path");
        let content_matches = to_new.kind == from_previous.kind
            && (to_new.kind == EntryKind::Dir
                || (to_new.content_hash == from_previous.content_hash
                    && to_new.size == from_previous.size));
        if !content_matches {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current: Some(from_previous),
            });
        }

        apply::rename_live(&self.central_root, &from, &to, &to_new)?;
        self.inflight.arm(to.clone(), to_new.inflight_hash());
        let origin = Origin::Slave {
            slave: session.slave,
            checkout: checkout.clone(),
        };
        self.commit_rename(&origin, &from, &to, &from_previous, &to_new)?;
        self.roster.push_peer_checkout(
            &peer,
            &checkout,
            ProtocolMessage::CasAccept {
                checkout_id: checkout_id.clone(),
                path: from,
                file_node: None,
            },
        );
        Ok(ProtocolMessage::CasAccept {
            checkout_id,
            path: to,
            file_node: Some(file_node(&to_new)),
        })
    }

    fn on_root_report(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
    ) -> Result<ProtocolMessage, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, false) {
            return Ok(msg);
        }
        let master_root = index::subtree_root(&self.store, &CheckoutId::master(), &path)
            .map_err(MasterError::index)?;
        Ok(ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched: root == master_root,
            master_root,
        })
    }

    fn on_dir_list(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
    ) -> Result<ProtocolMessage, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, true) {
            return Ok(msg);
        }
        match self.meta(&path)? {
            Some(meta) if meta.kind != EntryKind::Dir => Ok(ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new: meta,
                basis: None,
            }),
            _ => {
                let entries = index::list_children(&self.store, &CheckoutId::master(), &path)
                    .map_err(MasterError::index)?;
                Ok(page_dir_list(checkout_id, path, after, entries))
            }
        }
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
        index::commit_leaf_with(
            &self.store,
            &CheckoutId::master(),
            path,
            leaf,
            last_synced,
            &mut self.dirs,
        )
        .map_err(MasterError::index)
    }

    fn commit(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        new: Option<&FileMetadata>,
        previous: Option<&FileMetadata>,
    ) -> Result<(), MasterError> {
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
        for key in self.roster.interested(path) {
            if origin.committed(&key) {
                continue;
            }
            let checkout_id = key.checkout.as_str().to_string();
            self.roster
                .push(&key, payload.to_message(checkout_id, path));
        }
        Ok(())
    }

    fn commit_rename(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<(), MasterError> {
        self.write_index(from, None, index::LastSynced::AdoptLeaf)?;
        self.index_ancestors(to)?;
        self.write_index(to, Some(to_new), index::LastSynced::AdoptLeaf)?;
        if to_new.kind == EntryKind::Dir {
            self.reindex_descendants(to, index::LastSynced::AdoptLeaf)?;
        }

        let mut keys: HashSet<InterestKey> = self.roster.interested(from).into_iter().collect();
        keys.extend(self.roster.interested(to));
        for key in keys {
            if origin.committed(&key) {
                continue;
            }
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            let checkout_id = key.checkout.as_str().to_string();
            let covers_from = central.covers(from);
            let covers_to = central.covers(to);
            let payload = match (covers_from, covers_to) {
                (true, true) => Fanout::Rename {
                    from: from.clone(),
                    to: to.clone(),
                    from_basis: file_node(from_previous),
                    to_new: to_new.clone(),
                },
                (true, false) => Fanout::Remove {
                    basis: file_node(from_previous),
                },
                (false, true) => Fanout::Announce {
                    new: to_new.clone(),
                    basis: None,
                },
                (false, false) => continue,
            };
            let path = if covers_from { from } else { to };
            self.roster
                .push(&key, payload.to_message(checkout_id, path));
        }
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

    fn note_changed(&mut self, path: CanonicalPath) -> Result<HashPlan, MasterError> {
        if path.has_reserved_root_name() {
            return Ok(HashPlan::default());
        }
        let host = canonical_to_host(&self.central_root, &path);
        let previous = self.meta(&path)?;
        match meta::inspect_for_hash(&host, previous.as_ref()).map_err(MasterError::io(&host))? {
            Inspected::Ready(found) => {
                let walk = found.kind == EntryKind::Dir;
                self.note_present(path.clone(), found)?;
                if walk {
                    self.plan_existing_children(&path)
                } else {
                    Ok(HashPlan::default())
                }
            }
            Inspected::Absent => {
                self.note_removed(&path)?;
                Ok(HashPlan::default())
            }
            Inspected::Skipped => Ok(HashPlan::default()),
            Inspected::NeedHash(host) => {
                let key = HashKey::Central(path);
                self.hashing.insert(key.clone(), (), Instant::now());
                Ok(HashPlan {
                    send: Vec::new(),
                    hash: vec![HashNeed {
                        key,
                        host,
                        previous,
                    }],
                })
            }
        }
    }

    fn plan_existing_children(&mut self, dir: &CanonicalPath) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
        let root = self.central_root.clone();
        crate::crawl::walk_children(
            &root,
            &CanonicalPath::root(),
            dir,
            true,
            false,
            true,
            |p, err| MasterError::io(p)(err),
            MasterError::from,
            |child, host_child| {
                let previous = self.meta(&child)?;
                match meta::inspect_for_hash(&host_child, previous.as_ref())
                    .map_err(MasterError::io(&host_child))?
                {
                    Inspected::Ready(found) => {
                        let is_dir = found.kind == EntryKind::Dir;
                        self.note_present(child, found)?;
                        Ok(is_dir)
                    }
                    Inspected::NeedHash(host) => {
                        let key = HashKey::Central(child);
                        self.hashing.insert(key.clone(), (), Instant::now());
                        plan.hash.push(HashNeed {
                            key,
                            host,
                            previous,
                        });
                        Ok(false)
                    }
                    Inspected::Absent | Inspected::Skipped => Ok(false),
                }
            },
        )?;
        Ok(plan)
    }

    fn note_present(
        &mut self,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<(), MasterError> {
        if self.inflight.consume_if_echo(&path, &found.content_hash) {
            return Ok(());
        }
        let current = self.meta(&path)?;
        if current.as_ref() == Some(&found) {
            return Ok(());
        }
        self.index_ancestors(&path)?;
        self.commit(&Origin::Local, &path, Some(&found), current.as_ref())
    }

    fn note_renamed(
        &mut self,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<HashPlan, MasterError> {
        if from.has_reserved_root_name() || to.has_reserved_root_name() {
            return Ok(HashPlan::default());
        }
        let host_to = canonical_to_host(&self.central_root, &to);
        let from_previous = self.meta(&from)?;
        let found = match meta::collect_for_rescan_status(&host_to, from_previous.as_ref())
            .map_err(MasterError::io(&host_to))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.note_removed(&from)?;
                return Ok(HashPlan::default());
            }
            meta::Collected::Skipped => return Ok(HashPlan::default()),
        };
        if self.inflight.consume_if_echo(&to, &found.content_hash) {
            return Ok(HashPlan::default());
        }
        let Some(from_previous) = from_previous else {
            self.note_present(to, found)?;
            return Ok(HashPlan::default());
        };
        let current_to = self.meta(&to)?;
        if current_to.as_ref() == Some(&found) && self.meta(&from)?.is_none() {
            return Ok(HashPlan::default());
        }
        self.commit_rename(&Origin::Local, &from, &to, &from_previous, &found)?;
        Ok(HashPlan::default())
    }

    fn reindex_descendants(
        &mut self,
        dir: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), MasterError> {
        let disk = self.walk_prefix(dir)?;
        for (path, found) in disk {
            if &path == dir {
                continue;
            }
            let current = self.meta(&path)?;
            if current.as_ref() == Some(&found) {
                continue;
            }
            self.write_index(&path, Some(&found), last_synced)?;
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

    pub fn plan_fulfill(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<FulfillPlan, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::SignatureRequest {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                want_hash,
                signature: signature.clone(),
            },
        );
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, true) {
            return Ok(FulfillPlan::Send(msg));
        }
        if self.inside_wipe(&path) {
            return Ok(FulfillPlan::Send(ProtocolMessage::error(
                "missing_hash",
                path.as_str(),
            )));
        }
        Ok(FulfillPlan::BulkHost {
            host: canonical_to_host(&self.central_root, &path),
            checkout_id,
            path,
            want_hash,
            signature,
        })
    }

    fn note_removed(&mut self, path: &CanonicalPath) -> Result<(), MasterError> {
        if path.as_str() == "/" || path.has_reserved_root_name() {
            return Ok(());
        }
        if self.inflight.is_armed(path) {
            return Ok(());
        }
        let Some(previous) = self.meta(path)? else {
            return Ok(());
        };
        self.commit(&Origin::Local, path, None, Some(&previous))
    }

    fn walk_prefix(
        &self,
        start: &CanonicalPath,
    ) -> Result<BTreeMap<CanonicalPath, FileMetadata>, MasterError> {
        let mut found = BTreeMap::new();
        let start_prev = self.meta(start)?;
        let start_host = canonical_to_host(&self.central_root, start);
        if let Some(root) = meta::collect_for_rescan(&start_host, start_prev.as_ref())
            .map_err(MasterError::io(&start_host))?
        {
            found.insert(start.clone(), root);
        }
        crate::crawl::walk_children(
            &self.central_root,
            &CanonicalPath::root(),
            start,
            true,
            false,
            true,
            |p, err| MasterError::io(p)(err),
            MasterError::from,
            |child, host_child| {
                let previous = self.meta(&child)?;
                let Some(meta) = meta::collect_for_rescan(&host_child, previous.as_ref())
                    .map_err(MasterError::io(&host_child))?
                else {
                    return Ok(false);
                };
                let is_dir = meta.kind == EntryKind::Dir;
                found.insert(child, meta);
                Ok(is_dir)
            },
        )?;
        Ok(found)
    }
}

/// Rewrite master directory hashes that do not match indexed children.
pub fn recompute_index(store: &RedbStorage) -> Result<bool, RedbStoreError> {
    index::repair_dir_nodes(store, &CheckoutId::master(), &CanonicalPath::root())
}

/// Stat `central_root` and read index rows. Does not write.
pub fn survey_central(root: &Path, store: &RedbStorage) -> Result<CentralWalk, MasterError> {
    let mut ready = BTreeMap::new();
    let mut needs = Vec::new();
    let root_path = CanonicalPath::root();
    let ck = CheckoutId::master();
    let read_txn = store.begin_read().map_err(MasterError::index)?;
    let root_prev = read_txn
        .get_meta(&ck, &root_path)
        .map_err(MasterError::index)?;
    match meta::inspect_for_hash(root, root_prev.as_ref()).map_err(MasterError::io(root))? {
        Inspected::Ready(found) => {
            ready.insert(root_path.clone(), found);
        }
        Inspected::NeedHash(host) => needs.push(HashNeed {
            key: HashKey::Central(root_path.clone()),
            host,
            previous: root_prev,
        }),
        Inspected::Absent | Inspected::Skipped => {}
    }
    crate::crawl::walk_children(
        root,
        &root_path,
        &root_path,
        true,
        false,
        true,
        |p, err| MasterError::io(p)(err),
        MasterError::from,
        |child, host_child| {
            let previous = read_txn
                .get_meta(&ck, &child)
                .map_err(MasterError::index)?;
            match meta::inspect_for_hash(&host_child, previous.as_ref())
                .map_err(MasterError::io(&host_child))?
            {
                Inspected::Ready(found) => {
                    let is_dir = found.kind == EntryKind::Dir;
                    ready.insert(child, found);
                    Ok(is_dir)
                }
                Inspected::NeedHash(host) => {
                    needs.push(HashNeed {
                        key: HashKey::Central(child),
                        host,
                        previous,
                    });
                    Ok(false)
                }
                Inspected::Absent | Inspected::Skipped => Ok(false),
            }
        },
    )?;
    Ok(CentralWalk { ready, needs })
}

pub fn reclaim_tree(root: &Path, path: &CanonicalPath) -> Result<(), MasterError> {
    apply::remove_live(root, path)?;
    Ok(())
}

fn path_is_reserved(central: &CanonicalPath, path: &CanonicalPath) -> bool {
    path.has_reserved_root_name()
        || strip_central(central, path).is_ok_and(|relative| relative.has_reserved_root_name())
}

fn reject_all(checkouts: &[CheckoutRef], reason: &str) -> ProtocolMessage {
    ProtocolMessage::SubscribeReject {
        reason: reason.into(),
        denied_centrals: checkouts.iter().map(|c| c.central.clone()).collect(),
    }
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
