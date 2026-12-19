//! One synchronous writer of the global index.
//! The binary serializes QUIC, `notify`, and rate limits into
//! [`Master::step_session`], [`Master::note_local`], and [`Master::poll`].

mod bulk;
mod local;
mod reconcile;
mod rename;
mod roster;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Notify;

use crate::apply;
use crate::cdc::{PartBuilder, StagedPart};
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::{ContentHash, FileNode};
use crate::hashing::HashKey;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, confine_host, fold_case_nfc, join_central,
    strip_central,
};
use crate::protocol::{ProtocolMessage, TransferFailure, TransferId};
use crate::status::{MasterStatus, PeerLive, Queues, StatusLedger};
use crate::storage::{
    CheckoutId, RedbStorage, RedbStoreError, TOMBSTONE_MAX_AGE_SECS, now_wall_secs,
};
use crate::transfer::BulkTransfer;
use crate::tune::Tune;

use roster::{InterestKey, NotSubscribed, Roster, Session};

pub use crate::apply::ApplyError;
pub use crate::transfer::FulfillJob;
pub use local::{CentralWalk, recompute_index, survey_central};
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
/// Off-actor disk work (background trash reclamation and bulk chunk streaming)
/// is returned explicitly so the daemon runs it off-actor while sync entrypoints
/// ([`Master::handle`], [`Master::handle_session`]) execute the exact same
/// transition path inline.
#[derive(Debug)]
pub enum MasterStep {
    Reply(Reply),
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
    Index(#[from] RedbStoreError),
    #[error("central_root holds a name that is not a canonical path component: {0}")]
    BadHostName(#[from] PathError),
    #[error("case-insensitive collision: {path:?} collides with existing {existing:?}")]
    CaseCollision {
        path: CanonicalPath,
        existing: CanonicalPath,
    },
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

pub use crate::rules::{CasDecision, CasMergeDecision, decide_cas, merge_cas};

#[derive(Clone, Debug)]
pub(super) enum WriteAuthority {
    SteadyCas {
        basis: Option<FileNode>,
        basis_meta: Option<FileMetadata>,
        base_seq: Option<u64>,
    },
    Authoritative,
}

pub struct Master {
    cfg: LoadedMaster,
    store: RedbStorage,
    central_root: PathBuf,
    roster: Roster,
    in_flight_parts: HashMap<([u8; 32], ContentHash), PartBuilder>,
    staged_uploads: HashMap<([u8; 32], ContentHash), StagedPart>,
    fulfilling: HashMap<u64, [u8; 32]>,
    next_fulfill_id: u64,
    hashing: HashSet<HashKey>,
    next_hash_gen: u64,
    active_hash_gen: HashMap<HashKey, u64>,
    status: StatusLedger,
    pending_notifies: HashMap<u64, Arc<Notify>>,
}

impl Master {
    pub fn open(cfg: LoadedMaster, store: RedbStorage) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root(cfg.central_root())?;

        let mut master = Self {
            cfg,
            store,
            central_root,
            roster: Roster::default(),
            in_flight_parts: HashMap::new(),
            staged_uploads: HashMap::new(),
            fulfilling: HashMap::new(),
            next_fulfill_id: 0,
            hashing: HashSet::new(),
            next_hash_gen: 1,
            active_hash_gen: HashMap::new(),
            status: StatusLedger::default(),
            pending_notifies: HashMap::new(),
        };
        master.prune_unknown_peers()?;
        // A clean directory hash still names files the disk has lost. Surveying
        // on open drops those rows so the next reconcile can copy them back.
        master.rescan()?;
        master.maybe_gc_tombstones()?;
        Ok(master)
    }

    pub(super) fn alloc_hash_gen(&mut self) -> u64 {
        let generation = self.next_hash_gen;
        self.next_hash_gen = self.next_hash_gen.wrapping_add(1).max(1);
        generation
    }

    pub(super) fn invalidate_hash_for_write(&mut self, path: &CanonicalPath, is_dir: bool) {
        self.active_hash_gen.retain(|key, _| match key {
            HashKey::Central(p) => {
                let overlaps = if is_dir {
                    p.covers(path)
                } else {
                    crate::path::prefixes_overlap(path, p)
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
                let overlaps = crate::path::prefixes_overlap(prefix, p);
                if overlaps {
                    self.hashing.remove(key);
                }
                !overlaps
            }
            HashKey::Checkout { .. } => true,
        });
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
            MasterStep::ReclaimTrash { reply, .. } => {
                self.status.outbound(slave.as_deref(), reply);
            }
            MasterStep::FulfillBulk { .. } => {}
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
            MasterStep::ReclaimTrash { reply, trash } => {
                apply::remove_trash(&trash)?;
                Ok(Reply::Send(reply))
            }
            MasterStep::FulfillBulk { job, .. } => {
                let root = self.central_root.clone();
                let reply = match job.into_bulk_or_control().map_err(MasterError::io(&root))? {
                    Ok(xfer) => Reply::Bulk(xfer),
                    Err(msg) => Reply::Send(msg),
                };
                let slave = self.status_slave(&peer);
                self.record_reply(slave.as_deref(), &reply);
                Ok(reply)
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
                basis_meta,
                base_seq,
                authoritative,
            } => self.on_announce(
                peer,
                transfer_id,
                checkout_id,
                path,
                new,
                if authoritative {
                    WriteAuthority::Authoritative
                } else {
                    WriteAuthority::SteadyCas {
                        basis,
                        basis_meta,
                        base_seq,
                    }
                },
            ),
            ProtocolMessage::Delete {
                transfer_id,
                checkout_id,
                path,
                basis,
                base_seq,
                authoritative,
            } => self.on_delete(
                peer,
                transfer_id,
                checkout_id,
                path,
                if authoritative {
                    WriteAuthority::Authoritative
                } else {
                    WriteAuthority::SteadyCas {
                        basis: Some(basis),
                        basis_meta: None,
                        base_seq,
                    }
                },
                authoritative,
            ),
            ProtocolMessage::Rename {
                transfer_id,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
                base_seq,
            } => Ok(MasterStep::Reply(self.on_rename(
                peer,
                transfer_id,
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
                base_seq,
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
            ProtocolMessage::TransferResult(_) | ProtocolMessage::Error { .. } => {
                Ok(MasterStep::Reply(Reply::Quiet))
            }
            ProtocolMessage::BlobOffer {
                content_hash,
                size,
                chunks,
                hint_path,
            } => Ok(MasterStep::Reply(self.on_blob_offer(
                peer,
                content_hash,
                size,
                chunks,
                hint_path,
            )?)),
            ProtocolMessage::NeedBlob { content_hash } => {
                Ok(MasterStep::Reply(self.on_need_blob(peer, content_hash)?))
            }
            ProtocolMessage::NeedChunks {
                content_hash,
                missing,
            } => self.on_need_chunks(peer, content_hash, missing),
            ProtocolMessage::BlobMissing { content_hash } => {
                self.in_flight_parts.remove(&(peer, content_hash));
                self.staged_uploads.remove(&(peer, content_hash));
                Ok(MasterStep::Reply(Reply::Quiet))
            }
            ProtocolMessage::RootReport {
                checkout_id,
                path,
                root,
                seq,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_root_report(
                peer,
                checkout_id,
                path,
                root,
                seq,
            )?))),
            ProtocolMessage::GetChanges {
                checkout_id,
                since_seq,
                limit,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_get_changes(
                peer,
                checkout_id,
                since_seq,
                limit,
            )?))),
            other => Ok(MasterStep::Reply(Reply::Send(ProtocolMessage::error(
                "unsupported",
                format!("{other:?}"),
            )))),
        }
    }

    pub fn tune(&self) -> &Tune {
        self.cfg.tune()
    }

    pub(super) fn drop_peer_uploads(&mut self, peer: &[u8; 32]) {
        self.in_flight_parts.retain(|(p, _), _| p != peer);
        self.staged_uploads.retain(|(p, _), _| p != peer);
    }

    pub fn disconnect(&mut self, peer: [u8; 32]) {
        self.drop_peer_uploads(&peer);
        self.roster.disconnect_peer(&peer);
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

    pub fn master_seq(&self) -> Result<u64, MasterError> {
        self.store.master_seq().map_err(MasterError::index)
    }

    pub(super) fn maybe_gc_tombstones(&self) -> Result<u64, MasterError> {
        let cutoff = self
            .store
            .min_slave_synced_seq()
            .map_err(MasterError::index)?
            .unwrap_or(0);
        self.store
            .gc_tombstones(cutoff, TOMBSTONE_MAX_AGE_SECS, now_wall_secs())
            .map_err(MasterError::index)
    }

    fn prune_unknown_peers(&self) -> Result<(), MasterError> {
        let valid_peers: HashSet<String> = self
            .cfg
            .slaves()
            .iter()
            .map(|acl| acl.id().to_string())
            .collect();
        self.store
            .prune_slave_synced_seqs(&valid_peers)
            .map_err(MasterError::index)?;
        Ok(())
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

    pub fn take_status(&mut self) -> MasterStatus {
        let live = self
            .roster
            .by_slave
            .iter()
            .map(|(id, session)| PeerLive {
                slave_id: id.as_str().to_string(),
                checkouts: session.checkouts.len(),
                queues: Queues {
                    outbox: usize::from(session.pending_notify_seq.is_some()),
                    ..Queues::default()
                },
            })
            .collect();
        self.status.take_master(live)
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
                drop_peers.push(peer);
                plan.drop_slave_ids.push(slave.as_str().to_string());
                self.drop_peer_uploads(&peer);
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
        if let Err(err) = self
            .prune_unknown_peers()
            .and_then(|()| self.maybe_gc_tombstones().map(|_| ()))
        {
            log::warn!("tombstone GC after reload failed: {err}");
        }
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

    pub fn meta_row(
        &self,
        path: &CanonicalPath,
    ) -> Result<Option<crate::storage::MetaRow>, MasterError> {
        self.store
            .get_meta_row(&CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    fn dir_has_children(&self, path: &CanonicalPath) -> Result<bool, MasterError> {
        index::dir_has_children(&self.store, &CheckoutId::master(), path)
            .map_err(MasterError::index)
    }

    pub(super) fn find_case_collision(
        &self,
        path: &CanonicalPath,
        ignore: Option<&CanonicalPath>,
    ) -> Result<Option<CanonicalPath>, MasterError> {
        for cur in std::iter::once(path.clone()).chain(path.ancestors()) {
            if cur.as_str() == "/" {
                break;
            }
            if self.meta(&cur)?.is_some() {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            if !self.roster.has_case_insensitive_covering(&parent) {
                continue;
            }
            let leaf = cur.name();
            let folded = fold_case_nfc(leaf);
            let children = index::list_children(&self.store, &CheckoutId::master(), &parent)
                .map_err(MasterError::index)?;
            for child in children {
                let child_name = child.name().as_str();
                if child_name == leaf {
                    continue;
                }
                if fold_case_nfc(child_name) == folded {
                    let existing = join_central(&parent, child_name)?;
                    if ignore == Some(&existing) {
                        continue;
                    }
                    return Ok(Some(existing));
                }
            }
        }
        Ok(None)
    }

    fn on_announce(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        authority: WriteAuthority,
    ) -> Result<MasterStep, MasterError> {
        let staged_part = (!new.is_dir() && new.size() > 0)
            .then(|| self.staged_uploads.remove(&(peer, new.content_hash())))
            .flatten();
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &checkout_id, &path, true) {
                Ok(pair) => pair,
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
        if let Some(existing) = self.find_case_collision(&path, None)? {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    path,
                    TransferFailure::CaseCollision {
                        existing: existing.as_str().into(),
                    },
                ),
            )));
        }

        let current = self.meta(&path)?;
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let announced = new.clone();
        let mut target = new;
        let mut meta_only_update = false;
        match &authority {
            WriteAuthority::SteadyCas {
                basis,
                basis_meta,
                base_seq,
            } => {
                // Idempotent replay: live entry already equals the announced metadata.
                if current.as_ref() == Some(&announced) {
                    let live_seq = self
                        .store
                        .entry_seq(&path)
                        .map_err(MasterError::index)?
                        .unwrap_or(0);
                    return Ok(MasterStep::Reply(Self::accept_announce_reply(
                        transfer_id,
                        checkout_id,
                        path,
                        &announced,
                        &announced,
                        live_seq,
                    )));
                }
                let seq_matched = base_seq.is_some()
                    && current.is_some()
                    && self.store.entry_seq(&path).map_err(MasterError::index)? == *base_seq;
                let (merged, needs_content) = if seq_matched {
                    if current.as_ref().is_some_and(FileMetadata::is_dir)
                        && !announced.is_dir()
                        && self.dir_has_children(&path)?
                    {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_rejected(
                                transfer_id,
                                checkout_id,
                                path,
                                current,
                            ),
                        )));
                    }
                    if self.has_non_dir_ancestor(&path)? {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_rejected(
                                transfer_id,
                                checkout_id,
                                path,
                                current,
                            ),
                        )));
                    }
                    let same_content = current.as_ref().is_some_and(|live| {
                        live.kind() == announced.kind() && live.content() == announced.content()
                    });
                    (announced.clone(), !same_content)
                } else {
                    match self.check_cas_merge(
                        transfer_id,
                        &checkout_id,
                        &path,
                        current.as_ref(),
                        *basis,
                        basis_meta.as_ref(),
                        &announced,
                    )? {
                        Ok(pair) => pair,
                        Err(reject) => return Ok(MasterStep::Reply(Reply::Send(reject))),
                    }
                };
                target = merged;
                if !needs_content && !target.is_dir() {
                    if current.as_ref() == Some(&target) {
                        let live_seq = self
                            .store
                            .entry_seq(&path)
                            .map_err(MasterError::index)?
                            .unwrap_or(0);
                        return Ok(MasterStep::Reply(Self::accept_announce_reply(
                            transfer_id,
                            checkout_id,
                            path,
                            &target,
                            &announced,
                            live_seq,
                        )));
                    }
                    let host = canonical_to_host(&self.central_root, &path);
                    meta_only_update = apply::content_matches(&host, target.content_hash())
                        .map_err(MasterError::io(&host))?;
                }
            }
            WriteAuthority::Authoritative => {
                if current.as_ref() == Some(&target) {
                    let live_seq = self
                        .store
                        .entry_seq(&path)
                        .map_err(MasterError::index)?
                        .unwrap_or(0);
                    self.invalidate_hash_for_write(&path, target.is_dir());
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_accepted_seq(
                            transfer_id,
                            checkout_id,
                            path,
                            Some(file_node(&target)),
                            live_seq,
                        ),
                    )));
                }
                if let Some((size, content_hash)) = target.content() {
                    if current.as_ref().is_some_and(|live| {
                        live.kind() == target.kind()
                            && live.content() == Some((size, content_hash))
                    }) {
                        let host = canonical_to_host(&self.central_root, &path);
                        meta_only_update = apply::content_matches(&host, content_hash)
                            .map_err(MasterError::io(&host))?;
                    }
                }
            }
        }

        if meta_only_update || target.is_dir() {
            let mutation = if meta_only_update {
                apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(target.clone()))
            } else {
                let dir_meta = crate::meta::DirMetadata::try_from(target.clone())
                    .expect("dir announce has dir metadata");
                match &authority {
                    WriteAuthority::SteadyCas { basis: None, .. } => {
                        apply::Mutation::Create(apply::PreparedEntry::Dir(dir_meta))
                    }
                    WriteAuthority::SteadyCas { basis: Some(_), .. } => apply::Mutation::Replace {
                        expected: apply::ExpectedEntry::from_meta(
                            current
                                .as_ref()
                                .expect("SteadyCas replace has indexed current"),
                        ),
                        new: apply::PreparedEntry::Dir(dir_meta),
                    },
                    WriteAuthority::Authoritative => {
                        apply::Mutation::ForceInstall(apply::PreparedEntry::Dir(dir_meta))
                    }
                }
            };
            let applied = match apply::mutate(&self.central_root, &path, mutation)? {
                apply::MutationResult::Applied(applied) => Some(applied),
                apply::MutationResult::Diverged(obs) => {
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
            if let Some(_applied) = applied {
                let seq = self.commit_applied_write(&origin, &path, &target)?;
                return Ok(MasterStep::Reply(Self::accept_announce_reply(
                    transfer_id,
                    checkout_id,
                    path,
                    &target,
                    &announced,
                    seq,
                )));
            }
        }

        // Upload-then-commit: consume the peer's staged `.part` file directly
        // via rename, or CoW-clone from a live `CONTENT_INDEX` dedup hit.
        let want_hash = target.content_hash();
        let expected_size = target.size();
        let prepared = if expected_size == 0 {
            apply::PreparedEntry::from_source(target.clone(), apply::LiveSource::Bytes(&[]))
        } else {
            let source = match staged_part
                .filter(|p| p.content_hash() == want_hash && p.size() == expected_size)
            {
                Some(part) => Some(apply::LiveSource::Part(part)),
                None => self.stage_local_blob(want_hash, target.kind(), expected_size)?,
            };
            let Some(source) = source else {
                return Ok(MasterStep::Reply(Reply::Send(
                    ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        TransferFailure::MissingBlob,
                    ),
                )));
            };
            apply::PreparedEntry::from_source(target.clone(), source)
        };
        let mutation = match &authority {
            WriteAuthority::SteadyCas { basis: None, .. } => apply::Mutation::Create(prepared),
            WriteAuthority::SteadyCas { basis: Some(_), .. } => apply::Mutation::Replace {
                expected: apply::ExpectedEntry::from_meta(
                    current
                        .as_ref()
                        .expect("SteadyCas replace has indexed current"),
                ),
                new: prepared,
            },
            WriteAuthority::Authoritative => apply::Mutation::ForceInstall(prepared),
        };
        let _applied = match apply::mutate(&self.central_root, &path, mutation)? {
            apply::MutationResult::Applied(applied) => applied,
            apply::MutationResult::Diverged(obs) => {
                return Ok(MasterStep::Reply(Reply::Send(
                    ProtocolMessage::transfer_rejected(
                        transfer_id,
                        checkout_id,
                        path,
                        obs.into_meta(),
                    ),
                )));
            }
        };
        let seq = self.commit_applied_write(&origin, &path, &target)?;
        Ok(MasterStep::Reply(Self::accept_announce_reply(
            transfer_id,
            checkout_id,
            path,
            &target,
            &announced,
            seq,
        )))
    }

    fn on_delete(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        authority: WriteAuthority,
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
        let current = self.meta(&path)?;
        let previous = match authority {
            WriteAuthority::SteadyCas {
                basis, base_seq, ..
            } => {
                if current.is_none() {
                    if let Some(ts) = self.store.tombstone_seq(&path).map_err(MasterError::index)? {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_accepted_seq(
                                transfer_id,
                                checkout_id,
                                path,
                                None,
                                ts,
                            ),
                        )));
                    }
                }
                let seq_matched = base_seq.is_some()
                    && current.is_some()
                    && self.store.entry_seq(&path).map_err(MasterError::index)? == base_seq;
                if !seq_matched {
                    if let CasDecision::Reject { current } =
                        decide_cas(current.as_ref(), basis, None)
                    {
                        return Ok(MasterStep::Reply(Reply::Send(
                            ProtocolMessage::transfer_rejected(
                                transfer_id,
                                checkout_id,
                                path,
                                current,
                            ),
                        )));
                    }
                }
                if current.as_ref().is_some_and(FileMetadata::is_dir)
                    && self.dir_has_children(&path)?
                {
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_rejected(transfer_id, checkout_id, path, current),
                    )));
                }
                current.expect("delete CAS accepted a live path")
            }
            WriteAuthority::Authoritative => {
                let Some(previous) = current else {
                    let ts = self
                        .store
                        .tombstone_seq(&path)
                        .map_err(MasterError::index)?
                        .unwrap_or(0);
                    self.invalidate_hash_prefix(&path);
                    return Ok(MasterStep::Reply(Reply::Send(
                        ProtocolMessage::transfer_accepted_seq(
                            transfer_id,
                            checkout_id,
                            path,
                            None,
                            ts,
                        ),
                    )));
                };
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
                previous
            }
        };
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        let mutation = match &authority {
            WriteAuthority::SteadyCas { .. } => apply::Mutation::Remove {
                expected: apply::ExpectedEntry::from_meta(&previous),
            },
            WriteAuthority::Authoritative => apply::Mutation::ForceRemove { recursive },
        };
        let mut applied = match apply::mutate(&self.central_root, &path, mutation)? {
            apply::MutationResult::Applied(applied) => applied,
            apply::MutationResult::Diverged(obs) => {
                return Ok(MasterStep::Reply(Reply::Send(match &authority {
                    WriteAuthority::SteadyCas { .. } => ProtocolMessage::transfer_rejected(
                        transfer_id,
                        checkout_id,
                        path,
                        obs.into_meta(),
                    ),
                    WriteAuthority::Authoritative => ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        TransferFailure::DirNotEmpty,
                    ),
                })));
            }
        };
        let seq = self.commit_applied_remove(&origin, &path, &previous)?;
        let trash = applied.take_old().map(apply::SwappedOut::into_trash_path);
        let accept =
            ProtocolMessage::transfer_accepted_seq(transfer_id, checkout_id, path, None, seq);
        Ok(match trash {
            Some(trash) => MasterStep::ReclaimTrash {
                reply: accept,
                trash,
            },
            None => MasterStep::Reply(Reply::Send(accept)),
        })
    }

    pub(super) fn commit_applied_write(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        new: &FileMetadata,
    ) -> Result<u64, MasterError> {
        let missing_ancestors = self.collect_missing_ancestors(path)?;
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

        index::commit_leaves(&self.store, &CheckoutId::master(), changes.iter().copied())
            .map_err(MasterError::index)?;

        for change in &changes {
            match change.meta {
                Some(meta) => self.invalidate_hash_for_write(change.path, meta.is_dir()),
                None => self.invalidate_hash_prefix(change.path),
            }
        }
        let seq = self
            .store
            .entry_seq(path)
            .map_err(MasterError::index)?
            .unwrap_or_else(|| self.store.master_seq().unwrap_or(0));
        self.notify_change(origin, path, false, seq);
        Ok(seq)
    }

    fn commit_applied_remove(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: &FileMetadata,
    ) -> Result<u64, MasterError> {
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

        self.invalidate_hash_prefix(path);
        let seq = self
            .store
            .tombstone_seq(path)
            .map_err(MasterError::index)?
            .unwrap_or_else(|| self.store.master_seq().unwrap_or(0));
        self.notify_change(origin, path, previous.is_dir(), seq);
        Ok(seq)
    }

    pub(super) fn notify_change(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        include_descendants: bool,
        master_seq: u64,
    ) {
        let mut keys = self.roster.interested(path);
        if include_descendants {
            let mut seen: HashSet<InterestKey> = keys.iter().cloned().collect();
            for key in self.roster.interested_under(path) {
                if seen.insert(key.clone()) {
                    keys.push(key);
                }
            }
        }
        let mut notified: HashSet<SlaveId> = HashSet::new();
        for key in keys {
            if origin.committed(&key) {
                continue;
            }
            if notified.insert(key.slave.clone()) {
                self.roster.notify_change(&key.slave, master_seq);
            }
        }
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

    pub(super) fn accept_announce_reply(
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        committed: &FileMetadata,
        announced: &FileMetadata,
        master_seq: u64,
    ) -> Reply {
        let accepted = ProtocolMessage::transfer_accepted_seq(
            transfer_id,
            checkout_id.clone(),
            path.clone(),
            Some(file_node(committed)),
            master_seq,
        );
        if committed != announced {
            Reply::SendMany(vec![
                accepted,
                ProtocolMessage::FileAnnounce {
                    transfer_id: TransferId::NONE,
                    checkout_id,
                    path,
                    new: committed.clone(),
                    basis: Some(file_node(announced)),
                    basis_meta: Some(announced.clone()),
                    base_seq: (master_seq > 0).then_some(master_seq),
                    authoritative: false,
                },
            ])
        } else {
            Reply::Send(accepted)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_cas_merge(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        current: Option<&FileMetadata>,
        basis: Option<FileNode>,
        basis_meta: Option<&FileMetadata>,
        new: &FileMetadata,
    ) -> Result<Result<(FileMetadata, bool), ProtocolMessage>, MasterError> {
        let (merged, needs_content) = match merge_cas(current, basis, basis_meta, new) {
            CasMergeDecision::Accept {
                merged,
                needs_content,
            } => (merged, needs_content),
            CasMergeDecision::Reject { current } => {
                return Ok(Err(ProtocolMessage::transfer_rejected(
                    transfer_id,
                    checkout_id,
                    path.clone(),
                    current,
                )));
            }
        };
        if current.is_some_and(FileMetadata::is_dir)
            && !merged.is_dir()
            && self.dir_has_children(path)?
        {
            return Ok(Err(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                path.clone(),
                current.cloned(),
            )));
        }
        if self.has_non_dir_ancestor(path)? {
            return Ok(Err(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                path.clone(),
                current.cloned(),
            )));
        }
        Ok(Ok((merged, needs_content)))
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
        let root = self.central_root.clone();
        self.write_indexes_with_stats(changes, |path| {
            let host = canonical_to_host(&root, path);
            meta::StatFingerprint::from_path(&host).ok().flatten()
        })
    }

    pub(super) fn write_indexes_with_stats<'a>(
        &mut self,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
        stat_for: impl Fn(&CanonicalPath) -> Option<meta::StatFingerprint>,
    ) -> Result<(), MasterError> {
        let changes: Vec<index::LeafChange<'a>> = changes.into_iter().collect();
        index::commit_leaves_with_stats(
            &self.store,
            &CheckoutId::master(),
            changes.iter().copied(),
            stat_for,
        )
        .map_err(MasterError::index)?;
        for change in &changes {
            match change.meta {
                Some(meta) => self.invalidate_hash_for_write(change.path, meta.is_dir()),
                None => self.invalidate_hash_prefix(change.path),
            }
        }
        Ok(())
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
        .map_err(MasterError::index)?;
        self.invalidate_hash_prefix(from);
        self.invalidate_hash_prefix(to);
        Ok(())
    }

    fn commit(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        new: Option<&FileMetadata>,
        previous: Option<&FileMetadata>,
    ) -> Result<(), MasterError> {
        match (new, previous) {
            (Some(new), _previous) => {
                self.write_index(path, Some(new), index::LastSynced::AdoptLeaf)?;
                let seq = self.master_seq()?;
                self.notify_change(origin, path, false, seq);
                Ok(())
            }
            (None, Some(previous)) => {
                let _ = self.commit_applied_remove(origin, path, previous)?;
                Ok(())
            }
            (None, None) => {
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
            let Some(found) = meta::collect_from_path(&host).map_err(MasterError::io(&host))?
            else {
                continue;
            };
            missing.push((dir, found));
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
            mode: 0o040755,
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
}
