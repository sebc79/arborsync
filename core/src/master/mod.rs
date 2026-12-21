//! One synchronous writer of the global index.
//! The binary serializes QUIC, `notify`, and rate limits into
//! [`Master::step_session`], [`Master::note_local`], and [`Master::poll`].

mod bulk;
mod local;
mod reconcile;
mod roster;

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use tokio::sync::Notify;

use crate::apply;
use crate::cdc::{PartBuilder, StagedPart};
use crate::config::{LoadedMaster, MasterReload, ReloadError};
use crate::hash::ContentHash;
use crate::ignore::CombinedIgnores;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::observe::{ObserveError, Observer};
use crate::path::{CanonicalPath, HostPath, PathError, fold_case_nfc, join_central, strip_central};
use crate::protocol::{CommitOp, ProtocolMessage, TransferFailure, TransferId};
use crate::status::{
    Health, MasterDiskFullStatus, MasterStatus, PeerCheckoutStatus, PeerLive, Queues, StatusLedger,
};
use crate::storage::{
    CheckoutId, RedbStorage, RedbStoreError, TOMBSTONE_MAX_AGE_SECS, now_wall_secs,
};
use crate::transfer::BulkTransfer;
use crate::tune::Tune;

use roster::{InterestKey, NotSubscribed, Roster, Session};

pub use crate::apply::ApplyError;
pub use crate::observe::{RescanStat, RescanStated};
pub use crate::transfer::FulfillJob;
pub use local::recompute_index;
pub use roster::{CheckoutName, Origin, SlaveId};

#[derive(Debug)]
pub enum Reply {
    Send(ProtocolMessage),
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
    #[error("no space left on device: {}", dir.display())]
    NoSpace { dir: PathBuf },
    #[error("storage failed: {0}")]
    StorageFailed(String),
    #[error(transparent)]
    Apply(apply::ApplyError),
    #[error("index: {0}")]
    Index(RedbStoreError),
    #[error("central_root holds a name that is not a canonical path component: {0}")]
    BadHostName(#[from] PathError),
    #[error("case-insensitive collision: {path:?} collides with existing {existing:?}")]
    CaseCollision {
        path: CanonicalPath,
        existing: CanonicalPath,
    },
}

impl MasterError {
    pub fn storage_failed_reason(&self) -> Option<&str> {
        match self { Self::StorageFailed(r) => Some(r), _ => None }
    }

    fn index(err: RedbStoreError) -> Self { Self::from(err) }

    fn io<P: AsRef<Path> + ?Sized>(path: &P) -> impl Fn(io::Error) -> Self + '_ {
        let path = path.as_ref();
        move |source| if crate::disk::is_out_of_space(&source) {
            Self::NoSpace { dir: crate::disk::space_dir(path) }
        } else {
            Self::Io { path: path.to_path_buf(), source }
        }
    }
}

impl From<RedbStoreError> for MasterError {
    fn from(err: RedbStoreError) -> Self {
        if err.is_io_failure() { Self::StorageFailed(err.to_string()) } else { Self::Index(err) }
    }
}

impl From<apply::ApplyError> for MasterError {
    fn from(err: apply::ApplyError) -> Self {
        match err {
            apply::ApplyError::Io { path, source } if crate::disk::is_out_of_space(&source) => {
                Self::NoSpace { dir: crate::disk::space_dir(&path) }
            }
            other => Self::Apply(other),
        }
    }
}

impl From<ObserveError> for MasterError {
    fn from(err: ObserveError) -> Self {
        match err {
            ObserveError::Io { path, source } => Self::io(&path)(source),
            ObserveError::Index(err) => Self::from(err),
            ObserveError::Path(err) => Self::BadHostName(err),
        }
    }
}

struct MasterDiskFull { dir: PathBuf, free_bytes: u64, since: u64, entered_at: Instant }

pub use crate::rules::{CasMergeDecision, merge_cas};

pub struct Master {
    cfg: LoadedMaster,
    store: RedbStorage,
    central_root: PathBuf,
    roster: Roster,
    in_flight_parts: HashMap<([u8; 32], ContentHash), PartBuilder>,
    staged_uploads: HashMap<([u8; 32], ContentHash), StagedPart>,
    fulfilling: HashMap<u64, [u8; 32]>,
    next_fulfill_id: u64,
    observer: Observer,
    status: StatusLedger,
    pending_notifies: HashMap<u64, Arc<Notify>>,
    synced_seqs: HashMap<(String, String), u64>,
    dirty_synced_seqs: HashSet<(String, String)>,
    removed_synced_seqs: HashSet<(String, String)>,
    disk_full: Option<MasterDiskFull>,
}

impl Master {
    pub fn open(cfg: LoadedMaster, store: RedbStorage) -> Result<Self, MasterError> {
        let central_root = apply::prepare_root(cfg.central_root())?;
        let synced_seqs = store.load_slave_synced_seqs().map_err(MasterError::index)?;
        let ignores = Arc::new(RwLock::new(CombinedIgnores::for_central(cfg.ignores().clone())));

        let mut master = Self {
            cfg,
            store,
            observer: Observer::central(central_root.clone(), ignores),
            central_root,
            roster: Roster::default(),
            in_flight_parts: HashMap::new(),
            staged_uploads: HashMap::new(),
            fulfilling: HashMap::new(),
            next_fulfill_id: 0,
            status: StatusLedger::default(),
            pending_notifies: HashMap::new(),
            synced_seqs,
            dirty_synced_seqs: HashSet::new(),
            removed_synced_seqs: HashSet::new(),
            disk_full: None,
        };
        master.prune_unknown_peers();
        master.flush_synced_seqs()?;
        master.untrack_ignored_paths()?;
        // A clean directory hash still names files the disk has lost. Surveying
        // on open drops those rows so the next reconcile can copy them back.
        master.rescan()?;
        master.run_tombstone_gc()?;
        Ok(master)
    }

    pub fn ignores_handle(&self) -> Arc<RwLock<CombinedIgnores>> { self.observer.ignores_handle() }

    fn untrack_ignored_paths(&mut self) -> Result<(), MasterError> {
        let (ck, root) = (CheckoutId::master(), CanonicalPath::root());
        let rows = self.store.range_meta(&ck, &root).map_err(MasterError::index)?;
        let roots = self.observer.ignores_handle().read().expect("ignores")
            .ignored_roots(&root, rows.into_iter().map(|(p, m)| (p, m.is_dir())));
        if roots.is_empty() { return Ok(()); }
        let changes: Vec<_> = roots.iter().map(|(path, _)| index::LeafChange { path, meta: None, last_synced: index::LastSynced::Untrack }).collect();
        self.write_indexes_with_stats(changes, |_| None)?;
        let seq = self.master_seq()?;
        for (path, is_dir) in roots { self.notify_change(&Origin::Local, &path, is_dir, seq); }
        Ok(())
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
            ProtocolMessage::Commit {
                transfer_id,
                checkout_id,
                ops,
            } => self.on_commit(peer, transfer_id, checkout_id, ops),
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
                conflicts,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_root_report(
                peer,
                checkout_id,
                path,
                root,
                seq,
                conflicts,
            )?))),
            ProtocolMessage::GetChanges {
                checkout_id,
                since_seq,
                after_path,
                max_bytes,
            } => Ok(MasterStep::Reply(Reply::Send(self.on_get_changes(
                peer,
                checkout_id,
                since_seq,
                after_path,
                max_bytes,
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
        if let Err(err) = self.flush_synced_seqs() {
            log::warn!("flush slave_synced_seq on disconnect failed: {err}");
        }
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

    pub(super) fn record_synced_seq(&mut self, peer: &str, checkout_id: &str, seq: u64) {
        let key = (peer.to_owned(), checkout_id.to_owned());
        if self.synced_seqs.get(&key).is_some_and(|&prev| seq <= prev) {
            return;
        }
        self.synced_seqs.insert(key.clone(), seq);
        self.removed_synced_seqs.remove(&key);
        self.dirty_synced_seqs.insert(key);
    }

    pub(super) fn prune_synced_seqs(&mut self, keep: impl Fn(&str, &str) -> bool) {
        let (dirty, removed) = (&mut self.dirty_synced_seqs, &mut self.removed_synced_seqs);
        self.synced_seqs.retain(|k, _| {
            keep(&k.0, &k.1) || {
                dirty.remove(k);
                removed.insert(k.clone());
                false
            }
        });
    }

    pub fn flush_synced_seqs(&mut self) -> Result<(), MasterError> {
        if self.dirty_synced_seqs.is_empty() && self.removed_synced_seqs.is_empty() {
            return Ok(());
        }
        let updates: Vec<_> = self
            .dirty_synced_seqs
            .iter()
            .filter_map(|k| self.synced_seqs.get(k).map(|&seq| (k.clone(), seq)))
            .collect();
        let removals: Vec<_> = self.removed_synced_seqs.iter().cloned().collect();
        self.store
            .flush_slave_synced_seqs(&updates, &removals)
            .map_err(MasterError::index)?;
        self.dirty_synced_seqs.clear();
        self.removed_synced_seqs.clear();
        Ok(())
    }

    pub fn run_tombstone_gc(&mut self) -> Result<usize, MasterError> {
        let cutoff = self.synced_seqs.values().copied().min().unwrap_or(0);
        self.store
            .gc_tombstones(cutoff, TOMBSTONE_MAX_AGE_SECS, now_wall_secs())
            .map_err(MasterError::index)
    }

    fn prune_unknown_peers(&mut self) {
        let valid: HashSet<String> = self.cfg.slaves().iter().map(|a| a.id().to_owned()).collect();
        self.prune_synced_seqs(|peer, _| valid.contains(peer));
    }

    pub fn central_root(&self) -> &std::path::Path { &self.central_root }
    pub fn transport(&self) -> crate::config::MasterTransport { self.cfg.transport() }
    pub fn control_socket(&self) -> &std::path::Path { self.cfg.control_socket() }
    pub fn control_socket_mode(&self) -> u32 { self.cfg.control_socket_mode() }
    pub fn storage_handle(&self) -> RedbStorage { self.store.clone() }
    pub fn authorize_peer(&self, peer: &[u8; 32]) -> Option<&str> { self.cfg.acl_for_public_key(peer).map(|acl| acl.id()) }
    pub fn watcher_debounce_ms(&self) -> u64 { self.cfg.watcher_debounce_ms() }
    pub fn rescan_interval_seconds(&self) -> u64 { self.cfg.rescan_interval_seconds() }
    pub fn status_interval_seconds(&self) -> u64 { self.cfg.status_interval_seconds() }

    pub fn path_snapshot(&self, path: &CanonicalPath) -> Result<crate::control::PathIndexSnapshot, MasterError> {
        crate::control::PathIndexSnapshot::read(&self.store, &CheckoutId::master(), path).map_err(MasterError::index)
    }

    pub(super) fn enter_disk_full(&mut self, dir: PathBuf) {
        let free_bytes = crate::disk::available_bytes(&dir).unwrap_or(0);
        if let Some(state) = &mut self.disk_full {
            state.free_bytes = free_bytes;
        } else {
            log::warn!("central disk full dir={} free_bytes={free_bytes}; pausing blob uploads", dir.display());
            self.disk_full = Some(MasterDiskFull { dir, free_bytes, since: now_wall_secs(), entered_at: Instant::now() });
        }
    }

    pub fn poll_disk_full(&mut self) {
        let Some(state) = &mut self.disk_full else { return };
        if let Ok(free) = crate::disk::available_bytes(&self.central_root) {
            state.free_bytes = free;
            if free >= 2 * crate::disk::DISK_RESERVE {
                log::info!("central disk space recovered dir={} free_bytes={free} after={}s; resuming uploads", self.central_root.display(), state.entered_at.elapsed().as_secs());
                self.disk_full = None;
            }
        }
    }

    pub(super) fn peer_no_space(&mut self, peer: [u8; 32], hint: Option<CanonicalPath>, dir: PathBuf) -> Reply {
        self.enter_disk_full(dir);
        let acl = self.cfg.acl_for_public_key(&peer);
        let path = hint.filter(|p| acl.is_some_and(|a| a.allows_central(p)))
            .or_else(|| acl.and_then(|a| a.allowed_prefixes().first().cloned()))
            .unwrap_or_else(CanonicalPath::root);
        Reply::Send(ProtocolMessage::transfer_failed(TransferId::NONE, String::new(), path, TransferFailure::NoSpace))
    }

    pub fn status_snapshot(&self) -> MasterStatus {
        let master_epoch = self.store.master_epoch().unwrap_or(0);
        let master_seq = self.store.master_seq().unwrap_or(0);
        let live = self.roster.by_slave.iter().map(|(id, session)| {
            let mut checkouts: Vec<_> = session.checkouts.keys().map(|ck| {
                let synced_seq = self.synced_seqs.get(&(id.as_str().into(), ck.as_str().into())).copied().unwrap_or(0);
                PeerCheckoutStatus {
                    id: ck.as_str().into(),
                    synced_seq,
                    lag: master_seq.saturating_sub(synced_seq),
                    conflicts: session.conflicts.get(ck).copied().unwrap_or(0),
                }
            }).collect();
            checkouts.sort_by(|a, b| a.id.cmp(&b.id));
            PeerLive {
                slave_id: id.as_str().into(),
                checkouts,
                queues: Queues { outbox: usize::from(session.pending_notify_seq.is_some()), ..Queues::default() },
            }
        }).collect();
        let mut st = self.status.snapshot_master(live, master_epoch, master_seq);
        if let Some(d) = &self.disk_full {
            st.disk_full = Some(MasterDiskFullStatus { dir: d.dir.display().to_string(), free_bytes: d.free_bytes, since: d.since });
            st.health = Health::Failed;
        }
        st
    }

    pub fn take_status(&mut self) -> MasterStatus {
        let status = self.status_snapshot();
        self.status.reset_master();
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
            Reply::Quiet => {}
            Reply::Hangup { reason, .. } => {
                self.status.error(slave, format!("hangup:{reason}"));
            }
            Reply::Bulk(xfer) => self.status.bulk_out(slave, xfer.body.len() as u64),
        }
    }

    pub fn log_level(&self) -> &str { self.cfg.log_level() }

    pub fn reload(&mut self, next: LoadedMaster) -> Result<MasterReload, ReloadError> {
        let mut plan = self.cfg.plan_reload(&next)?;
        let old_ignores = self.cfg.ignore_patterns().to_vec();
        let ignores_changed = old_ignores != next.ignore_patterns();
        let ignores_removed = old_ignores.iter().any(|p| !next.ignore_patterns().contains(p));
        self.cfg = next;
        if ignores_changed {
            self.observer.set_central_ignores(self.cfg.ignores().clone());
            if let Err(err) = self.untrack_ignored_paths() { log::warn!("untrack ignored paths on reload failed: {err}"); }
            if ignores_removed { if let Err(err) = self.rescan() { log::warn!("rescan after ignore reload failed: {err}"); } }
        }
        let live: Vec<_> = self.roster.by_slave.iter().map(|(id, s)| {
            (id.clone(), s.peer, s.checkouts.iter().map(|(c, p)| (c.clone(), p.clone())).collect::<Vec<_>>())
        }).collect();
        let mut drop_peers = Vec::new();
        for (slave, peer, checkouts) in live {
            if self.authorize_peer(&peer).is_none() {
                drop_peers.push(peer);
                plan.drop_slave_ids.push(slave.as_str().to_string());
                self.drop_peer_uploads(&peer);
                self.roster.forget(&slave);
                continue;
            }
            if ignores_changed {
                drop_peers.push(peer);
                plan.drop_slave_ids.push(slave.as_str().to_string());
            }
            for (checkout, central) in checkouts {
                if !self.cfg.acl_for_id(slave.as_str()).is_some_and(|acl| acl.allows_central(&central)) {
                    self.roster.drop_checkout(&slave, &checkout);
                }
            }
        }
        plan.drop_peers = drop_peers;
        plan.drop_slave_ids.sort();
        plan.drop_slave_ids.dedup();
        self.prune_unknown_peers();
        Ok(plan)
    }

    pub fn arm_session_notifies(&mut self, session_id: u64, outbox: Arc<Notify>) { self.pending_notifies.insert(session_id, outbox); }
    pub fn pending_notify_count(&self) -> usize { self.pending_notifies.len() }
    pub fn session_generation(&self, peer: &[u8; 32]) -> Option<u64> { self.roster.generation(peer) }
    pub fn max_connections(&self) -> u32 { self.cfg.max_connections() }
    pub fn meta(&self, path: &CanonicalPath) -> Result<Option<FileMetadata>, MasterError> {
        self.store.get_meta(&CheckoutId::master(), path).map_err(MasterError::index)
    }
    pub fn meta_row(&self, path: &CanonicalPath) -> Result<Option<crate::storage::MetaRow>, MasterError> {
        self.store.get_meta_row(&CheckoutId::master(), path).map_err(MasterError::index)
    }
    fn dir_has_children(&self, path: &CanonicalPath) -> Result<bool, MasterError> {
        index::dir_has_children(&self.store, &CheckoutId::master(), path).map_err(MasterError::index)
    }

    pub(super) fn find_case_collision(
        &self,
        path: &CanonicalPath,
        ignore: &HashSet<CanonicalPath>,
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
                    if ignore.contains(&existing) {
                        continue;
                    }
                    return Ok(Some(existing));
                }
            }
        }
        Ok(None)
    }

    fn dir_has_children_outside(
        &self,
        path: &CanonicalPath,
        deleted: &HashSet<CanonicalPath>,
    ) -> Result<bool, MasterError> {
        if deleted.len() <= 1 {
            return self.dir_has_children(path);
        }
        for child in index::list_children(&self.store, &CheckoutId::master(), path)
            .map_err(MasterError::index)?
        {
            let child_path = join_central(path, child.name().as_str())?;
            if !deleted.contains(&child_path) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn verify_central_unchanged(
        &self,
        path: &CanonicalPath,
        expected: &FileMetadata,
        require_empty_dir: bool,
    ) -> Result<Result<(), apply::ObservedEntry>, MasterError> {
        let Some(host) = self.central_host(path) else {
            return Ok(Err(apply::ObservedEntry::Absent));
        };
        if expected.is_file() {
            if let Some(row) = self.meta_row(path)? {
                if &row.meta == expected {
                    if let (Some(prev_fp), Some(cur_fp)) = (
                        row.stat,
                        meta::StatFingerprint::from_path(&host).map_err(MasterError::io(&host))?,
                    ) {
                        if prev_fp.matches_clean(&cur_fp, row.observed_at_ns) {
                            return Ok(Ok(()));
                        }
                    }
                }
            }
        }
        let exp = apply::ExpectedEntry::from_meta(expected);
        Ok(apply::verify_expected(&host, &exp, require_empty_dir)?.map(|_| ()))
    }

    fn on_commit(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        ops: Vec<CommitOp>,
    ) -> Result<MasterStep, MasterError> {
        // Take peer's staged `.part` handles up front so RAII unlinks any
        // unconsumed `.part` immediately on rejection, failure, or no-op.
        let mut staged_parts: HashMap<ContentHash, StagedPart> = HashMap::new();
        for m in ops.iter().filter_map(|o| o.new.as_ref()).filter(|m| !m.is_dir() && m.size() > 0) {
            let h = m.content_hash();
            if let std::collections::hash_map::Entry::Vacant(e) = staged_parts.entry(h) {
                if let Some(part) = self.staged_uploads.remove(&(peer, h)) {
                    e.insert(part);
                }
            }
        }

        let fail = |path, f| Ok(MasterStep::Reply(Reply::Send(ProtocolMessage::transfer_failed(transfer_id, checkout_id.clone(), path, f))));
        let reject = |path, cur, seq| Ok(MasterStep::Reply(Reply::Send(ProtocolMessage::transfer_rejected(transfer_id, checkout_id.clone(), path, cur, seq))));
        let accept_step = |path, node, seq, op_seqs| {
            MasterStep::Reply(Reply::Send(ProtocolMessage::transfer_accepted_ops(
                transfer_id, checkout_id.clone(), path, node, seq, op_seqs,
            )))
        };

        let checkout = CheckoutName::new(&checkout_id);
        let session = match self.live_checkout(&peer, &checkout) {
            Ok(session) => session,
            Err(err) => {
                let path = ops.first().map_or_else(CanonicalPath::root, |o| o.path.clone());
                return fail(path, err.into_failure());
            }
        };
        if ops.is_empty() {
            return fail(CanonicalPath::root(), TransferFailure::InvalidCommit);
        }

        let mut seen_paths = HashSet::with_capacity(ops.len());
        let mut deleted_paths = HashSet::new();
        let mut new_dir_paths = HashSet::new();
        for op in &ops {
            if !seen_paths.insert(op.path.clone()) {
                return fail(op.path.clone(), TransferFailure::InvalidCommit);
            }
            if !session.central.covers(&op.path) {
                return fail(op.path.clone(), TransferFailure::OutsideCentral);
            }
            if path_is_reserved(&session.central, &op.path) {
                return fail(op.path.clone(), TransferFailure::ReservedName);
            }
            let is_dir = op.new.as_ref().or(op.base.as_ref()).is_some_and(FileMetadata::is_dir)
                || self.meta(&op.path)?.is_some_and(|m| m.is_dir());
            if self.cfg.ignores().is_ignored(&op.path, is_dir) {
                return fail(op.path.clone(), TransferFailure::Ignored);
            }
            if op.path.as_str() == "/" && op.new.as_ref().is_none_or(|m| !m.is_dir()) {
                return fail(op.path.clone(), TransferFailure::InvalidRoot);
            }
            match &op.new {
                None => { deleted_paths.insert(op.path.clone()); }
                Some(m) if m.is_dir() => { new_dir_paths.insert(op.path.clone()); }
                _ => {}
            }
        }
        for op in ops.iter().filter(|o| o.new.is_some()) {
            if let Some(existing) = self.find_case_collision(&op.path, &deleted_paths)? {
                return fail(op.path.clone(), TransferFailure::CaseCollision { existing: existing.as_str().into() });
            }
        }

        struct PutPlan {
            orig_idx: usize,
            path: CanonicalPath,
            current: Option<FileMetadata>,
            target: FileMetadata,
            needs_content: bool,
            notify_self: bool,
        }
        struct DeletePlan {
            orig_idx: usize,
            path: CanonicalPath,
            previous: FileMetadata,
        }

        let mut puts: Vec<PutPlan> = Vec::new();
        let mut deletes: Vec<DeletePlan> = Vec::new();
        let mut op_seqs = vec![0u64; ops.len()];
        let mut primary_path: Option<CanonicalPath> = None;
        let mut primary_node: Option<crate::hash::FileNode> = None;
        let mut notify_self_noop: u64 = 0;

        for (orig_idx, op) in ops.into_iter().enumerate() {
            match op.new {
                Some(announced) => {
                    let current = self.meta(&op.path)?;
                    let live_seq = self.store.entry_seq(&op.path).map_err(MasterError::index)?;
                    if current.as_ref() == Some(&announced) {
                        op_seqs[orig_idx] = live_seq.unwrap_or(0);
                        if primary_node.is_none() {
                            primary_path = Some(op.path);
                            primary_node = Some(file_node(&announced));
                        }
                        continue;
                    }
                    let seq_matched = match (&current, op.base_seq) {
                        (None, None) => op.base.is_none(),
                        (Some(_), Some(bseq)) => live_seq == Some(bseq),
                        _ => false,
                    };
                    let (target, needs_content) = if seq_matched {
                        let same_content = current.as_ref().is_some_and(|live| {
                            live.kind() == announced.kind() && live.content() == announced.content()
                        });
                        (announced.clone(), !announced.is_dir() && !same_content)
                    } else if op.base.is_some() && current.is_some() {
                        match merge_cas(op.base.as_ref(), current.as_ref(), &announced) {
                            CasMergeDecision::Accept { merged, needs_content } => (merged, needs_content),
                            CasMergeDecision::Reject { current } => return reject(op.path, current, live_seq.unwrap_or(0)),
                        }
                    } else {
                        return reject(op.path, current, live_seq.unwrap_or(0));
                    };

                    let replacing_nonempty_dir = current.as_ref().is_some_and(FileMetadata::is_dir)
                        && !target.is_dir()
                        && self.dir_has_children_outside(&op.path, &deleted_paths)?;
                    let bad_ancestor = op.path.ancestors().any(|anc| {
                        anc.as_str() != "/"
                            && !new_dir_paths.contains(&anc)
                            && self.meta(&anc).ok().flatten().is_some_and(|m| !m.is_dir())
                    });
                    if replacing_nonempty_dir || bad_ancestor {
                        return reject(op.path, current, live_seq.unwrap_or(0));
                    }

                    if primary_node.is_none() {
                        primary_path = Some(op.path.clone());
                        primary_node = Some(file_node(&target));
                    }
                    if current.as_ref() == Some(&target) {
                        let seq = live_seq.unwrap_or(0);
                        op_seqs[orig_idx] = seq;
                        if target != announced {
                            notify_self_noop = notify_self_noop.max(seq);
                        }
                        continue;
                    }
                    let notify_self = target != announced;
                    puts.push(PutPlan { orig_idx, path: op.path, current, target, needs_content, notify_self });
                }
                None => {
                    if primary_path.is_none() && deletes.is_empty() && puts.is_empty() {
                        primary_path = Some(op.path.clone());
                    }
                    let Some(previous) = self.meta(&op.path)? else {
                        op_seqs[orig_idx] = match self.store.tombstone_seq(&op.path).map_err(MasterError::index)? {
                            Some(ts) => ts,
                            None => self.master_seq()?,
                        };
                        continue;
                    };
                    let live_seq = self.store.entry_seq(&op.path).map_err(MasterError::index)?;
                    if op.base_seq.is_none()
                        || op.base_seq != live_seq
                        || (previous.is_dir() && self.dir_has_children_outside(&op.path, &deleted_paths)?)
                    {
                        return reject(op.path, Some(previous), live_seq.unwrap_or(0));
                    }
                    deletes.push(DeletePlan { orig_idx, path: op.path, previous });
                }
            }
        }

        for del in &deletes {
            if del.previous.is_dir() && puts.iter().any(|p| del.path.covers(&p.path)) {
                let live_seq = self.store.entry_seq(&del.path).map_err(MasterError::index)?.unwrap_or(0);
                return reject(del.path.clone(), Some(del.previous.clone()), live_seq);
            }
        }

        let primary_path = primary_path.unwrap_or_else(CanonicalPath::root);
        if puts.is_empty() && deletes.is_empty() {
            if notify_self_noop > 0 {
                self.roster.notify_change(&session.slave, notify_self_noop);
            }
            let seq = op_seqs.iter().copied().max().unwrap_or(0);
            return Ok(accept_step(primary_path, primary_node, seq, op_seqs));
        }

        puts.sort_by_key(|p| p.path.depth());
        deletes.sort_by_key(|d| std::cmp::Reverse(d.path.depth()));

        enum PutExec {
            MetaOnly(FileMetadata),
            RenameFrom(usize),
            Prepared(apply::PreparedEntry<'static>),
        }

        let mut renamed_deletes: HashSet<usize> = HashSet::new();
        let mut put_execs: Vec<PutExec> = Vec::with_capacity(puts.len());
        let mut remaining_hash_needs: HashMap<ContentHash, usize> = HashMap::new();
        for p in puts.iter().filter(|p| !p.target.is_dir() && p.needs_content && p.target.size() > 0) {
            *remaining_hash_needs.entry(p.target.content_hash()).or_default() += 1;
        }

        for p in &puts {
            if p.target.is_dir() {
                put_execs.push(PutExec::Prepared(apply::PreparedEntry::Dir(
                    crate::meta::DirMetadata::try_from(p.target.clone()).expect("dir commit"),
                )));
                continue;
            }
            if !p.needs_content
                && self.central_host(&p.path).map_or(Ok(false), |host| {
                    apply::content_matches(&host, p.target.content_hash()).map_err(MasterError::io(&host))
                })?
            {
                put_execs.push(PutExec::MetaOnly(p.target.clone()));
                continue;
            }
            let expected_size = p.target.size();
            if expected_size == 0 {
                put_execs.push(PutExec::Prepared(apply::PreparedEntry::from_source(
                    p.target.clone(),
                    apply::LiveSource::Bytes(&[]),
                )));
                continue;
            }
            let want_hash = p.target.content_hash();
            if let Some(cnt) = remaining_hash_needs.get_mut(&want_hash) {
                *cnt = cnt.saturating_sub(1);
            }
            let more_need_hash = remaining_hash_needs.get(&want_hash).copied().unwrap_or(0) > 0;
            if p.current.as_ref().is_none_or(|live| !live.is_dir()) && !more_need_hash {
                if let Some(del_idx) = deletes.iter().enumerate().position(|(i, d)| {
                    !renamed_deletes.contains(&i)
                        && d.previous.kind() == p.target.kind()
                        && d.previous.content() == p.target.content()
                }) {
                    if let Err(obs) = self.verify_central_unchanged(&deletes[del_idx].path, &deletes[del_idx].previous, false)? {
                        return reject(deletes[del_idx].path.clone(), obs.into_meta(), 0);
                    }
                    if let Some(ref live) = p.current {
                        if let Err(obs) = self.verify_central_unchanged(&p.path, live, false)? {
                            return reject(p.path.clone(), obs.into_meta(), 0);
                        }
                    }
                    renamed_deletes.insert(del_idx);
                    put_execs.push(PutExec::RenameFrom(del_idx));
                    continue;
                }
            }
            let valid_part = |part: &StagedPart| part.content_hash() == want_hash && part.size() == expected_size;
            let staged_res: Result<Option<apply::LiveSource<'static>>, MasterError> = if !more_need_hash {
                match staged_parts.remove(&want_hash).filter(valid_part) {
                    Some(part) => Ok(Some(apply::LiveSource::Part(part))),
                    None => self.stage_local_blob(want_hash, p.target.kind(), expected_size),
                }
            } else if let Some(part) = staged_parts.get(&want_hash).filter(|p| valid_part(p)) {
                apply::stage_verified_from_path(&self.central_root, part.path(), p.target.kind(), want_hash)
                    .map(|opt| opt.filter(|s| s.size() == expected_size))
                    .map_err(MasterError::from)
            } else {
                self.stage_local_blob(want_hash, p.target.kind(), expected_size)
            };
            let source = match staged_res {
                Ok(Some(source)) => source,
                Ok(None) => return fail(p.path.clone(), if self.disk_full.is_some() { TransferFailure::NoSpace } else { TransferFailure::MissingBlob }),
                Err(MasterError::NoSpace { dir }) => { self.enter_disk_full(dir); return fail(p.path.clone(), TransferFailure::NoSpace); }
                Err(err) => return Err(err),
            };
            put_execs.push(PutExec::Prepared(apply::PreparedEntry::from_source(p.target.clone(), source)));
        }

        if !puts.is_empty() {
            for (_, del) in deletes.iter().enumerate().filter(|(i, _)| !renamed_deletes.contains(i)) {
                if let Err(obs) = self.verify_central_unchanged(&del.path, &del.previous, false)? {
                    return reject(del.path.clone(), obs.into_meta(), 0);
                }
            }
        }

        enum Undo { Created(PathBuf), Restored(PathBuf, apply::SwappedOut), Renamed(PathBuf, PathBuf) }
        let undo_all = |undos: Vec<Undo>| {
            for u in undos.into_iter().rev() {
                match u {
                    Undo::Created(p) => { let _ = apply::remove_trash(&p); }
                    Undo::Restored(p, old) => { if std::fs::rename(old.tmp_path(), &p).is_ok() { let _ = old.into_trash_path(); } }
                    Undo::Renamed(from, to) => { let _ = std::fs::rename(&to, &from); }
                }
            }
        };
        let mut undos: Vec<Undo> = Vec::new();
        for (p, exec) in puts.iter().zip(put_execs) {
            let res: Result<Result<(), (CanonicalPath, apply::ObservedEntry)>, MasterError> = match exec {
                PutExec::RenameFrom(del_idx) => {
                    match apply::rename_file(&self.central_root, &deletes[del_idx].path, &p.path, p.current.is_some(), &p.target) {
                        Ok(Ok(())) => {
                            if let (Some(f), Some(t)) = (self.central_host(&deletes[del_idx].path), self.central_host(&p.path)) {
                                undos.push(Undo::Renamed(f.into_path_buf(), t.into_path_buf()));
                            }
                            Ok(Ok(()))
                        }
                        Ok(Err(d)) => Ok(Err(d)),
                        Err(e) => Err(e.into()),
                    }
                }
                PutExec::MetaOnly(target) => {
                    let m = apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(target));
                    match apply::mutate(&self.central_root, &p.path, m) {
                        Ok(apply::MutationResult::Applied(_)) => Ok(Ok(())),
                        Ok(apply::MutationResult::Diverged(obs)) => Ok(Err((p.path.clone(), obs))),
                        Err(e) => Err(e.into()),
                    }
                }
                PutExec::Prepared(prepared) => {
                    let is_create = p.current.is_none();
                    let m = match &p.current {
                        None => apply::Mutation::Create(prepared),
                        Some(live) => apply::Mutation::Replace { expected: apply::ExpectedEntry::from_meta(live), new: prepared },
                    };
                    match apply::mutate(&self.central_root, &p.path, m) {
                        Ok(apply::MutationResult::Applied(mut applied)) => {
                            if let Some(host) = self.central_host(&p.path) {
                                if is_create { undos.push(Undo::Created(host.into_path_buf())); }
                                else if let Some(old) = applied.take_old() { undos.push(Undo::Restored(host.into_path_buf(), old)); }
                            }
                            Ok(Ok(()))
                        }
                        Ok(apply::MutationResult::Diverged(obs)) => Ok(Err((p.path.clone(), obs))),
                        Err(e) => Err(e.into()),
                    }
                }
            };
            match res {
                Ok(Ok(())) => {}
                Ok(Err((bad, obs))) => return reject(bad, obs.into_meta(), 0),
                Err(MasterError::NoSpace { dir }) => { undo_all(undos); self.enter_disk_full(dir); return fail(p.path.clone(), TransferFailure::NoSpace); }
                Err(err) => return Err(err),
            }
        }

        let mut trashes: Vec<PathBuf> = Vec::new();
        for (_, del) in deletes.iter().enumerate().filter(|(i, _)| !renamed_deletes.contains(i)) {
            let m = apply::Mutation::Remove { expected: apply::ExpectedEntry::from_meta(&del.previous) };
            let mut applied = match apply::mutate(&self.central_root, &del.path, m) {
                Ok(apply::MutationResult::Applied(applied)) => applied,
                Ok(apply::MutationResult::Diverged(obs)) => return reject(del.path.clone(), obs.into_meta(), 0),
                Err(e) => match MasterError::from(e) {
                    MasterError::NoSpace { dir } => { undo_all(undos); self.enter_disk_full(dir); return fail(del.path.clone(), TransferFailure::NoSpace); }
                    other => return Err(other),
                },
            };
            if let Some(old) = applied.take_old() {
                trashes.push(old.into_trash_path());
            }
        }
        drop(undos);

        // Single ACID redb write transaction: missing ancestors -> puts -> deletes!
        let mut ancestor_seen: HashSet<CanonicalPath> = puts.iter().map(|p| p.path.clone()).collect();
        let mut missing_ancestors: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for p in &puts {
            for (dir, meta) in self.collect_missing_ancestors(&p.path)? {
                if ancestor_seen.insert(dir.clone()) {
                    missing_ancestors.push((dir, meta));
                }
            }
        }
        missing_ancestors.sort_by_key(|(dir, _)| dir.depth());

        let leaf = |path, meta| index::LeafChange { path, meta, last_synced: index::LastSynced::AdoptLeaf };
        let changes: Vec<_> = missing_ancestors.iter().map(|(d, m)| leaf(d, Some(m)))
            .chain(puts.iter().map(|p| leaf(&p.path, Some(&p.target))))
            .chain(deletes.iter().map(|d| leaf(&d.path, None)))
            .collect();
        self.write_indexes(changes)?;

        let master_seq = self.master_seq()?;
        let origin = Origin::Slave { slave: session.slave.clone(), checkout };
        let mut notify_self = notify_self_noop > 0;
        for p in &puts {
            op_seqs[p.orig_idx] = self.store.entry_seq(&p.path).map_err(MasterError::index)?.unwrap_or(master_seq);
            self.notify_change(&origin, &p.path, false, master_seq);
            notify_self |= p.notify_self;
        }
        for d in &deletes {
            op_seqs[d.orig_idx] = self.store.tombstone_seq(&d.path).map_err(MasterError::index)?.unwrap_or(master_seq);
            self.notify_change(&origin, &d.path, d.previous.is_dir(), master_seq);
        }
        if notify_self {
            self.roster.notify_change(&session.slave, master_seq);
        }

        let accept = ProtocolMessage::transfer_accepted_ops(
            transfer_id, checkout_id, primary_path, primary_node, master_seq, op_seqs,
        );
        let first_trash = trashes.pop();
        for extra in trashes {
            apply::remove_trash(&extra)?;
        }
        Ok(match first_trash {
            Some(trash) => MasterStep::ReclaimTrash { reply: accept, trash },
            None => MasterStep::Reply(Reply::Send(accept)),
        })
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

    fn write_indexes<'a>(
        &mut self,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
    ) -> Result<(), MasterError> {
        let root = self.central_root.clone();
        self.write_indexes_with_stats(changes, |path| {
            let host = HostPath::resolve(&root, path).ok()?;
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
                Some(meta) => self.observer.on_index_write(change.path, meta.is_dir()),
                None => self.observer.on_index_delete(change.path),
            }
        }
        Ok(())
    }

    pub(super) fn central_host(&self, path: &CanonicalPath) -> Option<HostPath> {
        HostPath::resolve(&self.central_root, path).ok()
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
            let host = HostPath::resolve(&self.central_root, &dir).map_err(PathError::from)?;
            let Some(found) = meta::collect_from_path(&host).map_err(MasterError::io(&host))?
            else {
                continue;
            };
            missing.push((dir, found));
        }
        Ok(missing)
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
