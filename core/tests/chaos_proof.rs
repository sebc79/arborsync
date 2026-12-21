//! Adversarial chaos proof & quiescent convergence verifier driving the
//! **REAL production** [`Master`] and [`Slave`] engines on real filesystems
//! and real `redb` storage.
//!
//! Verifies all 5 formal properties on the real production engine:
//!   1. Strict ACL / prefix confinement on every master outbound frame and forged inbound request.
//!   2. Merkle & disk consistency (live disk == redb `META`, `DIR_NODES` == recomputation,
//!      and every subscribed checkout matches master's central subtree at quiescence).
//!   3. Zero silent data loss (every unsynced local file/symlink survives live on disk or
//!      verbatim inside `.arborsync-conflicts/` outside an authorized restore epoch).
//!   4. Concurrent conflicts, type swaps, cross-checkout renames, and authoritative recovery
//!      epochs (including mid-recovery persisted-redb master crash-restart).
//!   5. Bounded quiescent convergence across 30 deterministic adversarial chaos schedules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink as unix_symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arborsync_core::config::{LoadedMaster, LoadedSlave};
use arborsync_core::hash::{ContentHash, DirNode, SubtreeRoot};
use arborsync_core::master::{Master, MasterStep, Reply as MasterReply, recompute_index};
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{self, EntryKind, FileMetadata, hash_bytes};
use arborsync_core::path::{
    CanonicalPath, EntryName, HostPath, RESERVED_CONFLICTS, RESERVED_TMP,
    is_reserved_root_entry, join_central, strip_central,
};
use arborsync_core::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferOutcome, TransferResult,
};
use arborsync_core::rules::roots_match_for_checkout;
use arborsync_core::slave::{LinkState, Reply as SlaveReply, RescanStat, Slave};
use arborsync_core::storage::{CheckoutId, RedbStorage};
use arborsync_core::test_support::{
    ALICE, SyncSandbox, commit_create, commit_delete, commit_rename, file_meta, p, root_report,
    slave_acl,
};
use arborsync_core::watch::LocalEvent;
use filetime::FileTime;

const BOB: [u8; 32] = [0xB2; 32];
const CAROL: [u8; 32] = [0xC3; 32];

fn canonical_to_host(root: &Path, path: &CanonicalPath) -> PathBuf {
    let relative = path.as_str().trim_start_matches('/');
    if relative.is_empty() { root.to_path_buf() } else { root.join(relative) }
}

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self { Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15)) }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn range(&mut self, n: usize) -> usize { (self.next_u64() as usize) % n }
    fn chance(&mut self, num: usize, den: usize) -> bool { self.range(den) < num }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreMode { InMemory, OnDisk }

#[derive(Clone, Copy)]
enum WriteKind<'a> { File(&'a [u8]), Symlink(&'a str), Dir }

#[derive(Clone, Copy)]
enum Target { Master, Slave([u8; 32], &'static str) }

#[derive(Clone, Debug)]
struct InFlight { peer: [u8; 32], frame: Frame }

#[derive(Clone, Debug)]
enum Frame {
    CtrlToMaster(ProtocolMessage),
    CtrlToSlave(ProtocolMessage),
    BulkToMaster(BulkHeader, Vec<u8>),
    BulkToSlave(BulkHeader, Vec<u8>),
}

struct SlaveSpec {
    id: String,
    peer: [u8; 32],
    allowed: Vec<CanonicalPath>,
    checkouts: Vec<(String, CanonicalPath)>,
}

impl SlaveSpec {
    fn new(id: &str, peer: [u8; 32], allowed: &[&str], checkouts: &[(&str, &str)]) -> Self {
        Self {
            id: id.into(),
            peer,
            allowed: allowed.iter().map(|s| p(s)).collect(),
            checkouts: checkouts.iter().map(|(k, c)| ((*k).into(), p(c))).collect(),
        }
    }
}

struct SlaveNode {
    id: String,
    peer: [u8; 32],
    store: Option<RedbStorage>,
    slave: Option<Slave>,
    checkouts: Vec<(String, CanonicalPath, PathBuf)>,
    connected: bool,
}

impl SlaveNode {
    fn slave(&self) -> &Slave { self.slave.as_ref().expect("slave open") }
    fn slave_mut(&mut self) -> &mut Slave { self.slave.as_mut().expect("slave open") }
    fn store(&self) -> &RedbStorage { self.store.as_ref().expect("slave store open") }
}

#[derive(Default, Clone, Copy, Debug)]
struct WireStats {
    bulk_frames: usize,
    bulk_bytes: u64,
    need_blobs: usize,
    need_chunks: usize,
    blob_offers: usize,
    changes_pages: usize,
    truncated_pages: usize,
}

struct ChaosCluster {
    sandbox: SyncSandbox,
    store_mode: StoreMode,
    central_root: PathBuf,
    master_store: Option<RedbStorage>,
    master: Option<Master>,
    acl: HashMap<[u8; 32], Vec<CanonicalPath>>,
    slaves: BTreeMap<[u8; 32], SlaveNode>,
    network: Vec<InFlight>,
    clock: Instant,
    mtime_seq: i64,
    master_committed_hashes: HashSet<ContentHash>,
    dropped_any: bool,
    trace: Vec<String>,
    stats: WireStats,
    get_changes_max_bytes: Option<u32>,
    changes_pages_paths: Vec<Vec<CanonicalPath>>,
}

impl ChaosCluster {
    fn new(specs: Vec<SlaveSpec>, store_mode: StoreMode) -> Self {
        let sandbox = SyncSandbox::new();
        let central_root = fs::canonicalize(sandbox.central_root()).unwrap();
        let acl = specs.iter().map(|s| (s.peer, s.allowed.clone())).collect();
        let master_acls = specs
            .iter()
            .map(|s| {
                let prefs: Vec<_> = s.allowed.iter().map(|x| x.as_str()).collect();
                slave_acl(&s.id, s.peer, &prefs)
            })
            .collect();
        let cfg_path = sandbox.write_master_config(master_acls);
        let master_store = open_store(&sandbox.master_db(), store_mode);
        let master = Master::open(LoadedMaster::load(&cfg_path).unwrap(), master_store.clone()).unwrap();

        let mut slaves = BTreeMap::new();
        for spec in specs {
            let ck_rows: Vec<_> = spec
                .checkouts
                .iter()
                .map(|(id, c)| (id.clone(), c.clone(), fs::canonicalize(sandbox.add_checkout(&spec.id, id)).unwrap()))
                .collect();
            let ck_refs: Vec<_> = ck_rows.iter().map(|(id, c, l)| (id.as_str(), c.as_str(), l.as_path())).collect();
            let s_cfg = sandbox.write_slave_checkouts(&spec.id, &ck_refs);
            let store = open_store(&sandbox.slave_db(&spec.id), store_mode);
            let slave = Slave::open(LoadedSlave::load(&s_cfg).unwrap(), store.clone()).unwrap();
            slaves.insert(spec.peer, SlaveNode {
                id: spec.id,
                peer: spec.peer,
                store: Some(store),
                slave: Some(slave),
                checkouts: ck_rows,
                connected: false,
            });
        }

        Self {
            sandbox,
            store_mode,
            central_root,
            master_store: Some(master_store),
            master: Some(master),
            acl,
            slaves,
            network: Vec::new(),
            clock: Instant::now(),
            mtime_seq: 1_700_000_000,
            master_committed_hashes: HashSet::new(),
            dropped_any: false,
            trace: Vec::new(),
            stats: WireStats::default(),
            get_changes_max_bytes: None,
            changes_pages_paths: Vec::new(),
        }
    }

    fn reset_stats(&mut self) {
        self.stats = WireStats::default();
        self.changes_pages_paths.clear();
    }

    fn assert_tmp_empty(&self, label: &str) {
        fn du(d: &Path) -> (u64, usize) {
            let mut s = (0, 0);
            if let Ok(rd) = fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        let (a, b) = du(&p);
                        s.0 += a;
                        s.1 += b;
                    } else {
                        s.0 += e.metadata().map(|m| m.len()).unwrap_or(0);
                        s.1 += 1;
                    }
                }
            }
            s
        }
        assert_eq!(du(&self.central_root.join(".arborsync-tmp")), (0, 0), "{label}: master .arborsync-tmp leaked");
        for node in self.slaves.values() {
            for (ck_id, _, local) in &node.checkouts {
                assert_eq!(
                    du(&local.join(".arborsync-tmp")),
                    (0, 0),
                    "{label}: slave {} checkout {ck_id} .arborsync-tmp leaked",
                    node.id
                );
            }
        }
    }

    fn master(&self) -> &Master { self.master.as_ref().expect("master open") }
    fn master_mut(&mut self) -> &mut Master { self.master.as_mut().expect("master open") }
    fn master_store(&self) -> &RedbStorage { self.master_store.as_ref().expect("master store open") }
    fn is_allowed(&self, peer: [u8; 32], path: &CanonicalPath) -> bool {
        self.acl.get(&peer).is_some_and(|prefs| prefs.iter().any(|pref| pref.covers(path)))
    }
    fn log(&mut self, line: String) {
        if self.trace.len() >= 120 { self.trace.drain(..40); }
        self.trace.push(line);
    }
    fn recent_trace(&self) -> String {
        self.trace[self.trace.len().saturating_sub(50)..].join("\n")
    }

    fn assert_acl_path(&self, peer: [u8; 32], path: &CanonicalPath, kind: &str) {
        assert!(
            self.is_allowed(peer, path),
            "ACL VIOLATION: master sent {kind} {} to {:02x} (acl={:?})\ntrace:\n{}",
            path.as_str(), peer[0], self.acl.get(&peer), self.recent_trace()
        );
    }

    fn assert_acl_outbound_ctrl(&self, peer: [u8; 32], msg: &ProtocolMessage) {
        match msg {
            ProtocolMessage::RootAck { path, .. } => self.assert_acl_path(peer, path, "ctrl"),
            ProtocolMessage::TransferResult(res) => {
                if !matches!(
                    res.outcome,
                    TransferOutcome::Failed(
                        TransferFailure::OutsideCentral
                            | TransferFailure::NoSession
                            | TransferFailure::UnknownCheckout
                    )
                ) {
                    self.assert_acl_path(peer, &res.path, "transfer_result");
                }
            }
            ProtocolMessage::SubscribeAck { checkouts, .. } => {
                for ck in checkouts { self.assert_acl_path(peer, &ck.central, "sub_ack"); }
            }
            _ => {}
        }
    }

    fn record_master_committed(&mut self) {
        for (_, m) in self.master_store().range_meta(&CheckoutId::master(), &CanonicalPath::root()).unwrap() {
            if !m.is_dir() { self.master_committed_hashes.insert(m.content_hash()); }
        }
    }

    fn push_from_master(&mut self, peer: [u8; 32], frame: Frame) {
        match &frame {
            Frame::CtrlToSlave(msg) => self.assert_acl_outbound_ctrl(peer, msg),
            Frame::BulkToSlave(_, _) => {}
            _ => {}
        }
        if self.slaves.get(&peer).is_some_and(|s| s.connected) {
            self.network.push(InFlight { peer, frame });
        }
    }

    fn drain_master_outboxes(&mut self) {
        self.record_master_committed();
        let peers: Vec<_> = self.slaves.keys().copied().collect();
        for peer in peers {
            let msgs = self.master_mut().poll(peer);
            for msg in msgs { self.push_from_master(peer, Frame::CtrlToSlave(msg)); }
        }
    }

    fn push_from_slave(&mut self, peer: [u8; 32], msgs: Vec<ProtocolMessage>) {
        if self.slaves.get(&peer).is_some_and(|s| s.connected) {
            for msg in msgs { self.network.push(InFlight { peer, frame: Frame::CtrlToMaster(msg) }); }
        }
    }

    fn connect_slave(&mut self, peer: [u8; 32]) {
        self.log(format!("CONNECT {:02x}", peer[0]));
        let node = self.slaves.get_mut(&peer).unwrap();
        node.connected = true;
        let sub = node.slave_mut().subscribe();
        self.network.push(InFlight { peer, frame: Frame::CtrlToMaster(sub) });
    }

    fn connect_all(&mut self) {
        let peers: Vec<_> = self.slaves.keys().copied().collect();
        for peer in peers {
            if !self.slaves[&peer].connected { self.connect_slave(peer); }
        }
    }

    fn disconnect_slave(&mut self, peer: [u8; 32]) {
        self.log(format!("DISCONNECT {:02x}", peer[0]));
        if let Some(node) = self.slaves.get_mut(&peer) {
            node.connected = false;
            node.slave_mut().reset_session_state();
        }
        self.master_mut().disconnect(peer);
        self.network.retain(|pkt| pkt.peer != peer);
    }

    fn crash_restart_master(&mut self) {
        self.log("CRASH_RESTART MASTER".into());
        self.network.clear();
        for node in self.slaves.values_mut() {
            node.connected = false;
            node.slave_mut().reset_session_state();
        }
        drop(self.master.take());
        if self.store_mode == StoreMode::OnDisk {
            drop(self.master_store.take());
            self.master_store = Some(RedbStorage::open(&self.sandbox.master_db()).unwrap());
        }
        let cfg = LoadedMaster::load(self.sandbox.master_config_path()).unwrap();
        self.master = Some(Master::open(cfg, self.master_store().clone()).unwrap());
        self.record_master_committed();
    }

    fn crash_restart_slave(&mut self, peer: [u8; 32]) {
        self.log(format!("CRASH_RESTART SLAVE {:02x}", peer[0]));
        self.master_mut().disconnect(peer);
        self.network.retain(|pkt| pkt.peer != peer);
        let store_mode = self.store_mode;
        let id = self.slaves[&peer].id.clone();
        let cfg_path = self.sandbox.slave_root(&id).join("slave.toml");
        let db_path = self.sandbox.slave_db(&id);
        let node = self.slaves.get_mut(&peer).unwrap();
        node.connected = false;
        drop(node.slave.take());
        if store_mode == StoreMode::OnDisk {
            drop(node.store.take());
            node.store = Some(RedbStorage::open(&db_path).unwrap());
        }
        node.slave = Some(Slave::open(LoadedSlave::load(&cfg_path).unwrap(), node.store().clone()).unwrap());
    }

    fn pump_slave_background(&mut self, peer: [u8; 32]) {
        let connected = self.slaves.get(&peer).is_some_and(|s| s.connected);
        let mut outbound = Vec::new();
        let slave = self.slaves.get_mut(&peer).unwrap().slave_mut();
        for _ in 0..64 {
            let mut progressed = false;
            if slave.rescan_wants_stat() {
                let stats = slave.take_rescan_stats().unwrap();
                if !stats.is_empty() {
                    outbound.extend(slave.apply_rescan_stats(stats.into_iter().map(RescanStat::inspect).collect()).unwrap());
                    progressed = true;
                }
            }
            if slave.should_step_crawl() {
                outbound.extend(slave.crawl_step().unwrap());
                progressed = true;
            }
            let jobs = slave.take_hash_jobs();
            if !jobs.is_empty() {
                let dones: Vec<_> = jobs.into_iter().map(arborsync_core::HashNeed::run).collect();
                outbound.extend(slave.commit_hashed_batch(dones).unwrap());
                progressed = true;
            }
            if !progressed { break; }
        }
        if connected { self.push_from_slave(peer, outbound); }
    }

    fn handle_master_reply(&mut self, peer: [u8; 32], reply: MasterReply) {
        match reply {
            MasterReply::Send(msg) => self.push_from_master(peer, Frame::CtrlToSlave(msg)),
            MasterReply::Quiet => {}
            MasterReply::Hangup { .. } => self.disconnect_slave(peer),
            MasterReply::Bulk(x) => self.push_from_master(peer, Frame::BulkToSlave(x.header, x.body)),
        }
        self.drain_master_outboxes();
    }

    fn snapshot_unsynced_local(&self, peer: [u8; 32]) -> Vec<(String, CanonicalPath, ContentHash)> {
        let node = &self.slaves[&peer];
        let mut rows = Vec::new();
        for (ck_id, central, local_root) in &node.checkouts {
            let ck = CheckoutId::new(ck_id.as_str());
            for (path, m) in walk_live_disk(local_root, central) {
                if m.is_dir() { continue; }
                let hash = m.content_hash();
                if self.master_committed_hashes.contains(&hash) { continue; }
                let synced = node.slave().last_synced(ck_id, &path).unwrap() == Some(file_node(&m))
                    || node.store().get_last_synced_content(&ck, &path).unwrap() == Some(hash);
                if !synced { rows.push((ck_id.clone(), path, hash)); }
            }
        }
        rows
    }

    fn assert_no_silent_data_loss(&self, peer: [u8; 32], unsynced: &[(String, CanonicalPath, ContentHash)], ctx: &str) {
        if unsynced.is_empty() { return; }
        let node = &self.slaves[&peer];
        let mut live_by_ck = HashMap::new();
        let mut sc_by_ck = HashMap::new();
        for (ck_id, central, local_root) in &node.checkouts {
            let live: HashSet<_> = walk_live_disk(local_root, central)
                .into_values()
                .filter(|m| !m.is_dir())
                .map(|m| m.content_hash())
                .collect();
            live_by_ck.insert(ck_id.as_str(), live);
            sc_by_ck.insert(ck_id.as_str(), collect_sidecar_hashes(local_root));
        }
        for (ck_id, path, hash) in unsynced {
            let ok = live_by_ck.get(ck_id.as_str()).is_some_and(|s| s.contains(hash))
                || sc_by_ck.get(ck_id.as_str()).is_some_and(|s| s.contains(hash));
            assert!(ok, "SILENT DATA LOSS on slave({:02x}) {ck_id} {} during {ctx}\ntrace:\n{}", peer[0], path.as_str(), self.recent_trace());
        }
    }

    fn finish_slave_delivery(&mut self, peer: [u8; 32], reply: SlaveReply) {
        match reply {
            SlaveReply::Send(msgs) => self.push_from_slave(peer, msgs),
            SlaveReply::Bulk(x) => {
                if self.slaves.get(&peer).is_some_and(|s| s.connected) {
                    self.network.push(InFlight { peer, frame: Frame::BulkToMaster(x.header, x.body) });
                }
            }
            SlaveReply::Hangup { .. } => { self.disconnect_slave(peer); return; }
        }
        self.pump_slave_background(peer);
    }

    fn deliver_at(&mut self, idx: usize) {
        let InFlight { peer, frame } = self.network.remove(idx);
        match frame {
            Frame::CtrlToMaster(mut msg) => {
                match &mut msg {
                    ProtocolMessage::NeedBlob { .. } => self.stats.need_blobs += 1,
                    ProtocolMessage::NeedChunks { .. } => self.stats.need_chunks += 1,
                    ProtocolMessage::BlobOffer { .. } => self.stats.blob_offers += 1,
                    ProtocolMessage::GetChanges { max_bytes, .. } => {
                        if let Some(cap) = self.get_changes_max_bytes {
                            *max_bytes = (*max_bytes).min(cap);
                        }
                    }
                    _ => {}
                }
                self.log(format!("M<-S({:02x}): {}", peer[0], msg_tag(&msg)));
                let reply = self.master_mut().handle(peer, msg).unwrap();
                self.handle_master_reply(peer, reply);
            }
            Frame::BulkToMaster(header, body) => {
                self.stats.bulk_frames += 1;
                self.stats.bulk_bytes += body.len() as u64;
                self.log(format!("M<-BULK({:02x}): {:?} ({}B)", peer[0], header.content_hash, body.len()));
                let reply = self.master_mut().apply_bulk(peer, header, &body).unwrap();
                self.handle_master_reply(peer, reply);
            }
            Frame::CtrlToSlave(msg) => {
                if !self.slaves.get(&peer).is_some_and(|s| s.connected) { return; }
                match &msg {
                    ProtocolMessage::NeedChunks { .. } => self.stats.need_chunks += 1,
                    ProtocolMessage::ChangesResponse { entries, truncated, .. } => {
                        self.stats.changes_pages += 1;
                        if *truncated { self.stats.truncated_pages += 1; }
                        self.changes_pages_paths.push(entries.iter().map(|e| e.path.clone()).collect());
                    }
                    _ => {}
                }
                let tag = msg_tag(&msg);
                self.log(format!("S({:02x})<-M: {tag}", peer[0]));
                let mutates = matches!(
                    msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        outcome: TransferOutcome::Rejected(_),
                        ..
                    })
                        | ProtocolMessage::ChangesResponse { .. }
                        | ProtocolMessage::RootAck { .. }
                );
                let unsynced = if mutates { self.snapshot_unsynced_local(peer) } else { Vec::new() };
                let reply = self
                    .slaves
                    .get_mut(&peer)
                    .unwrap()
                    .slave_mut()
                    .handle(msg)
                    .unwrap_or_else(|e| panic!("slave.handle({tag}) failed: {e:?}\ntrace:\n{}", self.recent_trace()));
                self.assert_no_silent_data_loss(peer, &unsynced, &tag);
                self.finish_slave_delivery(peer, reply);
            }
            Frame::BulkToSlave(header, body) => {
                if !self.slaves.get(&peer).is_some_and(|s| s.connected) { return; }
                self.stats.bulk_frames += 1;
                self.stats.bulk_bytes += body.len() as u64;
                let ctx = format!("Bulk({:?})", header.content_hash);
                self.log(format!("S({:02x})<-BULK: {:?} ({}B)", peer[0], header.content_hash, body.len()));
                let unsynced = self.snapshot_unsynced_local(peer);
                let reply = self.slaves.get_mut(&peer).unwrap().slave_mut().apply_bulk(header, &body).unwrap();
                self.assert_no_silent_data_loss(peer, &unsynced, &ctx);
                self.finish_slave_delivery(peer, reply);
            }
        }
    }

    fn slave_checkout_paths(&self, peer: [u8; 32], ck_id: &str) -> (CanonicalPath, PathBuf) {
        let (_, c, l) = self.slaves[&peer].checkouts.iter().find(|(id, _, _)| id == ck_id).expect("checkout exists");
        (c.clone(), l.clone())
    }

    fn notify_local(&mut self, target: Target, event: LocalEvent) {
        self.notify_local_batch(target, [event]);
    }

    fn notify_local_batch(&mut self, target: Target, events: impl IntoIterator<Item = LocalEvent>) {
        match target {
            Target::Master => {
                self.master_mut().note_local_batch(events).unwrap();
                self.drain_master_outboxes();
            }
            Target::Slave(peer, ck_id) if self.slaves[&peer].connected => {
                let msgs = self.slaves.get_mut(&peer).unwrap().slave_mut().note_local_batch(ck_id, events).unwrap();
                self.push_from_slave(peer, msgs);
                self.pump_slave_background(peer);
            }
            Target::Slave(..) => {}
        }
    }

    fn notify_rename(&mut self, target: Target, from: CanonicalPath, to: CanonicalPath) {
        self.notify_local_batch(target, [LocalEvent::Removed(from), LocalEvent::Changed(to)]);
    }

    fn target_root_and_rel(&self, target: Target, path: &CanonicalPath) -> (PathBuf, CanonicalPath) {
        match target {
            Target::Master => (self.central_root.clone(), path.clone()),
            Target::Slave(peer, ck_id) => {
                let (central, local) = self.slave_checkout_paths(peer, ck_id);
                (local, strip_central(&central, path).unwrap())
            }
        }
    }

    fn local_write(&mut self, target: Target, path: &CanonicalPath, kind: WriteKind<'_>) {
        let (root, rel) = self.target_root_and_rel(target, path);
        if rel.as_str() == "/" || has_non_dir_ancestor_on_disk(&root, &rel) { return; }
        let host = canonical_to_host(&root, &rel);
        self.mtime_seq += 1;
        let mtime = FileTime::from_unix_time(self.mtime_seq, 0);
        match kind {
            WriteKind::File(bytes) => {
                remove_any_if_present(&host);
                if let Some(parent) = host.parent() { fs::create_dir_all(parent).unwrap(); }
                fs::write(&host, bytes).unwrap();
                filetime::set_file_mtime(&host, mtime).unwrap();
            }
            WriteKind::Symlink(link_target) => {
                remove_any_if_present(&host);
                if let Some(parent) = host.parent() { fs::create_dir_all(parent).unwrap(); }
                unix_symlink(link_target, &host).unwrap();
                let _ = filetime::set_symlink_file_times(&host, mtime, mtime);
            }
            WriteKind::Dir => {
                if fs::symlink_metadata(&host).is_ok_and(|m| !m.file_type().is_dir()) { fs::remove_file(&host).unwrap(); }
                fs::create_dir_all(&host).unwrap();
            }
        }
        self.notify_local(target, LocalEvent::Changed(path.clone()));
    }

    fn local_delete(&mut self, target: Target, path: &CanonicalPath) {
        let (root, rel) = self.target_root_and_rel(target, path);
        if rel.as_str() == "/" { return; }
        let host = canonical_to_host(&root, &rel);
        if fs::symlink_metadata(&host).is_err() { return; }
        remove_any_if_present(&host);
        self.notify_local(target, LocalEvent::Removed(path.clone()));
    }

    fn local_rename_slave(&mut self, peer: [u8; 32], ck_id: &'static str, from: &CanonicalPath, to: &CanonicalPath) -> bool {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let (Ok(fr), Ok(tr)) = (strip_central(&central, from), strip_central(&central, to)) else { return false };
        if fr.as_str() == "/" || tr.as_str() == "/" || from.covers(to) || to.covers(from) { return false; }
        let (fh, th) = (canonical_to_host(&local, &fr), canonical_to_host(&local, &tr));
        if fs::symlink_metadata(&fh).is_err() || fs::symlink_metadata(&th).is_ok() || has_non_dir_ancestor_on_disk(&local, &tr) {
            return false;
        }
        if let Some(parent) = th.parent() { fs::create_dir_all(parent).unwrap(); }
        fs::rename(&fh, &th).unwrap();
        self.notify_rename(Target::Slave(peer, ck_id), from.clone(), to.clone());
        true
    }

    fn tick_rescans(&mut self, trigger_rescans: bool) {
        self.clock += Duration::from_secs(10);
        let peers: Vec<_> = self.slaves.values().filter(|s| s.connected).map(|s| s.peer).collect();
        if trigger_rescans {
            self.master_mut().rescan().unwrap();
            self.drain_master_outboxes();
        }
        for peer in peers {
            if trigger_rescans {
                let ck_ids: Vec<_> = self.slaves[&peer].checkouts.iter().map(|(id, _, _)| id.clone()).collect();
                let slave = self.slaves.get_mut(&peer).unwrap().slave_mut();
                for ck_id in ck_ids { slave.request_rescan(&ck_id).unwrap(); }
            }
            self.pump_slave_background(peer);
        }
    }

    fn drain_queue_fifo(&mut self, limit: usize) {
        for _ in 0..limit {
            if self.network.is_empty() { break; }
            self.deliver_at(0);
        }
    }

    fn quiesce_online(&mut self, max_rounds: usize) {
        for round in 0..max_rounds {
            self.drain_queue_fifo(2000);
            if self.network.is_empty() && self.check_consistency(true).is_ok() { return; }
            self.tick_rescans(round > 0);
        }
    }

    fn quiesce_and_assert_converged(&mut self, max_rounds: usize) {
        self.connect_all();
        let mut reconnected = false;
        for round in 0..max_rounds {
            self.drain_queue_fifo(2500);
            if self.network.is_empty() && self.check_consistency(false).is_ok() { return; }
            if self.dropped_any && !reconnected && round == 2 {
                reconnected = true;
                for peer in self.slaves.keys().copied().collect::<Vec<_>>() {
                    self.disconnect_slave(peer);
                    self.connect_slave(peer);
                }
                continue;
            }
            self.tick_rescans(true);
            if round + 1 == max_rounds {
                let err = self.check_consistency(false).err().unwrap_or_else(|| {
                    format!("network={}", self.network.len())
                });
                panic!("CONVERGENCE FAILURE after {max_rounds} rounds: {err}\ntrace:\n{}", self.recent_trace());
            }
        }
    }

    fn check_consistency(&self, online_only: bool) -> Result<(), String> {
        let m_ck = CheckoutId::master();
        let m_ig_handle = self.master().ignores_handle();
        let m_ig = m_ig_handle.read().unwrap();
        let mut m_disk = walk_live_disk(&self.central_root, &CanonicalPath::root());
        m_disk.retain(|p, m| !m_ig.is_ignored(p, m.is_dir()));
        let m_meta: BTreeMap<_, _> = self.master_store().range_meta(&m_ck, &CanonicalPath::root()).map_err(|e| e.to_string())?.into_iter().collect();
        compare_disk_and_index("master", &CanonicalPath::root(), &m_disk, &m_meta)?;
        verify_dir_nodes_match(self.master_store(), &m_ck, &CanonicalPath::root(), &m_meta)?;
        if recompute_index(self.master_store()).map_err(|e| e.to_string())? {
            return Err("master recompute_index found stale DIR_NODES".into());
        }
        for node in self.slaves.values() {
            if online_only && !node.connected { continue; }
            let watched = node.slave().watched_checkouts();
            for (ck_id, central, local_root) in &node.checkouts {
                if !self.is_allowed(node.peer, central) { continue; }
                let ck = CheckoutId::new(ck_id.as_str());
                let s_ig_handle = watched.iter().find(|(id, ..)| id == ck_id).unwrap().3.clone();
                let s_ig = s_ig_handle.read().unwrap();
                let mut s_disk = walk_live_disk(local_root, central);
                s_disk.retain(|p, m| p == central || !s_ig.is_ignored(p, m.is_dir()));
                let s_meta: BTreeMap<_, _> = node.store().range_meta(&ck, central).map_err(|e| e.to_string())?.into_iter().collect();
                let label = format!("slave({}:{ck_id})", node.id);
                compare_disk_and_index(&label, central, &s_disk, &s_meta)?;
                verify_dir_nodes_match(node.store(), &ck, central, &s_meta)?;

                let m_sub_all: BTreeMap<_, _> = m_disk.iter().filter(|(p, _)| central.covers(p) && *p != central).collect();
                let m_sub: BTreeMap<_, _> = m_sub_all.iter().filter(|(p, m)| !s_ig.is_ignored(p, m.is_dir())).map(|(&p, &m)| (p, m)).collect();
                let s_sub: BTreeMap<_, _> = s_disk.iter().filter(|(p, _)| central.covers(p) && *p != central).collect();
                if m_sub.len() == m_sub_all.len() {
                    let s_root = subtree_root_opt(node.store(), &ck, central)?;
                    let m_root = subtree_root_opt(self.master_store(), &m_ck, central)?;
                    if !roots_match_for_checkout(central, central, s_root, m_root) {
                        return Err(format!("{label} root mismatch at {}", central.as_str()));
                    }
                }
                if m_sub.len() != s_sub.len() {
                    return Err(format!("{label} count mismatch: slave={} master={}", s_sub.len(), m_sub.len()));
                }
                for (path, m_m) in &m_sub {
                    let s_m = s_sub.get(path).ok_or_else(|| format!("{label} missing {}", path.as_str()))?;
                    if m_m.is_dir() && s_m.is_dir() {
                        if m_m.mode() != s_m.mode() {
                            return Err(format!("{label} dir mode mismatch at {}: slave={:o} master={:o}", path.as_str(), s_m.mode(), m_m.mode()));
                        }
                        continue;
                    }
                    if m_m != s_m { return Err(format!("{label} meta mismatch at {}", path.as_str())); }
                    let m_host = canonical_to_host(&self.central_root, path);
                    let s_host = canonical_to_host(local_root, &strip_central(central, path).unwrap());
                    if m_m.is_file() && fs::read(&m_host).map_err(|e| e.to_string())? != fs::read(&s_host).map_err(|e| e.to_string())? {
                        return Err(format!("{label} byte mismatch at {}", path.as_str()));
                    } else if m_m.is_symlink() && fs::read_link(&m_host).map_err(|e| e.to_string())? != fs::read_link(&s_host).map_err(|e| e.to_string())? {
                        return Err(format!("{label} symlink mismatch at {}", path.as_str()));
                    }
                }
                if m_meta.keys().filter(|p| central.covers(p) && *p != central).count() != m_sub_all.len() {
                    return Err(format!("master index/disk mismatch under {}", central.as_str()));
                }
            }
        }
        Ok(())
    }

    /// Intent check: a deleted path must stay absent on central, master's index,
    /// and every subscribed slave checkout covering it.
    fn assert_deleted_everywhere(&self, path: &CanonicalPath) {
        let central_host = canonical_to_host(&self.central_root, path);
        assert!(
            fs::symlink_metadata(&central_host).is_err(),
            "expected {} to stay deleted on central, but it exists",
            path.as_str()
        );
        assert!(
            self.master().meta(path).unwrap().is_none(),
            "expected {} to be absent from master index",
            path.as_str()
        );
        for node in self.slaves.values() {
            for (ck_id, central, local_root) in &node.checkouts {
                if !self.is_allowed(node.peer, central) || !central.covers(path) || path == central {
                    continue;
                }
                let rel = strip_central(central, path).unwrap();
                let host = canonical_to_host(local_root, &rel);
                assert!(
                    fs::symlink_metadata(&host).is_err(),
                    "expected {} to stay deleted in slave({}:{ck_id}), but it exists",
                    path.as_str(),
                    node.id
                );
            }
        }
    }

    /// Intent check: a content edit must survive live (never displaced by a
    /// concurrent metadata-only change) on central and every covering checkout.
    #[allow(dead_code)]
    fn assert_content_preserved_live(&self, path: &CanonicalPath, expected: &[u8]) {
        let central_host = canonical_to_host(&self.central_root, path);
        let central_bytes = fs::read(&central_host)
            .unwrap_or_else(|e| panic!("failed reading central {}: {e}", path.as_str()));
        assert_eq!(
            central_bytes,
            expected,
            "content edit at {} lost on central",
            path.as_str()
        );
        for node in self.slaves.values() {
            for (ck_id, central, local_root) in &node.checkouts {
                if !self.is_allowed(node.peer, central) || !central.covers(path) || path == central {
                    continue;
                }
                let rel = strip_central(central, path).unwrap();
                let host = canonical_to_host(local_root, &rel);
                let live = fs::read(&host).unwrap_or_else(|e| {
                    panic!("failed reading slave({}:{ck_id}) {}: {e}", node.id, path.as_str())
                });
                assert_eq!(
                    live,
                    expected,
                    "content edit at {} lost on slave({}:{ck_id})",
                    path.as_str(),
                    node.id
                );
            }
        }
    }

    /// Intent check: directory mode must match across central and every covering checkout.
    #[allow(dead_code)]
    fn assert_dir_modes_match(&self, path: &CanonicalPath, expected_mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let central_host = canonical_to_host(&self.central_root, path);
        let central_mode = fs::metadata(&central_host).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            central_mode,
            expected_mode,
            "central dir mode mismatch at {} (got {:o}, want {:o})",
            path.as_str(),
            central_mode,
            expected_mode
        );
        for node in self.slaves.values() {
            for (ck_id, central, local_root) in &node.checkouts {
                if !self.is_allowed(node.peer, central) || !central.covers(path) || path == central {
                    continue;
                }
                let rel = strip_central(central, path).unwrap();
                let host = canonical_to_host(local_root, &rel);
                let slave_mode = fs::metadata(&host).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    slave_mode,
                    expected_mode,
                    "slave({}:{ck_id}) dir mode mismatch at {} (got {:o}, want {:o})",
                    node.id,
                    path.as_str(),
                    slave_mode,
                    expected_mode
                );
            }
        }
    }
}

fn open_store(path: &Path, mode: StoreMode) -> RedbStorage {
    match mode { StoreMode::InMemory => RedbStorage::in_memory().unwrap(), StoreMode::OnDisk => RedbStorage::open(path).unwrap() }
}

fn msg_tag(msg: &ProtocolMessage) -> String {
    format!("{msg:?}").split([' ', '{', '(']).next().unwrap_or("Msg").to_string()
}

fn remove_any_if_present(path: &Path) {
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_dir() { fs::remove_dir_all(path).unwrap(); } else { fs::remove_file(path).unwrap(); }
    }
}

fn has_non_dir_ancestor_on_disk(root: &Path, rel: &CanonicalPath) -> bool {
    rel.ancestors().into_iter().any(|anc| {
        anc.as_str() != "/" && fs::symlink_metadata(canonical_to_host(root, &anc)).is_ok_and(|md| !md.file_type().is_dir())
    })
}

fn walk_live_disk(root: &Path, central: &CanonicalPath) -> BTreeMap<CanonicalPath, FileMetadata> {
    fn rec(root: &Path, central: &CanonicalPath, dir_host: &Path, dir_canon: &CanonicalPath, at_root: bool, out: &mut BTreeMap<CanonicalPath, FileMetadata>) {
        let Ok(entries) = fs::read_dir(dir_host) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(ns) = name.to_str() else { continue };
            if at_root && is_reserved_root_entry(ns) { continue; }
            let Ok(cc) = join_central(dir_canon, ns) else { continue };
            let Ok(ch) = HostPath::resolve_in_checkout(root, central, &cc) else { continue };
            if let Ok(Some(m)) = meta::collect_from_path(&ch) {
                let is_dir = m.is_dir();
                out.insert(cc.clone(), m);
                if is_dir { rec(root, central, ch.as_path(), &cc, false, out); }
            }
        }
    }
    let mut out = BTreeMap::new();
    let root_hp = HostPath::resolve(root, &CanonicalPath::root()).unwrap();
    if let Ok(Some(m)) = meta::collect_from_path(&root_hp) {
        let is_dir = m.is_dir();
        out.insert(central.clone(), m);
        if is_dir { rec(root, central, root, central, true, &mut out); }
    }
    out
}

fn collect_sidecar_hashes(root: &Path) -> HashSet<ContentHash> {
    fn rec(dir: &Path, out: &mut HashSet<ContentHash>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let hp = HostPath::resolve(&path, &CanonicalPath::root()).unwrap();
            if let Ok(Some(m)) = meta::collect_from_path(&hp) {
                if m.is_dir() { rec(&path, out); } else { out.insert(m.content_hash()); }
            }
        }
    }
    let mut out = HashSet::new();
    let dir = root.join(RESERVED_CONFLICTS);
    if dir.exists() { rec(&dir, &mut out); }
    out
}

fn compare_disk_and_index(
    label: &str,
    central: &CanonicalPath,
    disk: &BTreeMap<CanonicalPath, FileMetadata>,
    indexed: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<(), String> {
    let d: BTreeMap<_, _> = disk.iter().filter(|(p, _)| *p != central).collect();
    let i: BTreeMap<_, _> = indexed.iter().filter(|(p, _)| *p != central).collect();
    if d.len() != i.len() { return Err(format!("{label}: disk({}) != idx({})", d.len(), i.len())); }
    for (path, dm) in d {
        let im = i.get(path).ok_or_else(|| format!("{label}: {} missing in META", path.as_str()))?;
        if !(dm.is_dir() && im.is_dir()) && dm != *im {
            return Err(format!("{label}: meta mismatch at {}", path.as_str()));
        }
    }
    Ok(())
}

fn subtree_root_opt(store: &RedbStorage, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<SubtreeRoot>, String> {
    let txn = store.begin_read().map_err(|e| e.to_string())?;
    let dir_root = || txn.get_dir_node(ck, path).map_err(|e| e.to_string()).map(|d| Some(d.unwrap_or_else(empty_dir_node).into()));
    match txn.get_meta(ck, path).map_err(|e| e.to_string())? {
        None if path.as_str() == "/" => dir_root(),
        None => Ok(None),
        Some(m) if m.is_dir() => dir_root(),
        Some(m) => Ok(Some(file_node(&m).into())),
    }
}

fn verify_dir_nodes_match(
    store: &RedbStorage,
    ck: &CheckoutId,
    root: &CanonicalPath,
    indexed: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<(), String> {
    let txn = store.begin_read().map_err(|e| e.to_string())?;
    let mut by_parent: HashMap<CanonicalPath, Vec<(&CanonicalPath, &FileMetadata)>> = HashMap::new();
    let mut dirs = Vec::new();
    for (path, m) in indexed {
        if !m.is_dir() {
            if let Some(g) = txn.get_dir_node(ck, path).map_err(|e| e.to_string())? {
                return Err(format!("ghost DIR_NODE {g:?} on {}", path.as_str()));
            }
        } else {
            dirs.push(path.clone());
        }
        for anc in path.ancestors() {
            if root.covers(&anc) && indexed.get(&anc).is_some_and(|am| !am.is_dir()) {
                return Err(format!("orphan {} under non-dir {}", path.as_str(), anc.as_str()));
            }
        }
        if let Some(parent) = path.parent() { by_parent.entry(parent).or_default().push((path, m)); }
    }
    if !dirs.contains(root) { dirs.push(root.clone()); }
    dirs.sort_by_key(|p| std::cmp::Reverse(p.depth()));

    let mut computed: HashMap<CanonicalPath, DirNode> = HashMap::new();
    for dir in dirs {
        let children: Vec<_> = by_parent
            .get(&dir)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|&(cp, cm)| {
                let name = EntryName::parse(cp.name()).unwrap();
                match cm.kind() {
                    EntryKind::File => DirChild::File { name, node: file_node(cm) },
                    EntryKind::Symlink => DirChild::Symlink { name, node: file_node(cm) },
                    EntryKind::Dir => DirChild::Directory { name, mode: cm.mode(), node: computed.get(cp).copied().unwrap_or_else(empty_dir_node) },
                }
            })
            .collect();
        let fresh = dir_node(&children);
        let stored = txn.get_dir_node(ck, &dir).map_err(|e| e.to_string())?;
        if (stored.is_some() || indexed.contains_key(&dir)) && stored != Some(fresh) {
            return Err(format!("DIR_NODE mismatch at {}", dir.as_str()));
        }
        computed.insert(dir, fresh);
    }
    Ok(())
}

// ===========================================================================
// Formal Property 1: ACL Confinement
// ===========================================================================

#[test]
fn acl_confinement_blocks_every_unauthorized_operation() {
    let mut c = ChaosCluster::new(
        vec![SlaveSpec::new("dev-alice", ALICE, &["/src"], &[("src", "/src"), ("secret", "/secret")])],
        StoreMode::OnDisk,
    );
    let secret = b"top-secret-key";
    c.local_write(Target::Master, &p("/secret/key.txt"), WriteKind::File(secret));
    let secret_meta = c.master().meta(&p("/secret/key.txt")).unwrap().unwrap();
    c.quiesce_and_assert_converged(20);
    assert!(!c.slave_checkout_paths(ALICE, "secret").1.join("key.txt").exists());

    let disk_before = walk_live_disk(&c.central_root, &CanonicalPath::root());
    let meta_before = c.master_store().range_meta(&CheckoutId::master(), &CanonicalPath::root()).unwrap();
    let bogus = b"pwned";
    let forged = [
        commit_create("src", "/secret/key.txt", file_meta(bogus)),
        commit_delete("src", "/secret/key.txt", Some(1)),
        commit_rename("src", "/secret/key.txt", Some(1), "/src/stolen.txt", secret_meta),
        root_report("src", "/secret", empty_dir_node().into(), 0),
    ];
    let is_outside_central = |reply: &MasterReply| {
        matches!(
            reply,
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::OutsideCentral),
                ..
            }))
        ) || matches!(
            reply,
            MasterReply::Send(ProtocolMessage::Error { code, .. }) if code == "outside_central"
        )
    };
    for msg in forged {
        let reply = c.master_mut().handle(ALICE, msg).unwrap();
        assert!(is_outside_central(&reply), "expected outside_central, got {reply:?}");
    }
    // Forged NeedBlob / NeedChunks for a secret file outside Alice's ACL must return BlobMissing!
    assert!(matches!(
        c.master_mut()
            .handle(ALICE, ProtocolMessage::NeedBlob { content_hash: hash_bytes(secret) })
            .unwrap(),
        MasterReply::Send(ProtocolMessage::BlobMissing { .. })
    ));
    assert!(matches!(
        c.master_mut()
            .handle(
                ALICE,
                ProtocolMessage::NeedChunks {
                    content_hash: hash_bytes(secret),
                    missing: vec![arborsync_core::cdc::ChunkHash::from_content_hash(hash_bytes(secret))],
                }
            )
            .unwrap(),
        MasterReply::Send(ProtocolMessage::BlobMissing { .. })
    ));
    assert_eq!(walk_live_disk(&c.central_root, &CanonicalPath::root()), disk_before);
    assert_eq!(c.master_store().range_meta(&CheckoutId::master(), &CanonicalPath::root()).unwrap(), meta_before);
}

// ===========================================================================
// Formal Properties 2, 3, 4: Conflicts, Type Swaps & Cross-Checkout Renames
// ===========================================================================

#[test]
fn concurrent_conflicts_type_swaps_and_renames_preserve_all_edits_and_converge() {
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("bob", BOB, &["/src", "/src/sub"], &[("src", "/src"), ("sub", "/src/sub")]),
            SlaveSpec::new("carol", CAROL, &["/"], &[("all", "/")]),
        ],
        StoreMode::InMemory,
    );
    c.quiesce_and_assert_converged(20);

    // 1. Concurrent conflicting creates at /src/race.txt.
    let (a_v1, b_v1) = (b"alice-v1-race-content", b"bob-v1-race-content-different");
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/race.txt"), WriteKind::File(a_v1));
    c.local_write(Target::Slave(BOB, "src"), &p("/src/race.txt"), WriteKind::File(b_v1));
    c.quiesce_and_assert_converged(30);

    let live_hash = c.master().meta(&p("/src/race.txt")).unwrap().unwrap().content_hash();
    let loser = if live_hash == hash_bytes(a_v1) { hash_bytes(b_v1) } else { hash_bytes(a_v1) };
    let (alice_src, bob_src) = (c.slave_checkout_paths(ALICE, "src").1, c.slave_checkout_paths(BOB, "src").1);
    assert!(collect_sidecar_hashes(&alice_src).contains(&loser) || collect_sidecar_hashes(&bob_src).contains(&loser));

    // 2. Concurrent delete vs edit.
    let b_v2 = b"bob-edited-during-concurrent-delete";
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/race.txt"));
    c.local_write(Target::Slave(BOB, "src"), &p("/src/race.txt"), WriteKind::File(b_v2));
    c.quiesce_and_assert_converged(30);
    let b_v2_hash = hash_bytes(b_v2);
    assert!(
        c.master().meta(&p("/src/race.txt")).unwrap().is_some_and(|m| m.content_hash() == b_v2_hash)
            || collect_sidecar_hashes(&bob_src).contains(&b_v2_hash)
    );

    // 3. Cross-checkout directory rename entering Bob's nested `/src/sub`.
    let doc = b"moved-across-nested-checkouts";
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/pkg/doc.txt"), WriteKind::File(doc));
    c.quiesce_and_assert_converged(30);
    assert!(c.local_rename_slave(ALICE, "src", &p("/src/pkg"), &p("/src/sub/pkg")));
    c.quiesce_and_assert_converged(30);
    let bob_sub = c.slave_checkout_paths(BOB, "sub").1;
    assert_eq!(fs::read(bob_sub.join("pkg/doc.txt")).unwrap(), doc);

    // 4. Dir-to-symlink type swap while offline Bob has unsynced file inside `/src/sub/pkg`.
    let unsynced = b"local-precious-unsynced-note";
    c.disconnect_slave(BOB);
    c.local_write(Target::Slave(BOB, "sub"), &p("/src/sub/pkg/unsynced.txt"), WriteKind::File(unsynced));
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/sub/pkg/doc.txt"));
    c.quiesce_online(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/sub/pkg"), WriteKind::Symlink("../target"));
    c.quiesce_online(20);

    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(40);
    assert!(collect_sidecar_hashes(&bob_sub).contains(&hash_bytes(unsynced)));
    assert_eq!(fs::read_link(bob_sub.join("pkg")).unwrap(), PathBuf::from("../target"));
}

// ===========================================================================
// Delete Propagation & Master Crash-Restart Non-Resurrection (Persisted Redb)
// ===========================================================================

#[test]
fn online_delete_and_master_trash_crash_restart_prevent_resurrection() {
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("bob", BOB, &["/src"], &[("src", "/src")]),
        ],
        StoreMode::OnDisk,
    );
    c.quiesce_and_assert_converged(20);
    let (alice_src, bob_src) = (c.slave_checkout_paths(ALICE, "src").1, c.slave_checkout_paths(BOB, "src").1);

    c.local_write(Target::Slave(ALICE, "src"), &p("/src/tree/a.txt"), WriteKind::File(b"alpha"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/tree/link"), WriteKind::Symlink("../target"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/tree/sub/deep/b.txt"), WriteKind::File(b"beta"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/tree/empty_sub"), WriteKind::Dir);
    c.quiesce_and_assert_converged(30);

    c.local_delete(Target::Slave(BOB, "src"), &p("/src/tree"));
    c.quiesce_and_assert_converged(30);
    assert!(!c.central_root.join("src/tree").exists() && !alice_src.join("tree").exists() && !bob_src.join("tree").exists());

    // Crash-restart after regular-file delete moves the entry to trash, before trash reclaim.
    c.local_write(
        Target::Slave(ALICE, "src"),
        &p("/src/crash_file"),
        WriteKind::File(b"trash-before-crash"),
    );
    c.quiesce_and_assert_converged(20);
    fs::remove_file(alice_src.join("crash_file")).unwrap();
    fs::remove_file(bob_src.join("crash_file")).unwrap();
    let file_seq = c.master_store().entry_seq(&p("/src/crash_file")).unwrap();
    let MasterStep::ReclaimTrash { trash, .. } = c
        .master_mut()
        .step_session(None, ALICE, commit_delete("src", "/src/crash_file", file_seq))
        .unwrap()
    else {
        panic!("expected MasterStep::ReclaimTrash for regular file delete");
    };
    assert!(trash.exists() && !c.central_root.join("src/crash_file").exists());

    c.crash_restart_master();
    assert!(!trash.exists() && !c.central_root.join(RESERVED_TMP).exists());
    assert!(c.master().meta(&p("/src/crash_file")).unwrap().is_none());
    c.quiesce_and_assert_converged(30);
    assert!(!c.central_root.join("src/crash_file").exists());

    // Steady-state empty directory delete uses kernel-atomic rmdir directly (no trash reclaim).
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/empty_dir"), WriteKind::Dir);
    c.quiesce_and_assert_converged(20);
    fs::remove_dir(alice_src.join("empty_dir")).unwrap();
    fs::remove_dir(bob_src.join("empty_dir")).unwrap();
    let dir_seq = c.master_store().entry_seq(&p("/src/empty_dir")).unwrap();
    let MasterStep::Reply(MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
        outcome: TransferOutcome::Accepted(None),
        ..
    }))) = c
        .master_mut()
        .step_session(None, ALICE, commit_delete("src", "/src/empty_dir", dir_seq))
        .unwrap()
    else {
        panic!("expected direct MasterStep::Reply Accepted(None) for empty dir rmdir");
    };
    assert!(!c.central_root.join("src/empty_dir").exists());
    assert!(!c.central_root.join(RESERVED_TMP).exists());
    assert!(c.master().meta(&p("/src/empty_dir")).unwrap().is_none());
    c.quiesce_and_assert_converged(30);
    assert!(!c.central_root.join("src/empty_dir").exists());

    // Late-joining reconcile-pulled dir delete vs concurrent master child create.
    c.disconnect_slave(BOB);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/pulled_dir/a.txt"), WriteKind::File(b"v1"));
    c.quiesce_online(20);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    assert!(bob_src.join("pulled_dir/a.txt").exists());

    c.local_write(Target::Master, &p("/src/pulled_dir/keeper.txt"), WriteKind::File(b"must-keep"));
    c.local_delete(Target::Slave(BOB, "src"), &p("/src/pulled_dir"));
    c.quiesce_and_assert_converged(30);
    assert_eq!(fs::read(c.central_root.join("src/pulled_dir/keeper.txt")).unwrap(), b"must-keep");
    assert_eq!(fs::read(bob_src.join("pulled_dir/keeper.txt")).unwrap(), b"must-keep");

    c.local_delete(Target::Slave(BOB, "src"), &p("/src/pulled_dir"));
    c.quiesce_and_assert_converged(30);
    assert!(!c.central_root.join("src/pulled_dir").exists() && !bob_src.join("pulled_dir").exists());
}

// ===========================================================================
// Formal Property 5: 30 Adversarial Chaos Schedules on Real Production Engine
// ===========================================================================

#[test]
fn adversarial_chaos_schedules_preserve_safety_and_converge() {
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..10u64)
            .map(|chunk| {
                scope.spawn(move || {
                    for offset in 0..3u64 { run_chaos_seed(chunk * 3 + offset); }
                })
            })
            .collect();
        for h in handles { h.join().expect("chaos worker panicked"); }
    });
}

fn run_chaos_seed(seed: u64) {
    let paths = [
        p("/src/a.txt"), p("/src/b.txt"), p("/src/sub/c.txt"), p("/src/sub/d.txt"),
        p("/src/dir"), p("/src/dir/leaf.txt"), p("/docs/readme.md"),
    ];
    let rename_pairs = [
        (p("/src/a.txt"), p("/src/b.txt")),
        (p("/src/b.txt"), p("/src/a.txt")),
        (p("/src/a.txt"), p("/src/sub/c.txt")),
        (p("/src/sub/c.txt"), p("/src/a.txt")),
    ];

    let mut rng = Rng::new(seed);
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("bob", BOB, &["/src/sub", "/docs"], &[("sub", "/src/sub"), ("docs", "/docs")]),
            SlaveSpec::new("carol", CAROL, &["/"], &[("root", "/")]),
        ],
        StoreMode::InMemory,
    );
    c.connect_all();

    let pick = |choice: usize, path: &CanonicalPath, bob_docs: bool| -> Option<Target> {
        match choice {
            0 if p("/src").covers(path) => Some(Target::Slave(ALICE, "src")),
            1 if p("/src/sub").covers(path) => Some(Target::Slave(BOB, "sub")),
            1 if bob_docs && p("/docs").covers(path) => Some(Target::Slave(BOB, "docs")),
            2 => Some(Target::Slave(CAROL, "root")),
            3 => Some(Target::Master),
            _ => None,
        }
    };

    let mut write_seq = 0u64;
    for step in 0..40usize {
        let op = rng.range(100);
        if op < 36 && !c.network.is_empty() {
            let idx = rng.range(c.network.len());
            if rng.chance(2, 25) {
                c.network.remove(idx);
                c.dropped_any = true;
            } else {
                if rng.chance(2, 25) { let dup = c.network[idx].clone(); c.network.push(dup); }
                c.deliver_at(idx);
            }
        } else if op < 66 {
            write_seq += 1;
            let path = paths[rng.range(paths.len())].clone();
            let payload = format!("seed{seed}-seq{write_seq}-step{step}");
            let target = pick(rng.range(4), &path, true);
            let kind = match rng.range(10) {
                0..=6 => WriteKind::File(payload.as_bytes()),
                7..=8 => WriteKind::Symlink(&payload),
                _ => WriteKind::Dir,
            };
            if let Some(t) = target { c.local_write(t, &path, kind); }
        } else if op < 78 {
            let path = paths[rng.range(paths.len())].clone();
            if let Some(t) = pick(rng.range(4), &path, false) { c.local_delete(t, &path); }
        } else if op < 86 {
            let (from, to) = &rename_pairs[rng.range(rename_pairs.len())];
            let (peer, ck) = if rng.chance(1, 2) { (ALICE, "src") } else { (CAROL, "root") };
            let _ = c.local_rename_slave(peer, ck, from, to);
        } else if op < 92 {
            let peer = [ALICE, BOB, CAROL][rng.range(3)];
            if c.slaves[&peer].connected { c.disconnect_slave(peer); } else { c.connect_slave(peer); }
        } else if op < 96 {
            if rng.chance(1, 3) { c.crash_restart_master(); } else { c.crash_restart_slave([ALICE, BOB, CAROL][rng.range(3)]); }
        } else {
            c.tick_rescans(false);
        }
    }
    c.quiesce_and_assert_converged(30);
}

// ===========================================================================
// Structural Review Probe Tests & Intent Checks
// ===========================================================================

fn review_cluster() -> ChaosCluster {
    ChaosCluster::new(
        vec![
            SlaveSpec::new("alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("bob", BOB, &["/src"], &[("src", "/src")]),
        ],
        StoreMode::OnDisk,
    )
}

#[test]
fn review_probe_peer_delete_while_offline() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/doomed.txt"), WriteKind::File(b"doomed"));
    c.quiesce_and_assert_converged(30);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    assert!(bob_src.join("doomed.txt").exists());
    c.disconnect_slave(BOB);
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/doomed.txt"));
    c.quiesce_online(30);
    assert!(!c.central_root.join("src/doomed.txt").exists(), "delete reached master");
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_deleted_everywhere(&p("/src/doomed.txt"));
}

#[test]
fn review_probe_master_delete_while_offline() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/m.txt"), WriteKind::File(b"m"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    c.local_delete(Target::Master, &p("/src/m.txt"));
    c.quiesce_online(30);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_deleted_everywhere(&p("/src/m.txt"));
}

#[test]
fn review_probe_offline_local_delete() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/o.txt"), WriteKind::File(b"o"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    fs::remove_file(bob_src.join("o.txt")).unwrap();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_deleted_everywhere(&p("/src/o.txt"));
}

#[test]
fn review_probe_offline_slave_restart_delete() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/r.txt"), WriteKind::File(b"r"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/r.txt"));
    c.quiesce_online(30);
    c.crash_restart_slave(BOB);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_deleted_everywhere(&p("/src/r.txt"));
}

#[test]
fn review_probe_master_chmod_vs_offline_edit() {
    use std::os::unix::fs::PermissionsExt;
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/f.txt"), WriteKind::File(b"v1"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    let host = c.central_root.join("src/f.txt");
    fs::set_permissions(&host, fs::Permissions::from_mode(0o600)).unwrap();
    c.notify_local(Target::Master, LocalEvent::Metadata(p("/src/f.txt")));
    c.quiesce_online(30);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    fs::write(bob_src.join("f.txt"), b"bob-edit-v2").unwrap();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_content_preserved_live(&p("/src/f.txt"), b"bob-edit-v2");
    assert_eq!(
        fs::metadata(&host).unwrap().permissions().mode() & 0o777,
        0o600,
        "master chmod 0o600 must be preserved alongside bob's content edit"
    );
    assert_eq!(
        fs::metadata(bob_src.join("f.txt")).unwrap().permissions().mode() & 0o777,
        0o600,
        "bob must also converge to master's 0o600 mode"
    );
}

#[test]
fn review_probe_master_touch_vs_offline_edit() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/t.txt"), WriteKind::File(b"v1"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    let host = c.central_root.join("src/t.txt");
    filetime::set_file_mtime(&host, FileTime::from_unix_time(999_999, 0)).unwrap();
    c.notify_local(Target::Master, LocalEvent::Metadata(p("/src/t.txt")));
    c.quiesce_online(30);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    fs::write(bob_src.join("t.txt"), b"bob-edit-v2").unwrap();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_content_preserved_live(&p("/src/t.txt"), b"bob-edit-v2");
}

#[test]
fn review_probe_dir_chmod_while_offline() {
    use std::os::unix::fs::PermissionsExt;
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/d/x.txt"), WriteKind::File(b"x"));
    c.quiesce_and_assert_converged(30);
    c.disconnect_slave(BOB);
    let host = c.central_root.join("src/d");
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    c.notify_local(Target::Master, LocalEvent::Metadata(p("/src/d")));
    c.quiesce_online(30);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(30);
    c.assert_dir_modes_match(&p("/src/d"), 0o700);
}

#[test]
fn review_probe_unindexed_entry_under_deleted_dir() {
    use std::os::unix::ffi::OsStrExt;
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/d/x.txt"), WriteKind::File(b"x"));
    c.quiesce_and_assert_converged(30);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let odd = bob_src.join("d").join(std::ffi::OsStr::from_bytes(b"bad\xffname"));
    // APFS (macOS) rejects non-UTF-8 filenames at the VFS layer; fall back to an
    // unindexed UTF-8 file written directly to disk without notifying the slave.
    if fs::write(&odd, b"precious unsynced bytes").is_err() {
        fs::write(bob_src.join("d/unindexed-local.bin"), b"precious unsynced bytes").unwrap();
    }
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/d"));
    c.quiesce_and_assert_converged(30);
    let found = walk_contains(&bob_src, b"precious unsynced bytes");
    assert!(found, "unsynced entry destroyed by remote dir delete");
    c.assert_deleted_everywhere(&p("/src/d"));
}

fn walk_contains(dir: &Path, needle: &[u8]) -> bool {
    let Ok(rd) = fs::read_dir(dir) else { return false };
    rd.flatten().any(|e| {
        let p = e.path();
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => walk_contains(&p, needle),
            Ok(m) if m.is_file() => fs::read(&p).map(|b| b == needle).unwrap_or(false),
            _ => false,
        }
    })
}

#[test]
fn review_probe_dropped_fanout_delete_online() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/bp.txt"), WriteKind::File(b"bp"));
    c.quiesce_and_assert_converged(30);
    // Simulate backpressure / delayed polling on the pull-based change feed:
    // Alice deletes `/src/bp.txt`, and we hold back Bob's `ChangesAvailable`
    // and `GetChanges` frames until Alice's delete has settled on master,
    // then deliver Bob's delayed pull and assert the tombstone is applied
    // without ever resurrecting the file.
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/bp.txt"));
    let mut delayed_bob = Vec::new();
    for _ in 0..200 {
        let mut remaining = Vec::new();
        for pkt in std::mem::take(&mut c.network) {
            if pkt.peer == BOB {
                delayed_bob.push(pkt);
            } else {
                remaining.push(pkt);
            }
        }
        c.network = remaining;
        if c.network.is_empty() {
            break;
        }
        c.deliver_at(0);
    }
    assert!(!c.central_root.join("src/bp.txt").exists(), "delete reached master");
    assert!(!delayed_bob.is_empty(), "Bob received coalesced change notification");
    // Resume delivery to Bob.
    c.network.extend(delayed_bob);
    c.quiesce_and_assert_converged(30);
    c.assert_deleted_everywhere(&p("/src/bp.txt"));
}

// ---- second-review probes ----
#[test]
fn review2_probe_dir_chmod_after_many_children_offline() {
    use std::os::unix::fs::PermissionsExt;
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.disconnect_slave(BOB);
    for i in 0..300 {
        c.local_write(Target::Master, &p(&format!("/src/d/f{i:03}.txt")), WriteKind::File(format!("v{i}").as_bytes()));
    }
    let host = c.central_root.join("src/d");
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    c.notify_local(Target::Master, LocalEvent::Metadata(p("/src/d")));
    c.quiesce_online(30);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(40);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let n = fs::read_dir(bob_src.join("d")).map(|r| r.count()).unwrap_or(0);
    let mode = fs::metadata(bob_src.join("d")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
    eprintln!("PROBE2 chmod-after-children: bob has {n} files, mode {mode:o}");
    assert_eq!((n, mode), (300, 0o700));
}

#[test]
fn review2_probe_master_dir_rename_many_offline() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    for i in 0..300 {
        c.local_write(Target::Slave(ALICE, "src"), &p(&format!("/src/a/f{i:03}.txt")), WriteKind::File(format!("r{i}").as_bytes()));
    }
    c.quiesce_and_assert_converged(60);
    c.disconnect_slave(BOB);
    fs::rename(c.central_root.join("src/a"), c.central_root.join("src/b")).unwrap();
    c.notify_rename(Target::Master, p("/src/a"), p("/src/b"));
    c.quiesce_online(30);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(60);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let nb = fs::read_dir(bob_src.join("b")).map(|r| r.count()).unwrap_or(0);
    let na = bob_src.join("a").exists();
    let conflicts = bob_src.join(".arborsync-conflicts").exists();
    fn count(d: &Path) -> usize { fs::read_dir(d).map(|r| r.flatten().map(|e| if e.path().is_dir() { count(&e.path()) } else { 1 }).sum()).unwrap_or(0) }
    eprintln!("PROBE2 dir-rename: bob b/ has {nb}, a exists {na}, conflicts dir {conflicts}, conflict files {}", count(&bob_src.join(".arborsync-conflicts")));
    assert_eq!((nb, na), (300, false));
}

#[test]
fn review2_probe_type_change_dir_to_file_offline() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    for i in 0..300 {
        c.local_write(Target::Slave(ALICE, "src"), &p(&format!("/src/x/f{i:03}.txt")), WriteKind::File(b"z"));
    }
    c.quiesce_and_assert_converged(60);
    c.disconnect_slave(BOB);
    c.local_delete(Target::Master, &p("/src/x"));
    c.local_write(Target::Master, &p("/src/x"), WriteKind::File(b"now a file"));
    c.quiesce_online(30);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(60);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let got = fs::read(bob_src.join("x")).ok();
    eprintln!("PROBE2 dir->file: bob x = {:?}", got.as_deref().map(String::from_utf8_lossy));
    assert_eq!(got.as_deref(), Some(&b"now a file"[..]));
}

#[test]
fn review2_probe_staging_retention() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let big: Vec<u8> = (0..4_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/big.bin"), WriteKind::File(&big));
    c.quiesce_and_assert_converged(40);
    c.local_delete(Target::Slave(ALICE, "src"), &p("/src/big.bin"));
    c.quiesce_and_assert_converged(40);
    fn du(d: &Path) -> (u64, usize) {
        let mut s = (0, 0);
        if let Ok(rd) = fs::read_dir(d) { for e in rd.flatten() { let p = e.path(); if p.is_dir() { let (a, b) = du(&p); s.0 += a; s.1 += b; } else { s.0 += e.metadata().map(|m| m.len()).unwrap_or(0); s.1 += 1; } } }
        s
    }
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    eprintln!("PROBE2 retention after delete: master tmp {:?}, bob tmp {:?}, alice tmp {:?} (bytes, files)",
        du(&c.central_root.join(".arborsync-tmp")), du(&bob_src.join(".arborsync-tmp")), du(&alice_src.join(".arborsync-tmp")));
    assert_eq!(du(&c.central_root.join(".arborsync-tmp")), (0, 0), "master .arborsync-tmp leaked");
    assert_eq!(du(&bob_src.join(".arborsync-tmp")), (0, 0), "bob .arborsync-tmp leaked");
    assert_eq!(du(&alice_src.join(".arborsync-tmp")), (0, 0), "alice .arborsync-tmp leaked");
}

// ---- third-review probes ----
fn review3_force_truncate(c: &mut ChaosCluster) {
    // Expire every tombstone so an offline slave's synced_seq falls below oldest_retained.
    let n = c.master_store.as_ref().unwrap().gc_tombstones(u64::MAX, 0, u64::MAX).unwrap();
    eprintln!("PROBE3 gc removed {n} tombstones");
}

#[test]
fn review3_probe_truncated_catchup_mixed_offline_edits() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    for name in ["keep", "edit_slave", "edit_master", "del_master", "del_slave"] {
        c.local_write(Target::Master, &p(&format!("/src/{name}.txt")), WriteKind::File(b"base"));
    }
    c.local_write(Target::Master, &p("/src/gone/inner.txt"), WriteKind::File(b"base"));
    c.local_write(Target::Master, &p("/src/tomb_seed.txt"), WriteKind::File(b"x"));
    c.quiesce_and_assert_converged(40);
    c.disconnect_slave(BOB);
    // Master side while Bob is away.
    c.local_write(Target::Master, &p("/src/edit_master.txt"), WriteKind::File(b"master-new"));
    c.local_delete(Target::Master, &p("/src/del_master.txt"));
    c.local_delete(Target::Master, &p("/src/tomb_seed.txt"));
    c.local_delete(Target::Master, &p("/src/gone"));
    c.quiesce_online(30);
    review3_force_truncate(&mut c);
    // Bob side while away.
    c.local_write(Target::Slave(BOB, "src"), &p("/src/edit_slave.txt"), WriteKind::File(b"bob-new"));
    c.local_write(Target::Slave(BOB, "src"), &p("/src/new_slave.txt"), WriteKind::File(b"bob-created"));
    c.local_delete(Target::Slave(BOB, "src"), &p("/src/del_slave.txt"));
    c.local_write(Target::Slave(BOB, "src"), &p("/src/gone/bob_added.txt"), WriteKind::File(b"bob-in-deleted-dir"));
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);
    let r = |rel: &str| fs::read(c.central_root.join(rel)).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
    let got = (
        r("src/keep.txt"),
        r("src/edit_slave.txt"),
        r("src/edit_master.txt"),
        r("src/del_master.txt"),
        r("src/del_slave.txt"),
        r("src/new_slave.txt"),
        r("src/gone/bob_added.txt"),
        r("src/gone/inner.txt"),
    );
    eprintln!("PROBE3 truncated catch-up master state: {got:?}");
    assert_eq!(got.0.as_deref(), Some("base"));
    assert_eq!(got.1.as_deref(), Some("bob-new"), "offline slave edit lost on truncated catch-up");
    assert_eq!(got.2.as_deref(), Some("master-new"));
    assert_eq!(got.3, None, "master delete resurrected on truncated catch-up");
    assert_eq!(got.4, None, "offline slave delete lost on truncated catch-up");
    assert_eq!(got.5.as_deref(), Some("bob-created"));
    assert_eq!(got.6, None, "new file in deleted folder must not be pushed to master");
    assert_eq!(got.7, None, "master-deleted dir child resurrected");
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    assert!(
        walk_contains(&bob_src.join(RESERVED_CONFLICTS), b"bob-in-deleted-dir"),
        "new file in master-deleted dir must be preserved in Bob's .arborsync-conflicts/"
    );
}

#[test]
fn review3_probe_truncated_catchup_slave_edit_of_master_deleted_file() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Master, &p("/src/contested.txt"), WriteKind::File(b"base"));
    c.quiesce_and_assert_converged(40);
    c.disconnect_slave(BOB);
    c.local_delete(Target::Master, &p("/src/contested.txt"));
    c.quiesce_online(30);
    review3_force_truncate(&mut c);
    c.local_write(Target::Slave(BOB, "src"), &p("/src/contested.txt"), WriteKind::File(b"bob-edit"));
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    assert!(!c.central_root.join("src/contested.txt").exists(), "delete must win on central (truncated)");
    assert!(!bob_src.join("contested.txt").exists(), "delete must win live on Bob (truncated)");
    assert!(
        walk_contains(&bob_src.join(RESERVED_CONFLICTS), b"bob-edit"),
        "Bob's offline edit must be preserved in .arborsync-conflicts/ (truncated)"
    );
}

#[test]
fn review3_probe_incremental_vs_truncated_same_outcome() {
    // Same offline history as above without truncation: identical delete-wins outcome.
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Master, &p("/src/contested.txt"), WriteKind::File(b"base"));
    c.quiesce_and_assert_converged(40);
    c.disconnect_slave(BOB);
    c.local_delete(Target::Master, &p("/src/contested.txt"));
    c.quiesce_online(30);
    c.local_write(Target::Slave(BOB, "src"), &p("/src/contested.txt"), WriteKind::File(b"bob-edit"));
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    assert!(!c.central_root.join("src/contested.txt").exists(), "delete must win on central (incremental)");
    assert!(!bob_src.join("contested.txt").exists(), "delete must win live on Bob (incremental)");
    assert!(
        walk_contains(&bob_src.join(RESERVED_CONFLICTS), b"bob-edit"),
        "Bob's offline edit must be preserved in .arborsync-conflicts/ (incremental)"
    );
}

#[test]
fn review3_probe_persistent_root_mismatch_resnapshots() {
    use std::os::unix::fs::PermissionsExt;
    let mut c = review_cluster();
    for i in 0..200 {
        c.local_write(Target::Master, &p(&format!("/src/bulk/f{i:03}.txt")), WriteKind::File(b"x"));
    }
    c.quiesce_and_assert_converged(40);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let secret = bob_src.join("secret.txt");
    fs::write(&secret, b"unreadable").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
    c.notify_local(Target::Slave(BOB, "src"), LocalEvent::Metadata(p("/src/secret.txt")));
    c.quiesce_online(30);
    let before = c.trace.len();
    for i in 0..10 {
        c.local_write(Target::Master, &p(&format!("/src/tick{i}.txt")), WriteKind::File(b"t"));
        c.quiesce_online(30);
    }
    let tail = &c.trace[before..];
    let gets = tail.iter().filter(|l| l.contains("M<-S(") && l.contains("GetChanges")).count();
    let reports = tail.iter().filter(|l| l.contains("M<-S(") && l.contains("RootReport")).count();
    let pages = tail.iter().filter(|l| l.starts_with("S(") && l.contains("ChangesResponse")).count();
    eprintln!("PROBE3 persistent-mismatch: 10 master writes -> {gets} GetChanges, {reports} RootReports, {pages} ChangesResponses");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
}

fn review3_dir_move_case(by_alice: bool, truncate: bool) {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    for n in ["edited", "untouched", "deleted"] {
        c.local_write(Target::Master, &p(&format!("/src/a/{n}.txt")), WriteKind::File(b"base"));
    }
    c.quiesce_and_assert_converged(40);
    c.disconnect_slave(BOB);
    if by_alice {
        let s = c.slave_checkout_paths(ALICE, "src").1;
        fs::rename(s.join("a"), s.join("b")).unwrap();
        c.notify_rename(Target::Slave(ALICE, "src"), p("/src/a"), p("/src/b"));
    } else {
        fs::rename(c.central_root.join("src/a"), c.central_root.join("src/b")).unwrap();
        c.notify_rename(Target::Master, p("/src/a"), p("/src/b"));
    }
    c.quiesce_online(30);
    if truncate { review3_force_truncate(&mut c); }
    c.local_write(Target::Slave(BOB, "src"), &p("/src/a/edited.txt"), WriteKind::File(b"bob-edit"));
    c.local_write(Target::Slave(BOB, "src"), &p("/src/a/new.txt"), WriteKind::File(b"bob-new"));
    c.local_delete(Target::Slave(BOB, "src"), &p("/src/a/deleted.txt"));
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);
    fn walk(d: &Path, root: &Path, out: &mut Vec<String>) { if let Ok(rd) = fs::read_dir(d) { let mut v: Vec<_> = rd.flatten().collect(); v.sort_by_key(|e| e.path()); for e in v { let p = e.path(); if p.is_dir() { walk(&p, root, out); } else { out.push(format!("{}={}", p.strip_prefix(root).unwrap().display(), String::from_utf8_lossy(&fs::read(&p).unwrap_or_default()))); } } } }
    let mut m = vec![]; walk(&c.central_root.join("src"), &c.central_root, &mut m);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let mut b = vec![]; walk(&bob_src.join(".arborsync-conflicts"), &bob_src, &mut b);
    eprintln!("PROBE3 dir-move by_alice={by_alice} truncate={truncate}\n  master: {m:?}\n  bob conflicts: {b:?}");
    assert!(!c.central_root.join("src/a").exists(), "a/ must not be resurrected on master");
    assert!(!bob_src.join("a").exists(), "a/ must not remain live on Bob");
    assert_eq!(
        m,
        vec![
            "src/b/deleted.txt=base",
            "src/b/edited.txt=base",
            "src/b/untouched.txt=base",
        ]
    );
    assert!(
        b.iter().any(|s| s.contains("src/a/edited.txt") && s.ends_with("=bob-edit")),
        "edited.txt must be in Bob's conflicts: {b:?}"
    );
    assert!(
        b.iter().any(|s| s.contains("src/a/new.txt") && s.ends_with("=bob-new")),
        "new.txt must be in Bob's conflicts: {b:?}"
    );
}

#[test] fn review3_probe_offline_edit_in_master_moved_dir() { review3_dir_move_case(false, false); }
#[test] fn review3_probe_offline_edit_in_slave_moved_dir() { review3_dir_move_case(true, false); }
#[test] fn review3_probe_offline_edit_in_moved_dir_truncated() { review3_dir_move_case(false, true); }

fn run_atomic_save_over_existing_file(sync_tmp: bool) {
    let mut c = review_cluster();
    c.local_write(Target::Master, &p("/src/notes.md"), WriteKind::File(b"v1"));
    c.quiesce_and_assert_converged(40);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    for round in 0..3 {
        let body = format!("v{} from bob", round + 2);
        c.local_write(Target::Slave(BOB, "src"), &p("/src/.notes.md.tmp"), WriteKind::File(body.as_bytes()));
        if sync_tmp {
            c.quiesce_and_assert_converged(60);
        }
        let t0 = c.trace.len();
        fs::rename(bob_src.join(".notes.md.tmp"), bob_src.join("notes.md")).unwrap();
        c.notify_rename(Target::Slave(BOB, "src"), p("/src/.notes.md.tmp"), p("/src/notes.md"));
        c.quiesce_and_assert_converged(60);
        if sync_tmp {
            let rename_trace = &c.trace[t0..];
            assert!(
                rename_trace.iter().any(|l| l.starts_with("M<-S(b2): Commit")),
                "synced-tmp atomic save must commit directly: {rename_trace:?}"
            );
            assert!(
                !rename_trace.iter().any(|l| l.contains("BlobOffer")),
                "synced-tmp atomic save should not re-upload blob: {rename_trace:?}"
            );
        }
        let rd = |p: PathBuf| fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
        assert_eq!(rd(c.central_root.join("src/notes.md")).as_deref(), Some(body.as_str()));
        assert_eq!(rd(alice_src.join("notes.md")).as_deref(), Some(body.as_str()));
        assert_eq!(rd(bob_src.join("notes.md")).as_deref(), Some(body.as_str()));
        assert!(!c.central_root.join("src/.notes.md.tmp").exists(), "tmp left on central");
        assert!(!alice_src.join(".notes.md.tmp").exists(), "tmp left on alice");
        assert!(!bob_src.join(".notes.md.tmp").exists(), "tmp left on bob");
        assert!(collect_sidecar_hashes(&bob_src).is_empty(), "atomic save produced a conflict on bob");
        assert!(collect_sidecar_hashes(&alice_src).is_empty(), "atomic save produced a conflict on alice");
        assert!(collect_sidecar_hashes(&c.central_root).is_empty(), "atomic save produced a conflict on central");
    }
}

#[test]
fn review3_probe_atomic_save_over_existing_file() {
    // Editor/agent "safe save": write temp file, rename over the existing target.
    run_atomic_save_over_existing_file(false);
    run_atomic_save_over_existing_file(true);
}

#[test]
fn review3_probe_atomic_save_real_mtime() {
    let mut c = review_cluster();
    c.local_write(Target::Master, &p("/src/notes.md"), WriteKind::File(b"v1"));
    c.quiesce_and_assert_converged(40);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    fs::write(bob_src.join(".notes.md.tmp"), b"v2 from bob").unwrap();
    c.notify_local(Target::Slave(BOB, "src"), LocalEvent::Changed(p("/src/.notes.md.tmp")));
    fs::rename(bob_src.join(".notes.md.tmp"), bob_src.join("notes.md")).unwrap();
    c.notify_rename(Target::Slave(BOB, "src"), p("/src/.notes.md.tmp"), p("/src/notes.md"));
    c.quiesce_online(60);
    let rd = |p: PathBuf| fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
    let assert_state = |c: &ChaosCluster, phase: &str| {
        assert!(c.network.is_empty(), "{phase}: network not drained ({} frames)", c.network.len());
        assert_eq!(rd(c.central_root.join("src/notes.md")).as_deref(), Some("v2 from bob"), "{phase}");
        assert_eq!(rd(alice_src.join("notes.md")).as_deref(), Some("v2 from bob"), "{phase}");
        assert_eq!(rd(bob_src.join("notes.md")).as_deref(), Some("v2 from bob"), "{phase}");
        assert!(!c.central_root.join("src/.notes.md.tmp").exists(), "{phase}: tmp on central");
        assert!(!alice_src.join(".notes.md.tmp").exists(), "{phase}: tmp on alice");
        assert!(!bob_src.join(".notes.md.tmp").exists(), "{phase}: tmp on bob");
        assert!(collect_sidecar_hashes(&bob_src).is_empty(), "{phase}: bob conflict");
        assert!(collect_sidecar_hashes(&alice_src).is_empty(), "{phase}: alice conflict");
        assert!(collect_sidecar_hashes(&c.central_root).is_empty(), "{phase}: central conflict");
        c.check_consistency(false).unwrap_or_else(|e| panic!("{phase}: {e}"));
    };
    assert_state(&c, "initial");
    std::thread::sleep(Duration::from_millis(1500));
    c.tick_rescans(true);
    c.quiesce_online(60);
    assert_state(&c, "after 1.5s + rescan");
}

#[test]
fn review3_probe_atomic_save_concurrent_master_edit_conflict() {
    for sync_tmp in [false, true] {
        let mut c = review_cluster();
        c.local_write(Target::Master, &p("/src/notes.md"), WriteKind::File(b"v1"));
        c.quiesce_and_assert_converged(40);
        let bob_src = c.slave_checkout_paths(BOB, "src").1;
        let alice_src = c.slave_checkout_paths(ALICE, "src").1;

        // Bob prepares his atomic save (either synced or unsynced tmp).
        c.local_write(Target::Slave(BOB, "src"), &p("/src/.notes.md.tmp"), WriteKind::File(b"v2 from bob"));
        if sync_tmp {
            c.quiesce_and_assert_converged(60);
        }

        // Master edits notes.md concurrently; hold Bob's inbound notifications so Bob's
        // rename/put hits Master first and exercises CAS rejection directly.
        c.local_write(Target::Master, &p("/src/notes.md"), WriteKind::File(b"v2 from master"));
        let mut held = Vec::new();
        let mut kept = Vec::new();
        for f in c.network.drain(..) {
            if f.peer == BOB && matches!(f.frame, Frame::CtrlToSlave(_)) {
                held.push(f);
            } else {
                kept.push(f);
            }
        }
        c.network = kept;

        fs::rename(bob_src.join(".notes.md.tmp"), bob_src.join("notes.md")).unwrap();
        c.notify_rename(Target::Slave(BOB, "src"), p("/src/.notes.md.tmp"), p("/src/notes.md"));
        // Drive Bob's outbound upload/commit to Master before releasing Master's ChangesAvailable.
        c.quiesce_online(20);
        c.network.extend(held);
        c.quiesce_and_assert_converged(60);

        let rd = |p: PathBuf| fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
        assert_eq!(rd(c.central_root.join("src/notes.md")).as_deref(), Some("v2 from master"), "sync_tmp={sync_tmp}");
        assert_eq!(rd(alice_src.join("notes.md")).as_deref(), Some("v2 from master"), "sync_tmp={sync_tmp}");
        assert_eq!(rd(bob_src.join("notes.md")).as_deref(), Some("v2 from master"), "sync_tmp={sync_tmp}");
        assert!(!c.central_root.join("src/.notes.md.tmp").exists(), "sync_tmp={sync_tmp}: tmp on central");
        assert!(!alice_src.join(".notes.md.tmp").exists(), "sync_tmp={sync_tmp}: tmp on alice");
        assert!(!bob_src.join(".notes.md.tmp").exists(), "sync_tmp={sync_tmp}: tmp on bob");
        assert!(
            collect_sidecar_hashes(&bob_src).contains(&hash_bytes(b"v2 from bob")),
            "sync_tmp={sync_tmp}: Bob's atomic save must be preserved in .arborsync-conflicts/"
        );
    }
}

#[test]
fn slice_s8_delete_wins_conflict_visible_in_slave_and_master_status() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.local_write(Target::Master, &p("/src/contested.txt"), WriteKind::File(b"base"));
    c.quiesce_and_assert_converged(40);

    c.disconnect_slave(BOB);
    c.local_delete(Target::Master, &p("/src/contested.txt"));
    c.quiesce_online(30);
    c.local_write(Target::Slave(BOB, "src"), &p("/src/contested.txt"), WriteKind::File(b"bob-edit"));
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    let bob_status = c.slaves.get_mut(&BOB).unwrap().slave_mut().take_status(LinkState {
        connected: true,
        parked: 0,
        sending: 0,
        work_depth: 0,
    });
    assert_eq!(bob_status.conflicts, 1);
    assert_eq!(bob_status.recent_conflicts, vec!["/src/contested.txt"]);
    let bob_line = bob_status.line(5);
    assert!(bob_line.contains("conflicts=1"), "{bob_line}");
    assert!(bob_line.contains("recent_conflicts=/src/contested.txt"), "{bob_line}");

    let master_status = c.master_mut().take_status();
    let bob_peer = master_status.slaves.iter().find(|s| s.slave_id == "bob").unwrap();
    let alice_peer = master_status.slaves.iter().find(|s| s.slave_id == "alice").unwrap();
    assert_eq!(bob_peer.checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 1);
    assert_eq!(alice_peer.checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 0);
    let master_lines = master_status.lines(5);
    assert!(master_lines[0].contains("conflicts=1"), "{}", master_lines[0]);
    let bob_master_line = master_lines.iter().find(|l| l.contains("slave=bob")).unwrap();
    assert!(bob_master_line.contains("conflicts=1"), "{bob_master_line}");
    assert!(bob_master_line.contains("checkout_conflicts=src:1"), "{bob_master_line}");
    let alice_master_line = master_lines.iter().find(|l| l.contains("slave=alice")).unwrap();
    assert!(!alice_master_line.contains("conflicts="), "{alice_master_line}");

    // Removing the sidecar and rescanning clears conflicts on both Bob and Master.
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    fs::remove_dir_all(bob_src.join(RESERVED_CONFLICTS)).unwrap();
    c.tick_rescans(true);
    c.quiesce_and_assert_converged(40);
    let bob_cleared = c.slaves.get_mut(&BOB).unwrap().slave_mut().take_status(LinkState {
        connected: true,
        parked: 0,
        sending: 0,
        work_depth: 0,
    });
    assert_eq!(bob_cleared.conflicts, 0);
    assert!(bob_cleared.recent_conflicts.is_empty());
    assert!(!bob_cleared.line(5).contains("conflicts="));
    let master_cleared = c.master_mut().take_status();
    assert!(master_cleared.slaves.iter().all(|s| s.checkouts.iter().all(|c| c.conflicts == 0)));
    assert!(master_cleared.lines(5).iter().all(|l| !l.contains("conflicts=")));
}

#[test]
fn slice_s8_restart_derives_conflicts_and_newest_five_from_disk() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    c.disconnect_slave(BOB);

    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let conflicts_root = bob_src.join(RESERVED_CONFLICTS);
    let files = [
        ("src/f1.txt--0123456789abcdef", 1_700_000_001i64),
        ("src/f2.txt--0123456789abcdef", 1_700_000_002),
        ("src/f3.txt--0123456789abcdef", 1_700_000_003),
        ("src/f4.txt--0123456789abcdef", 1_700_000_004),
        ("src/f5.txt--0123456789abcdef", 1_700_000_005),
        ("src/f6.txt--0123456789abcdef", 1_700_000_006),
        ("src/nested/f7.txt--0123456789abcdef", 1_700_000_007),
    ];
    for (rel, secs) in files {
        let full = conflicts_root.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, rel.as_bytes()).unwrap();
        filetime::set_file_mtime(&full, FileTime::from_unix_time(secs, 0)).unwrap();
    }

    // Fresh Slave::open derives count and newest 5 paths purely from disk (no DB table).
    c.crash_restart_slave(BOB);
    let bob_status = c.slaves.get_mut(&BOB).unwrap().slave_mut().take_status(LinkState::offline(0));
    assert_eq!(bob_status.conflicts, 7);
    assert_eq!(
        bob_status.recent_conflicts,
        vec![
            "/src/nested/f7.txt",
            "/src/f6.txt",
            "/src/f5.txt",
            "/src/f4.txt",
            "/src/f3.txt",
        ]
    );
    let bob_line = bob_status.line(5);
    assert!(bob_line.contains("conflicts=7"), "{bob_line}");
    assert!(bob_line.contains("recent_conflicts=/src/nested/f7.txt,/src/f6.txt,/src/f5.txt,/src/f4.txt,/src/f3.txt"), "{bob_line}");

    // Reconnecting reports the derived count to Master via Subscribe immediately.
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(40);
    let master_status = c.master_mut().take_status();
    let bob_peer = master_status.slaves.iter().find(|s| s.slave_id == "bob").unwrap();
    assert_eq!(bob_peer.checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 7);
    let master_lines = master_status.lines(5);
    assert!(master_lines[0].contains("conflicts=7"), "{}", master_lines[0]);
    let bob_master_line = master_lines.iter().find(|l| l.contains("slave=bob")).unwrap();
    assert!(bob_master_line.contains("conflicts=7 checkout_conflicts=src:7"), "{bob_master_line}");
}

// ---- fourth-review probes ----
#[test]
fn review4_probe_symlinked_ancestor_on_slave_does_not_leak_outside_root() {
    let mut c = review_cluster();
    c.local_write(Target::Master, &p("/src/d/f.txt"), WriteKind::File(b"inside"));
    c.local_write(Target::Master, &p("/src/d/g.txt"), WriteKind::File(b"inside-g"));
    c.quiesce_and_assert_converged(40);
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("f.txt"), b"SECRET-OUTSIDE").unwrap();
    fs::write(outside.path().join("g.txt"), b"inside-g").unwrap();
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    c.disconnect_slave(BOB);
    fs::remove_dir_all(bob_src.join("d")).unwrap();
    unix_symlink(outside.path(), bob_src.join("d")).unwrap();
    c.local_write(Target::Master, &p("/src/d/g.txt"), WriteKind::File(b"master-g2"));
    c.quiesce_online(20);
    c.connect_slave(BOB);
    for _ in 0..3 { c.tick_rescans(true); c.quiesce_online(40); }
    fn grep(d: &Path, needle: &[u8], out: &mut Vec<PathBuf>) { if let Ok(rd) = fs::read_dir(d) { for e in rd.flatten() { let p = e.path(); let ft = e.file_type().unwrap(); if ft.is_dir() { grep(&p, needle, out) } else if ft.is_file() && fs::read(&p).ok().as_deref() == Some(needle) { out.push(p) } } } }
    let mut leaked = vec![]; grep(&c.central_root, b"SECRET-OUTSIDE", &mut leaked);
    let alice = c.slave_checkout_paths(ALICE, "src").1; grep(&alice, b"SECRET-OUTSIDE", &mut leaked);
    let outside_g = fs::read(outside.path().join("g.txt")).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
    let outside_entries: Vec<_> = fs::read_dir(outside.path()).unwrap().flatten().map(|e| e.file_name()).collect();
    eprintln!("PROBE4 symlink-ancestor: leaked copies {leaked:?}; outside g.txt now {outside_g:?}; outside entries {outside_entries:?}; consistency {:?}", c.check_consistency(false).err());
    assert!(leaked.is_empty(), "file outside the checkout root was synced");
    assert_eq!(outside_g.as_deref(), Some("inside-g"), "sync wrote outside the checkout root");
}

#[test]
fn review4_probe_edit_while_upload_in_flight() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
    let mut big2 = big.clone(); big2[1_500_000] ^= 0xff; big2.extend_from_slice(b"tail");
    for step in 0..12 {
        let mut c = review_cluster();
        c.quiesce_and_assert_converged(20);
        c.local_write(Target::Slave(BOB, "src"), &p("/src/out.bin"), WriteKind::File(&big));
        for _ in 0..step { if c.network.is_empty() { break; } c.deliver_at(0); }
        c.local_write(Target::Slave(BOB, "src"), &p("/src/out.bin"), WriteKind::File(&big2));
        c.quiesce_and_assert_converged(80);
        let central = fs::read(c.central_root.join("src/out.bin")).unwrap_or_default();
        let alice = fs::read(c.slave_checkout_paths(ALICE, "src").1.join("out.bin")).unwrap_or_default();
        assert!(central == big2 && alice == big2, "step {step}: final content wrong (central len {}, alice len {})", central.len(), alice.len());
    }
    let _ = &mut c;
    eprintln!("PROBE4 edit-while-upload: ok for 12 interleavings");
}

#[test]
fn review4_probe_build_output_storm() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    for round in 0..3 {
        for i in 0..400 {
            c.local_write(Target::Slave(BOB, "src"), &p(&format!("/src/target/r{round}/o{i:03}.o")), WriteKind::File(format!("obj{round}-{i}").as_bytes()));
        }
        c.local_delete(Target::Slave(BOB, "src"), &p("/src/target"));
    }
    c.local_write(Target::Slave(BOB, "src"), &p("/src/target/final.o"), WriteKind::File(b"final"));
    let t0 = c.trace.len();
    c.quiesce_and_assert_converged(120);
    let msgs = c.trace[t0..].iter().filter(|l| l.contains("<-")).count();
    let central: Vec<_> = fs::read_dir(c.central_root.join("src/target")).map(|r| r.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    let alice: Vec<_> = fs::read_dir(c.slave_checkout_paths(ALICE, "src").1.join("target")).map(|r| r.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    eprintln!("PROBE4 storm: {msgs} messages to converge; central target/ {central:?}; alice target/ {alice:?}");
    assert_eq!(central.len(), 1);
}

fn make_deterministic_payload(len: usize, seed: u32) -> Vec<u8> {
    let mut block = vec![0u8; 64 * 1024];
    for (i, b) in block.iter_mut().enumerate() {
        *b = ((i as u32).wrapping_mul(2654435761).wrapping_add(seed) >> 13) as u8;
    }
    let mut out = Vec::with_capacity(len);
    let mut idx = 0u32;
    while out.len() < len {
        let take = (len - out.len()).min(block.len());
        let start = out.len();
        out.extend_from_slice(&block[..take]);
        let tag = idx.to_le_bytes();
        for (j, &b) in tag.iter().enumerate() {
            if start + j < out.len() {
                out[start + j] ^= b;
            }
        }
        idx += 1;
    }
    out
}

#[test]
fn review4_probe_rename_50mb_zero_bulk() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let payload = make_deterministic_payload(50 * 1024 * 1024, 0x50);
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/big.bin"), WriteKind::File(&payload));
    c.quiesce_and_assert_converged(60);

    let central_ino = fs::symlink_metadata(c.central_root.join("src/big.bin")).unwrap().ino();
    let bob_ino = fs::symlink_metadata(bob_src.join("big.bin")).unwrap().ino();

    c.reset_stats();
    let t0 = Instant::now();
    fs::rename(alice_src.join("big.bin"), alice_src.join("big-renamed.bin")).unwrap();
    c.notify_rename(Target::Slave(ALICE, "src"), p("/src/big.bin"), p("/src/big-renamed.bin"));
    c.quiesce_and_assert_converged(60);
    let elapsed = t0.elapsed();

    eprintln!("PROBE4 rename-50mb: {:?} in {elapsed:?}", c.stats);
    assert_eq!(c.stats.bulk_frames, 0, "50MB rename sent bulk frames: {:?}", c.stats);
    assert_eq!(c.stats.bulk_bytes, 0, "50MB rename sent bulk bytes: {:?}", c.stats);
    assert_eq!(c.stats.need_blobs, 0, "50MB rename requested NeedBlob: {:?}", c.stats);
    assert_eq!(c.stats.need_chunks, 0, "50MB rename requested NeedChunks: {:?}", c.stats);
    assert_eq!(c.stats.blob_offers, 0, "50MB rename sent BlobOffer: {:?}", c.stats);
    assert!(!c.central_root.join("src/big.bin").exists());
    assert!(!bob_src.join("big.bin").exists());
    assert_eq!(fs::symlink_metadata(c.central_root.join("src/big-renamed.bin")).unwrap().len(), payload.len() as u64);
    assert_eq!(fs::symlink_metadata(bob_src.join("big-renamed.bin")).unwrap().len(), payload.len() as u64);
    assert_eq!(fs::symlink_metadata(c.central_root.join("src/big-renamed.bin")).unwrap().ino(), central_ino, "central must rename(2) in place");
    assert_eq!(fs::symlink_metadata(bob_src.join("big-renamed.bin")).unwrap().ino(), bob_ino, "bob must rename(2) in place");
    c.assert_tmp_empty("review4_probe_rename_50mb_zero_bulk");
}

#[test]
fn review4_probe_rename_across_feed_pages_zero_bulk() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    // Seed 2,000 files plus two rename subjects directly on central via one fast rescan.
    let src_dir = c.central_root.join("src/many");
    fs::create_dir_all(&src_dir).unwrap();
    for i in 0..2000 {
        fs::write(src_dir.join(format!("item_{i:04}.txt")), format!("payload-{}", i % 8)).unwrap();
    }
    let body_ab = make_deterministic_payload(8192, 0xAB);
    let body_xy = make_deterministic_payload(8192, 0xCD);
    fs::write(c.central_root.join("src/a_old.txt"), &body_ab).unwrap();
    fs::write(c.central_root.join("src/x_old.txt"), &body_xy).unwrap();
    c.master_mut().rescan().unwrap();
    c.drain_master_outboxes();
    c.quiesce_and_assert_converged(80);

    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let bob_x_ino = fs::symlink_metadata(bob_src.join("x_old.txt")).unwrap().ino();
    c.disconnect_slave(BOB);

    // 1) Normal rename: put(z_new.txt) at seq S, delete(a_old.txt) at seq S+1.
    fs::rename(c.central_root.join("src/a_old.txt"), c.central_root.join("src/z_new.txt")).unwrap();
    c.notify_rename(Target::Master, p("/src/a_old.txt"), p("/src/z_new.txt"));
    // 2) Reverse-order feed: delete(x_old.txt) at seq S+2 (page N), then put(y_new.txt) at seq S+3 (page N+1)
    //    so Bob must preserve x_old.txt in `.arborsync-tmp/trash/` across feed pages!
    fs::remove_file(c.central_root.join("src/x_old.txt")).unwrap();
    c.notify_local(Target::Master, LocalEvent::Removed(p("/src/x_old.txt")));
    fs::write(c.central_root.join("src/y_new.txt"), &body_xy).unwrap();
    c.notify_local(Target::Master, LocalEvent::Changed(p("/src/y_new.txt")));
    c.quiesce_online(40);

    // Force 1 entry per ChangesResponse page so put & delete ALWAYS land on separate feed pages.
    c.get_changes_max_bytes = Some(1);
    c.reset_stats();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    eprintln!("PROBE4 rename-across-pages: {:?}", c.stats);
    assert!(c.stats.changes_pages >= 4, "expected >=4 feed pages, got {:?}", c.stats);
    for page in &c.changes_pages_paths {
        assert!(
            !(page.contains(&p("/src/a_old.txt")) && page.contains(&p("/src/z_new.txt"))),
            "a_old and z_new must land on different pages: {page:?}"
        );
        assert!(
            !(page.contains(&p("/src/x_old.txt")) && page.contains(&p("/src/y_new.txt"))),
            "x_old and y_new must land on different pages: {page:?}"
        );
    }
    assert_eq!(c.stats.bulk_frames, 0, "cross-page rename sent bulk frames: {:?}", c.stats);
    assert_eq!(c.stats.bulk_bytes, 0, "cross-page rename sent bulk bytes: {:?}", c.stats);
    assert_eq!(c.stats.need_blobs, 0, "cross-page rename requested NeedBlob: {:?}", c.stats);
    assert_eq!(fs::read(bob_src.join("z_new.txt")).unwrap(), body_ab);
    assert_eq!(fs::read(bob_src.join("y_new.txt")).unwrap(), body_xy);
    assert_eq!(fs::symlink_metadata(bob_src.join("y_new.txt")).unwrap().ino(), bob_x_ino, "trash-as-source must rename(2) across pages");
    assert!(!bob_src.join("a_old.txt").exists() && !bob_src.join("x_old.txt").exists());
    c.assert_tmp_empty("review4_probe_rename_across_feed_pages_zero_bulk");
}

#[test]
fn review4_probe_rename_after_truncated_resnapshot_zero_bulk() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let body = make_deterministic_payload(64 * 1024, 0x77);
    let src_dir = c.central_root.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("a_old.bin"), &body).unwrap();
    for i in 0..80 {
        fs::write(src_dir.join(format!("m_pad_{i:03}.txt")), format!("pad-{i}")).unwrap();
    }
    c.master_mut().rescan().unwrap();
    c.drain_master_outboxes();
    c.quiesce_and_assert_converged(60);

    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    c.disconnect_slave(BOB);
    fs::rename(src_dir.join("a_old.bin"), src_dir.join("z_new.bin")).unwrap();
    c.notify_rename(Target::Master, p("/src/a_old.bin"), p("/src/z_new.bin"));
    c.quiesce_online(40);
    review3_force_truncate(&mut c);

    // Multi-page truncated snapshot (~2 KiB per page -> >= 4 pages).
    c.get_changes_max_bytes = Some(2048);
    c.reset_stats();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    eprintln!("PROBE4 rename-truncated: {:?}", c.stats);
    assert!(c.stats.truncated_pages >= 1, "expected truncated snapshot: {:?}", c.stats);
    assert!(c.stats.changes_pages >= 2, "expected multi-page snapshot: {:?}", c.stats);
    assert_eq!(c.stats.bulk_frames, 0, "truncated resnapshot rename sent bulk: {:?}", c.stats);
    assert_eq!(c.stats.bulk_bytes, 0, "truncated resnapshot rename sent bulk bytes: {:?}", c.stats);
    assert_eq!(c.stats.need_blobs, 0, "truncated resnapshot rename requested NeedBlob: {:?}", c.stats);
    assert_eq!(fs::read(bob_src.join("z_new.bin")).unwrap(), body);
    assert!(!bob_src.join("a_old.bin").exists());
    c.assert_tmp_empty("review4_probe_rename_after_truncated_resnapshot_zero_bulk");
}

#[test]
fn review4_probe_rename_300_file_folder_central_zero_bulk() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let a_dir = c.central_root.join("src/a");
    fs::create_dir_all(&a_dir).unwrap();
    for i in 0..300 {
        fs::write(a_dir.join(format!("f{i:03}.txt")), format!("folder-file-{i}")).unwrap();
    }
    c.master_mut().rescan().unwrap();
    c.drain_master_outboxes();
    c.quiesce_and_assert_converged(80);

    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    c.disconnect_slave(BOB);
    c.reset_stats();

    fs::rename(c.central_root.join("src/a"), c.central_root.join("src/b")).unwrap();
    c.notify_rename(Target::Master, p("/src/a"), p("/src/b"));
    c.quiesce_online(60);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    eprintln!("PROBE4 rename-300-folder: {:?}", c.stats);
    assert_eq!(c.stats.bulk_frames, 0, "300-file folder rename sent bulk: {:?}", c.stats);
    assert_eq!(c.stats.bulk_bytes, 0, "300-file folder rename sent bulk bytes: {:?}", c.stats);
    assert_eq!(c.stats.need_blobs, 0, "300-file folder rename requested NeedBlob: {:?}", c.stats);
    assert_eq!(c.stats.need_chunks, 0, "300-file folder rename requested NeedChunks: {:?}", c.stats);
    assert_eq!(fs::read_dir(bob_src.join("b")).unwrap().count(), 300);
    assert!(!bob_src.join("a").exists());
    assert!(collect_sidecar_hashes(&bob_src).is_empty());
    c.assert_tmp_empty("review4_probe_rename_300_file_folder_central_zero_bulk");
}

#[test]
fn review4_probe_rename_offline_edit_conflicts_and_fetches() {
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let orig = b"original-content-before-rename";
    let edit = b"bob-edited-offline-content";
    c.local_write(Target::Master, &p("/src/a.txt"), WriteKind::File(orig));
    c.quiesce_and_assert_converged(40);

    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    c.disconnect_slave(BOB);
    fs::rename(c.central_root.join("src/a.txt"), c.central_root.join("src/b.txt")).unwrap();
    c.notify_rename(Target::Master, p("/src/a.txt"), p("/src/b.txt"));
    c.quiesce_online(40);

    c.local_write(Target::Slave(BOB, "src"), &p("/src/a.txt"), WriteKind::File(edit));
    c.reset_stats();
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    eprintln!("PROBE4 rename-offline-edit: {:?}", c.stats);
    assert!(c.stats.need_blobs >= 1, "Bob must fetch b.txt via NeedBlob: {:?}", c.stats);
    assert!(c.stats.bulk_frames >= 1, "Bob must receive b.txt bulk bytes: {:?}", c.stats);
    assert_eq!(fs::read(bob_src.join("b.txt")).unwrap(), orig);
    assert!(!bob_src.join("a.txt").exists());
    assert!(!c.central_root.join("src/a.txt").exists());
    assert!(
        collect_sidecar_hashes(&bob_src).contains(&hash_bytes(edit)),
        "Bob's offline edit must be preserved in .arborsync-conflicts/"
    );
    c.assert_tmp_empty("review4_probe_rename_offline_edit_conflicts_and_fetches");
}

#[test]
fn review4_probe_atomic_save_no_extra_bulk() {
    let mut c = review_cluster();
    c.local_write(Target::Master, &p("/src/notes.md"), WriteKind::File(b"v1-notes"));
    c.quiesce_and_assert_converged(40);
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;

    // 1. Unsynced temp file renamed over target: uploads once (Bob->Master) and downloads once (Master->Alice).
    let v2 = make_deterministic_payload(32 * 1024, 0x22);
    c.reset_stats();
    c.local_write(Target::Slave(BOB, "src"), &p("/src/.notes.md.tmp"), WriteKind::File(&v2));
    fs::rename(bob_src.join(".notes.md.tmp"), bob_src.join("notes.md")).unwrap();
    c.notify_rename(Target::Slave(BOB, "src"), p("/src/.notes.md.tmp"), p("/src/notes.md"));
    c.quiesce_and_assert_converged(60);
    eprintln!("PROBE4 atomic-save unsynced: {:?}", c.stats);
    assert_eq!(fs::read(c.central_root.join("src/notes.md")).unwrap(), v2);
    assert_eq!(fs::read(alice_src.join("notes.md")).unwrap(), v2);
    assert!(!c.central_root.join("src/.notes.md.tmp").exists());
    assert!(collect_sidecar_hashes(&bob_src).is_empty());
    assert!(c.stats.bulk_frames <= 2, "unsynced atomic save sent extra bulk: {:?}", c.stats);

    // 2. Synced temp file renamed over target: ZERO bulk transfer in either direction!
    let v3 = make_deterministic_payload(32 * 1024, 0x33);
    c.local_write(Target::Slave(BOB, "src"), &p("/src/.notes.md.tmp"), WriteKind::File(&v3));
    c.quiesce_and_assert_converged(60);

    c.reset_stats();
    fs::rename(bob_src.join(".notes.md.tmp"), bob_src.join("notes.md")).unwrap();
    c.notify_rename(Target::Slave(BOB, "src"), p("/src/.notes.md.tmp"), p("/src/notes.md"));
    c.quiesce_and_assert_converged(60);
    eprintln!("PROBE4 atomic-save synced: {:?}", c.stats);
    assert_eq!(c.stats.bulk_frames, 0, "synced atomic save sent bulk: {:?}", c.stats);
    assert_eq!(c.stats.bulk_bytes, 0, "synced atomic save sent bulk bytes: {:?}", c.stats);
    assert_eq!(c.stats.need_blobs, 0, "synced atomic save requested NeedBlob: {:?}", c.stats);
    assert_eq!(c.stats.blob_offers, 0, "synced atomic save sent BlobOffer: {:?}", c.stats);
    assert_eq!(fs::read(c.central_root.join("src/notes.md")).unwrap(), v3);
    assert_eq!(fs::read(alice_src.join("notes.md")).unwrap(), v3);
    assert!(!c.central_root.join("src/.notes.md.tmp").exists());
    assert!(!alice_src.join(".notes.md.tmp").exists());
    assert!(collect_sidecar_hashes(&bob_src).is_empty());
    c.assert_tmp_empty("review4_probe_atomic_save_no_extra_bulk");
}

// ---- fifth-review probes ----
#[test]
fn review5_probe_master_index_reset_seq_restart() {
    // Simulates a master schema bump / lost index.redb: master_seq restarts from 0 while slaves keep synced_seq.
    let mut c = review_cluster();
    for i in 0..50 { c.local_write(Target::Master, &p(&format!("/src/old{i}.txt")), WriteKind::File(b"x")); }
    for r in 0..300 { c.local_write(Target::Master, &p("/src/churn.txt"), WriteKind::File(format!("r{r}").as_bytes())); }
    c.quiesce_and_assert_converged(40);
    eprintln!("PROBE5 seq before reset {:?}", c.master.as_ref().unwrap().master_seq().ok());
    for node in c.slaves.values_mut() { node.connected = false; node.slave_mut().reset_session_state(); }
    c.network.clear();
    drop(c.master.take());
    drop(c.master_store.take());
    let _ = fs::remove_file(c.sandbox.master_db());
    c.master_store = Some(RedbStorage::open(&c.sandbox.master_db()).unwrap());
    let cfg = LoadedMaster::load(c.sandbox.master_config_path()).unwrap();
    c.master = Some(Master::open(cfg, c.master_store().clone()).unwrap());
    c.record_master_committed();
    c.quiesce_online(20);
    c.connect_slave(ALICE); c.connect_slave(BOB);
    c.quiesce_online(40);
    c.local_write(Target::Master, &p("/src/after_reset.txt"), WriteKind::File(b"new"));
    c.quiesce_online(40);
    let bob = c.slave_checkout_paths(BOB, "src").1;
    let got = fs::read(bob.join("after_reset.txt")).ok();
    eprintln!("PROBE5 master index reset: master_seq {:?}; bob got new file: {:?}; consistency {:?}", c.master.as_ref().unwrap().master_seq().ok(), got.is_some(), c.check_consistency(false).err());
    assert!(got.is_some(), "slave ignored changes after master seq restarted");
    c.check_consistency(false).unwrap();
}

#[test]
fn master_index_reset_preserves_offline_edits_and_conflicts_concurrent_edits() {
    let mut c = review_cluster();
    c.local_write(Target::Master, &p("/src/same.txt"), WriteKind::File(b"same-v1"));
    c.local_write(Target::Master, &p("/src/solo.txt"), WriteKind::File(b"solo-v1"));
    c.local_write(Target::Master, &p("/src/both.txt"), WriteKind::File(b"both-v1"));
    c.local_write(Target::Master, &p("/src/bob_del.txt"), WriteKind::File(b"del-by-bob"));
    c.local_write(Target::Master, &p("/src/master_del.txt"), WriteKind::File(b"del-by-master"));
    c.local_write(Target::Master, &p("/src/master_del_bob_edit.txt"), WriteKind::File(b"doomed-v1"));
    c.quiesce_and_assert_converged(40);

    let epoch_before = c.master_store().master_epoch().unwrap();
    for node in c.slaves.values_mut() { node.connected = false; node.slave_mut().reset_session_state(); }
    c.network.clear();

    // Offline edits on Bob while disconnected:
    let (_, bob_src) = c.slave_checkout_paths(BOB, "src");
    let (_, alice_src) = c.slave_checkout_paths(ALICE, "src");
    fs::write(bob_src.join("solo.txt"), b"bob-solo-v2").unwrap();
    fs::write(bob_src.join("both.txt"), b"bob-both-v2").unwrap();
    fs::remove_file(bob_src.join("bob_del.txt")).unwrap();
    fs::write(bob_src.join("master_del_bob_edit.txt"), b"bob-doomed-edit").unwrap();
    fs::write(bob_src.join("bob_new.txt"), b"bob-brand-new").unwrap();

    // Rebuild master's index.redb (rotating master_epoch and restarting seq from 0)
    // alongside master-side changes on both.txt, master_del*, and master_new.txt.
    drop(c.master.take());
    drop(c.master_store.take());
    let _ = fs::remove_file(c.sandbox.master_db());
    fs::write(c.central_root.join("src/both.txt"), b"master-both-v3").unwrap();
    fs::remove_file(c.central_root.join("src/master_del.txt")).unwrap();
    fs::remove_file(c.central_root.join("src/master_del_bob_edit.txt")).unwrap();
    fs::write(c.central_root.join("src/master_new.txt"), b"master-brand-new").unwrap();

    c.master_store = Some(RedbStorage::open(&c.sandbox.master_db()).unwrap());
    let epoch_after = c.master_store().master_epoch().unwrap();
    assert_ne!(epoch_after, 0);
    assert_ne!(epoch_after, epoch_before);
    let cfg = LoadedMaster::load(c.sandbox.master_config_path()).unwrap();
    c.master = Some(Master::open(cfg, c.master_store().clone()).unwrap());
    c.record_master_committed();

    // Reconnect Alice and Bob and let the cluster converge.
    c.connect_slave(ALICE);
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(80);

    // 1. Bob's solo offline edit pushed cleanly to central & Alice with ZERO conflicts for solo.txt!
    assert_eq!(fs::read(c.central_root.join("src/solo.txt")).unwrap(), b"bob-solo-v2");
    assert_eq!(fs::read(alice_src.join("solo.txt")).unwrap(), b"bob-solo-v2");
    assert_eq!(fs::read(bob_src.join("solo.txt")).unwrap(), b"bob-solo-v2");

    // 2. Concurrent edit on both.txt: master wins live; Bob's edit preserved in .arborsync-conflicts/.
    assert_eq!(fs::read(c.central_root.join("src/both.txt")).unwrap(), b"master-both-v3");
    assert_eq!(fs::read(alice_src.join("both.txt")).unwrap(), b"master-both-v3");
    assert_eq!(fs::read(bob_src.join("both.txt")).unwrap(), b"master-both-v3");

    // 3. Offline delete on Bob propagated cleanly; master deletes removed cleanly (and bob's doomed edit sidecared).
    assert!(!c.central_root.join("src/bob_del.txt").exists());
    assert!(!alice_src.join("bob_del.txt").exists());
    assert!(!c.central_root.join("src/master_del.txt").exists());
    assert!(!bob_src.join("master_del.txt").exists());
    assert!(!c.central_root.join("src/master_del_bob_edit.txt").exists());
    assert!(!bob_src.join("master_del_bob_edit.txt").exists());
    assert_eq!(fs::read(c.central_root.join("src/bob_new.txt")).unwrap(), b"bob-brand-new");
    assert_eq!(fs::read(bob_src.join("master_new.txt")).unwrap(), b"master-brand-new");
    assert_eq!(fs::read(bob_src.join("same.txt")).unwrap(), b"same-v1");

    // Verify exact sidecar set on Bob: ONLY bob-both-v2 and bob-doomed-edit (NO sidecar for solo.txt!).
    let sidecars = collect_sidecar_hashes(&bob_src);
    let h_both = *blake3::hash(b"bob-both-v2").as_bytes();
    let h_doomed = *blake3::hash(b"bob-doomed-edit").as_bytes();
    let h_solo = *blake3::hash(b"bob-solo-v2").as_bytes();
    assert!(sidecars.contains(&ContentHash::from_bytes(h_both)), "missing sidecar for both.txt: {sidecars:?}");
    assert!(sidecars.contains(&ContentHash::from_bytes(h_doomed)), "missing sidecar for master_del_bob_edit.txt: {sidecars:?}");
    assert!(!sidecars.contains(&ContentHash::from_bytes(h_solo)), "solo.txt must not produce a conflict sidecar");
    assert!(collect_sidecar_hashes(&alice_src).is_empty());

    // Both slaves recorded the new master_epoch and caught up to master_seq.
    let mseq = c.master.as_ref().unwrap().master_seq().unwrap();
    let ck_src = CheckoutId::new("src");
    assert_eq!(c.slaves[&ALICE].store().synced_state(&ck_src).unwrap(), (epoch_after, mseq));
    assert_eq!(c.slaves[&BOB].store().synced_state(&ck_src).unwrap(), (epoch_after, mseq));
    c.assert_tmp_empty("master_index_reset_preserves_offline_edits_and_conflicts_concurrent_edits");
}

#[test]
fn review5_probe_fd_rounds() {
    let fds = || fs::read_dir("/proc/self/fd").or_else(|_| fs::read_dir("/dev/fd")).map(|r| r.count()).unwrap_or(0);
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let base = fds();
    let mut seen = vec![];
    for round in 0..4 {
        for i in 0..100 {
            c.local_write(Target::Slave(BOB, "src"), &p(&format!("/src/t/r{round}/o{i:03}.o")), WriteKind::File(format!("o{round}-{i}").as_bytes()));
        }
        c.quiesce_and_assert_converged(60);
        let mid = fds();
        c.local_delete(Target::Slave(BOB, "src"), &p("/src/t"));
        c.quiesce_and_assert_converged(60);
        seen.push((mid, fds()));
    }
    eprintln!("PROBE5 fds: base {base}, per round (after create, after delete) {seen:?}");
}

#[test]
fn review5_probe_fd_peak_storm() {
    use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};
    let stop = Arc::new(AtomicBool::new(false)); let peak = Arc::new(AtomicUsize::new(0));
    let (s2, p2) = (stop.clone(), peak.clone());
    let h = std::thread::spawn(move || { while !s2.load(Ordering::Relaxed) { let n = fs::read_dir("/proc/self/fd").or_else(|_| fs::read_dir("/dev/fd")).map(|r| r.count()).unwrap_or(0); if n > 300 && p2.load(Ordering::Relaxed) < 300 { let mut kinds = std::collections::BTreeMap::<String, usize>::new(); if let Ok(rd) = fs::read_dir("/proc/self/fd") { for e in rd.flatten() { if let Ok(t) = fs::read_link(e.path()) { let s = t.to_string_lossy().to_string(); let k = if s.contains(".part") { "part".into() } else if s.contains(".arborsync-tmp") { "tmp-other".into() } else if s.contains("/central/") || s.contains("/checkouts/") { format!("tree:{}", s.rsplit('.').next().unwrap_or("")) } else { s.split('/').take(3).collect::<Vec<_>>().join("/") }; *kinds.entry(k).or_default() += 1; } } } eprintln!("PROBE5 fd kinds at {n}: {kinds:?}"); } p2.fetch_max(n, Ordering::Relaxed); std::thread::sleep(Duration::from_micros(200)); } });
    let mut c = review_cluster();
    c.quiesce_and_assert_converged(20);
    let mut last = String::new();
    for n in [100usize, 400, 1200] {
        peak.store(0, Ordering::Relaxed);
        for i in 0..n { c.local_write(Target::Slave(BOB, "src"), &p(&format!("/src/s{n}/o{i:04}.o")), WriteKind::File(format!("o{i}").as_bytes())); }
        c.local_delete(Target::Slave(BOB, "src"), &p("/src/s{n}"));
        c.quiesce_and_assert_converged(120);
        let pk = peak.load(Ordering::Relaxed);
        last.push_str(&format!(" n={n}: peak fds {pk}"));
        assert!(pk < 150, "FD peak for n={n} exceeded bound 150: {pk}");
    }
    stop.store(true, Ordering::Relaxed); h.join().unwrap();
    eprintln!("PROBE5 fd peak:{last}");
}

fn reload_master_ignores(c: &mut ChaosCluster, patterns: &[&str]) -> Vec<[u8; 32]> {
    let mut cfg = arborsync_core::config::MasterConfig::from_toml(
        &fs::read_to_string(c.sandbox.master_config_path()).unwrap(),
    ).unwrap();
    cfg.ignore = patterns.iter().map(|s| (*s).into()).collect();
    fs::write(c.sandbox.master_config_path(), cfg.to_toml().unwrap()).unwrap();
    let loaded = LoadedMaster::load(c.sandbox.master_config_path()).unwrap();
    let plan = c.master_mut().reload(loaded).unwrap();
    c.drain_master_outboxes();
    plan.drop_peers
}

fn reload_slave_checkout_ignores(c: &mut ChaosCluster, peer: [u8; 32], ck_id: &str, patterns: &[&str]) -> bool {
    let id = c.slaves[&peer].id.clone();
    let cfg_path = c.sandbox.slave_root(&id).join("slave.toml");
    let mut cfg = arborsync_core::config::SlaveConfig::from_toml(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg.checkouts.iter_mut().find(|ck| ck.id == ck_id).unwrap().ignore = patterns.iter().map(|s| (*s).into()).collect();
    fs::write(&cfg_path, cfg.to_toml().unwrap()).unwrap();
    let loaded = LoadedSlave::load(&cfg_path).unwrap();
    c.slaves.get_mut(&peer).unwrap().slave_mut().reload(loaded).unwrap().resubscribe
}

#[test]
fn ignore_rules_prevent_indexing_sync_and_commits_in_both_directions() {
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("dev-alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("dev-bob", BOB, &["/src"], &[("src", "/src")]),
        ],
        StoreMode::InMemory,
    );
    let _ = reload_master_ignores(&mut c, &[".DS_Store", "._*", "*.swp", "*~", "node_modules/", "/src/dist/"]);
    c.connect_all();
    c.quiesce_and_assert_converged(30);

    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    let bob_src = c.slave_checkout_paths(BOB, "src").1;

    // Ignored paths created on master NEVER reach slaves; tracked file syncs normally.
    c.local_write(Target::Master, &p("/src/keep.txt"), WriteKind::File(b"synced"));
    c.local_write(Target::Master, &p("/src/.DS_Store"), WriteKind::File(b"finder"));
    c.local_write(Target::Master, &p("/src/._resource"), WriteKind::File(b"appledouble"));
    c.local_write(Target::Master, &p("/src/node_modules/pkg/index.js"), WriteKind::File(b"m-nm"));
    c.local_write(Target::Master, &p("/src/dist/app.js"), WriteKind::File(b"m-dist"));

    // Ignored paths created on Alice NEVER reach master or Bob.
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/from-alice.txt"), WriteKind::File(b"alice-ok"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/notes.swp"), WriteKind::File(b"vim-swap"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/backup~"), WriteKind::File(b"tilde"));
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/node_modules/leftpad/a.js"), WriteKind::File(b"a-nm"));

    c.quiesce_and_assert_converged(40);

    // Tracked files synced everywhere.
    assert_eq!(fs::read(alice_src.join("keep.txt")).unwrap(), b"synced");
    assert_eq!(fs::read(bob_src.join("from-alice.txt")).unwrap(), b"alice-ok");

    // Master-created ignored files remain on master disk, NEVER indexed, NEVER synced to Alice/Bob.
    assert!(c.central_root.join("src/.DS_Store").is_file());
    assert!(c.central_root.join("src/node_modules/pkg/index.js").is_file());
    assert!(c.central_root.join("src/dist/app.js").is_file());
    assert!(!alice_src.join(".DS_Store").exists());
    assert!(!alice_src.join("._resource").exists());
    assert!(!alice_src.join("node_modules/pkg/index.js").exists());
    assert!(!alice_src.join("dist/app.js").exists());
    assert!(!bob_src.join("node_modules").exists());

    // Alice-created ignored files remain on Alice disk, NEVER indexed, NEVER synced to master/Bob.
    assert!(alice_src.join("notes.swp").is_file());
    assert!(alice_src.join("backup~").is_file());
    assert!(alice_src.join("node_modules/leftpad/a.js").is_file());
    assert!(!c.central_root.join("src/notes.swp").exists());
    assert!(!c.central_root.join("src/backup~").exists());
    assert!(!c.central_root.join("src/node_modules/leftpad").exists());
    assert!(!bob_src.join("notes.swp").exists());

    // Forged direct Commit targeting an ignored path is rejected with TransferFailure::Ignored.
    let forged = commit_create("src", "/src/forged.swp", file_meta(b"nope"));
    match c.master_mut().handle(ALICE, forged).unwrap() {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::Ignored),
            ..
        })) => {}
        other => panic!("expected TransferFailure::Ignored, got {other:?}"),
    }
    assert!(!c.central_root.join("src/forged.swp").exists());
    assert!(c.master().meta(&p("/src/forged.swp")).unwrap().is_none());
}

#[test]
fn master_reload_adding_and_removing_ignore_untracks_without_deleting_and_resumes_sync() {
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("dev-alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("dev-bob", BOB, &["/src"], &[("src", "/src")]),
        ],
        StoreMode::InMemory,
    );
    c.connect_all();

    // 1. Sync node_modules/ while it is NOT ignored.
    c.local_write(Target::Master, &p("/src/keep.txt"), WriteKind::File(b"v1"));
    c.local_write(Target::Master, &p("/src/node_modules/pkg/a.js"), WriteKind::File(b"pkg-v1"));
    c.quiesce_and_assert_converged(40);

    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    assert_eq!(fs::read(alice_src.join("node_modules/pkg/a.js")).unwrap(), b"pkg-v1");
    assert_eq!(fs::read(bob_src.join("node_modules/pkg/a.js")).unwrap(), b"pkg-v1");

    // Take Bob offline BEFORE reload so we also verify truncated-snapshot recovery after GC!
    c.disconnect_slave(BOB);
    let seq_before = c.master().master_seq().unwrap();

    // 2. Add node_modules/ to master ignore list via reload.
    let dropped = reload_master_ignores(&mut c, &[".DS_Store", "node_modules/"]);
    assert!(dropped.contains(&ALICE));

    // Master MUST emit ChangeKind::Untracked (NOT Deleted) and keep files on disk untouched!
    let page = c.master_store()
        .read_changes_since(&p("/src"), seq_before, None, arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES)
        .unwrap();
    assert!(
        page.entries.iter().any(|e| e.path == p("/src/node_modules/pkg/a.js")
            && e.kind == arborsync_core::protocol::ChangeKind::Untracked),
        "expected ChangeKind::Untracked for /src/node_modules/pkg/a.js, got {:?}",
        page.entries
    );
    assert!(c.central_root.join("src/node_modules/pkg/a.js").is_file());
    assert!(c.master().meta(&p("/src/node_modules")).unwrap().is_none());
    assert!(c.master().meta(&p("/src/node_modules/pkg/a.js")).unwrap().is_none());

    // Deliver ChangeKind::Untracked directly to already-connected Alice BEFORE reconnect!
    c.drain_queue_fifo(200);
    assert_eq!(fs::read(alice_src.join("node_modules/pkg/a.js")).unwrap(), b"pkg-v1");
    assert!(c.slaves[&ALICE].slave().meta("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());
    assert!(c.slaves[&ALICE].slave().last_synced("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());

    // Reconnect Alice (simulating daemon closing dropped sessions on ignore reload so SubscribeAck updates ignores).
    for peer in dropped {
        c.disconnect_slave(peer);
        c.connect_slave(peer);
    }
    c.quiesce_online(40);

    // Alice keeps node_modules/ on disk untouched, drops META and LAST_SYNCED, and stops syncing it!
    assert_eq!(fs::read(alice_src.join("node_modules/pkg/a.js")).unwrap(), b"pkg-v1");
    assert!(c.slaves[&ALICE].slave().meta("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());
    assert!(c.slaves[&ALICE].slave().last_synced("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());

    // Further edits inside node_modules/ on Alice and Master do NOT cross over.
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/node_modules/pkg/a.js"), WriteKind::File(b"alice-local-edit"));
    c.local_write(Target::Master, &p("/src/node_modules/pkg/master-only.js"), WriteKind::File(b"master-only"));
    c.local_write(Target::Master, &p("/src/keep.txt"), WriteKind::File(b"v2"));
    c.quiesce_online(40);
    assert_eq!(fs::read(alice_src.join("keep.txt")).unwrap(), b"v2");
    assert_eq!(fs::read(c.central_root.join("src/node_modules/pkg/a.js")).unwrap(), b"pkg-v1");
    assert!(!alice_src.join("node_modules/pkg/master-only.js").exists());

    // Rule 5 store lifecycle: GC reclaims all Untracked markers (TOMBSTONES & TOMBSTONES_BY_SEQ -> 0).
    let mseq_now = c.master().master_seq().unwrap();
    let gc_removed = c.master_store().gc_tombstones(mseq_now, 0, u64::MAX).unwrap();
    assert!(gc_removed >= 3, "expected >=3 untracked markers reclaimed, got {gc_removed}");
    assert_eq!(c.master_store().tombstone_seq(&p("/src/node_modules/pkg/a.js")).unwrap(), None);

    // Offline Bob reconnects AFTER GC (truncated -> full snapshot): MUST NOT delete Bob's node_modules/!
    c.connect_slave(BOB);
    c.quiesce_and_assert_converged(50);
    assert_eq!(fs::read(bob_src.join("keep.txt")).unwrap(), b"v2");
    assert_eq!(fs::read(bob_src.join("node_modules/pkg/a.js")).unwrap(), b"pkg-v1");
    assert!(c.slaves[&BOB].slave().meta("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());
    assert!(c.slaves[&BOB].slave().last_synced("src", &p("/src/node_modules/pkg/a.js")).unwrap().is_none());

    // 3. Remove node_modules/ from master's ignore list -> resumes syncing everywhere!
    let dropped2 = reload_master_ignores(&mut c, &[".DS_Store"]);
    for peer in dropped2 {
        c.disconnect_slave(peer);
        c.connect_slave(peer);
    }
    c.quiesce_and_assert_converged(60);
    assert_eq!(fs::read(alice_src.join("node_modules/pkg/master-only.js")).unwrap(), b"master-only");
    assert_eq!(fs::read(bob_src.join("node_modules/pkg/master-only.js")).unwrap(), b"master-only");
    c.local_write(Target::Slave(ALICE, "src"), &p("/src/node_modules/pkg/resumed.js"), WriteKind::File(b"resumed"));
    c.quiesce_and_assert_converged(40);
    assert_eq!(fs::read(c.central_root.join("src/node_modules/pkg/resumed.js")).unwrap(), b"resumed");
    assert_eq!(fs::read(bob_src.join("node_modules/pkg/resumed.js")).unwrap(), b"resumed");
}

#[test]
fn slave_local_ignore_preserves_existing_local_copy_and_skips_missing_central_files() {
    let mut c = ChaosCluster::new(
        vec![
            SlaveSpec::new("dev-alice", ALICE, &["/src"], &[("src", "/src")]),
            SlaveSpec::new("dev-bob", BOB, &["/src"], &[("src", "/src")]),
        ],
        StoreMode::InMemory,
    );
    // Configure Alice with local ignore for `local-skip/` and anchored `/root-only.bin` BEFORE connecting.
    let _ = reload_slave_checkout_ignores(&mut c, ALICE, "src", &["local-skip/", "/root-only.bin"]);

    // Central has BOTH a file missing on Alice (`local-skip/missing.txt` & `root-only.bin`)
    // AND a file that already exists on Alice's disk (`local-skip/existing.txt`).
    let alice_src = c.slave_checkout_paths(ALICE, "src").1;
    let bob_src = c.slave_checkout_paths(BOB, "src").1;
    fs::create_dir_all(alice_src.join("local-skip")).unwrap();
    fs::write(alice_src.join("local-skip/existing.txt"), b"alice-private").unwrap();

    c.local_write(Target::Master, &p("/src/shared.txt"), WriteKind::File(b"shared-v1"));
    c.local_write(Target::Master, &p("/src/local-skip/missing.txt"), WriteKind::File(b"central-missing"));
    c.local_write(Target::Master, &p("/src/local-skip/existing.txt"), WriteKind::File(b"central-existing"));
    c.local_write(Target::Master, &p("/src/root-only.bin"), WriteKind::File(b"central-root-only"));
    c.local_write(Target::Master, &p("/src/nested/root-only.bin"), WriteKind::File(b"nested-not-ignored"));

    c.connect_all();
    c.quiesce_and_assert_converged(50);

    // Bob (no local ignores) gets everything!
    assert_eq!(fs::read(bob_src.join("shared.txt")).unwrap(), b"shared-v1");
    assert_eq!(fs::read(bob_src.join("local-skip/missing.txt")).unwrap(), b"central-missing");
    assert_eq!(fs::read(bob_src.join("local-skip/existing.txt")).unwrap(), b"central-existing");
    assert_eq!(fs::read(bob_src.join("root-only.bin")).unwrap(), b"central-root-only");
    assert_eq!(fs::read(bob_src.join("nested/root-only.bin")).unwrap(), b"nested-not-ignored");

    // Alice gets shared + nested/root-only.bin, NEVER creates missing ignored files, and keeps existing local copy!
    assert_eq!(fs::read(alice_src.join("shared.txt")).unwrap(), b"shared-v1");
    assert_eq!(fs::read(alice_src.join("nested/root-only.bin")).unwrap(), b"nested-not-ignored");
    assert!(!alice_src.join("local-skip/missing.txt").exists());
    assert!(!alice_src.join("root-only.bin").exists());
    assert_eq!(fs::read(alice_src.join("local-skip/existing.txt")).unwrap(), b"alice-private");
    assert!(c.slaves[&ALICE].slave().meta("src", &p("/src/local-skip/existing.txt")).unwrap().is_none());
    assert!(c.slaves[&ALICE].slave().last_synced("src", &p("/src/local-skip/existing.txt")).unwrap().is_none());

    // Master deleting `/src/local-skip/existing.txt` MUST NOT delete Alice's local copy!
    c.local_delete(Target::Master, &p("/src/local-skip/existing.txt"));
    c.quiesce_and_assert_converged(40);
    assert!(!bob_src.join("local-skip/existing.txt").exists());
    assert_eq!(fs::read(alice_src.join("local-skip/existing.txt")).unwrap(), b"alice-private");

    // Also verify adding a local ignore on Alice AFTER a file has already synced (via Slave::reload).
    c.local_write(Target::Master, &p("/src/became-local/doc.txt"), WriteKind::File(b"synced-before-ignore"));
    c.quiesce_and_assert_converged(40);
    assert_eq!(fs::read(alice_src.join("became-local/doc.txt")).unwrap(), b"synced-before-ignore");
    let resub_add = reload_slave_checkout_ignores(&mut c, ALICE, "src", &["local-skip/", "/root-only.bin", "became-local/"]);
    assert!(!resub_add);
    assert_eq!(fs::read(alice_src.join("became-local/doc.txt")).unwrap(), b"synced-before-ignore");
    assert!(c.slaves[&ALICE].slave().meta("src", &p("/src/became-local/doc.txt")).unwrap().is_none());
    assert!(c.slaves[&ALICE].slave().last_synced("src", &p("/src/became-local/doc.txt")).unwrap().is_none());
    c.local_delete(Target::Master, &p("/src/became-local/doc.txt"));
    c.quiesce_and_assert_converged(40);
    assert!(!bob_src.join("became-local/doc.txt").exists());
    assert_eq!(fs::read(alice_src.join("became-local/doc.txt")).unwrap(), b"synced-before-ignore");

    // Removing Alice's local ignore on reload resubscribes and pulls previously skipped central files!
    let resub = reload_slave_checkout_ignores(&mut c, ALICE, "src", &[]);
    assert!(resub);
    c.disconnect_slave(ALICE);
    c.connect_slave(ALICE);
    c.quiesce_and_assert_converged(60);
    assert_eq!(fs::read(alice_src.join("local-skip/missing.txt")).unwrap(), b"central-missing");
    assert_eq!(fs::read(alice_src.join("root-only.bin")).unwrap(), b"central-root-only");
    assert_eq!(fs::read(c.central_root.join("src/local-skip/existing.txt")).unwrap(), b"alice-private");
    assert_eq!(fs::read(c.central_root.join("src/became-local/doc.txt")).unwrap(), b"synced-before-ignore");
}

#[test]
fn safe_mode_plan_omits_ignored_and_untracked_paths() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    fs::create_dir_all(sandbox.central_root().join("src/node_modules/pkg")).unwrap();
    fs::write(sandbox.central_root().join("src/keep.txt"), b"central-keep").unwrap();
    fs::write(sandbox.central_root().join("src/local-skip.tmp"), b"central-skip").unwrap();
    fs::write(sandbox.central_root().join("src/node_modules/pkg/a.js"), b"nm").unwrap();
    fs::write(local.join(".DS_Store"), b"finder").unwrap();
    fs::write(local.join("local-only.swp"), b"swap").unwrap();

    let m_cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let mut m_cfg = arborsync_core::config::MasterConfig::from_toml(&fs::read_to_string(&m_cfg_path).unwrap()).unwrap();
    m_cfg.ignore = vec![".DS_Store".into(), "*.swp".into(), "node_modules/".into()];
    fs::write(&m_cfg_path, m_cfg.to_toml().unwrap()).unwrap();
    let mut master = Master::open(LoadedMaster::load(&m_cfg_path).unwrap(), RedbStorage::in_memory().unwrap()).unwrap();

    let s_cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![arborsync_core::config::CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
            ignore: vec!["*.tmp".into()],
        }],
        vec![arborsync_core::keys::format_hex_key(&arborsync_core::test_support::MASTER_PIN)],
    );
    let mut slave = Slave::open_with_mode(LoadedSlave::load(&s_cfg_path).unwrap(), RedbStorage::in_memory().unwrap(), true).unwrap();

    let sub = slave.subscribe();
    let MasterReply::Send(ack) = master.handle(ALICE, sub).unwrap() else { panic!("expected ack"); };
    let SlaveReply::Send(mut to_master) = slave.handle(ack).unwrap() else { panic!("expected GetChanges"); };
    while let Some(msg) = to_master.pop() {
        let MasterReply::Send(resp) = master.handle(ALICE, msg).unwrap() else { continue };
        let SlaveReply::Send(next) = slave.handle(resp).unwrap() else { break };
        to_master.extend(next);
    }
    assert!(slave.safe_plans_ready());
    let plans = slave.plans(Some("src"));
    assert_eq!(plans.len(), 1);
    let planned_paths: Vec<&str> = plans[0].entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(planned_paths, vec!["/src/keep.txt"]);
}
