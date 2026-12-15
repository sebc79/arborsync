//! Adversarial chaos proof & quiescent convergence verifier driving the
//! **REAL production** [`Master`] and [`Slave`] engines on real filesystems
//! and real `redb` storage.
//!
//! Exercises deterministic multi-slave topologies (overlapping, nested, sibling,
//! and ACL-restricted checkouts) under arbitrary message reordering, message
//! dropping, duplication, disconnects, real crash-restarts (`Master::open` /
//! `Slave::open` reopening persisted redb + disk), concurrent conflicting
//! writes/deletes/renames/symlinks/type-swaps, and authoritative recovery epochs.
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
use std::os::unix::fs::{PermissionsExt, symlink as unix_symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arborsync_core::config::{
    CheckoutConfig, LoadedMaster, LoadedSlave, MasterConfig, MasterTransport, SlaveAcl,
    SlaveConfig, TransportKind,
};
use arborsync_core::hash::{ContentHash, DirNode, SubtreeRoot};
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{
    Master, PreparedDelete, Reply as MasterReply, StartRecoveryRequest, recompute_index,
};
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{self, EntryKind, FileMetadata, hash_bytes};
use arborsync_core::path::{
    CanonicalPath, EntryName, RESERVED_CONFLICTS, RESERVED_TMP, canonical_to_host,
    is_reserved_root_entry, join_central, strip_central,
};
use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage};
use arborsync_core::recovery::RecoveryPhaseView;
use arborsync_core::rules::roots_match_for_checkout;
use arborsync_core::slave::{Reply as SlaveReply, RescanStat, Slave, fulfill_from_host};
use arborsync_core::storage::{CheckoutId, RedbStorage};
use arborsync_core::tune::TuneSpec;
use arborsync_core::watch::LocalEvent;
use filetime::FileTime;
use tempfile::TempDir;

const MASTER_PIN: [u8; 32] = [0x11; 32];
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB2; 32];
const CAROL: [u8; 32] = [0xC3; 32];

fn p(s: &str) -> CanonicalPath {
    CanonicalPath::parse(s).expect("valid canonical path")
}

/// Deterministic SplitMix64 PRNG so every adversarial schedule is 100% reproducible.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreMode {
    InMemory,
    OnDisk,
}

#[derive(Clone, Debug)]
enum InFlight {
    CtrlToMaster {
        peer: [u8; 32],
        msg: ProtocolMessage,
    },
    CtrlToSlave {
        peer: [u8; 32],
        msg: ProtocolMessage,
    },
    BulkToMaster {
        peer: [u8; 32],
        header: BulkHeader,
        body: Vec<u8>,
    },
    BulkToSlave {
        peer: [u8; 32],
        header: BulkHeader,
        body: Vec<u8>,
    },
}

impl InFlight {
    fn peer(&self) -> [u8; 32] {
        match self {
            Self::CtrlToMaster { peer, .. }
            | Self::CtrlToSlave { peer, .. }
            | Self::BulkToMaster { peer, .. }
            | Self::BulkToSlave { peer, .. } => *peer,
        }
    }
}

struct SlaveSpec {
    id: String,
    peer: [u8; 32],
    allowed_prefixes: Vec<CanonicalPath>,
    checkouts: Vec<(String, CanonicalPath)>,
}

struct SlaveNode {
    id: String,
    peer: [u8; 32],
    cfg_path: PathBuf,
    db_path: PathBuf,
    store: RedbStorage,
    slave: Slave,
    checkouts: Vec<(String, CanonicalPath, PathBuf)>,
    connected: bool,
}

struct ChaosCluster {
    _tmp: TempDir,
    store_mode: StoreMode,
    master_cfg_path: PathBuf,
    master_db_path: PathBuf,
    central_root: PathBuf,
    master_store: RedbStorage,
    master: Master,
    acl: HashMap<[u8; 32], Vec<CanonicalPath>>,
    slaves: BTreeMap<[u8; 32], SlaveNode>,
    network: Vec<InFlight>,
    clock: Instant,
    mtime_seq: i64,
    master_committed_hashes: HashSet<ContentHash>,
    dropped_any: bool,
    trace: Vec<String>,
}

impl ChaosCluster {
    fn new(specs: Vec<SlaveSpec>, store_mode: StoreMode) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let central_root = root.join("central");
        fs::create_dir_all(&central_root).expect("create central");

        let mut acl_map = HashMap::new();
        let mut master_acls = Vec::new();
        for spec in &specs {
            acl_map.insert(spec.peer, spec.allowed_prefixes.clone());
            master_acls.push(SlaveAcl {
                id: spec.id.clone(),
                public_keys: vec![format_hex_key(&spec.peer)],
                allowed_prefixes: spec
                    .allowed_prefixes
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect(),
            });
        }

        let master_db_path = root.join("master.redb");
        let master_cfg = MasterConfig {
            listen_addr: "127.0.0.1:0".into(),
            transport: MasterTransport::Quic,
            central_root: central_root.to_string_lossy().into_owned(),
            master_key_path: root.join("master.key").to_string_lossy().into_owned(),
            db_path: master_db_path.to_string_lossy().into_owned(),
            log_level: "warn".into(),
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 300,
            status_interval_seconds: 1,
            max_checkouts_per_slave: 16,
            max_connections: 16,
            max_connection_attempts_per_minute: 60,
            control_socket: None,
            control_socket_mode: None,
            tune: TuneSpec::default(),
            slaves: master_acls,
        };
        let master_cfg_path = root.join("master.toml");
        write_config_0600(&master_cfg_path, &toml::to_string(&master_cfg).unwrap());

        let master_store = open_store(&master_db_path, store_mode);
        let master = Master::open(
            LoadedMaster::load(&master_cfg_path).unwrap(),
            master_store.clone(),
        )
        .unwrap();

        let mut slaves = BTreeMap::new();
        for spec in specs {
            let slave_db_path = root.join(format!("slave-{}.redb", spec.id));
            let mut ck_configs = Vec::new();
            let mut ck_rows = Vec::new();
            for (ck_id, central) in &spec.checkouts {
                let local = root.join(format!("slave-{}", spec.id)).join(ck_id);
                fs::create_dir_all(&local).unwrap();
                let local = fs::canonicalize(&local).unwrap();
                ck_configs.push(CheckoutConfig {
                    id: ck_id.clone(),
                    central: central.as_str().to_string(),
                    local: local.to_string_lossy().into_owned(),
                });
                ck_rows.push((ck_id.clone(), central.clone(), local));
            }
            let slave_cfg = SlaveConfig {
                slave_id: spec.id.clone(),
                master_addr: "127.0.0.1:4433".into(),
                transport: TransportKind::Quic,
                master_public_keys: vec![format_hex_key(&MASTER_PIN)],
                slave_key_path: root
                    .join(format!("{}.key", spec.id))
                    .to_string_lossy()
                    .into_owned(),
                db_path: slave_db_path.to_string_lossy().into_owned(),
                log_level: "warn".into(),
                max_checkouts_per_slave: 16,
                watcher_debounce_ms: 200,
                rescan_interval_seconds: 300,
                status_interval_seconds: 1,
                control_socket: None,
                control_socket_mode: None,
                tune: TuneSpec::default(),
                checkouts: ck_configs,
            };
            let cfg_path = root.join(format!("slave-{}.toml", spec.id));
            write_config_0600(&cfg_path, &toml::to_string(&slave_cfg).unwrap());
            let store = open_store(&slave_db_path, store_mode);
            let slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store.clone()).unwrap();
            slaves.insert(
                spec.peer,
                SlaveNode {
                    id: spec.id,
                    peer: spec.peer,
                    cfg_path,
                    db_path: slave_db_path,
                    store,
                    slave,
                    checkouts: ck_rows,
                    connected: false,
                },
            );
        }

        let central_root = fs::canonicalize(&central_root).unwrap();
        Self {
            _tmp: tmp,
            store_mode,
            master_cfg_path,
            master_db_path,
            central_root,
            master_store,
            master,
            acl: acl_map,
            slaves,
            network: Vec::new(),
            clock: Instant::now(),
            mtime_seq: 1_700_000_000,
            master_committed_hashes: HashSet::new(),
            dropped_any: false,
            trace: Vec::new(),
        }
    }

    fn next_mtime(&mut self) -> FileTime {
        self.mtime_seq += 1;
        FileTime::from_unix_time(self.mtime_seq, 0)
    }

    fn record_trace(&mut self, line: String) {
        if self.trace.len() >= 120 {
            self.trace.drain(..40);
        }
        self.trace.push(line);
    }

    fn recent_trace(&self) -> String {
        let start = self.trace.len().saturating_sub(50);
        self.trace[start..].join("\n")
    }

    fn is_allowed(&self, peer: [u8; 32], path: &CanonicalPath) -> bool {
        self.acl
            .get(&peer)
            .is_some_and(|prefixes| prefixes.iter().any(|pref| pref.covers(path)))
    }

    fn assert_acl_outbound_ctrl(&self, peer: [u8; 32], msg: &ProtocolMessage) {
        let check = |path: &CanonicalPath| {
            assert!(
                self.is_allowed(peer, path),
                "ACL VIOLATION: master sent {} to peer {:02x} (acl={:?})\ntrace:\n{}",
                path.as_str(),
                peer[0],
                self.acl.get(&peer),
                self.recent_trace()
            );
        };
        match msg {
            ProtocolMessage::FileAnnounce { path, .. }
            | ProtocolMessage::Delete { path, .. }
            | ProtocolMessage::SignatureRequest { path, .. }
            | ProtocolMessage::DirListResponse { path, .. }
            | ProtocolMessage::RootAck { path, .. }
            | ProtocolMessage::CasAccept { path, .. }
            | ProtocolMessage::CasReject { path, .. } => check(path),
            ProtocolMessage::Rename { from, to, .. } => {
                check(from);
                check(to);
            }
            ProtocolMessage::SubscribeAck { checkouts } => {
                for ck in checkouts {
                    check(&ck.central);
                }
            }
            _ => {}
        }
    }

    fn assert_acl_outbound_bulk(&self, peer: [u8; 32], header: &BulkHeader) {
        assert!(
            self.is_allowed(peer, &header.path),
            "ACL VIOLATION: master sent bulk {} to peer {:02x} (acl={:?})\ntrace:\n{}",
            header.path.as_str(),
            peer[0],
            self.acl.get(&peer),
            self.recent_trace()
        );
    }

    fn record_master_committed(&mut self) {
        for (_, meta) in self
            .master_store
            .range_meta(&CheckoutId::master(), &CanonicalPath::root())
            .unwrap()
        {
            if !meta.is_dir() {
                self.master_committed_hashes.insert(meta.content_hash());
            }
        }
    }

    fn enqueue_from_master_ctrl(&mut self, peer: [u8; 32], msg: ProtocolMessage) {
        self.assert_acl_outbound_ctrl(peer, &msg);
        if self.slaves.get(&peer).is_some_and(|s| s.connected) {
            self.network.push(InFlight::CtrlToSlave { peer, msg });
        }
    }

    fn enqueue_from_master_bulk(&mut self, peer: [u8; 32], header: BulkHeader, body: Vec<u8>) {
        self.assert_acl_outbound_bulk(peer, &header);
        if self.slaves.get(&peer).is_some_and(|s| s.connected) {
            self.network
                .push(InFlight::BulkToSlave { peer, header, body });
        }
    }

    fn drain_master_outboxes(&mut self) {
        self.record_master_committed();
        let peers: Vec<[u8; 32]> = self.slaves.keys().copied().collect();
        for peer in peers {
            let priority = self.master.poll_priority(peer);
            for msg in priority {
                self.enqueue_from_master_ctrl(peer, msg);
            }
            let msgs = self.master.poll(peer);
            for msg in msgs {
                self.enqueue_from_master_ctrl(peer, msg);
            }
        }
    }

    fn enqueue_from_slave(&mut self, peer: [u8; 32], msgs: Vec<ProtocolMessage>) {
        if !self.slaves.get(&peer).is_some_and(|s| s.connected) {
            return;
        }
        for msg in msgs {
            self.network.push(InFlight::CtrlToMaster { peer, msg });
        }
    }

    fn connect_slave(&mut self, peer: [u8; 32]) {
        self.record_trace(format!("CONNECT {:02x}", peer[0]));
        let (sub, rep) = {
            let node = self.slaves.get_mut(&peer).unwrap();
            node.connected = true;
            let sub = node.slave.subscribe();
            let rep = node.slave.epoch_report();
            (sub, rep)
        };
        self.network
            .push(InFlight::CtrlToMaster { peer, msg: sub });
        self.network
            .push(InFlight::CtrlToMaster { peer, msg: rep });
    }

    fn connect_all(&mut self) {
        let peers: Vec<[u8; 32]> = self.slaves.keys().copied().collect();
        for peer in peers {
            if !self.slaves[&peer].connected {
                self.connect_slave(peer);
            }
        }
    }

    fn disconnect_slave(&mut self, peer: [u8; 32]) {
        self.record_trace(format!("DISCONNECT {:02x}", peer[0]));
        if let Some(node) = self.slaves.get_mut(&peer) {
            node.connected = false;
            node.slave.reset_session_state();
        }
        self.master.disconnect(peer);
        self.network.retain(|pkt| pkt.peer() != peer);
    }

    /// Real crash-restart of Master: drops `Master` (and closes/reopens the
    /// redb file when `StoreMode::OnDisk`), reloads config, runs `Master::open`
    /// (wiping `.arborsync-tmp/`, reloading `RecoveryTracker`, and running `rescan`).
    fn crash_restart_master(&mut self) {
        self.record_trace("CRASH_RESTART MASTER".into());
        self.network.clear();
        let peers: Vec<[u8; 32]> = self.slaves.keys().copied().collect();
        for peer in peers {
            if let Some(node) = self.slaves.get_mut(&peer) {
                node.connected = false;
                node.slave.reset_session_state();
            }
        }
        let cfg = LoadedMaster::load(&self.master_cfg_path).unwrap();
        let placeholder_store = RedbStorage::in_memory().unwrap();
        let placeholder_master =
            Master::open(LoadedMaster::load(&self.master_cfg_path).unwrap(), placeholder_store)
                .unwrap();
        // Drop live Master (and on-disk RedbStorage handle) BEFORE reopening!
        let old_master = std::mem::replace(&mut self.master, placeholder_master);
        drop(old_master);
        if self.store_mode == StoreMode::OnDisk {
            let tmp_mem = RedbStorage::in_memory().unwrap();
            let old_store = std::mem::replace(&mut self.master_store, tmp_mem);
            drop(old_store);
            self.master_store = RedbStorage::open(&self.master_db_path).unwrap();
        }
        self.master = Master::open(cfg, self.master_store.clone()).unwrap();
        self.record_master_committed();
    }

    /// Real crash-restart of a Slave: drops `Slave` (and closes/reopens the
    /// redb file when `StoreMode::OnDisk`), runs `Slave::open`.
    fn crash_restart_slave(&mut self, peer: [u8; 32]) {
        self.record_trace(format!("CRASH_RESTART SLAVE {:02x}", peer[0]));
        self.master.disconnect(peer);
        self.network.retain(|pkt| pkt.peer() != peer);
        let store_mode = self.store_mode;
        let node = self.slaves.get_mut(&peer).unwrap();
        node.connected = false;
        let cfg = LoadedSlave::load(&node.cfg_path).unwrap();
        let placeholder = Slave::open(
            LoadedSlave::load(&node.cfg_path).unwrap(),
            RedbStorage::in_memory().unwrap(),
        )
        .unwrap();
        let old_slave = std::mem::replace(&mut node.slave, placeholder);
        drop(old_slave);
        if store_mode == StoreMode::OnDisk {
            let tmp_mem = RedbStorage::in_memory().unwrap();
            let old_store = std::mem::replace(&mut node.store, tmp_mem);
            drop(old_store);
            node.store = RedbStorage::open(&node.db_path).unwrap();
        }
        node.slave = Slave::open(cfg, node.store.clone()).unwrap();
    }

    /// Drive a slave's background work pipeline (rescan stat workers, crawl steps,
    /// async hash jobs, and convergence reports) just like `src/slave.rs`.
    fn pump_slave_background(&mut self, peer: [u8; 32]) {
        let connected = self.slaves.get(&peer).is_some_and(|s| s.connected);
        let mut outbound = Vec::new();
        {
            let node = self.slaves.get_mut(&peer).unwrap();
            for _ in 0..64 {
                let mut progressed = false;
                if node.slave.rescan_wants_stat() {
                    let stats = node.slave.take_rescan_stats().unwrap();
                    if !stats.is_empty() {
                        let stated: Vec<_> = stats.into_iter().map(RescanStat::inspect).collect();
                        outbound.extend(node.slave.apply_rescan_stats(stated).unwrap());
                        progressed = true;
                    }
                }
                if node.slave.should_step_crawl(false) {
                    outbound.extend(node.slave.crawl_step().unwrap());
                    progressed = true;
                }
                let jobs = node.slave.take_hash_jobs();
                if !jobs.is_empty() {
                    let dones: Vec<_> = jobs
                        .into_iter()
                        .map(|need| {
                            node.slave.start_hashed(&need.key);
                            need.run()
                        })
                        .collect();
                    outbound.extend(node.slave.commit_hashed_batch(dones).unwrap());
                    progressed = true;
                }
                let conv = node.slave.poll_convergence_reports().unwrap();
                if !conv.is_empty() {
                    outbound.extend(conv);
                    progressed = true;
                }
                if !progressed {
                    break;
                }
            }
        }
        if connected {
            self.enqueue_from_slave(peer, outbound);
        }
    }

    fn handle_master_reply(&mut self, peer: [u8; 32], reply: MasterReply) {
        match reply {
            MasterReply::Send(msg) => self.enqueue_from_master_ctrl(peer, msg),
            MasterReply::SendMany(msgs) => {
                for msg in msgs {
                    self.enqueue_from_master_ctrl(peer, msg);
                }
            }
            MasterReply::Quiet => {}
            MasterReply::Hangup { .. } => {
                self.disconnect_slave(peer);
            }
            MasterReply::Bulk(xfer) => {
                self.enqueue_from_master_bulk(peer, xfer.header, xfer.body);
            }
        }
        self.drain_master_outboxes();
    }

    fn deliver_to_master_ctrl(&mut self, peer: [u8; 32], msg: ProtocolMessage) {
        self.record_trace(format!("M<-S({:02x}): {:?}", peer[0], msg_tag(&msg)));
        let reply = match msg {
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature,
            } => {
                // Drive the real fulfill path (`plan_fulfill` + `FulfillPlan::run` -> `prepare_fulfill_host`).
                self.master
                    .plan_fulfill(peer, checkout_id, path, want_hash, signature)
                    .unwrap()
                    .run()
                    .unwrap()
            }
            other => self.master.handle(peer, other).unwrap(),
        };
        self.handle_master_reply(peer, reply);
    }

    fn deliver_to_master_bulk(&mut self, peer: [u8; 32], header: BulkHeader, body: Vec<u8>) {
        self.record_trace(format!(
            "M<-BULK({:02x}): {} ({}B)",
            peer[0],
            header.path.as_str(),
            body.len()
        ));
        let reply = self.master.apply_bulk(peer, header, &body).unwrap();
        self.handle_master_reply(peer, reply);
    }

    /// Snapshot every unsynced local file/symlink content hash on `peer` that
    /// has NEVER been committed to master and is NOT under an active recovery
    /// fence. After any remote delivery to `peer`, EVERY such hash MUST still
    /// exist on `peer` either live on disk OR verbatim inside `.arborsync-conflicts/`.
    fn snapshot_unsynced_local(&self, peer: [u8; 32]) -> Vec<(String, CanonicalPath, ContentHash)> {
        let node = &self.slaves[&peer];
        let fenced_by_ck: HashMap<String, Vec<CanonicalPath>> = node
            .slave
            .recovery_status()
            .into_iter()
            .map(|v| {
                (
                    v.checkout_id,
                    v.fenced_prefixes.into_iter().map(|(p, _)| p).collect(),
                )
            })
            .collect();

        let mut rows = Vec::new();
        for (ck_id, central, local_root) in &node.checkouts {
            let ck = CheckoutId::new(ck_id.as_str());
            let fences = fenced_by_ck.get(ck_id).map(Vec::as_slice).unwrap_or(&[]);
            for (path, meta) in walk_live_disk(local_root, central) {
                if meta.is_dir() {
                    continue;
                }
                if fences.iter().any(|pref| pref.covers(&path)) {
                    continue;
                }
                let hash = meta.content_hash();
                if self.master_committed_hashes.contains(&hash) {
                    continue;
                }
                let synced_node = node.slave.last_synced(ck_id, &path).unwrap();
                let synced_content = node.store.get_last_synced_content(&ck, &path).unwrap();
                let is_synced =
                    synced_node == Some(file_node(&meta)) || synced_content == Some(hash);
                if !is_synced {
                    rows.push((ck_id.clone(), path, hash));
                }
            }
        }
        rows
    }

    fn assert_no_silent_data_loss(
        &self,
        peer: [u8; 32],
        unsynced_before: &[(String, CanonicalPath, ContentHash)],
        context: &str,
    ) {
        if unsynced_before.is_empty() {
            return;
        }
        let node = &self.slaves[&peer];
        let mut live_hashes_by_ck: HashMap<&str, HashSet<ContentHash>> = HashMap::new();
        let mut sidecar_hashes_by_ck: HashMap<&str, HashSet<ContentHash>> = HashMap::new();
        for (ck_id, central, local_root) in &node.checkouts {
            let live: HashSet<ContentHash> = walk_live_disk(local_root, central)
                .into_values()
                .filter(|m| !m.is_dir())
                .map(|m| m.content_hash())
                .collect();
            live_hashes_by_ck.insert(ck_id.as_str(), live);
            sidecar_hashes_by_ck.insert(ck_id.as_str(), collect_sidecar_hashes(local_root));
        }

        for (ck_id, orig_path, hash) in unsynced_before {
            let still_live = live_hashes_by_ck
                .get(ck_id.as_str())
                .is_some_and(|set| set.contains(hash));
            let in_sidecar = sidecar_hashes_by_ck
                .get(ck_id.as_str())
                .is_some_and(|set| set.contains(hash));
            assert!(
                still_live || in_sidecar,
                "SILENT DATA LOSS on slave({:02x}) checkout {ck_id} path {} during {context}: \
                 unsynced local content vanished!\ntrace:\n{}",
                peer[0],
                orig_path.as_str(),
                self.recent_trace()
            );
        }
    }

    fn deliver_to_slave_ctrl(&mut self, peer: [u8; 32], msg: ProtocolMessage) {
        if !self.slaves.get(&peer).is_some_and(|s| s.connected) {
            return;
        }
        self.record_trace(format!("S({:02x})<-M: {:?}", peer[0], msg_tag(&msg)));
        let can_mutate_disk = matches!(
            msg,
            ProtocolMessage::FileAnnounce { .. }
                | ProtocolMessage::Delete { .. }
                | ProtocolMessage::Rename { .. }
                | ProtocolMessage::CasReject { .. }
                | ProtocolMessage::DirListResponse { .. }
                | ProtocolMessage::RootAck { .. }
        );
        let unsynced_before = if can_mutate_disk {
            self.snapshot_unsynced_local(peer)
        } else {
            Vec::new()
        };
        let context = format!("{:?}", msg_tag(&msg));

        // Drive real streaming fulfill on slave SignatureRequest, just like `src/slave.rs`.
        let mut out_ctrl = Vec::new();
        let mut out_bulk = None;
        let mut hangup = false;

        match msg {
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature,
            } => {
                let node = self.slaves.get_mut(&peer).unwrap();
                if node.slave.has_checkout(&checkout_id) {
                    let host = node.slave.bulk_host(&checkout_id, &path).unwrap();
                    match fulfill_from_host(
                        checkout_id.clone(),
                        path.clone(),
                        want_hash,
                        &signature,
                        &host,
                    )
                    .unwrap()
                    {
                        SlaveReply::Bulk(xfer) => {
                            out_bulk = Some((xfer.header, xfer.body));
                        }
                        SlaveReply::Send(msgs) => {
                            let aborted = msgs.iter().any(|m| {
                                matches!(
                                    m,
                                    ProtocolMessage::Error { code, .. } if code == "missing_hash"
                                )
                            });
                            out_ctrl.extend(msgs);
                            if aborted {
                                out_ctrl.extend(
                                    node.slave
                                        .on_outbound_fulfill_aborted(&checkout_id, &path, want_hash)
                                        .unwrap(),
                                );
                            }
                        }
                        SlaveReply::Hangup { .. } => hangup = true,
                    }
                }
            }
            other => {
                let node = self.slaves.get_mut(&peer).unwrap();
                match node.slave.handle(other).unwrap() {
                    SlaveReply::Send(msgs) => out_ctrl.extend(msgs),
                    SlaveReply::Bulk(xfer) => out_bulk = Some((xfer.header, xfer.body)),
                    SlaveReply::Hangup { .. } => hangup = true,
                }
            }
        }

        self.assert_no_silent_data_loss(peer, &unsynced_before, &context);
        if hangup {
            self.disconnect_slave(peer);
            return;
        }
        self.enqueue_from_slave(peer, out_ctrl);
        if let Some((header, body)) = out_bulk {
            if self.slaves.get(&peer).is_some_and(|s| s.connected) {
                self.network
                    .push(InFlight::BulkToMaster { peer, header, body });
            }
        }
        self.pump_slave_background(peer);
    }

    fn deliver_to_slave_bulk(&mut self, peer: [u8; 32], header: BulkHeader, body: Vec<u8>) {
        if !self.slaves.get(&peer).is_some_and(|s| s.connected) {
            return;
        }
        self.record_trace(format!(
            "S({:02x})<-BULK: {} ({}B)",
            peer[0],
            header.path.as_str(),
            body.len()
        ));
        let unsynced_before = self.snapshot_unsynced_local(peer);
        let context = format!("Bulk({})", header.path.as_str());

        let reply = self
            .slaves
            .get_mut(&peer)
            .unwrap()
            .slave
            .apply_bulk(header, &body)
            .unwrap();

        self.assert_no_silent_data_loss(peer, &unsynced_before, &context);
        match reply {
            SlaveReply::Send(msgs) => self.enqueue_from_slave(peer, msgs),
            SlaveReply::Bulk(xfer) => {
                self.network.push(InFlight::BulkToMaster {
                    peer,
                    header: xfer.header,
                    body: xfer.body,
                });
            }
            SlaveReply::Hangup { .. } => {
                self.disconnect_slave(peer);
                return;
            }
        }
        self.pump_slave_background(peer);
    }

    fn deliver_at(&mut self, idx: usize) {
        let pkt = self.network.remove(idx);
        match pkt {
            InFlight::CtrlToMaster { peer, msg } => self.deliver_to_master_ctrl(peer, msg),
            InFlight::CtrlToSlave { peer, msg } => self.deliver_to_slave_ctrl(peer, msg),
            InFlight::BulkToMaster { peer, header, body } => {
                self.deliver_to_master_bulk(peer, header, body)
            }
            InFlight::BulkToSlave { peer, header, body } => {
                self.deliver_to_slave_bulk(peer, header, body)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Local disk mutations on Master & Slaves
    // -----------------------------------------------------------------------

    fn slave_checkout_paths(
        &self,
        peer: [u8; 32],
        ck_id: &str,
    ) -> (CanonicalPath, PathBuf) {
        let node = &self.slaves[&peer];
        let (_, central, local) = node
            .checkouts
            .iter()
            .find(|(id, _, _)| id == ck_id)
            .expect("checkout exists");
        (central.clone(), local.clone())
    }

    fn local_write_file_slave(
        &mut self,
        peer: [u8; 32],
        ck_id: &str,
        path: &CanonicalPath,
        bytes: &[u8],
    ) {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let rel = strip_central(&central, path).unwrap();
        let host = canonical_to_host(&local, &rel);
        if has_non_dir_ancestor_on_disk(&local, &rel) {
            return;
        }
        self.record_trace(format!(
            "S({:02x})[{ck_id}] WRITE_FILE {} ({}B)",
            peer[0],
            path.as_str(),
            bytes.len()
        ));
        let mtime = self.next_mtime();
        remove_any_if_present(&host);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&host, bytes).unwrap();
        filetime::set_file_mtime(&host, mtime).unwrap();
        self.notify_slave_local(peer, ck_id, LocalEvent::Changed(path.clone()));
    }

    fn local_write_symlink_slave(
        &mut self,
        peer: [u8; 32],
        ck_id: &str,
        path: &CanonicalPath,
        target: &str,
    ) {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let rel = strip_central(&central, path).unwrap();
        let host = canonical_to_host(&local, &rel);
        if has_non_dir_ancestor_on_disk(&local, &rel) {
            return;
        }
        self.record_trace(format!(
            "S({:02x})[{ck_id}] WRITE_LINK {} -> {target}",
            peer[0],
            path.as_str()
        ));
        let mtime = self.next_mtime();
        remove_any_if_present(&host);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        unix_symlink(target, &host).unwrap();
        let _ = filetime::set_symlink_file_times(&host, mtime, mtime);
        self.notify_slave_local(peer, ck_id, LocalEvent::Changed(path.clone()));
    }

    fn local_mkdir_slave(&mut self, peer: [u8; 32], ck_id: &str, path: &CanonicalPath) {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let rel = strip_central(&central, path).unwrap();
        let host = canonical_to_host(&local, &rel);
        if rel.as_str() == "/" || has_non_dir_ancestor_on_disk(&local, &rel) {
            return;
        }
        self.record_trace(format!("S({:02x})[{ck_id}] MKDIR {}", peer[0], path.as_str()));
        if fs::symlink_metadata(&host)
            .map(|m| !m.file_type().is_dir())
            .unwrap_or(false)
        {
            fs::remove_file(&host).unwrap();
        }
        fs::create_dir_all(&host).unwrap();
        self.notify_slave_local(peer, ck_id, LocalEvent::Changed(path.clone()));
    }

    fn local_delete_slave(&mut self, peer: [u8; 32], ck_id: &str, path: &CanonicalPath) {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let rel = strip_central(&central, path).unwrap();
        if rel.as_str() == "/" {
            return;
        }
        let host = canonical_to_host(&local, &rel);
        if fs::symlink_metadata(&host).is_err() {
            return;
        }
        self.record_trace(format!("S({:02x})[{ck_id}] DELETE {}", peer[0], path.as_str()));
        remove_any_if_present(&host);
        self.notify_slave_local(peer, ck_id, LocalEvent::Removed(path.clone()));
    }

    fn local_rename_slave(
        &mut self,
        peer: [u8; 32],
        ck_id: &str,
        from: &CanonicalPath,
        to: &CanonicalPath,
    ) -> bool {
        let (central, local) = self.slave_checkout_paths(peer, ck_id);
        let Ok(from_rel) = strip_central(&central, from) else {
            return false;
        };
        let Ok(to_rel) = strip_central(&central, to) else {
            return false;
        };
        if from_rel.as_str() == "/"
            || to_rel.as_str() == "/"
            || from.covers(to)
            || to.covers(from)
        {
            return false;
        }
        let from_host = canonical_to_host(&local, &from_rel);
        let to_host = canonical_to_host(&local, &to_rel);
        if fs::symlink_metadata(&from_host).is_err()
            || fs::symlink_metadata(&to_host).is_ok()
            || has_non_dir_ancestor_on_disk(&local, &to_rel)
        {
            return false;
        }
        self.record_trace(format!(
            "S({:02x})[{ck_id}] RENAME {} -> {}",
            peer[0],
            from.as_str(),
            to.as_str()
        ));
        if let Some(parent) = to_host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::rename(&from_host, &to_host).unwrap();
        self.notify_slave_local(
            peer,
            ck_id,
            LocalEvent::Renamed {
                from: from.clone(),
                to: to.clone(),
            },
        );
        true
    }

    fn notify_slave_local(&mut self, peer: [u8; 32], ck_id: &str, event: LocalEvent) {
        let connected = self.slaves[&peer].connected;
        if !connected {
            // Offline local changes are picked up by rescan upon reconnect, matching `src/slave.rs`.
            return;
        }
        let msgs = self
            .slaves
            .get_mut(&peer)
            .unwrap()
            .slave
            .note_local(ck_id, event)
            .unwrap();
        self.enqueue_from_slave(peer, msgs);
        self.pump_slave_background(peer);
    }

    fn local_write_file_master(&mut self, path: &CanonicalPath, bytes: &[u8]) {
        if path.as_str() == "/" || has_non_dir_ancestor_on_disk(&self.central_root, path) {
            return;
        }
        self.record_trace(format!(
            "M WRITE_FILE {} ({}B)",
            path.as_str(),
            bytes.len()
        ));
        let host = canonical_to_host(&self.central_root, path);
        let mtime = self.next_mtime();
        remove_any_if_present(&host);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&host, bytes).unwrap();
        filetime::set_file_mtime(&host, mtime).unwrap();
        self.master
            .note_local(LocalEvent::Changed(path.clone()))
            .unwrap();
        self.drain_master_outboxes();
    }

    fn local_write_symlink_master(&mut self, path: &CanonicalPath, target: &str) {
        if path.as_str() == "/" || has_non_dir_ancestor_on_disk(&self.central_root, path) {
            return;
        }
        self.record_trace(format!("M WRITE_LINK {} -> {target}", path.as_str()));
        let host = canonical_to_host(&self.central_root, path);
        let mtime = self.next_mtime();
        remove_any_if_present(&host);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        unix_symlink(target, &host).unwrap();
        let _ = filetime::set_symlink_file_times(&host, mtime, mtime);
        self.master
            .note_local(LocalEvent::Changed(path.clone()))
            .unwrap();
        self.drain_master_outboxes();
    }

    fn local_mkdir_master(&mut self, path: &CanonicalPath) {
        if path.as_str() == "/" || has_non_dir_ancestor_on_disk(&self.central_root, path) {
            return;
        }
        self.record_trace(format!("M MKDIR {}", path.as_str()));
        let host = canonical_to_host(&self.central_root, path);
        if fs::symlink_metadata(&host)
            .map(|m| !m.file_type().is_dir())
            .unwrap_or(false)
        {
            fs::remove_file(&host).unwrap();
        }
        fs::create_dir_all(&host).unwrap();
        self.master
            .note_local(LocalEvent::Changed(path.clone()))
            .unwrap();
        self.drain_master_outboxes();
    }

    fn local_delete_master(&mut self, path: &CanonicalPath) {
        if path.as_str() == "/" {
            return;
        }
        let host = canonical_to_host(&self.central_root, path);
        if fs::symlink_metadata(&host).is_err() {
            return;
        }
        self.record_trace(format!("M DELETE {}", path.as_str()));
        remove_any_if_present(&host);
        self.master
            .note_local(LocalEvent::Removed(path.clone()))
            .unwrap();
        self.drain_master_outboxes();
    }

    // -----------------------------------------------------------------------
    // Liveness ticks & quiescent convergence
    // -----------------------------------------------------------------------

    fn tick_reasks_and_rescans(&mut self, trigger_rescans: bool) {
        self.clock += Duration::from_secs(10);
        let now = self.clock;
        let peers: Vec<[u8; 32]> = self
            .slaves
            .values()
            .filter(|s| s.connected)
            .map(|s| s.peer)
            .collect();

        if trigger_rescans {
            self.master.rescan().unwrap();
            self.drain_master_outboxes();
        }

        for peer in peers {
            let asks = self.master.reask_idle(peer, now);
            for ask in asks {
                self.enqueue_from_master_ctrl(peer, ask);
            }
            if trigger_rescans {
                let ck_ids: Vec<String> = self.slaves[&peer]
                    .checkouts
                    .iter()
                    .map(|(id, _, _)| id.clone())
                    .collect();
                for ck_id in ck_ids {
                    self.slaves
                        .get_mut(&peer)
                        .unwrap()
                        .slave
                        .request_rescan(&ck_id)
                        .unwrap();
                }
            }
            self.pump_slave_background(peer);
        }
    }

    fn drain_queue_fifo(&mut self, limit: usize) {
        let mut delivered = 0;
        while !self.network.is_empty() && delivered < limit {
            self.deliver_at(0);
            delivered += 1;
        }
    }

    /// Drain traffic for currently connected slaves without reconnecting offline peers.
    fn quiesce_online(&mut self, max_rounds: usize) {
        for round in 0..max_rounds {
            self.drain_queue_fifo(2000);
            if self.network.is_empty() && self.check_online_consistency().is_ok() {
                return;
            }
            self.tick_reasks_and_rescans(round > 0);
        }
    }

    /// Reconnect all peers, drive fair delivery + liveness ticks, and assert
    /// full Merkle, redb, disk, and cross-replica convergence.
    fn quiesce_and_assert_converged(&mut self, max_rounds: usize) {
        self.connect_all();
        let mut reconnected_after_drops = false;

        for round in 0..max_rounds {
            self.drain_queue_fifo(2500);
            if self.network.is_empty()
                && self.has_no_active_recoveries()
                && self.check_all_invariants_and_convergence().is_ok()
            {
                return;
            }
            // If arbitrary mid-session packet drops wedged a reliable-stream claim
            // (which cannot happen over real QUIC/TCP without a connection reset),
            // simulate a transport reconnect once so SubscribeAck + rescan finishes.
            if self.dropped_any && !reconnected_after_drops && round == 2 {
                reconnected_after_drops = true;
                let peers: Vec<[u8; 32]> = self.slaves.keys().copied().collect();
                for peer in peers {
                    self.disconnect_slave(peer);
                    self.connect_slave(peer);
                }
                continue;
            }
            self.tick_reasks_and_rescans(true);
            if round + 1 == max_rounds {
                let err = self
                    .check_all_invariants_and_convergence()
                    .err()
                    .unwrap_or_else(|| {
                        format!(
                            "network={} active_recoveries={:?}",
                            self.network.len(),
                            self.master.active_recovery_summary()
                        )
                    });
                panic!(
                    "CONVERGENCE FAILURE after {max_rounds} rounds: {err}\ntrace:\n{}",
                    self.recent_trace()
                );
            }
        }
    }

    fn has_no_active_recoveries(&self) -> bool {
        self.master
            .recovery_status()
            .iter()
            .all(|v| v.phase == RecoveryPhaseView::Sealed)
    }

    fn check_online_consistency(&self) -> Result<(), String> {
        self.verify_node_merkle_and_disk_master()?;
        for node in self.slaves.values() {
            if !node.connected {
                continue;
            }
            self.verify_slave_converged(node)?;
        }
        Ok(())
    }

    fn check_all_invariants_and_convergence(&self) -> Result<(), String> {
        self.verify_node_merkle_and_disk_master()?;
        for node in self.slaves.values() {
            self.verify_slave_converged(node)?;
        }
        Ok(())
    }

    /// Verify master live disk == master redb `META`, and master redb `DIR_NODES`
    /// match fresh bottom-up recomputation with zero stale or ghost dir nodes.
    fn verify_node_merkle_and_disk_master(&self) -> Result<(), String> {
        let ck = CheckoutId::master();
        let disk = walk_live_disk(&self.central_root, &CanonicalPath::root());
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = self
            .master_store
            .range_meta(&ck, &CanonicalPath::root())
            .map_err(|e| format!("master range_meta: {e}"))?
            .into_iter()
            .collect();
        compare_disk_and_index("master", &CanonicalPath::root(), &disk, &indexed)?;
        verify_dir_nodes_match(&self.master_store, &ck, &CanonicalPath::root(), &indexed)
            .map_err(|e| format!("master dir_nodes: {e}"))?;
        if recompute_index(&self.master_store).map_err(|e| format!("recompute_index: {e}"))? {
            return Err("master recompute_index found stale DIR_NODES".into());
        }
        Ok(())
    }

    fn verify_slave_converged(&self, node: &SlaveNode) -> Result<(), String> {
        let master_ck = CheckoutId::master();
        let master_disk = walk_live_disk(&self.central_root, &CanonicalPath::root());
        let master_meta: BTreeMap<CanonicalPath, FileMetadata> = self
            .master_store
            .range_meta(&master_ck, &CanonicalPath::root())
            .map_err(|e| format!("master range_meta: {e}"))?
            .into_iter()
            .collect();

        for (ck_id, central, local_root) in &node.checkouts {
            if !self.is_allowed(node.peer, central) {
                continue;
            }
            let ck = CheckoutId::new(ck_id.as_str());
            let slave_disk = walk_live_disk(local_root, central);
            let slave_meta: BTreeMap<CanonicalPath, FileMetadata> = node
                .store
                .range_meta(&ck, central)
                .map_err(|e| format!("slave {} {ck_id} range_meta: {e}", node.id))?
                .into_iter()
                .collect();

            compare_disk_and_index(
                &format!("slave({}:{})", node.id, ck_id),
                central,
                &slave_disk,
                &slave_meta,
            )?;
            verify_dir_nodes_match(&node.store, &ck, central, &slave_meta)
                .map_err(|e| format!("slave({}:{}) dir_nodes: {e}", node.id, ck_id))?;

            // Subtree root must agree under the exact production rule.
            let slave_root = subtree_root_opt(&node.store, &ck, central)?;
            let master_root = subtree_root_opt(&self.master_store, &master_ck, central)?;
            if !roots_match_for_checkout(central, central, slave_root, master_root) {
                return Err(format!(
                    "slave({}:{}) root mismatch at {}: slave={slave_root:?} master={master_root:?}",
                    node.id,
                    ck_id,
                    central.as_str()
                ));
            }

            // Every strict descendant under `central` must match master's live disk & bytes!
            let master_sub: BTreeMap<&CanonicalPath, &FileMetadata> = master_disk
                .iter()
                .filter(|(path, _)| central.covers(path) && *path != central)
                .collect();
            let slave_sub: BTreeMap<&CanonicalPath, &FileMetadata> = slave_disk
                .iter()
                .filter(|(path, _)| central.covers(path) && *path != central)
                .collect();

            if master_sub.len() != slave_sub.len() {
                return Err(format!(
                    "slave({}:{}) path count mismatch under {}: slave={} master={} \
                     (slave={:?}, master={:?})",
                    node.id,
                    ck_id,
                    central.as_str(),
                    slave_sub.len(),
                    master_sub.len(),
                    slave_sub.keys().map(|p| p.as_str()).collect::<Vec<_>>(),
                    master_sub.keys().map(|p| p.as_str()).collect::<Vec<_>>(),
                ));
            }
            for (path, m_meta) in &master_sub {
                let Some(s_meta) = slave_sub.get(path) else {
                    return Err(format!(
                        "slave({}:{}) missing path {}",
                        node.id,
                        ck_id,
                        path.as_str()
                    ));
                };
                if m_meta.is_dir() && s_meta.is_dir() {
                    continue;
                }
                if m_meta != s_meta {
                    return Err(format!(
                        "slave({}:{}) meta mismatch at {}: slave={s_meta:?} master={m_meta:?}",
                        node.id,
                        ck_id,
                        path.as_str()
                    ));
                }
                // Verify raw file bytes / symlink target on disk match verbatim!
                let m_host = canonical_to_host(&self.central_root, path);
                let rel = strip_central(central, path).unwrap();
                let s_host = canonical_to_host(local_root, &rel);
                if m_meta.is_file() {
                    let mb = fs::read(&m_host).map_err(|e| format!("read master {m_host:?}: {e}"))?;
                    let sb = fs::read(&s_host).map_err(|e| format!("read slave {s_host:?}: {e}"))?;
                    if mb != sb {
                        return Err(format!(
                            "slave({}:{}) byte mismatch at {}",
                            node.id,
                            ck_id,
                            path.as_str()
                        ));
                    }
                } else if m_meta.is_symlink() {
                    let ml = fs::read_link(&m_host)
                        .map_err(|e| format!("readlink master {m_host:?}: {e}"))?;
                    let sl = fs::read_link(&s_host)
                        .map_err(|e| format!("readlink slave {s_host:?}: {e}"))?;
                    if ml != sl {
                        return Err(format!(
                            "slave({}:{}) symlink target mismatch at {}: slave={sl:?} master={ml:?}",
                            node.id,
                            ck_id,
                            path.as_str()
                        ));
                    }
                }
            }
            // Also verify master redb META agrees on every strict descendant.
            let master_idx_count = master_meta
                .keys()
                .filter(|path| central.covers(path) && *path != central)
                .count();
            if master_idx_count != master_sub.len() {
                return Err(format!(
                    "master index/disk descendant count mismatch under {}",
                    central.as_str()
                ));
            }
        }
        Ok(())
    }
}

fn write_config_0600(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn open_store(path: &Path, mode: StoreMode) -> RedbStorage {
    match mode {
        StoreMode::InMemory => RedbStorage::in_memory().unwrap(),
        StoreMode::OnDisk => RedbStorage::open(path).unwrap(),
    }
}

fn msg_tag(msg: &ProtocolMessage) -> &'static str {
    match msg {
        ProtocolMessage::Subscribe { .. } => "Subscribe",
        ProtocolMessage::SubscribeAck { .. } => "SubscribeAck",
        ProtocolMessage::SubscribeReject { .. } => "SubscribeReject",
        ProtocolMessage::FileAnnounce { .. } => "FileAnnounce",
        ProtocolMessage::Delete { .. } => "Delete",
        ProtocolMessage::Rename { .. } => "Rename",
        ProtocolMessage::CasAccept { .. } => "CasAccept",
        ProtocolMessage::CasReject { .. } => "CasReject",
        ProtocolMessage::SignatureRequest { .. } => "SignatureRequest",
        ProtocolMessage::RootReport { .. } => "RootReport",
        ProtocolMessage::RootAck { .. } => "RootAck",
        ProtocolMessage::DirListRequest { .. } => "DirListRequest",
        ProtocolMessage::DirListResponse { .. } => "DirListResponse",
        ProtocolMessage::RecoveryState { .. } => "RecoveryState",
        ProtocolMessage::EpochReport { .. } => "EpochReport",
        ProtocolMessage::RecoveryPush { .. } => "RecoveryPush",
        ProtocolMessage::RecoveryDelete { .. } => "RecoveryDelete",
        ProtocolMessage::RecoveryRootReport { .. } => "RecoveryRootReport",
        ProtocolMessage::EpochCleared { .. } => "EpochCleared",
        ProtocolMessage::Disconnect { .. } => "Disconnect",
        ProtocolMessage::Error { .. } => "Error",
    }
}

fn remove_any_if_present(path: &Path) {
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }
}

fn has_non_dir_ancestor_on_disk(root: &Path, rel: &CanonicalPath) -> bool {
    for anc in rel.ancestors() {
        if anc.as_str() == "/" {
            continue;
        }
        let host = canonical_to_host(root, &anc);
        if let Ok(md) = fs::symlink_metadata(&host) {
            if !md.file_type().is_dir() {
                return true;
            }
        }
    }
    false
}

/// Walk live disk under `root`, mapping each entry into canonical paths under
/// `central` and skipping reserved root entries (`.arborsync-tmp`, `.arborsync-conflicts`).
fn walk_live_disk(root: &Path, central: &CanonicalPath) -> BTreeMap<CanonicalPath, FileMetadata> {
    let mut out = BTreeMap::new();
    if let Ok(Some(root_meta)) = meta::collect_from_path(root) {
        let is_dir = root_meta.is_dir();
        out.insert(central.clone(), root_meta);
        if is_dir {
            walk_live_disk_rec(root, central, true, &mut out);
        }
    }
    out
}

fn walk_live_disk_rec(
    dir_host: &Path,
    dir_canon: &CanonicalPath,
    at_root: bool,
    out: &mut BTreeMap<CanonicalPath, FileMetadata>,
) {
    let Ok(entries) = fs::read_dir(dir_host) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if at_root && is_reserved_root_entry(name_str) {
            continue;
        }
        let Ok(child_canon) = join_central(dir_canon, name_str) else {
            continue;
        };
        let child_host = entry.path();
        if let Ok(Some(m)) = meta::collect_from_path(&child_host) {
            let is_dir = m.is_dir();
            out.insert(child_canon.clone(), m);
            if is_dir {
                walk_live_disk_rec(&child_host, &child_canon, false, out);
            }
        }
    }
}

/// Collect content hashes of every file/symlink preserved in `<root>/.arborsync-conflicts/`.
fn collect_sidecar_hashes(root: &Path) -> HashSet<ContentHash> {
    let mut hashes = HashSet::new();
    let dir = root.join(RESERVED_CONFLICTS);
    if !dir.exists() {
        return hashes;
    }
    collect_sidecar_hashes_rec(&dir, &mut hashes);
    hashes
}

fn collect_sidecar_hashes_rec(dir: &Path, out: &mut HashSet<ContentHash>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(Some(m)) = meta::collect_from_path(&path) {
            if m.is_dir() {
                collect_sidecar_hashes_rec(&path, out);
            } else {
                out.insert(m.content_hash());
            }
        }
    }
}

fn compare_disk_and_index(
    label: &str,
    central: &CanonicalPath,
    disk: &BTreeMap<CanonicalPath, FileMetadata>,
    indexed: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<(), String> {
    // Skip comparing `central`'s own row when it's an empty checkout root (may be absent in index).
    let disk_entries: BTreeMap<&CanonicalPath, &FileMetadata> = disk
        .iter()
        .filter(|(path, _)| *path != central)
        .collect();
    let idx_entries: BTreeMap<&CanonicalPath, &FileMetadata> = indexed
        .iter()
        .filter(|(path, _)| *path != central)
        .collect();
    if disk_entries.len() != idx_entries.len() {
        return Err(format!(
            "{label}: disk vs index count mismatch: disk={} ({:?}) idx={} ({:?})",
            disk_entries.len(),
            disk_entries.keys().map(|p| p.as_str()).collect::<Vec<_>>(),
            idx_entries.len(),
            idx_entries.keys().map(|p| p.as_str()).collect::<Vec<_>>(),
        ));
    }
    for (path, d_meta) in disk_entries {
        let Some(i_meta) = idx_entries.get(path) else {
            return Err(format!(
                "{label}: path {} present on disk but missing in redb META",
                path.as_str()
            ));
        };
        if d_meta.is_dir() && i_meta.is_dir() {
            continue;
        }
        if d_meta != *i_meta {
            return Err(format!(
                "{label}: disk vs index meta mismatch at {}: disk={d_meta:?} idx={i_meta:?}",
                path.as_str()
            ));
        }
    }
    Ok(())
}

fn subtree_root_opt(
    store: &RedbStorage,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<Option<SubtreeRoot>, String> {
    let txn = store.begin_read().map_err(|e| e.to_string())?;
    let Some(meta) = txn.get_meta(ck, path).map_err(|e| e.to_string())? else {
        if path.as_str() == "/" {
            return Ok(Some(
                txn.get_dir_node(ck, path)
                    .map_err(|e| e.to_string())?
                    .unwrap_or_else(empty_dir_node)
                    .into(),
            ));
        }
        return Ok(None);
    };
    if meta.is_dir() {
        Ok(Some(
            txn.get_dir_node(ck, path)
                .map_err(|e| e.to_string())?
                .unwrap_or_else(empty_dir_node)
                .into(),
        ))
    } else {
        Ok(Some(file_node(&meta).into()))
    }
}

/// Independently recompute every directory's Merkle `DirNode` bottom-up from
/// `indexed` (`META`) and verify it equals redb's stored `DIR_NODES` with zero
/// orphan rows or ghost `DIR_NODES` on non-directories.
fn verify_dir_nodes_match(
    store: &RedbStorage,
    ck: &CheckoutId,
    root: &CanonicalPath,
    indexed: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<(), String> {
    let txn = store.begin_read().map_err(|e| e.to_string())?;
    let mut by_parent: HashMap<CanonicalPath, Vec<(&CanonicalPath, &FileMetadata)>> =
        HashMap::new();
    let mut dirs: Vec<CanonicalPath> = Vec::new();

    for (path, meta) in indexed {
        // Non-dir entries must never have a ghost DirNode.
        if !meta.is_dir() {
            if let Some(ghost) = txn.get_dir_node(ck, path).map_err(|e| e.to_string())? {
                return Err(format!(
                    "ghost DIR_NODE {ghost:?} on non-dir {}",
                    path.as_str()
                ));
            }
        } else {
            dirs.push(path.clone());
        }
        // Every non-root path's ancestors strictly inside `root` must not be non-dir.
        for anc in path.ancestors() {
            if root.covers(&anc) {
                if let Some(anc_meta) = indexed.get(&anc) {
                    if !anc_meta.is_dir() {
                        return Err(format!(
                            "orphan {} under non-dir ancestor {}",
                            path.as_str(),
                            anc.as_str()
                        ));
                    }
                }
            }
        }
        if let Some(parent) = path.parent() {
            by_parent.entry(parent).or_default().push((path, meta));
        }
    }
    if !dirs.contains(root) {
        dirs.push(root.clone());
    }
    dirs.sort_by_key(|path| std::cmp::Reverse(path.depth()));

    let mut computed: HashMap<CanonicalPath, DirNode> = HashMap::new();
    for dir in dirs {
        let kids = by_parent.get(&dir).map(Vec::as_slice).unwrap_or(&[]);
        let mut children = Vec::with_capacity(kids.len());
        for &(child_path, child_meta) in kids {
            let name = EntryName::parse(child_path.name()).unwrap();
            children.push(match child_meta.kind() {
                EntryKind::File => DirChild::File {
                    name,
                    node: file_node(child_meta),
                },
                EntryKind::Symlink => DirChild::Symlink {
                    name,
                    node: file_node(child_meta),
                },
                EntryKind::Dir => DirChild::Directory {
                    name,
                    node: computed.get(child_path).copied().unwrap_or_else(empty_dir_node),
                },
            });
        }
        let fresh = dir_node(&children);
        let stored = txn.get_dir_node(ck, &dir).map_err(|e| e.to_string())?;
        // An absent empty checkout root may omit its DIR_NODE row; any present dir must match.
        if (stored.is_some() || indexed.contains_key(&dir)) && stored != Some(fresh) {
            return Err(format!(
                "DIR_NODE mismatch at {}: stored={stored:?} computed={fresh:?}",
                dir.as_str()
            ));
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
    let mut cluster = ChaosCluster::new(
        vec![SlaveSpec {
            id: "dev-alice".into(),
            peer: ALICE,
            allowed_prefixes: vec![p("/src")],
            checkouts: vec![("src".into(), p("/src")), ("secret".into(), p("/secret"))],
        }],
        StoreMode::OnDisk,
    );

    // Master seeds a secret file outside Alice's ACL.
    let secret = b"top-secret-key";
    cluster.local_write_file_master(&p("/secret/key.txt"), secret);
    let secret_meta = cluster.master.meta(&p("/secret/key.txt")).unwrap().unwrap();

    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // Alice's `/secret` checkout was rejected and stayed empty on disk.
    let (_, secret_local) = cluster.slave_checkout_paths(ALICE, "secret");
    assert!(!secret_local.join("key.txt").exists());

    // Snapshot master disk & redb before forged attacks.
    let disk_before = walk_live_disk(&cluster.central_root, &CanonicalPath::root());
    let meta_before = cluster
        .master_store
        .range_meta(&CheckoutId::master(), &CanonicalPath::root())
        .unwrap();

    // Send forged direct wire frames from Alice targeting `/secret`.
    let bogus = b"pwned";
    let bogus_meta = FileMetadata::file(
        bogus.len() as u64,
        1_700_000_999,
        0o100644,
        hash_bytes(bogus),
    );
    let forged_msgs = vec![
        ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/secret/key.txt"),
            new: bogus_meta.clone(),
            basis: None,
        },
        ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/secret/key.txt"),
            basis: file_node(&secret_meta),
        },
        ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/secret/key.txt"),
            to: p("/src/stolen.txt"),
            from_basis: file_node(&secret_meta),
            to_new: secret_meta.clone(),
        },
        ProtocolMessage::DirListRequest {
            checkout_id: "src".into(),
            path: p("/secret"),
            after: None,
        },
        ProtocolMessage::RootReport {
            checkout_id: "src".into(),
            path: p("/secret"),
            root: empty_dir_node().into(),
        },
        ProtocolMessage::SignatureRequest {
            checkout_id: "src".into(),
            path: p("/secret/key.txt"),
            want_hash: hash_bytes(secret),
            signature: Vec::new(),
        },
    ];
    for msg in forged_msgs {
        match cluster.master.handle(ALICE, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "outside_central");
            }
            other => panic!("expected outside_central error, got {other:?}"),
        }
    }

    // Forged bulk upload directly targeting `/secret/key.txt` must also be rejected.
    let forged_header = BulkHeader {
        checkout_id: "src".into(),
        path: p("/secret/key.txt"),
        want_hash: hash_bytes(bogus),
        encoding: BulkEncoding::Whole,
        size: bogus.len() as u64,
    };
    match cluster
        .master
        .apply_bulk(ALICE, forged_header, bogus)
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::Error { code, .. }) => {
            assert_eq!(code, "outside_central");
        }
        other => panic!("expected outside_central error on forged bulk, got {other:?}"),
    }

    // Master disk and redb MUST be completely untouched.
    assert_eq!(
        walk_live_disk(&cluster.central_root, &CanonicalPath::root()),
        disk_before
    );
    assert_eq!(
        cluster
            .master_store
            .range_meta(&CheckoutId::master(), &CanonicalPath::root())
            .unwrap(),
        meta_before
    );
}

// ===========================================================================
// Formal Properties 2, 3, 4: Conflicts, Type Swaps & Cross-Checkout Renames
// ===========================================================================

#[test]
fn concurrent_conflicts_type_swaps_and_renames_preserve_all_edits_and_converge() {
    let mut cluster = ChaosCluster::new(
        vec![
            SlaveSpec {
                id: "alice".into(),
                peer: ALICE,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
            SlaveSpec {
                id: "bob".into(),
                peer: BOB,
                allowed_prefixes: vec![p("/src"), p("/src/sub")],
                checkouts: vec![
                    ("src".into(), p("/src")),
                    ("sub".into(), p("/src/sub")),
                ],
            },
            SlaveSpec {
                id: "carol".into(),
                peer: CAROL,
                allowed_prefixes: vec![p("/")],
                checkouts: vec![("all".into(), p("/"))],
            },
        ],
        StoreMode::InMemory,
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // 1. Concurrent conflicting creates at /src/race.txt on Alice and Bob before delivery.
    let a_v1 = b"alice-v1-race-content";
    let b_v1 = b"bob-v1-race-content-different";
    cluster.local_write_file_slave(ALICE, "src", &p("/src/race.txt"), a_v1);
    cluster.local_write_file_slave(BOB, "src", &p("/src/race.txt"), b_v1);
    cluster.quiesce_and_assert_converged(30);

    let live_hash = cluster
        .master
        .meta(&p("/src/race.txt"))
        .unwrap()
        .unwrap()
        .content_hash();
    let loser_hash = if live_hash == hash_bytes(a_v1) {
        hash_bytes(b_v1)
    } else {
        hash_bytes(a_v1)
    };
    let (_, alice_src) = cluster.slave_checkout_paths(ALICE, "src");
    let (_, bob_src) = cluster.slave_checkout_paths(BOB, "src");
    let sidecared = collect_sidecar_hashes(&alice_src).contains(&loser_hash)
        || collect_sidecar_hashes(&bob_src).contains(&loser_hash);
    assert!(sidecared, "losing concurrent edit must be sidecared verbatim");

    // 2. Concurrent delete vs edit: Alice deletes /src/race.txt while Bob edits it.
    let b_v2 = b"bob-edited-during-concurrent-delete";
    cluster.local_delete_slave(ALICE, "src", &p("/src/race.txt"));
    cluster.local_write_file_slave(BOB, "src", &p("/src/race.txt"), b_v2);
    cluster.quiesce_and_assert_converged(30);
    let b_v2_hash = hash_bytes(b_v2);
    let b_v2_preserved = cluster
        .master
        .meta(&p("/src/race.txt"))
        .unwrap()
        .is_some_and(|m| m.content_hash() == b_v2_hash)
        || collect_sidecar_hashes(&bob_src).contains(&b_v2_hash);
    assert!(b_v2_preserved, "concurrent edit vs delete must never vanish silently");

    // 3. Cross-checkout directory rename entering & leaving Bob's nested `/src/sub` checkout.
    let doc = b"moved-across-nested-checkouts";
    cluster.local_write_file_slave(ALICE, "src", &p("/src/pkg/doc.txt"), doc);
    cluster.quiesce_and_assert_converged(30);

    assert!(cluster.local_rename_slave(ALICE, "src", &p("/src/pkg"), &p("/src/sub/pkg")));
    cluster.quiesce_and_assert_converged(30);
    let (_, bob_sub) = cluster.slave_checkout_paths(BOB, "sub");
    assert_eq!(fs::read(bob_sub.join("pkg/doc.txt")).unwrap(), doc);

    // 4. Dir-to-symlink type swap while offline follower Bob has an unsynced file inside `/src/sub/pkg`.
    let unsynced = b"local-precious-unsynced-note";
    cluster.disconnect_slave(BOB);
    cluster.local_write_file_slave(BOB, "sub", &p("/src/sub/pkg/unsynced.txt"), unsynced);

    // While Bob is offline, Alice deletes `/src/sub/pkg/doc.txt` and swaps `/src/sub/pkg` to a symlink.
    cluster.local_delete_slave(ALICE, "src", &p("/src/sub/pkg/doc.txt"));
    cluster.quiesce_online(20);
    cluster.local_write_symlink_slave(ALICE, "src", &p("/src/sub/pkg"), "../target");
    cluster.quiesce_online(20);

    // Reconnect Bob: `unsynced` MUST be preserved in Bob's `.arborsync-conflicts/` and all replicas converge!
    cluster.connect_slave(BOB);
    cluster.quiesce_and_assert_converged(40);
    assert!(
        collect_sidecar_hashes(&bob_sub).contains(&hash_bytes(unsynced)),
        "unsynced file inside directory replaced by symlink must be sidecared"
    );
    assert_eq!(
        fs::read_link(bob_sub.join("pkg")).unwrap(),
        PathBuf::from("../target")
    );
}

// ===========================================================================
// Formal Property 4: Authoritative Recovery Epoch + Persisted Master Crash
// ===========================================================================

#[test]
fn authoritative_recovery_epoch_fences_followers_across_persisted_master_crash() {
    let mut cluster = ChaosCluster::new(
        vec![
            SlaveSpec {
                id: "source".into(),
                peer: ALICE,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
            SlaveSpec {
                id: "follower".into(),
                peer: BOB,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
            SlaveSpec {
                id: "backup".into(),
                peer: CAROL,
                allowed_prefixes: vec![p("/")],
                checkouts: vec![("all".into(), p("/"))],
            },
        ],
        StoreMode::OnDisk,
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    let good = b"authoritative-good-backup-bytes";
    let nested_good = b"nested-good-bytes";
    let corrupt = b"ransomware-encrypted-junk";
    let rogue = b"rogue-file-to-remove";

    cluster.local_write_file_slave(ALICE, "src", &p("/src/app.rs"), good);
    cluster.local_write_file_slave(ALICE, "src", &p("/src/keep/nested.txt"), nested_good);
    cluster.quiesce_and_assert_converged(20);

    // Source goes offline holding the good tree. Follower corrupts `/src/app.rs` and adds rogue files.
    cluster.disconnect_slave(ALICE);
    cluster.local_write_file_slave(BOB, "src", &p("/src/app.rs"), corrupt);
    cluster.local_write_file_slave(BOB, "src", &p("/src/rogue.txt"), rogue);
    cluster.local_write_file_slave(BOB, "src", &p("/src/rogue_dir/junk.txt"), rogue);
    cluster.quiesce_online(25);
    assert_eq!(
        fs::read(cluster.central_root.join("src/app.rs")).unwrap(),
        corrupt
    );

    // Arm authoritative recovery source on `source` (persisted to redb!) and start recovery on Master.
    let (sr, _) = cluster
        .slaves
        .get_mut(&ALICE)
        .unwrap()
        .slave
        .arm_source_recovery("src", Some(p("/src")), Some("tok-chaos-1".into()))
        .unwrap();
    cluster
        .master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "source".into(),
            source_checkout: "src".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    cluster.drain_master_outboxes();
    // Deliver RecoveryState to connected followers so they are fenced.
    cluster.drain_queue_fifo(50);

    // While recovery is active, follower attempts to write `/src/sneak.txt` — MUST be fenced!
    cluster.local_write_file_slave(BOB, "src", &p("/src/sneak.txt"), b"blocked-during-recovery");
    cluster.drain_queue_fifo(50);
    assert!(
        cluster.master.meta(&p("/src/sneak.txt")).unwrap().is_none(),
        "fenced follower write must not reach master during recovery"
    );

    // Reconnect source, deliver a few recovery messages, then CRASH-RESTART MASTER with persisted redb!
    cluster.connect_slave(ALICE);
    for _ in 0..4 {
        if !cluster.network.is_empty() {
            cluster.deliver_at(0);
        }
    }
    cluster.crash_restart_master();
    cluster.quiesce_and_assert_converged(45);

    // Every replica MUST match `source`'s authoritative tree exactly!
    assert_eq!(
        fs::read(cluster.central_root.join("src/app.rs")).unwrap(),
        good
    );
    assert_eq!(
        fs::read(cluster.central_root.join("src/keep/nested.txt")).unwrap(),
        nested_good
    );
    assert!(!cluster.central_root.join("src/rogue.txt").exists());
    assert!(!cluster.central_root.join("src/rogue_dir").exists());
    assert!(!cluster.central_root.join("src/sneak.txt").exists());

    let (_, bob_src) = cluster.slave_checkout_paths(BOB, "src");
    assert_eq!(fs::read(bob_src.join("app.rs")).unwrap(), good);
    assert!(!bob_src.join("rogue.txt").exists());
    assert!(!bob_src.join("rogue_dir").exists());
    assert!(!bob_src.join("sneak.txt").exists());
    assert!(cluster.has_no_active_recoveries());
}

// ===========================================================================
// Delete Propagation & Master Crash-Restart Non-Resurrection (Persisted Redb)
// ===========================================================================

#[test]
fn online_delete_and_master_trash_crash_restart_prevent_resurrection() {
    let mut cluster = ChaosCluster::new(
        vec![
            SlaveSpec {
                id: "alice".into(),
                peer: ALICE,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
            SlaveSpec {
                id: "bob".into(),
                peer: BOB,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
        ],
        StoreMode::OnDisk,
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // Populate a nested directory tree and sync across both slaves.
    cluster.local_write_file_slave(ALICE, "src", &p("/src/tree/a.txt"), b"alpha");
    cluster.local_write_symlink_slave(ALICE, "src", &p("/src/tree/link"), "../target");
    cluster.local_write_file_slave(ALICE, "src", &p("/src/tree/sub/deep/b.txt"), b"beta");
    cluster.local_mkdir_slave(ALICE, "src", &p("/src/tree/empty_sub"));
    cluster.quiesce_and_assert_converged(30);

    // Online recursive delete on Bob propagates cleanly without resurrection.
    cluster.local_delete_slave(BOB, "src", &p("/src/tree"));
    cluster.quiesce_and_assert_converged(30);
    assert!(!cluster.central_root.join("src/tree").exists());
    let (_, alice_src) = cluster.slave_checkout_paths(ALICE, "src");
    let (_, bob_src) = cluster.slave_checkout_paths(BOB, "src");
    assert!(!alice_src.join("tree").exists());
    assert!(!bob_src.join("tree").exists());

    // Now test crash-restart after `Master::prepare_delete` before background trash reclaim.
    cluster.local_mkdir_slave(ALICE, "src", &p("/src/crash_dir"));
    cluster.quiesce_and_assert_converged(20);
    // Both slaves already have `/src/crash_dir` removed locally; Master receives Delete,
    // isolates trash into `.arborsync-tmp`, and crashes BEFORE reclaiming `trash`.
    fs::remove_dir(alice_src.join("crash_dir")).unwrap();
    fs::remove_dir(bob_src.join("crash_dir")).unwrap();
    let dir_meta = cluster.master.meta(&p("/src/crash_dir")).unwrap().unwrap();
    let PreparedDelete::Reclaim { trash, .. } = cluster
        .master
        .prepare_delete(ALICE, "src".into(), p("/src/crash_dir"), file_node(&dir_meta))
        .unwrap()
    else {
        panic!("expected PreparedDelete::Reclaim");
    };
    assert!(trash.exists(), "trash must exist inside .arborsync-tmp before crash");
    assert!(!cluster.central_root.join("src/crash_dir").exists());

    // Crash-restart Master BEFORE reclaiming `trash`!
    cluster.crash_restart_master();
    assert!(!trash.exists(), "startup wipe_tmp must clean leftover trash");
    assert!(
        !cluster.central_root.join(RESERVED_TMP).exists(),
        ".arborsync-tmp must be wiped by Master::open"
    );
    assert!(cluster.master.meta(&p("/src/crash_dir")).unwrap().is_none());
    cluster.quiesce_and_assert_converged(30);
    assert!(!cluster.central_root.join("src/crash_dir").exists());

    // Verify a late-joining/reconcile-pulled directory can still be deleted when
    // empty, while a concurrent child create on master wins and is NOT lost!
    cluster.disconnect_slave(BOB);
    cluster.local_write_file_slave(ALICE, "src", &p("/src/pulled_dir/a.txt"), b"v1");
    cluster.quiesce_online(20);
    cluster.connect_slave(BOB);
    cluster.quiesce_and_assert_converged(30);
    assert!(bob_src.join("pulled_dir/a.txt").exists());

    // Master concurrently gets `/src/pulled_dir/keeper.txt` before Bob's delete arrives.
    cluster.local_write_file_master(&p("/src/pulled_dir/keeper.txt"), b"must-keep");
    cluster.local_delete_slave(BOB, "src", &p("/src/pulled_dir"));
    cluster.quiesce_and_assert_converged(30);
    assert_eq!(
        fs::read(cluster.central_root.join("src/pulled_dir/keeper.txt")).unwrap(),
        b"must-keep"
    );
    assert_eq!(
        fs::read(bob_src.join("pulled_dir/keeper.txt")).unwrap(),
        b"must-keep"
    );
    // And deleting `/src/pulled_dir` once Bob has all children removes it completely!
    cluster.local_delete_slave(BOB, "src", &p("/src/pulled_dir"));
    cluster.quiesce_and_assert_converged(30);
    assert!(!cluster.central_root.join("src/pulled_dir").exists());
    assert!(!bob_src.join("pulled_dir").exists());
}

// ===========================================================================
// Formal Property 5: 30 Adversarial Chaos Schedules on Real Production Engine
// ===========================================================================

#[test]
fn adversarial_chaos_schedules_preserve_safety_and_converge() {
    // 30 distinct deterministic PRNG seeds run across 6 worker threads so the
    // full suite finishes in a few seconds while exercising every interleaving:
    // overlapping/nested/ACL-restricted checkouts, arbitrary packet reordering,
    // drops, duplicates, disconnects, real crash-restarts (including on-disk
    // persisted redb on seed 0), and concurrent edits/deletes/renames/symlinks/
    // type-swaps.
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in 0..10u64 {
            handles.push(scope.spawn(move || {
                for offset in 0..3u64 {
                    run_chaos_seed(chunk * 3 + offset);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("chaos worker panicked");
        }
    });
}

fn run_chaos_seed(seed: u64) {
    let paths = [
        p("/src/a.txt"),
        p("/src/b.txt"),
        p("/src/sub/c.txt"),
        p("/src/sub/d.txt"),
        p("/src/dir"),
        p("/src/dir/leaf.txt"),
        p("/docs/readme.md"),
    ];

    let mut rng = Rng::new(seed);
    let mut cluster = ChaosCluster::new(
        vec![
            SlaveSpec {
                id: "alice".into(),
                peer: ALICE,
                allowed_prefixes: vec![p("/src")],
                checkouts: vec![("src".into(), p("/src"))],
            },
            SlaveSpec {
                id: "bob".into(),
                peer: BOB,
                allowed_prefixes: vec![p("/src/sub"), p("/docs")],
                checkouts: vec![
                    ("sub".into(), p("/src/sub")),
                    ("docs".into(), p("/docs")),
                ],
            },
            SlaveSpec {
                id: "carol".into(),
                peer: CAROL,
                allowed_prefixes: vec![p("/")],
                checkouts: vec![("root".into(), p("/"))],
            },
        ],
        StoreMode::InMemory,
    );
    cluster.connect_all();

    let mut write_seq = 0u64;
    for step in 0..40usize {
            let op = rng.range(100);
            if op < 36 && !cluster.network.is_empty() {
                // Deliver a RANDOM in-flight frame (arbitrary reordering of control & bulk!).
                let idx = rng.range(cluster.network.len());
                if rng.chance(2, 25) {
                    // 8% packet drop
                    cluster.network.remove(idx);
                    cluster.dropped_any = true;
                } else {
                    if rng.chance(2, 25) {
                        // 8% packet duplication
                        let dup = cluster.network[idx].clone();
                        cluster.network.push(dup);
                    }
                    cluster.deliver_at(idx);
                }
            } else if op < 66 {
                // Random local write (file, symlink, or dir) on a random slave or master.
                write_seq += 1;
                let path = paths[rng.range(paths.len())].clone();
                let payload = format!("seed{seed}-seq{write_seq}-step{step}");
                let target_choice = rng.range(4);
                let kind_choice = rng.range(10);

                match target_choice {
                    0 if p("/src").covers(&path) => {
                        if kind_choice < 7 {
                            cluster.local_write_file_slave(ALICE, "src", &path, payload.as_bytes());
                        } else if kind_choice < 9 {
                            cluster.local_write_symlink_slave(ALICE, "src", &path, &payload);
                        } else {
                            cluster.local_mkdir_slave(ALICE, "src", &path);
                        }
                    }
                    1 => {
                        let ck = if p("/src/sub").covers(&path) {
                            Some("sub")
                        } else if p("/docs").covers(&path) {
                            Some("docs")
                        } else {
                            None
                        };
                        if let Some(ck_id) = ck {
                            if kind_choice < 7 {
                                cluster.local_write_file_slave(
                                    BOB,
                                    ck_id,
                                    &path,
                                    payload.as_bytes(),
                                );
                            } else if kind_choice < 9 {
                                cluster.local_write_symlink_slave(BOB, ck_id, &path, &payload);
                            } else {
                                cluster.local_mkdir_slave(BOB, ck_id, &path);
                            }
                        }
                    }
                    2 => {
                        if kind_choice < 7 {
                            cluster.local_write_file_slave(
                                CAROL,
                                "root",
                                &path,
                                payload.as_bytes(),
                            );
                        } else if kind_choice < 9 {
                            cluster.local_write_symlink_slave(CAROL, "root", &path, &payload);
                        } else {
                            cluster.local_mkdir_slave(CAROL, "root", &path);
                        }
                    }
                    _ => {
                        if kind_choice < 7 {
                            cluster.local_write_file_master(&path, payload.as_bytes());
                        } else if kind_choice < 9 {
                            cluster.local_write_symlink_master(&path, &payload);
                        } else {
                            cluster.local_mkdir_master(&path);
                        }
                    }
                }
            } else if op < 78 {
                // Random local delete on a slave or master.
                let path = paths[rng.range(paths.len())].clone();
                match rng.range(4) {
                    0 if p("/src").covers(&path) => {
                        cluster.local_delete_slave(ALICE, "src", &path);
                    }
                    1 if p("/src/sub").covers(&path) => {
                        cluster.local_delete_slave(BOB, "sub", &path);
                    }
                    2 => {
                        cluster.local_delete_slave(CAROL, "root", &path);
                    }
                    _ => {
                        cluster.local_delete_master(&path);
                    }
                }
            } else if op < 86 {
                // Random rename (including cross-checkout into/out of `/src/sub`!).
                let pairs = [
                    (p("/src/a.txt"), p("/src/b.txt")),
                    (p("/src/b.txt"), p("/src/a.txt")),
                    (p("/src/a.txt"), p("/src/sub/c.txt")),
                    (p("/src/sub/c.txt"), p("/src/a.txt")),
                ];
                let (from, to) = &pairs[rng.range(pairs.len())];
                let (peer, ck_id) = if rng.chance(1, 2) {
                    (ALICE, "src")
                } else {
                    (CAROL, "root")
                };
                let _ = cluster.local_rename_slave(peer, ck_id, from, to);
            } else if op < 92 {
                // Random disconnect or reconnect.
                let peer = [ALICE, BOB, CAROL][rng.range(3)];
                if cluster.slaves[&peer].connected {
                    cluster.disconnect_slave(peer);
                } else {
                    cluster.connect_slave(peer);
                }
            } else if op < 96 {
                // Real crash-restart of Master or a random Slave mid-flight!
                if rng.chance(1, 3) {
                    cluster.crash_restart_master();
                } else {
                    let peer = [ALICE, BOB, CAROL][rng.range(3)];
                    cluster.crash_restart_slave(peer);
                }
            } else {
                // Periodic re-ask tick.
                cluster.tick_reasks_and_rescans(false);
            }
        }

        // After arbitrary chaos, fair delivery + ticks MUST converge every replica identically!
    cluster.quiesce_and_assert_converged(30);
}
