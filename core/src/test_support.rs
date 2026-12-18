use std::collections::{HashMap, VecDeque};
use std::fs;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use filetime::FileTime;
use tempfile::TempDir;

use crate::config::{
    CheckoutConfig, LoadedMaster, LoadedSlave, MasterConfig, MasterTransport, SlaveAcl,
    SlaveConfig, TransportKind,
};
use crate::hash::{ContentHash, DirNode, FileNode, SubtreeRoot};
use crate::keys::format_hex_key;
use crate::master::{Master, MasterError, Reply as MasterReply};
use crate::merkle::{DirChild, empty_dir_node, file_node};
use crate::meta::{FileMetadata, hash_bytes};
use crate::path::{
    CanonicalPath, EntryName, RESERVED_CONFLICTS, RESERVED_TMP, conflict_sidecar_path,
};
use crate::protocol::{
    BulkEncoding, BulkHeader, CheckoutAck, CheckoutRef, ProtocolMessage,
    TransferFailure, TransferId, TransferOutcome, TransferResult,
};
use crate::recovery::{EpochId, RecoveryEntry, WireRecoveryKind};
use crate::slave::{Reply as SlaveReply, RescanStat, Slave, SlaveError};
use crate::storage::RedbStorage;
use crate::tune::TuneSpec;
use crate::watch::LocalEvent;

/// Test-only in-memory content map used by [`TestMaster`] and [`TestSlave`] to
/// automatically fulfill `SignatureRequest`s through the real `apply_bulk` path.
#[derive(Default, Clone)]
pub struct MemoryContent {
    bodies: HashMap<ContentHash, Vec<u8>>,
}

impl MemoryContent {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn offer(&mut self, hash: ContentHash, bytes: Vec<u8>) {
        self.bodies.insert(hash, bytes);
    }

    pub fn offer_bytes(&mut self, bytes: &[u8]) -> ContentHash {
        let hash = hash_bytes(bytes);
        self.bodies.insert(hash, bytes.to_vec());
        hash
    }

    pub fn with_bodies(items: &[&[u8]]) -> Self {
        let mut out = Self::new();
        for bytes in items {
            out.offer_bytes(bytes);
        }
        out
    }

    pub fn get(&self, hash: &ContentHash) -> Option<&[u8]> {
        self.bodies.get(hash).map(Vec::as_slice)
    }
}

/// Test wrapper around [`Master`] that fulfills `SignatureRequest` replies
/// through the real [`Master::apply_bulk`] pipeline when the hash is present in
/// `bodies`.
pub struct TestMaster {
    inner: Master,
    bodies: MemoryContent,
}

impl TestMaster {
    pub fn new(inner: Master, bodies: MemoryContent) -> Self {
        Self { inner, bodies }
    }

    pub fn into_inner(self) -> Master {
        self.inner
    }

    pub fn offer(&mut self, bytes: &[u8]) -> ContentHash {
        self.bodies.offer_bytes(bytes)
    }

    pub fn sub_alice(&mut self) {
        self.handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
    }

    pub fn sub_backup(&mut self, checkouts: &[(&str, &str)]) {
        self.handle(BACKUP, subscribe("backup-1", checkouts))
            .unwrap();
    }

    pub fn sub_both(&mut self) {
        self.sub_alice();
        self.sub_backup(&[("bak", "/")]);
    }

    pub fn seed_file(&mut self, peer: [u8; 32], ck: &str, path: &str, bytes: &[u8]) -> FileMetadata {
        self.offer(bytes);
        let meta = file_meta(bytes);
        self.expect_cas_accept(peer, announce(ck, path, meta.clone(), None));
        meta
    }

    pub fn seed_dir(&mut self, peer: [u8; 32], ck: &str, path: &str) -> FileMetadata {
        let meta = dir_meta();
        self.expect_cas_accept(peer, announce(ck, path, meta.clone(), None));
        meta
    }

    pub fn expect_cas_accept(&mut self, peer: [u8; 32], msg: ProtocolMessage) -> Option<FileNode> {
        match self.handle(peer, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(file_node),
                ..
            })) => file_node,
            other => panic!("expected TransferResult(Accepted), got {other:?}"),
        }
    }

    pub fn expect_cas_reject(
        &mut self,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> (CanonicalPath, Option<FileMetadata>) {
        match self.handle(peer, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Rejected(current),
                ..
            })) => (path, current),
            other => panic!("expected TransferResult(Rejected), got {other:?}"),
        }
    }

    pub fn expect_error(&mut self, peer: [u8; 32], msg: ProtocolMessage, expected_code: &str) {
        match self.handle(peer, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, expected_code);
            }
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(failure),
                ..
            })) => {
                assert_eq!(failure.code(), expected_code);
            }
            other => panic!("expected Error/Failed({expected_code}), got {other:?}"),
        }
    }

    pub fn expect_sig_req(
        &mut self,
        peer: [u8; 32],
        msg: ProtocolMessage,
    ) -> (TransferId, ContentHash, Vec<u8>) {
        match self.handle(peer, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::SignatureRequest {
                transfer_id,
                want_hash,
                signature,
                ..
            }) => (transfer_id, want_hash, signature),
            other => panic!("expected SignatureRequest, got {other:?}"),
        }
    }

    pub fn expect_rename_accept(
        &mut self,
        peer: [u8; 32],
        msg: ProtocolMessage,
        _expected_from: &str,
        expected_to: &str,
    ) -> Option<FileNode> {
        match self.handle(peer, msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path: to_path,
                outcome: TransferOutcome::Accepted(to_node),
                ..
            })) => {
                assert_eq!(to_path, p(expected_to));
                to_node
            }
            other => panic!("expected TransferResult(Accepted(to)), got {other:?}"),
        }
    }

    pub fn handle(&mut self, peer: [u8; 32], msg: ProtocolMessage) -> Result<MasterReply, MasterError> {
        let reply = self.inner.handle(peer, msg)?;
        if let MasterReply::Send(ProtocolMessage::SignatureRequest {
            transfer_id,
            ref checkout_id,
            ref path,
            want_hash,
            ..
        }) = reply
        {
            if let Some(body) = self.bodies.get(&want_hash) {
                let header = BulkHeader {
                    transfer_id,
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    want_hash,
                    encoding: BulkEncoding::Whole,
                    size: body.len() as u64,
                };
                return self.inner.apply_bulk(peer, header, body);
            }
        }
        Ok(reply)
    }
}

impl Deref for TestMaster {
    type Target = Master;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TestMaster {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Test wrapper around [`Slave`] that fulfills `SignatureRequest` replies
/// through the real [`Slave::apply_bulk`] pipeline when the hash is present in
/// `bodies`.
pub struct TestSlave {
    inner: Slave,
    bodies: MemoryContent,
}

impl TestSlave {
    pub fn new(inner: Slave, bodies: MemoryContent) -> Self {
        Self { inner, bodies }
    }

    pub fn into_inner(self) -> Slave {
        self.inner
    }

    pub fn offer(&mut self, bytes: &[u8]) -> ContentHash {
        self.bodies.offer_bytes(bytes)
    }

    pub fn local(&self, ck: &str) -> PathBuf {
        self.inner.checkout_local(ck).unwrap().to_path_buf()
    }

    pub fn send(&mut self, msg: ProtocolMessage) -> Vec<ProtocolMessage> {
        slave_send(self.handle(msg).unwrap())
    }

    pub fn send_and_drain(&mut self, msg: ProtocolMessage) -> Vec<ProtocolMessage> {
        let reply = self.handle(msg).unwrap();
        slave_send_and_drain(self, reply)
    }

    pub fn seed_remote_file(&mut self, ck: &str, path: &str, bytes: &[u8]) -> FileMetadata {
        self.offer(bytes);
        let meta = file_meta(bytes);
        self.send(announce(ck, path, meta.clone(), None));
        meta
    }

    pub fn seed_remote_dir(&mut self, ck: &str, path: &str) -> FileMetadata {
        let meta = dir_meta();
        self.send(announce(ck, path, meta.clone(), None));
        meta
    }

    pub fn seed_local_src(&mut self, rel: &str, bytes: &[u8]) -> FileMetadata {
        let host = self.local("src").join(rel);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&host, bytes).unwrap();
        let path_str = format!("/src/{rel}");
        let created = self
            .inner
            .note_local("src", LocalEvent::Changed(p(&path_str)))
            .unwrap();
        let ProtocolMessage::FileAnnounce {
            transfer_id, new, ..
        } = &created[0]
        else {
            panic!("expected FileAnnounce, got {created:?}");
        };
        let meta = new.clone();
        self.send(cas_accept(*transfer_id, "src", &path_str, Some(file_node(&meta))));
        meta
    }

    pub fn run_rescan_stats(&mut self, ck: &str) -> Vec<ProtocolMessage> {
        self.inner.request_rescan(ck).unwrap();
        let mut out = Vec::new();
        loop {
            let batch = self.inner.take_rescan_stats().unwrap();
            if batch.is_empty() {
                break;
            }
            let stated = batch.into_iter().map(RescanStat::inspect).collect();
            out.extend(self.inner.apply_rescan_stats(stated).unwrap());
            out.extend(self.inner.drain_hashes().unwrap());
        }
        out.extend(self.inner.crawl_step().unwrap());
        out
    }

    pub fn handle(&mut self, msg: ProtocolMessage) -> Result<SlaveReply, SlaveError> {
        let reply = self.inner.handle(msg)?;
        let SlaveReply::Send(msgs) = reply else {
            return Ok(reply);
        };
        let mut out = Vec::new();
        for item in msgs {
            if let ProtocolMessage::SignatureRequest {
                transfer_id,
                ref checkout_id,
                ref path,
                want_hash,
                ..
            } = item
            {
                if let Some(body) = self.bodies.get(&want_hash) {
                    let header = BulkHeader {
                        transfer_id,
                        checkout_id: checkout_id.clone(),
                        path: path.clone(),
                        want_hash,
                        encoding: BulkEncoding::Whole,
                        size: body.len() as u64,
                    };
                    match self.inner.apply_bulk(header, body)? {
                        SlaveReply::Send(more) => out.extend(more),
                        other => return Ok(other),
                    }
                    continue;
                }
            }
            out.push(item);
        }
        Ok(SlaveReply::Send(out))
    }
}

impl Deref for TestSlave {
    type Target = Slave;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TestSlave {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

pub const ALICE: [u8; 32] = [0xA1; 32];
pub const BACKUP: [u8; 32] = [0xB1; 32];
pub const MASTER_PIN: [u8; 32] = [0x11; 32];
pub const MTIME: i64 = 1_700_000_000_000;

/// Canonical path from a test literal. Panics on a non-canonical spelling,
/// which in a test is a typo, not an input to handle.
pub fn p(path: &str) -> CanonicalPath {
    CanonicalPath::parse(path).expect("canonical test path")
}

pub fn name(value: &str) -> EntryName {
    EntryName::parse(value).expect("valid test entry name")
}

/// In-memory [`RedbStorage`] for unit and integration tests.
pub fn mem_store() -> RedbStorage {
    RedbStorage::in_memory().expect("in-memory redb")
}

pub fn slave_acl(id: &str, key: [u8; 32], prefixes: &[&str]) -> SlaveAcl {
    SlaveAcl {
        id: id.into(),
        public_keys: vec![format_hex_key(&key)],
        allowed_prefixes: prefixes.iter().map(|s| (*s).to_string()).collect(),
    }
}

pub fn subscribe(id: &str, checkouts: &[(&str, &str)]) -> ProtocolMessage {
    ProtocolMessage::Subscribe {
        slave_id: id.into(),
        checkouts: checkouts
            .iter()
            .map(|(id, central)| CheckoutRef {
                id: (*id).into(),
                central: p(central),
                op_generation: 0,
                settled_op_seq: 0,
                legacy_ops_settled: true,
            })
            .collect(),
    }
}

pub fn alice_master(sandbox: &SyncSandbox, bodies: MemoryContent) -> TestMaster {
    let cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    TestMaster::new(
        Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap(),
        bodies,
    )
}

pub fn two_slave_master(sandbox: &SyncSandbox, bodies: MemoryContent) -> TestMaster {
    let cfg_path = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    TestMaster::new(
        Master::open(LoadedMaster::load(&cfg_path).unwrap(), mem_store()).unwrap(),
        bodies,
    )
}

pub fn alice_slave(sandbox: &SyncSandbox, bodies: MemoryContent) -> TestSlave {
    let local = sandbox.add_checkout("dev-alice", "src");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    TestSlave::new(
        Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap(),
        bodies,
    )
}

pub fn backup_slave(sandbox: &SyncSandbox, bodies: MemoryContent) -> TestSlave {
    let overlap = sandbox.overlap_backup_slave();
    let cfg_path = sandbox.write_slave_config(
        "backup-1",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: overlap.src.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "bak".into(),
                central: "/".into(),
                local: overlap.bak.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER_PIN)],
    );
    TestSlave::new(
        Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap(),
        bodies,
    )
}

pub fn master_send(reply: MasterReply) -> ProtocolMessage {
    match reply {
        MasterReply::Send(msg) => msg,
        other => panic!("expected Send, got {other:?}"),
    }
}

pub fn slave_send(reply: SlaveReply) -> Vec<ProtocolMessage> {
    match reply {
        SlaveReply::Send(msgs) => msgs,
        other => panic!("expected Send, got {other:?}"),
    }
}

pub fn slave_send_and_drain(slave: &mut Slave, reply: SlaveReply) -> Vec<ProtocolMessage> {
    let mut msgs = slave_send(reply);
    msgs.extend(slave.drain_hashes().unwrap());
    msgs
}

pub struct TempTree {
    pub dir: TempDir,
}

impl Default for TempTree {
    fn default() -> Self {
        Self::new()
    }
}

impl TempTree {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn builder(&self) -> TreeBuilder {
        TreeBuilder {
            root: self.path().to_path_buf(),
        }
    }
}

pub struct TreeBuilder {
    root: PathBuf,
}

impl TreeBuilder {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn mkdir(&self, rel: &str) -> PathBuf {
        let path = self.root.join(rel);
        fs::create_dir_all(&path).expect("mkdir");
        path
    }

    pub fn file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(&path, bytes).expect("write");
        path
    }

    pub fn symlink(&self, rel: &str, target: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, &path).expect("symlink");
        #[cfg(not(unix))]
        panic!("symlink fixtures require unix");
        path
    }

    pub fn set_mtime_ns(&self, rel: &str, mtime_ns: i64) {
        set_mtime_ns(&self.root.join(rel), mtime_ns);
    }

    #[cfg(unix)]
    pub fn set_mode(&self, rel: &str, mode: u32) {
        fs::set_permissions(
            self.root.join(rel),
            fs::Permissions::from_mode(mode & 0o7777),
        )
        .expect("chmod");
    }
}

pub fn set_mtime_ns(path: &Path, mtime_ns: i64) {
    let seconds = mtime_ns.div_euclid(1_000_000_000);
    let nanos = mtime_ns.rem_euclid(1_000_000_000) as u32;
    filetime::set_file_mtime(path, FileTime::from_unix_time(seconds, nanos)).expect("mtime");
}

/// Isolated master + slave checkout layout.
///
/// ```text
/// {tmp}/
///   master/central/          # central_root
///   master/index.redb
///   master/master.toml
///   slaves/{id}/checkouts/{checkout_id}/
///   slaves/{id}/cache.redb
///   slaves/{id}/slave.toml
/// ```
pub struct SyncSandbox {
    pub tmp: TempDir,
}

impl Default for SyncSandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncSandbox {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(tmp.path().join("master/central")).expect("central_root");
        Self { tmp }
    }

    pub fn path(&self) -> &Path {
        self.tmp.path()
    }

    pub fn central_root(&self) -> PathBuf {
        self.path().join("master/central")
    }

    pub fn master_db(&self) -> PathBuf {
        self.path().join("master/index.redb")
    }

    pub fn master_config_path(&self) -> PathBuf {
        self.path().join("master/master.toml")
    }

    pub fn slave_root(&self, slave_id: &str) -> PathBuf {
        self.path().join("slaves").join(slave_id)
    }

    pub fn slave_db(&self, slave_id: &str) -> PathBuf {
        self.slave_root(slave_id).join("cache.redb")
    }

    pub fn add_checkout(&self, slave_id: &str, checkout_id: &str) -> PathBuf {
        let local = self
            .slave_root(slave_id)
            .join("checkouts")
            .join(checkout_id);
        fs::create_dir_all(&local).expect("checkout");
        fs::create_dir_all(local.join(RESERVED_TMP)).expect("tmp");
        fs::create_dir_all(local.join(RESERVED_CONFLICTS)).expect("conflicts");
        local
    }

    pub fn tree(&self, host_root: &Path) -> TreeBuilder {
        TreeBuilder::new(host_root)
    }

    /// Spec §16 scenario: one slave with `/src` and `/` checkouts.
    pub fn overlap_backup_slave(&self) -> OverlapLayout {
        let src = self.add_checkout("backup-1", "src");
        let bak = self.add_checkout("backup-1", "bak");
        OverlapLayout { src, bak }
    }

    pub fn write_master_config(&self, slaves: Vec<SlaveAcl>) -> PathBuf {
        let cfg = MasterConfig {
            central_root: self.central_root().to_string_lossy().into_owned(),
            listen_addr: "127.0.0.1:0".into(),
            transport: MasterTransport::Both,
            master_key_path: self
                .path()
                .join("master/master.key")
                .to_string_lossy()
                .into_owned(),
            db_path: self.master_db().to_string_lossy().into_owned(),
            log_level: "debug".into(),
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 0,
            max_checkouts_per_slave: 100,
            max_connections: 100,
            max_connection_attempts_per_minute: 60,
            control_socket: None,
            control_socket_mode: None,
            slaves,
            tune: TuneSpec::default(),
        };
        write_toml_600(self.master_config_path(), &cfg.to_toml().expect("toml"))
    }

    pub fn write_slave_config(
        &self,
        slave_id: &str,
        checkouts: Vec<CheckoutConfig>,
        master_public_keys: Vec<String>,
    ) -> PathBuf {
        let root = self.slave_root(slave_id);
        fs::create_dir_all(&root).expect("slave root");
        let cfg = SlaveConfig {
            slave_id: slave_id.into(),
            master_addr: "127.0.0.1:8443".into(),
            transport: TransportKind::Quic,
            slave_key_path: root.join("slave.key").to_string_lossy().into_owned(),
            master_public_keys,
            db_path: self.slave_db(slave_id).to_string_lossy().into_owned(),
            log_level: "debug".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 0,
            control_socket: None,
            control_socket_mode: None,
            checkouts,
            tune: TuneSpec::default(),
        };
        write_toml_600(root.join("slave.toml"), &cfg.to_toml().expect("toml"))
    }

    pub fn write_slave_checkouts(
        &self,
        slave_id: &str,
        checkouts: &[(&str, &str, &Path)],
    ) -> PathBuf {
        let cfgs = checkouts
            .iter()
            .map(|(id, central, local)| CheckoutConfig {
                id: (*id).into(),
                central: (*central).into(),
                local: local.to_string_lossy().into_owned(),
            })
            .collect();
        self.write_slave_config(slave_id, cfgs, vec![format_hex_key(&MASTER_PIN)])
    }

    pub fn open_slave_with_store(
        &self,
        slave_id: &str,
        checkouts: &[(&str, &str, &Path)],
        store: RedbStorage,
        bodies: MemoryContent,
    ) -> TestSlave {
        let cfg = LoadedSlave::load(self.write_slave_checkouts(slave_id, checkouts)).unwrap();
        TestSlave::new(Slave::open(cfg, store).unwrap(), bodies)
    }

    pub fn read_central(&self, rel: &str) -> Vec<u8> {
        fs::read(self.central_root().join(rel)).unwrap()
    }

    pub fn central_exists(&self, rel: &str) -> bool {
        self.central_root().join(rel).exists()
    }
}

fn write_toml_600(path: PathBuf, body: &str) -> PathBuf {
    fs::write(&path, body).expect("write toml");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod toml");
    path
}

pub struct OverlapLayout {
    pub src: PathBuf,
    pub bak: PathBuf,
}

pub fn expected_file_node(meta: &FileMetadata) -> FileNode {
    let mut buf = Vec::with_capacity(1 + 32 + 8 + 8 + 4);
    buf.push(u8::from(meta.kind()));
    buf.extend_from_slice(meta.content_hash().as_bytes());
    buf.extend_from_slice(&meta.size().to_be_bytes());
    buf.extend_from_slice(&meta.mtime_ns().to_be_bytes());
    buf.extend_from_slice(&meta.mode().to_be_bytes());
    FileNode::from_bytes(*blake3::hash(&buf).as_bytes())
}

pub fn expected_dir_node(mut entries: Vec<(u8, String, [u8; 32])>) -> DirNode {
    entries.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    let mut buf = Vec::new();
    for (kind, name, hash) in entries {
        buf.push(kind);
        let name_bytes = name.as_bytes();
        buf.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&hash);
    }
    DirNode::from_bytes(*blake3::hash(&buf).as_bytes())
}

// ---------------------------------------------------------------------------
// Concise metadata & ProtocolMessage builders
// ---------------------------------------------------------------------------

pub fn file_meta(bytes: &[u8]) -> FileMetadata {
    FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes))
}

pub fn file_meta_at(bytes: &[u8], mtime: i64, mode: u32) -> FileMetadata {
    FileMetadata::file(bytes.len() as u64, mtime, mode, hash_bytes(bytes))
}

pub fn fake_file(byte: u8) -> FileMetadata {
    FileMetadata::file(3, MTIME, 0o100644, ContentHash::from_bytes([byte; 32]))
}

pub fn dir_meta() -> FileMetadata {
    FileMetadata::directory(MTIME, 0o040755)
}

pub fn dir_meta_at(mtime: i64, mode: u32) -> FileMetadata {
    FileMetadata::directory(mtime, mode)
}

pub fn symlink_meta(target: &[u8]) -> FileMetadata {
    FileMetadata::symlink(target.len() as u64, MTIME, 0o120777, hash_bytes(target))
}

pub fn msg_transfer_id(msg: &ProtocolMessage) -> TransferId {
    match msg {
        ProtocolMessage::FileAnnounce { transfer_id, .. }
        | ProtocolMessage::Delete { transfer_id, .. }
        | ProtocolMessage::Rename { transfer_id, .. }
        | ProtocolMessage::SignatureRequest { transfer_id, .. }
        | ProtocolMessage::RecoveryPush { transfer_id, .. }
        | ProtocolMessage::RecoveryDelete { transfer_id, .. } => *transfer_id,
        ProtocolMessage::TransferResult(res) => res.id,
        other => panic!("message has no TransferId: {other:?}"),
    }
}

pub fn announce(
    ck: &str,
    path: &str,
    new: FileMetadata,
    basis: Option<FileNode>,
) -> ProtocolMessage {
    ProtocolMessage::FileAnnounce {
        transfer_id: TransferId::NONE,
        checkout_id: ck.into(),
        path: p(path),
        new,
        basis,
    }
}

pub fn delete_msg(ck: &str, path: &str, basis: FileNode) -> ProtocolMessage {
    ProtocolMessage::Delete {
        transfer_id: TransferId::NONE,
        op_id: None,
        checkout_id: ck.into(),
        path: p(path),
        basis,
    }
}

pub fn rename_msg(
    ck: &str,
    from: &str,
    to: &str,
    from_basis: FileNode,
    to_new: FileMetadata,
) -> ProtocolMessage {
    ProtocolMessage::Rename {
        transfer_id: TransferId::NONE,
        op_id: None,
        checkout_id: ck.into(),
        from: p(from),
        to: p(to),
        from_basis,
        to_new,
    }
}

pub fn cas_accept(
    id: TransferId,
    ck: &str,
    path: &str,
    node: Option<FileNode>,
) -> ProtocolMessage {
    ProtocolMessage::transfer_accepted(id, ck, p(path), node)
}

pub fn cas_reject(
    id: TransferId,
    ck: &str,
    path: &str,
    current: Option<FileMetadata>,
) -> ProtocolMessage {
    ProtocolMessage::transfer_rejected(id, ck, p(path), current)
}

pub fn transfer_failed(
    id: TransferId,
    ck: &str,
    path: &str,
    failure: TransferFailure,
) -> ProtocolMessage {
    ProtocolMessage::transfer_failed(id, ck, p(path), failure)
}

pub fn root_report(ck: &str, path: &str, root: SubtreeRoot) -> ProtocolMessage {
    ProtocolMessage::RootReport {
        checkout_id: ck.into(),
        path: p(path),
        root,
    }
}

pub fn root_ack(ck: &str, path: &str, matched: bool, master_root: SubtreeRoot) -> ProtocolMessage {
    ProtocolMessage::RootAck {
        checkout_id: ck.into(),
        path: p(path),
        matched,
        master_root,
    }
}

pub fn dir_list_req(ck: &str, path: &str, after: Option<&str>) -> ProtocolMessage {
    ProtocolMessage::DirListRequest {
        checkout_id: ck.into(),
        path: p(path),
        after: after.map(name),
    }
}

pub fn dir_list_resp(
    ck: &str,
    path: &str,
    after: Option<&str>,
    entries: Vec<DirChild>,
    more: bool,
) -> ProtocolMessage {
    ProtocolMessage::DirListResponse {
        checkout_id: ck.into(),
        path: p(path),
        after: after.map(name),
        entries,
        more,
    }
}

pub fn sig_req(
    ck: &str,
    path: &str,
    want_hash: ContentHash,
    signature: Vec<u8>,
) -> ProtocolMessage {
    sig_req_id(TransferId::NONE, ck, path, want_hash, signature)
}

pub fn sig_req_id(
    transfer_id: TransferId,
    ck: &str,
    path: &str,
    want_hash: ContentHash,
    signature: Vec<u8>,
) -> ProtocolMessage {
    ProtocolMessage::SignatureRequest {
        transfer_id,
        checkout_id: ck.into(),
        path: p(path),
        want_hash,
        signature,
    }
}

pub fn whole_header(ck: &str, path: &str, body: &[u8]) -> BulkHeader {
    whole_header_id(TransferId::NONE, ck, path, body)
}

pub fn whole_header_id(id: TransferId, ck: &str, path: &str, body: &[u8]) -> BulkHeader {
    bulk_header_id(id, ck, path, hash_bytes(body), BulkEncoding::Whole, body.len() as u64)
}

pub fn bulk_header(
    ck: &str,
    path: &str,
    want_hash: ContentHash,
    encoding: BulkEncoding,
    size: u64,
) -> BulkHeader {
    bulk_header_id(TransferId::NONE, ck, path, want_hash, encoding, size)
}

pub fn bulk_header_id(
    transfer_id: TransferId,
    ck: &str,
    path: &str,
    want_hash: ContentHash,
    encoding: BulkEncoding,
    size: u64,
) -> BulkHeader {
    BulkHeader {
        transfer_id,
        checkout_id: ck.into(),
        path: p(path),
        want_hash,
        encoding,
        size,
    }
}

pub fn subscribe_ack(checkouts: &[(&str, &str, SubtreeRoot)]) -> ProtocolMessage {
    ProtocolMessage::SubscribeAck {
        checkouts: checkouts
            .iter()
            .map(|(id, central, master_root)| CheckoutAck {
                id: (*id).into(),
                central: p(central),
                master_root: *master_root,
            })
            .collect(),
    }
}

pub fn subscribe_ack_empty(ck: &str, central: &str) -> ProtocolMessage {
    subscribe_ack(&[(ck, central, empty_dir_node().into())])
}

pub fn sealed_epoch(prefix: &str, epoch_id: EpochId, seq: u64) -> ProtocolMessage {
    ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry {
            prefix: p(prefix),
            epoch_id,
            seq,
            kind: WireRecoveryKind::Sealed {
                sealed_root: Some(empty_dir_node().into()),
            },
        }],
    }
}

pub fn dir_file(entry: &str, meta: &FileMetadata) -> DirChild {
    DirChild::File {
        name: name(entry),
        node: file_node(meta),
    }
}

pub fn dir_child_dir(entry: &str, node: DirNode) -> DirChild {
    DirChild::Directory {
        name: name(entry),
        node,
    }
}

// ---------------------------------------------------------------------------
// Live 2-peer Master + Slave test harness
// ---------------------------------------------------------------------------

pub struct TestPair {
    pub sandbox: SyncSandbox,
    pub master: Master,
    pub slave: Slave,
    pub local: PathBuf,
}

impl Default for TestPair {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPair {
    pub fn new() -> Self {
        let sandbox = SyncSandbox::new();
        let master = alice_master(&sandbox, MemoryContent::new()).into_inner();
        let slave = alice_slave(&sandbox, MemoryContent::new()).into_inner();
        let local = slave.checkout_local("src").unwrap().to_path_buf();
        let mut pair = Self {
            sandbox,
            master,
            slave,
            local,
        };
        let sub = pair.slave.subscribe();
        pair.drive_ok(vec![sub], "initial subscribe");
        pair
    }

    pub fn drive(
        &mut self,
        initial_from_slave: Vec<ProtocolMessage>,
    ) -> (Vec<ProtocolMessage>, Vec<ProtocolMessage>) {
        let mut to_master: VecDeque<ProtocolMessage> = initial_from_slave.into();
        let mut to_slave: VecDeque<ProtocolMessage> = VecDeque::new();
        let mut rejects = Vec::new();
        let mut errors = Vec::new();

        loop {
            let mut progressed = false;
            while let Some(msg) = to_master.pop_front() {
                progressed = true;
                if matches!(
                    &msg,
                    ProtocolMessage::Error { .. }
                        | ProtocolMessage::TransferResult(TransferResult {
                            outcome: TransferOutcome::Failed(_),
                            ..
                        })
                ) {
                    errors.push(msg.clone());
                }
                match self.master.handle(ALICE, msg).unwrap() {
                    MasterReply::Send(reply) => to_slave.push_back(reply),
                    MasterReply::SendMany(replies) => to_slave.extend(replies),
                    MasterReply::Quiet => {}
                    MasterReply::Bulk(xfer) => {
                        match self.slave.apply_bulk(xfer.header, &xfer.body).unwrap() {
                            SlaveReply::Send(msgs) => to_master.extend(msgs),
                            other => panic!("unexpected slave bulk reply: {other:?}"),
                        }
                    }
                    MasterReply::Hangup { reason, .. } => {
                        panic!("unexpected master hangup: {reason}")
                    }
                }
            }
            while let Some(msg) = to_slave.pop_front() {
                progressed = true;
                if matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        outcome: TransferOutcome::Rejected(_),
                        ..
                    })
                ) {
                    rejects.push(msg.clone());
                }
                if matches!(
                    &msg,
                    ProtocolMessage::Error { .. }
                        | ProtocolMessage::TransferResult(TransferResult {
                            outcome: TransferOutcome::Failed(_),
                            ..
                        })
                ) {
                    errors.push(msg.clone());
                }
                match self.slave.handle(msg).unwrap() {
                    SlaveReply::Send(msgs) => to_master.extend(msgs),
                    SlaveReply::Bulk(xfer) => {
                        match self
                            .master
                            .apply_bulk(ALICE, xfer.header, &xfer.body)
                            .unwrap()
                        {
                            MasterReply::Send(reply) => to_slave.push_back(reply),
                            MasterReply::SendMany(replies) => to_slave.extend(replies),
                            MasterReply::Quiet => {}
                            other => panic!("unexpected master bulk reply: {other:?}"),
                        }
                    }
                    SlaveReply::Hangup { reason } => panic!("unexpected slave hangup: {reason}"),
                }
                to_master.extend(self.slave.drain_hashes().unwrap());
            }
            if !progressed {
                break;
            }
        }
        (rejects, errors)
    }

    pub fn drive_ok(&mut self, msgs: Vec<ProtocolMessage>, label: &str) {
        let (rejects, errors) = self.drive(msgs);
        assert!(rejects.is_empty(), "{label}: unexpected CasReject: {rejects:?}");
        assert!(errors.is_empty(), "{label}: unexpected Error: {errors:?}");
    }

    pub fn note_batch(&mut self, events: impl IntoIterator<Item = LocalEvent>) -> Vec<ProtocolMessage> {
        let mut out = Vec::new();
        for ev in events {
            out.extend(self.slave.note_local("src", ev).unwrap());
        }
        out
    }

    /// Drive a single slave `FileAnnounce` through `SignatureRequest` + `Bulk` on
    /// master, stopping right before delivering the resulting `CasAccept` to slave.
    pub fn commit_inflight_announce(&mut self, announce_msg: ProtocolMessage) -> ProtocolMessage {
        let sig_req = master_send(self.master.handle(ALICE, announce_msg).unwrap());
        let bulk = match self.slave.handle(sig_req).unwrap() {
            SlaveReply::Bulk(xfer) => xfer,
            other => panic!("expected Bulk, got {other:?}"),
        };
        match self
            .master
            .apply_bulk(ALICE, bulk.header, &bulk.body)
            .unwrap()
        {
            MasterReply::Send(
                msg @ ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Accepted(_),
                    ..
                }),
            ) => msg,
            other => panic!("expected TransferResult(Accepted), got {other:?}"),
        }
    }

    pub fn assert_roots_converged(&mut self, label: &str) {
        let report = self
            .slave
            .rescan("src")
            .unwrap()
            .into_iter()
            .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
            .expect("rescan emits RootReport");
        match self.master.handle(ALICE, report).unwrap() {
            MasterReply::Send(ProtocolMessage::RootAck { matched, .. }) => {
                assert!(matched, "{label}: slave and master Merkle roots diverged");
            }
            other => panic!("{label}: expected RootAck, got {other:?}"),
        }
    }

    pub fn read_local(&self, rel: &str) -> Vec<u8> {
        fs::read(self.local.join(rel)).unwrap()
    }

    pub fn read_central(&self, rel: &str) -> Vec<u8> {
        self.sandbox.read_central(rel)
    }

    pub fn sidecar_exists(&self, path: &str, bytes: &[u8]) -> bool {
        conflict_sidecar_path(&self.local, &p(path), &hash_bytes(bytes)).exists()
    }
}

/// Write a real v2 Master (`RestoreIfMissing`) displaced entry and durable
/// `.record` into `{root}/.arborsync-tmp/displaced/` for crash-recovery tests.
#[allow(clippy::too_many_arguments)]
pub fn plant_master_displaced_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: crate::MutationId,
    entry_name: &str,
    entry_bytes: &[u8],
    target_rel: CanonicalPath,
    staged_ino: Option<(u64, u64)>,
    staged_meta: Option<FileMetadata>,
    expected_previous: Option<FileMetadata>,
) -> PathBuf {
    let displaced = root.join(RESERVED_TMP).join("displaced");
    fs::create_dir_all(&displaced).unwrap();
    let entry_path = displaced.join(entry_name);
    fs::write(&entry_path, entry_bytes).unwrap();
    crate::apply::write_test_displaced_record_v2(
        root,
        record_stem,
        mutation_id,
        entry_name,
        target_rel,
        None,
        staged_ino,
        staged_meta,
        expected_previous
            .as_ref()
            .map(crate::apply::ExpectedEntry::from_meta),
        crate::apply::DisplacedDisposition::RestoreIfMissing,
    )
    .unwrap();
    entry_path
}

/// Write a real v2 Slave (`PreserveAsConflict`) displaced entry and durable
/// `.record` into `{root}/.arborsync-tmp/displaced/` for crash-recovery tests.
pub fn plant_slave_displaced_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: crate::MutationId,
    entry_name: &str,
    entry_bytes: &[u8],
    target_rel: CanonicalPath,
    canonical_path: CanonicalPath,
) -> PathBuf {
    let displaced = root.join(RESERVED_TMP).join("displaced");
    fs::create_dir_all(&displaced).unwrap();
    let entry_path = displaced.join(entry_name);
    fs::write(&entry_path, entry_bytes).unwrap();
    crate::apply::write_test_displaced_record_v2(
        root,
        record_stem,
        mutation_id,
        entry_name,
        target_rel,
        None,
        None,
        None,
        None,
        crate::apply::DisplacedDisposition::PreserveAsConflict { canonical_path },
    )
    .unwrap();
    entry_path
}

/// Create a real v2 Slave (`PreserveAsConflict`) displaced directory entry and
/// durable `.record` in `{root}/.arborsync-tmp/displaced/` for crash-recovery
/// tests, returning the directory path for the caller to populate.
pub fn plant_slave_displaced_dir_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: crate::MutationId,
    entry_name: &str,
    target_rel: CanonicalPath,
    canonical_path: CanonicalPath,
) -> PathBuf {
    let displaced = root.join(RESERVED_TMP).join("displaced");
    fs::create_dir_all(&displaced).unwrap();
    let entry_path = displaced.join(entry_name);
    fs::create_dir_all(&entry_path).unwrap();
    crate::apply::write_test_displaced_record_v2(
        root,
        record_stem,
        mutation_id,
        entry_name,
        target_rel,
        None,
        None,
        None,
        None,
        crate::apply::DisplacedDisposition::PreserveAsConflict { canonical_path },
    )
    .unwrap();
    entry_path
}

/// Write a real v2 `RollbackCheck` displaced entry (holding an in-place user edit
/// on the same inode as `staged_meta`) and durable `.record` into
/// `{root}/.arborsync-tmp/displaced/` for crash-recovery tests.
#[allow(clippy::too_many_arguments)]
pub fn plant_rollback_check_edited_v2(
    root: &Path,
    record_stem: &str,
    mutation_id: crate::MutationId,
    entry_name: &str,
    staged_bytes: &[u8],
    edited_bytes: &[u8],
    target_rel: CanonicalPath,
    canonical_path: Option<CanonicalPath>,
) -> PathBuf {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    let displaced = root.join(RESERVED_TMP).join("displaced");
    fs::create_dir_all(&displaced).unwrap();
    let entry_path = displaced.join(entry_name);
    fs::write(&entry_path, staged_bytes).unwrap();
    let md = fs::symlink_metadata(&entry_path).unwrap();
    let staged_meta = crate::meta::observe_path(&entry_path)
        .unwrap()
        .into_present()
        .unwrap()
        .into_inner();
    {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&entry_path)
            .unwrap();
        f.write_all(edited_bytes).unwrap();
        f.sync_all().unwrap();
    }
    crate::apply::write_test_displaced_record_v2(
        root,
        record_stem,
        mutation_id,
        entry_name,
        target_rel,
        None,
        Some((md.dev(), md.ino())),
        Some(staged_meta),
        None,
        crate::apply::DisplacedDisposition::RollbackCheck { canonical_path },
    )
    .unwrap();
    entry_path
}
