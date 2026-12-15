use std::collections::HashMap;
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
use crate::hash::{ContentHash, DirNode, FileNode};
use crate::keys::format_hex_key;
use crate::master::{Master, MasterError, Reply as MasterReply};
use crate::meta::FileMetadata;
use crate::path::{CanonicalPath, EntryName, RESERVED_CONFLICTS, RESERVED_TMP};
use crate::protocol::{BulkEncoding, BulkHeader, CheckoutRef, ProtocolMessage};
use crate::slave::{Reply as SlaveReply, Slave, SlaveError};
use crate::storage::RedbStorage;
use crate::tune::TuneSpec;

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

    pub fn handle(&mut self, peer: [u8; 32], msg: ProtocolMessage) -> Result<MasterReply, MasterError> {
        let reply = self.inner.handle(peer, msg)?;
        if let MasterReply::Send(ProtocolMessage::SignatureRequest {
            ref checkout_id,
            ref path,
            want_hash,
            ..
        }) = reply
        {
            if let Some(body) = self.bodies.get(&want_hash) {
                let header = BulkHeader {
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

    pub fn handle(&mut self, msg: ProtocolMessage) -> Result<SlaveReply, SlaveError> {
        let reply = self.inner.handle(msg)?;
        let SlaveReply::Send(msgs) = reply else {
            return Ok(reply);
        };
        let mut out = Vec::new();
        for item in msgs {
            if let ProtocolMessage::SignatureRequest {
                ref checkout_id,
                ref path,
                want_hash,
                ..
            } = item
            {
                if let Some(body) = self.bodies.get(&want_hash) {
                    let header = BulkHeader {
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
