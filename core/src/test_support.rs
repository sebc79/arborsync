use std::collections::{HashMap, VecDeque};
use std::fs;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use filetime::FileTime;
use tempfile::TempDir;

use crate::cdc::{FastCdc, encode_chunk_record};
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
    BulkHeader, ChangeEntry, ChangeKind, CheckoutAck, CheckoutRef, CommitOp, ProtocolMessage,
    TransferFailure, TransferId, TransferOutcome, TransferResult,
};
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

    pub fn entry_seq(&self, path: &str) -> Option<u64> {
        self.inner.storage_handle().entry_seq(&p(path)).unwrap()
    }

    pub fn seed_file(&mut self, peer: [u8; 32], ck: &str, path: &str, bytes: &[u8]) -> FileMetadata {
        self.offer(bytes);
        let meta = file_meta(bytes);
        self.expect_cas_accept(peer, commit_create(ck, path, meta.clone()));
        meta
    }

    pub fn seed_dir(&mut self, peer: [u8; 32], ck: &str, path: &str) -> FileMetadata {
        let meta = dir_meta();
        self.expect_cas_accept(peer, commit_create(ck, path, meta.clone()));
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
        // Upload-then-commit: if a 1-op `Commit` carries a non-empty blob known to `self.bodies`,
        // stage it on master via the real `BlobOffer` -> `NeedChunks` -> `apply_bulk` flow first.
        if let ProtocolMessage::Commit { ref ops, .. } = msg {
            if let [CommitOp { path, new: Some(new), .. }] = ops.as_slice() {
                if !new.is_dir() && new.size() > 0 {
                    let want_hash = new.content_hash();
                    if let Some(body) = self.bodies.get(&want_hash).map(|b| b.to_vec()) {
                        let manifest = FastCdc::default().chunk_bytes(&body);
                        let offer_reply = self.inner.handle(
                            peer,
                            ProtocolMessage::BlobOffer {
                                content_hash: manifest.content_hash,
                                size: manifest.size,
                                chunks: manifest.chunks,
                                hint_path: Some(path.clone()),
                            },
                        )?;
                        if let MasterReply::Send(ProtocolMessage::NeedChunks {
                            content_hash,
                            missing,
                        }) = offer_reply
                        {
                            if let Some(xfer) =
                                crate::transfer::fulfill_bytes(content_hash, &body, &missing)
                            {
                                let _ = self.inner.apply_bulk(peer, xfer.header, &xfer.body)?;
                            }
                        }
                    }
                }
            }
        }
        self.inner.handle(peer, msg)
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
    next_seq: u64,
}

impl TestSlave {
    pub fn new(inner: Slave, bodies: MemoryContent) -> Self {
        Self {
            inner,
            bodies,
            next_seq: 1,
        }
    }

    pub fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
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

    /// Acknowledge any `BlobOffer` messages in `msgs` with `BlobReady` so the
    /// slave releases its upload-then-commit `FileAnnounce`s.
    pub fn settle_offers(&mut self, msgs: Vec<ProtocolMessage>) -> Vec<ProtocolMessage> {
        let mut queue: VecDeque<ProtocolMessage> = msgs.into();
        let mut out = Vec::new();
        while let Some(msg) = queue.pop_front() {
            if let ProtocolMessage::BlobOffer { content_hash, .. } = msg {
                queue.extend(self.send(ProtocolMessage::BlobReady { content_hash }));
            } else {
                out.push(msg);
            }
        }
        out
    }

    pub fn seed_remote_file(&mut self, ck: &str, path: &str, bytes: &[u8]) -> FileMetadata {
        self.offer(bytes);
        let meta = file_meta(bytes);
        let seq = self.alloc_seq();
        self.send(changes_present(ck, path, seq, meta.clone()));
        meta
    }

    pub fn seed_remote_dir(&mut self, ck: &str, path: &str) -> FileMetadata {
        let meta = dir_meta();
        let seq = self.alloc_seq();
        self.send(changes_present(ck, path, seq, meta.clone()));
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
        let commits = match created.first() {
            Some(ProtocolMessage::BlobOffer { content_hash, .. }) => {
                self.send(ProtocolMessage::BlobReady {
                    content_hash: *content_hash,
                })
            }
            _ => created,
        };
        let ProtocolMessage::Commit {
            transfer_id, ops, ..
        } = &commits[0]
        else {
            panic!("expected Commit, got {commits:?}");
        };
        let meta = ops[0].new.clone().expect("put op has new metadata");
        let seq = self.alloc_seq();
        self.send(cas_accept_seq(
            *transfer_id,
            "src",
            &path_str,
            Some(file_node(&meta)),
            seq,
        ));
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
        let mut queue: VecDeque<ProtocolMessage> = msgs.into();
        let mut out = Vec::new();
        while let Some(item) = queue.pop_front() {
            if let ProtocolMessage::NeedBlob { content_hash } = item {
                if let Some(body) = self.bodies.get(&content_hash).map(|b| b.to_vec()) {
                    let manifest = FastCdc::default().chunk_bytes(&body);
                    let manifest_reply = self.inner.handle(ProtocolMessage::BlobManifest {
                        content_hash: manifest.content_hash,
                        size: manifest.size,
                        chunks: manifest.chunks,
                    })?;
                    if let SlaveReply::Send(manifest_msgs) = manifest_reply {
                        for m in manifest_msgs {
                            if let ProtocolMessage::NeedChunks {
                                content_hash,
                                missing,
                            } = m
                            {
                                if let Some(xfer) =
                                    crate::transfer::fulfill_bytes(content_hash, &body, &missing)
                                {
                                    match self.inner.apply_bulk(xfer.header, &xfer.body)? {
                                        SlaveReply::Send(more) => queue.extend(more),
                                        other => return Ok(other),
                                    }
                                }
                            } else {
                                queue.push_back(m);
                            }
                        }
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
    subscribe_with_case(id, checkouts, false)
}

pub fn subscribe_case_insensitive(id: &str, checkouts: &[(&str, &str)]) -> ProtocolMessage {
    subscribe_with_case(id, checkouts, true)
}

pub fn subscribe_with_case(
    id: &str,
    checkouts: &[(&str, &str)],
    case_insensitive: bool,
) -> ProtocolMessage {
    ProtocolMessage::Subscribe {
        slave_id: id.into(),
        checkouts: checkouts
            .iter()
            .map(|(id, central)| CheckoutRef {
                id: (*id).into(),
                central: p(central),
                case_insensitive,
                conflicts: 0,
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
            ignore: Vec::new(),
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
                ignore: Vec::new(),
            },
            CheckoutConfig {
                id: "bak".into(),
                central: "/".into(),
                local: overlap.bak.to_string_lossy().into_owned(),
                ignore: Vec::new(),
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
            rescan_interval_seconds: 900,
            status_interval_seconds: 0,
            max_checkouts_per_slave: 100,
            max_connections: 100,
            max_connection_attempts_per_minute: 60,
            control_socket: None,
            control_socket_mode: None,
            ignore: crate::ignore::DEFAULT_IGNORES.iter().map(|s| (*s).into()).collect(),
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
            rescan_interval_seconds: 900,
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
                ignore: Vec::new(),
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
        if kind == crate::meta::EntryKind::Dir as u8 {
            buf.extend_from_slice(&0o040755u32.to_be_bytes());
        }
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
        ProtocolMessage::Commit { transfer_id, .. } => *transfer_id,
        ProtocolMessage::TransferResult(res) => res.id,
        other => panic!("message has no TransferId: {other:?}"),
    }
}

pub fn commit_create(ck: &str, path: &str, new: FileMetadata) -> ProtocolMessage {
    commit_put(ck, path, None, None, new)
}

pub fn commit_put(
    ck: &str,
    path: &str,
    base_seq: Option<u64>,
    base: Option<FileMetadata>,
    new: FileMetadata,
) -> ProtocolMessage {
    ProtocolMessage::commit_put(TransferId::NONE, ck, p(path), base_seq, base, new)
}

pub fn commit_delete(ck: &str, path: &str, base_seq: Option<u64>) -> ProtocolMessage {
    ProtocolMessage::commit_delete(TransferId::NONE, ck, p(path), base_seq, None)
}

pub fn commit_rename(
    ck: &str,
    from: &str,
    from_seq: Option<u64>,
    to: &str,
    to_new: FileMetadata,
) -> ProtocolMessage {
    ProtocolMessage::Commit {
        transfer_id: TransferId::NONE,
        checkout_id: ck.into(),
        ops: vec![
            CommitOp {
                path: p(to),
                base_seq: None,
                base: None,
                new: Some(to_new),
            },
            CommitOp {
                path: p(from),
                base_seq: from_seq,
                base: None,
                new: None,
            },
        ],
    }
}

pub fn changes_present(ck: &str, path: &str, seq: u64, meta: FileMetadata) -> ProtocolMessage {
    ProtocolMessage::ChangesResponse {
        checkout_id: ck.into(),
        entries: vec![ChangeEntry {
            path: p(path),
            seq,
            kind: ChangeKind::Present(meta),
        }],
        next_seq: seq,
        next_after_path: None,
        master_seq: seq,
        truncated: false,
    }
}

pub fn changes_deleted(ck: &str, path: &str, seq: u64) -> ProtocolMessage {
    ProtocolMessage::ChangesResponse {
        checkout_id: ck.into(),
        entries: vec![ChangeEntry {
            path: p(path),
            seq,
            kind: ChangeKind::Deleted,
        }],
        next_seq: seq,
        next_after_path: None,
        master_seq: seq,
        truncated: false,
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

pub fn cas_accept_seq(
    id: TransferId,
    ck: &str,
    path: &str,
    node: Option<FileNode>,
    seq: u64,
) -> ProtocolMessage {
    ProtocolMessage::transfer_accepted_seq(id, ck, p(path), node, seq)
}

pub fn cas_reject(
    id: TransferId,
    ck: &str,
    path: &str,
    current: Option<FileMetadata>,
) -> ProtocolMessage {
    ProtocolMessage::transfer_rejected(id, ck, p(path), current, 0)
}

pub fn transfer_failed(
    id: TransferId,
    ck: &str,
    path: &str,
    failure: TransferFailure,
) -> ProtocolMessage {
    ProtocolMessage::transfer_failed(id, ck, p(path), failure)
}

pub fn root_report(ck: &str, path: &str, root: SubtreeRoot, seq: u64) -> ProtocolMessage {
    ProtocolMessage::RootReport {
        checkout_id: ck.into(),
        path: p(path),
        root,
        seq,
        conflicts: 0,
    }
}

pub fn root_ack(ck: &str, path: &str, matched: bool, seq: u64) -> ProtocolMessage {
    ProtocolMessage::RootAck {
        checkout_id: ck.into(),
        path: p(path),
        matched,
        seq,
    }
}

pub fn bulk_chunks_for_bytes(body: &[u8]) -> (BulkHeader, Vec<u8>) {
    let manifest = FastCdc::default().chunk_bytes(body);
    let mut wire = Vec::new();
    let mut offset = 0usize;
    for cref in &manifest.chunks {
        let slice = &body[offset..offset + cref.len as usize];
        offset += cref.len as usize;
        encode_chunk_record(&mut wire, cref.hash, slice);
    }
    let header = BulkHeader {
        content_hash: manifest.content_hash,
        chunk_count: manifest.chunks.len() as u32,
        size: wire.len() as u64,
    };
    (header, wire)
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
        master_seq: 0,
        master_epoch: 1,
        ignore: crate::ignore::DEFAULT_IGNORES.iter().map(|s| (*s).into()).collect(),
    }
}

pub fn subscribe_ack_empty(ck: &str, central: &str) -> ProtocolMessage {
    subscribe_ack(&[(ck, central, empty_dir_node().into())])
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
        mode: 0o040755,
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
        self.slave.note_local_batch("src", events).unwrap()
    }

    /// Drive a single slave `BlobOffer` (or `FileAnnounce`) through the
    /// upload-then-commit handshake (`BlobOffer` -> `NeedChunks` -> `Bulk` ->
    /// `BlobReady` -> `FileAnnounce`) on master, stopping right before
    /// delivering the resulting `TransferResult(Accepted)` to slave.
    pub fn commit_inflight_announce(&mut self, mut msg: ProtocolMessage) -> ProtocolMessage {
        if matches!(msg, ProtocolMessage::BlobOffer { .. }) {
            let reply = master_send(self.master.handle(ALICE, msg).unwrap());
            let blob_ready = match reply {
                ProtocolMessage::BlobReady { .. } => reply,
                need @ ProtocolMessage::NeedChunks { .. } => {
                    let bulk = match self.slave.handle(need).unwrap() {
                        SlaveReply::Bulk(xfer) => xfer,
                        other => panic!("expected Bulk, got {other:?}"),
                    };
                    master_send(
                        self.master
                            .apply_bulk(ALICE, bulk.header, &bulk.body)
                            .unwrap(),
                    )
                }
                other => panic!("expected NeedChunks or BlobReady, got {other:?}"),
            };
            let mut commits = slave_send(self.slave.handle(blob_ready).unwrap());
            assert_eq!(commits.len(), 1, "expected 1 Commit after BlobReady, got {commits:?}");
            msg = commits.pop().unwrap();
        }
        match self.master.handle(ALICE, msg).unwrap() {
            MasterReply::Send(
                accepted @ ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Accepted(_),
                    ..
                }),
            ) => accepted,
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

pub mod io_faults {
    use std::collections::{HashMap, HashSet};
    use std::fs::OpenOptions;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, LazyLock, Mutex};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct FaultTable {
        free_bytes: HashMap<PathBuf, u64>,
        part_write_budget: HashMap<PathBuf, u64>,
        part_finalize_fail: HashSet<PathBuf>,
        apply_mutate_budget: HashMap<PathBuf, usize>,
        staging_fail: HashSet<PathBuf>,
        db_watched: HashSet<PathBuf>,
        db_fail: HashSet<PathBuf>,
    }

    static FAULTS: LazyLock<Mutex<FaultTable>> = LazyLock::new(|| Mutex::new(FaultTable::default()));

    fn norm(path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap_or_else(|_| {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                if let Ok(cp) = std::fs::canonicalize(parent) {
                    return cp.join(name);
                }
            }
            path.to_path_buf()
        })
    }

    fn enospc() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }

    /// Scoped test guard that clears every path prefix registered through it on Drop.
    #[derive(Default)]
    pub struct IoFaults {
        prefixes: Mutex<Vec<PathBuf>>,
    }

    impl IoFaults {
        pub fn new() -> Self { Self::default() }

        fn track(&self, path: &Path) -> PathBuf {
            let p = norm(path);
            self.prefixes.lock().expect("prefixes").push(p.clone());
            p
        }

        pub fn set_free_bytes(&self, dir: &Path, bytes: u64) {
            let p = self.track(dir);
            FAULTS.lock().expect("faults").free_bytes.insert(p, bytes);
        }

        pub fn clear_free_bytes(&self, dir: &Path) {
            let p = norm(dir);
            FAULTS.lock().expect("faults").free_bytes.remove(&p);
        }

        pub fn fail_part_write_after(&self, root: &Path, bytes_before_fail: u64) {
            let p = self.track(root);
            FAULTS.lock().expect("faults").part_write_budget.insert(p, bytes_before_fail);
        }

        pub fn clear_part_write(&self, root: &Path) {
            let p = norm(root);
            FAULTS.lock().expect("faults").part_write_budget.remove(&p);
        }

        pub fn fail_part_finalize(&self, root: &Path, fail: bool) {
            let p = self.track(root);
            let mut g = FAULTS.lock().expect("faults");
            if fail { g.part_finalize_fail.insert(p); } else { g.part_finalize_fail.remove(&p); }
        }

        pub fn fail_apply_after_ops(&self, root: &Path, ok_ops: usize) {
            let p = self.track(root);
            FAULTS.lock().expect("faults").apply_mutate_budget.insert(p, ok_ops);
        }

        pub fn clear_apply(&self, root: &Path) {
            let p = norm(root);
            FAULTS.lock().expect("faults").apply_mutate_budget.remove(&p);
        }

        pub fn fail_staging(&self, root: &Path, fail: bool) {
            let p = self.track(root);
            let mut g = FAULTS.lock().expect("faults");
            if fail { g.staging_fail.insert(p); } else { g.staging_fail.remove(&p); }
        }

        pub fn watch_db(&self, db_path: &Path) {
            let p = self.track(db_path);
            FAULTS.lock().expect("faults").db_watched.insert(p);
        }

        pub fn set_db_fail(&self, db_path: &Path, fail: bool) {
            let p = self.track(db_path);
            let mut g = FAULTS.lock().expect("faults");
            g.db_watched.insert(p.clone());
            if fail { g.db_fail.insert(p); } else { g.db_fail.remove(&p); }
        }

        pub fn clear_all(&self) {
            let prefixes = std::mem::take(&mut *self.prefixes.lock().expect("prefixes"));
            let mut g = FAULTS.lock().expect("faults");
            for p in prefixes {
                g.free_bytes.remove(&p);
                g.part_write_budget.remove(&p);
                g.part_finalize_fail.remove(&p);
                g.apply_mutate_budget.remove(&p);
                g.staging_fail.remove(&p);
                g.db_watched.remove(&p);
                g.db_fail.remove(&p);
            }
        }
    }

    impl Drop for IoFaults {
        fn drop(&mut self) {
            self.clear_all();
        }
    }

    pub(crate) fn available_override(dir: &Path) -> Option<u64> {
        let p = norm(dir);
        let g = FAULTS.lock().expect("faults");
        g.free_bytes
            .iter()
            .filter(|(k, _)| p.starts_with(k))
            .max_by_key(|(k, _)| k.components().count())
            .map(|(_, &v)| v)
    }

    pub(crate) fn check_part_write(part_path: &Path, len: u64) -> io::Result<()> {
        let p = norm(part_path);
        let mut g = FAULTS.lock().expect("faults");
        let Some(key) = g.part_write_budget.keys().filter(|k| p.starts_with(k)).max_by_key(|k| k.components().count()).cloned() else {
            return Ok(());
        };
        let rem = g.part_write_budget.get_mut(&key).unwrap();
        if *rem < len {
            *rem = 0;
            return Err(enospc());
        }
        *rem -= len;
        Ok(())
    }

    pub(crate) fn check_part_finalize(part_path: &Path) -> io::Result<()> {
        let p = norm(part_path);
        let g = FAULTS.lock().expect("faults");
        if g.part_finalize_fail.iter().any(|k| p.starts_with(k)) {
            return Err(enospc());
        }
        Ok(())
    }

    pub(crate) fn check_apply_mutate(root: &Path) -> io::Result<()> {
        let p = norm(root);
        let mut g = FAULTS.lock().expect("faults");
        let Some(key) = g.apply_mutate_budget.keys().filter(|k| p.starts_with(k)).max_by_key(|k| k.components().count()).cloned() else {
            return Ok(());
        };
        let rem = g.apply_mutate_budget.get_mut(&key).unwrap();
        if *rem == 0 {
            return Err(enospc());
        }
        *rem -= 1;
        Ok(())
    }

    pub(crate) fn check_staging(root: &Path) -> io::Result<()> {
        let p = norm(root);
        let g = FAULTS.lock().expect("faults");
        if g.staging_fail.iter().any(|k| p.starts_with(k)) {
            return Err(enospc());
        }
        Ok(())
    }

    #[derive(Debug)]
    pub struct FaultingBackend {
        inner: Box<dyn redb::StorageBackend>,
        path: Option<PathBuf>,
        fail_flag: Arc<AtomicBool>,
    }

    impl FaultingBackend {
        pub fn in_memory() -> (Self, Arc<AtomicBool>) {
            let flag = Arc::new(AtomicBool::new(false));
            (
                Self {
                    inner: Box::new(redb::backends::InMemoryBackend::new()),
                    path: None,
                    fail_flag: Arc::clone(&flag),
                },
                flag,
            )
        }

        pub fn file(path: &Path) -> io::Result<Self> {
            let f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
            let inner = redb::backends::FileBackend::new(f).map_err(io::Error::other)?;
            Ok(Self { inner: Box::new(inner), path: Some(norm(path)), fail_flag: Arc::new(AtomicBool::new(false)) })
        }

        fn should_fail(&self) -> bool {
            if self.fail_flag.load(Ordering::SeqCst) { return true; }
            if let Some(ref p) = self.path {
                return FAULTS.lock().expect("faults").db_fail.contains(p);
            }
            false
        }
    }

    impl redb::StorageBackend for FaultingBackend {
        fn len(&self) -> io::Result<u64> { self.inner.len() }
        fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> { self.inner.read(offset, len) }
        fn set_len(&self, len: u64) -> io::Result<()> {
            if self.should_fail() { return Err(enospc()); }
            self.inner.set_len(len)
        }
        fn sync_data(&self, eventual: bool) -> io::Result<()> {
            if self.should_fail() { return Err(enospc()); }
            self.inner.sync_data(eventual)
        }
        fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            if self.should_fail() { return Err(enospc()); }
            self.inner.write(offset, data)
        }
    }

    pub(crate) fn maybe_open_faulting_db(path: &Path) -> Result<Option<FaultingBackend>, crate::storage::RedbStoreError> {
        let p = norm(path);
        let watched = FAULTS.lock().expect("faults").db_watched.contains(&p);
        if !watched { return Ok(None); }
        let backend = FaultingBackend::file(path).map_err(redb::StorageError::Io)?;
        Ok(Some(backend))
    }
}
