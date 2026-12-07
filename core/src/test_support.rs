use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use filetime::FileTime;
use tempfile::TempDir;
use thiserror::Error;

use crate::config::{CheckoutConfig, MasterConfig, SlaveAcl, SlaveConfig};
use crate::hash::{ContentHash, DirNode, FileNode};
use crate::meta::FileMetadata;
use crate::path::{CanonicalPath, EntryName, RESERVED_CONFLICTS, RESERVED_TMP};
use crate::protocol::ProtocolMessage;
use crate::storage::{CheckoutId, RestoreMark, Storage, WriteBatch};
use crate::tune::TuneSpec;

/// Canonical path from a test literal. Panics on a non-canonical spelling,
/// which in a test is a typo, not an input to handle.
pub fn p(path: &str) -> CanonicalPath {
    CanonicalPath::parse(path).expect("canonical test path")
}

pub fn name(value: &str) -> EntryName {
    EntryName::parse(value).expect("valid test entry name")
}

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("poisoned lock")]
    Poisoned,
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Clone, Default)]
struct MemoryInner {
    meta: HashMap<(String, CanonicalPath), FileMetadata>,
    dir_nodes: HashMap<(String, CanonicalPath), DirNode>,
    last_synced: HashMap<(String, CanonicalPath), (FileNode, Option<ContentHash>)>,
}

/// In-memory [`Storage`] for unit tests. `open` ignores the path.
pub struct MemoryStorage {
    inner: Mutex<MemoryInner>,
    restore_epochs: Mutex<HashMap<CanonicalPath, RestoreMark>>,
    applied_epochs: Mutex<HashMap<(String, CanonicalPath), u64>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MemoryInner::default()),
            restore_epochs: Mutex::new(HashMap::new()),
            applied_epochs: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, MemoryInner>, MemoryError> {
        self.inner.lock().map_err(|_| MemoryError::Poisoned)
    }
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Storage for MemoryStorage {
    type Error = MemoryError;
    type WriteBatch<'a> = MemoryWriteBatch<'a>;

    fn open(_path: &Path) -> Result<Self, Self::Error> {
        Ok(Self::new())
    }

    fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, Self::Error> {
        Ok(self
            .lock()?
            .meta
            .get(&(ck.0.clone(), path.clone()))
            .cloned())
    }

    fn get_dir_node(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, Self::Error> {
        Ok(self
            .lock()?
            .dir_nodes
            .get(&(ck.0.clone(), path.clone()))
            .copied())
    }

    fn get_last_synced(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileNode>, Self::Error> {
        Ok(self
            .lock()?
            .last_synced
            .get(&(ck.0.clone(), path.clone()))
            .map(|(node, _)| *node))
    }

    fn get_last_synced_content(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<ContentHash>, Self::Error> {
        Ok(self
            .lock()?
            .last_synced
            .get(&(ck.0.clone(), path.clone()))
            .and_then(|(_, hash)| *hash))
    }

    fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, Self::Error> {
        let inner = self.lock()?;
        let mut out: Vec<_> = inner
            .meta
            .iter()
            .filter(|((id, path), _)| id == &ck.0 && prefix.covers(path))
            .map(|((_, path), meta)| (path.clone(), meta.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn range_dir_nodes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DirNode)>, Self::Error> {
        let inner = self.lock()?;
        let mut out: Vec<_> = inner
            .dir_nodes
            .iter()
            .filter(|((id, path), _)| id == &ck.0 && prefix.covers(path))
            .map(|((_, path), node)| (path.clone(), *node))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn begin_write(&self) -> Result<Self::WriteBatch<'_>, Self::Error> {
        let snapshot = self.lock()?.clone();
        Ok(MemoryWriteBatch {
            store: self,
            inner: snapshot,
        })
    }

    fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), Self::Error> {
        let mut inner = self.lock()?;
        inner.meta.retain(|(id, _), _| id != &ck.0);
        inner.dir_nodes.retain(|(id, _), _| id != &ck.0);
        inner.last_synced.retain(|(id, _), _| id != &ck.0);
        self.applied_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .retain(|(id, _), _| id != &ck.0);
        Ok(())
    }

    fn restore_epochs(&self) -> Result<Vec<(CanonicalPath, u64)>, Self::Error> {
        let mut out: Vec<_> = self
            .restore_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .iter()
            .filter_map(|(path, mark)| match mark {
                RestoreMark::Sealed { generation, .. } => Some((path.clone(), *generation)),
                RestoreMark::Replacing { .. } => None,
            })
            .collect();
        out.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(out)
    }

    fn put_restore_epoch(
        &self,
        prefix: &CanonicalPath,
        generation: u64,
    ) -> Result<(), Self::Error> {
        self.put_restore_mark(
            prefix,
            RestoreMark::Sealed {
                generation,
                dir_node: DirNode::ZERO,
            },
        )
    }

    fn restore_mark(&self, prefix: &CanonicalPath) -> Result<Option<RestoreMark>, Self::Error> {
        Ok(self
            .restore_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .get(prefix)
            .copied())
    }

    fn put_restore_mark(
        &self,
        prefix: &CanonicalPath,
        mark: RestoreMark,
    ) -> Result<(), Self::Error> {
        self.restore_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .insert(prefix.clone(), mark);
        Ok(())
    }

    fn replacing_prefixes(&self) -> Result<Vec<CanonicalPath>, Self::Error> {
        let mut out: Vec<_> = self
            .restore_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .iter()
            .filter_map(|(path, mark)| match mark {
                RestoreMark::Replacing { .. } => Some(path.clone()),
                RestoreMark::Sealed { .. } => None,
            })
            .collect();
        out.sort();
        Ok(out)
    }

    fn applied_epoch(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Option<u64>, Self::Error> {
        Ok(self
            .applied_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .get(&(ck.0.clone(), prefix.clone()))
            .copied())
    }

    fn put_applied_epoch(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        generation: u64,
    ) -> Result<(), Self::Error> {
        self.applied_epochs
            .lock()
            .map_err(|_| MemoryError::Poisoned)?
            .insert((ck.0.clone(), prefix.clone()), generation);
        Ok(())
    }
}

pub struct MemoryWriteBatch<'a> {
    store: &'a MemoryStorage,
    inner: MemoryInner,
}

impl WriteBatch for MemoryWriteBatch<'_> {
    type Error = MemoryError;

    fn put_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
    ) -> Result<(), Self::Error> {
        self.inner
            .meta
            .insert((ck.0.clone(), path.clone()), meta.clone());
        Ok(())
    }

    fn del_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), Self::Error> {
        self.inner.meta.remove(&(ck.0.clone(), path.clone()));
        Ok(())
    }

    fn del_meta_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), Self::Error> {
        self.inner
            .meta
            .retain(|(id, path), _| !(id == &ck.0 && prefix.covers(path)));
        Ok(())
    }

    fn put_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        node: DirNode,
    ) -> Result<(), Self::Error> {
        self.inner
            .dir_nodes
            .insert((ck.0.clone(), path.clone()), node);
        Ok(())
    }

    fn del_dir_node(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), Self::Error> {
        self.inner.dir_nodes.remove(&(ck.0.clone(), path.clone()));
        Ok(())
    }

    fn del_dir_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), Self::Error> {
        self.inner
            .dir_nodes
            .retain(|(id, path), _| !(id == &ck.0 && prefix.covers(path)));
        Ok(())
    }

    fn put_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        file_node: FileNode,
        content_hash: Option<ContentHash>,
    ) -> Result<(), Self::Error> {
        self.inner
            .last_synced
            .insert((ck.0.clone(), path.clone()), (file_node, content_hash));
        Ok(())
    }

    fn del_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), Self::Error> {
        self.inner.last_synced.remove(&(ck.0.clone(), path.clone()));
        Ok(())
    }

    fn del_last_synced_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), Self::Error> {
        self.inner
            .last_synced
            .retain(|(id, path), _| !(id == &ck.0 && prefix.covers(path)));
        Ok(())
    }

    fn commit(self) -> Result<(), Self::Error> {
        *self.store.lock()? = self.inner;
        Ok(())
    }
}

pub struct MemoryEndpoint {
    tx: Sender<ProtocolMessage>,
    rx: Mutex<Receiver<ProtocolMessage>>,
}

impl MemoryEndpoint {
    pub fn send(&self, msg: ProtocolMessage) {
        self.tx.send(msg).expect("peer dropped");
    }

    pub fn recv(&self) -> ProtocolMessage {
        self.rx
            .lock()
            .expect("poisoned")
            .recv()
            .expect("peer dropped")
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<ProtocolMessage> {
        self.rx.lock().expect("poisoned").recv_timeout(timeout).ok()
    }
}

pub fn memory_link() -> (MemoryEndpoint, MemoryEndpoint) {
    let (a_tx, a_rx) = mpsc::channel();
    let (b_tx, b_rx) = mpsc::channel();
    (
        MemoryEndpoint {
            tx: b_tx,
            rx: Mutex::new(a_rx),
        },
        MemoryEndpoint {
            tx: a_tx,
            rx: Mutex::new(b_rx),
        },
    )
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
        use std::os::unix::fs::PermissionsExt;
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
            slaves,
            tune: TuneSpec::default(),
        };
        let path = self.master_config_path();
        fs::write(&path, cfg.to_toml().expect("toml")).expect("write master.toml");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod master.toml");
        path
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
            slave_key_path: root.join("slave.key").to_string_lossy().into_owned(),
            master_public_keys,
            db_path: self.slave_db(slave_id).to_string_lossy().into_owned(),
            log_level: "debug".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 60,
            status_interval_seconds: 0,
            peer_socket: None,
            peer_socket_mode: None,
            checkouts,
            tune: TuneSpec::default(),
        };
        let path = root.join("slave.toml");
        fs::write(&path, cfg.to_toml().expect("toml")).expect("write slave.toml");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod slave.toml");
        path
    }
}

pub struct OverlapLayout {
    pub src: PathBuf,
    pub bak: PathBuf,
}

pub fn expected_file_node(meta: &FileMetadata) -> FileNode {
    let mut buf = Vec::with_capacity(1 + 32 + 8 + 8 + 4);
    buf.push(u8::from(meta.kind));
    buf.extend_from_slice(meta.content_hash.as_bytes());
    buf.extend_from_slice(&meta.size.to_be_bytes());
    buf.extend_from_slice(&meta.mtime_ns.to_be_bytes());
    buf.extend_from_slice(&meta.mode.to_be_bytes());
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
