use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arborsync_core::config::{
    CheckoutConfig, MasterConfig, MasterTransport, SlaveAcl, SlaveConfig, TransportKind,
};
use arborsync_core::disk::{DISK_RESERVE, available_bytes, is_out_of_space};
use arborsync_core::meta::hash_bytes;
use arborsync_core::status::{MasterStatus, SlaveStatus};
use arborsync_core::tune::TuneSpec;

use crate::oracle::{
    ActorView, EntryKey, Health, LocalSnap, Observed, Residue, SnapBody, StatusSnap, TreeSnap,
    status_settled,
};
use crate::proxy::TcpProxy;
use crate::schedule::{
    Actor, Bin, DiskFullMode, DiskOp, Layout, MtimeNs, RelPath, ResetTarget, SecondView,
    SpecialFile, UnixMode, WorldOp,
};
use crate::types::{Finding, HarnessError};

const SETTLE_LIMIT: Duration = Duration::from_secs(30);

pub(crate) struct PrivateRoot {
    path: PathBuf,
}

impl PrivateRoot {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoundAddr {
    addr: SocketAddr,
}

impl BoundAddr {
    fn new(addr: SocketAddr) -> Option<Self> {
        if addr.port() == 0 || addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return None;
        }
        Some(Self { addr })
    }

    pub(crate) fn addr(self) -> SocketAddr {
        self.addr
    }
}

pub(crate) fn parse_listening(line: &str) -> Option<BoundAddr> {
    let rest = line.split_once("listening on ")?.1;
    let token = rest.split_whitespace().next()?.trim().trim_end_matches('.');
    BoundAddr::new(token.parse().ok()?)
}

pub(crate) fn parse_status(line: &str) -> Option<StatusSnap> {
    if !line.contains("status ") || !line.contains("health=") || line.contains("status slave=") {
        return None;
    }
    let health = token_after(line, "health=")?;
    let pending = token_after(line, "pending=")?.parse().ok()?;
    let rescan = token_after(line, "rescan=")?.parse().ok()?;
    let last_error = line.split_once("last_error=")?.1.trim().to_string();
    Some(StatusSnap {
        health: parse_health(&health),
        pending,
        rescan,
        last_error,
    })
}

fn token_after(line: &str, key: &str) -> Option<String> {
    let rest = line.split_once(key)?.1;
    Some(rest.split_whitespace().next()?.to_string())
}

fn parse_health(token: &str) -> Health {
    match token {
        "idle" => Health::Idle,
        "busy" => Health::Busy,
        "stuck" => Health::Stuck,
        "failed" => Health::Failed,
        other => Health::Other(other.to_string()),
    }
}

pub(crate) fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM means the pid exists and is owned by someone else.
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn reap_abandoned() -> Result<(), HarnessError> {
    let temp = std::env::temp_dir();
    let entries = fs::read_dir(&temp).map_err(|err| {
        HarnessError::Io(format!("read {}: {err}", temp.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| HarnessError::Io(err.to_string()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("arborsync-fuzz-") {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(HarnessError::Io(err.to_string())),
        };
        if !meta.is_dir() {
            continue;
        }
        reap_one(&path)?;
    }
    Ok(())
}

fn reap_one(root: &Path) -> Result<(), HarnessError> {
    let text = match fs::read_to_string(root.join("manifest")) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(HarnessError::Io(err.to_string())),
    };
    let Some(owner) = manifest_owner(&text) else {
        return Ok(());
    };
    if pid_alive(owner) {
        return Ok(());
    }
    for pid in manifest_pids(&text) {
        reap_pid(pid);
    }
    remove_dir_tree(root).map_err(|err| HarnessError::Io(format!("remove {}: {err}", root.display())))
}

fn manifest_owner(text: &str) -> Option<u32> {
    for line in text.lines() {
        if let Some(pid) = line.trim().strip_prefix("owner ") {
            return pid.trim().parse().ok();
        }
    }
    None
}

fn manifest_pids(text: &str) -> Vec<u32> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("pid "))
        .filter_map(|pid| pid.trim().parse().ok())
        .collect()
}

fn reap_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    let mut status = 0;
    for _ in 0..50 {
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if rc != 0 || !pid_alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Claimed,
    MasterBound,
    Live,
    Closed,
}

pub(crate) struct FreezeToken {
    actor: Actor,
}

struct Daemon {
    actor: Actor,
    pid: u32,
    log_path: PathBuf,
    log_offset: u64,
    rescan_sum: u64,
    status: Option<StatusSnap>,
    child: Child,
    reaped: bool,
}

impl Daemon {
    fn try_wait(&mut self) -> Result<bool, HarnessError> {
        if self.reaped {
            return Ok(true);
        }
        if self.child.try_wait().map_err(ioe)?.is_some() {
            self.reaped = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn signal(&mut self, sig: i32) -> Result<(), HarnessError> {
        if self.try_wait()? {
            return Err(HarnessError::Sandbox(format!(
                "{} (pid {}) already exited",
                self.actor.label(),
                self.pid
            )));
        }
        signal(self.pid, sig)
    }

    fn wait_stopped(&mut self) -> Result<bool, HarnessError> {
        wait_child_state(self.pid, true, &mut self.reaped)
    }

    fn wait_continued(&mut self) -> Result<bool, HarnessError> {
        wait_child_state(self.pid, false, &mut self.reaped)
    }

    fn kill_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        if let Ok(Some(_)) = self.child.try_wait() {
            self.reaped = true;
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WorldOptions {
    pub use_tcp_proxy: bool,
    pub disk_full_dir: Option<PathBuf>,
    pub ignore_patterns: Vec<String>,
    pub max_connection_attempts_per_minute: Option<u32>,
}

struct SlaveDraft {
    id: String,
    index: u8,
    key_path: PathBuf,
    public: String,
    db_path: PathBuf,
    checkout: PathBuf,
    central: String,
    toml_path: PathBuf,
    log_path: PathBuf,
    control_socket: PathBuf,
    prefix: String,
}

pub(crate) struct World {
    root: PrivateRoot,
    layout: Layout,
    options: WorldOptions,
    phase: Phase,
    addr: Option<BoundAddr>,
    yard: [u8; 32],
    yard_path: PathBuf,
    central_tree: PathBuf,
    central_root: PathBuf,
    master_db: PathBuf,
    master_toml: PathBuf,
    master_toml_clean: String,
    master_log: PathBuf,
    harness_tmp: PathBuf,
    disk_full_tmp: Option<PathBuf>,
    manifest: PathBuf,
    child_tmp: PathBuf,
    bin: PathBuf,
    owner: u32,
    master_public: String,
    daemons: Vec<Daemon>,
    slaves: Vec<SlaveDraft>,
    proxies: Vec<TcpProxy>,
    frozen: BTreeSet<Actor>,
    tmp_seq: AtomicU64,
}

pub(crate) enum Boot {
    Up,
    Failed(Finding),
}

pub(crate) enum Wait {
    Idle(Observed),
    Failed(Finding),
}

impl World {
    #[cfg(test)]
    pub(crate) fn claim(bin: &Bin, layout: &Layout) -> Result<Self, HarnessError> {
        Self::claim_with(bin, layout, WorldOptions::default())
    }

    pub(crate) fn claim_with(
        bin: &Bin,
        layout: &Layout,
        options: WorldOptions,
    ) -> Result<Self, HarnessError> {
        let root = create_root()?;
        let owner = std::process::id();
        let manifest = root.path().join("manifest");
        write_mode(
            &manifest,
            &format!("owner {owner}\n"),
            0o600,
        )?;
        let child_tmp = root.path().join("tmp");
        fs::create_dir_all(&child_tmp).map_err(ioe)?;
        let harness_tmp = root.path().join("htmp");
        fs::create_dir_all(&harness_tmp).map_err(ioe)?;
        let central_root = root.path().join("central");
        let central_tree = central_root.join("src");
        fs::create_dir_all(&central_tree).map_err(ioe)?;
        if matches!(
            layout,
            Layout::Two {
                second: SecondView::Nested
            }
        ) {
            fs::create_dir_all(central_tree.join("nested")).map_err(ioe)?;
        }
        let yard_dir = root.path().join("yard");
        fs::create_dir_all(&yard_dir).map_err(ioe)?;
        let yard_path = yard_dir.join("marker");
        fs::write(&yard_path, b"yard-marker-v1").map_err(ioe)?;
        let yard = hash_bytes(b"yard-marker-v1").into_bytes();
        fs::create_dir_all(root.path().join("epochs")).map_err(ioe)?;

        let disk_full_canon = match &options.disk_full_dir {
            Some(dir) => Some(dir.canonicalize().map_err(ioe)?),
            None => None,
        };
        let disk_full_tmp = if let Some(ref df_dir) = disk_full_canon {
            let tmp = df_dir.join(".harness-tmp");
            fs::create_dir_all(&tmp).map_err(ioe)?;
            Some(tmp)
        } else {
            None
        };

        let master_key = root.path().join("master.key");
        let master_public = keygen(bin.path(), &master_key)?;
        guard_config_path_any(root.path(), disk_full_canon.as_deref(), &master_key)?;
        let master_db_dir = root.path().join("m_db");
        fs::create_dir_all(&master_db_dir).map_err(ioe)?;
        let master_db = master_db_dir.join("index.redb");
        let master_toml = root.path().join("master.toml");
        let master_log = root.path().join("master.log");
        let master_sock = root.path().join("m.sock");
        File::create(&master_log).map_err(ioe)?;

        let mut slaves = Vec::new();
        let mut acls = Vec::new();
        for index in 0..layout.slave_count().get() {
            let id = slave_id(index);
            // Keep slave paths and Unix socket paths short so `sun_path` stays
            // well under macOS's 104-byte sockaddr_un limit.
            let dir = root.path().join(format!("s{index}"));
            fs::create_dir_all(&dir).map_err(ioe)?;
            let (checkout, db_dir) = if index == 0 {
                if let Some(ref df_dir) = disk_full_canon {
                    let df_s0 = df_dir.join("s0");
                    (df_s0.join("c"), df_s0.join("db"))
                } else {
                    (dir.join("c"), dir.join("db"))
                }
            } else {
                (dir.join("c"), dir.join("db"))
            };
            fs::create_dir_all(&checkout).map_err(ioe)?;
            fs::create_dir_all(&db_dir).map_err(ioe)?;
            let db_path = db_dir.join("index.redb");
            let key_path = dir.join("slave.key");
            let public = keygen(bin.path(), &key_path)?;
            let prefix = central_prefix(layout, index);
            let control_socket = root.path().join(format!("s{index}.sock"));
            let draft = SlaveDraft {
                id: id.into(),
                index,
                key_path,
                public: public.clone(),
                db_path,
                checkout,
                central: prefix.into(),
                toml_path: dir.join("slave.toml"),
                log_path: dir.join("slave.log"),
                control_socket,
                prefix: prefix.into(),
            };
            File::create(&draft.log_path).map_err(ioe)?;
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), &draft.key_path)?;
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), &draft.db_path)?;
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), &draft.checkout)?;
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), &draft.toml_path)?;
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), &draft.control_socket)?;
            acls.push(SlaveAcl {
                id: draft.id.clone(),
                public_keys: vec![draft.public.clone()],
                allowed_prefixes: vec![draft.prefix.clone()],
            });
            slaves.push(draft);
        }

        for path in [
            &central_root,
            &master_db,
            &master_toml,
            &master_log,
            &master_sock,
            &child_tmp,
            &yard_path,
        ] {
            guard_config_path_any(root.path(), disk_full_canon.as_deref(), path)?;
        }
        let master_cfg = MasterConfig {
            central_root: central_root.to_string_lossy().into_owned(),
            listen_addr: "127.0.0.1:0".into(),
            transport: if options.use_tcp_proxy {
                MasterTransport::Tcp
            } else {
                MasterTransport::Both
            },
            master_key_path: master_key.to_string_lossy().into_owned(),
            db_path: master_db.to_string_lossy().into_owned(),
            log_level: "info".into(),
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 2,
            status_interval_seconds: 1,
            max_checkouts_per_slave: 100,
            max_connections: 100,
            max_connection_attempts_per_minute: options
                .max_connection_attempts_per_minute
                .unwrap_or(60),
            control_socket: Some(master_sock.to_string_lossy().into_owned()),
            control_socket_mode: None,
            ignore: options.ignore_patterns.clone(),
            slaves: acls,
            tune: TuneSpec::default(),
        };
        let toml = master_cfg
            .to_toml()
            .map_err(|err| HarnessError::Io(err.to_string()))?;
        write_mode(&master_toml, &toml, 0o600)?;

        let mut opts = options;
        opts.disk_full_dir = disk_full_canon;

        Ok(Self {
            root,
            layout: layout.clone(),
            options: opts,
            phase: Phase::Claimed,
            addr: None,
            yard,
            yard_path,
            central_tree,
            central_root,
            master_db,
            master_toml,
            master_toml_clean: toml,
            master_log,
            harness_tmp,
            disk_full_tmp,
            manifest,
            child_tmp,
            bin: bin.path().to_path_buf(),
            owner,
            master_public,
            daemons: Vec::new(),
            slaves,
            proxies: Vec::new(),
            frozen: BTreeSet::new(),
            tmp_seq: AtomicU64::new(0),
        })
    }

    pub(crate) fn layout(&self) -> &Layout {
        &self.layout
    }

    pub(crate) fn yard(&self) -> [u8; 32] {
        self.yard
    }

    pub(crate) fn tree_root(&self, actor: Actor) -> &Path {
        match actor {
            Actor::Master => &self.central_tree,
            Actor::Slave(ix) => &self.slaves[ix.get() as usize].checkout,
        }
    }

    pub(crate) fn central_root(&self) -> &Path {
        &self.central_root
    }

    pub(crate) fn slave_count(&self) -> usize {
        self.slaves.len()
    }

    pub(crate) fn db_paths(&self) -> Vec<(String, PathBuf)> {
        let mut out = vec![("master".to_string(), self.master_db.clone())];
        for s in &self.slaves {
            out.push((format!("slave:{}", s.index), s.db_path.clone()));
        }
        out
    }

    pub(crate) fn slave_checkouts(&self) -> Vec<PathBuf> {
        self.slaves.iter().map(|s| s.checkout.clone()).collect()
    }

    pub(crate) fn daemon_pids(&self) -> Vec<(Actor, u32)> {
        self.daemons.iter().map(|d| (d.actor, d.pid)).collect()
    }

    pub(crate) fn master_rescan_sum(&mut self) -> Result<u64, HarnessError> {
        let _ = self.pump_logs()?;
        Ok(self
            .daemons
            .iter()
            .find(|d| d.actor == Actor::Master)
            .map(|d| d.rescan_sum)
            .unwrap_or(0))
    }

    pub(crate) fn check_unexpected_exits(&mut self) -> Result<Option<Finding>, HarnessError> {
        for daemon in &mut self.daemons {
            if self.frozen.contains(&daemon.actor) {
                continue;
            }
            if daemon.try_wait()? || !pid_alive(daemon.pid) {
                let raw = fs::read(&daemon.log_path).unwrap_or_default();
                let note = tail(&String::from_utf8_lossy(&raw));
                return Ok(Some(Finding::Crash {
                    actor: daemon.actor.label(),
                    note: format!("process exited unexpectedly: {note}"),
                }));
            }
        }
        Ok(None)
    }

    pub(crate) fn master_status_json(&self) -> Result<MasterStatus, HarnessError> {
        let output = Command::new(&self.bin)
            .args(["status", "--json", "--config"])
            .arg(&self.master_toml)
            .env_remove("ARBORSYNC_CONFIG")
            .output()
            .map_err(ioe)?;
        if !output.status.success() {
            return Err(HarnessError::Io(format!(
                "master status failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|err| HarnessError::Io(format!("parse master status json: {err}")))
    }

    pub(crate) fn slave_status_json(&self, slave: usize) -> Result<SlaveStatus, HarnessError> {
        let toml = &self.slaves[slave].toml_path;
        let output = Command::new(&self.bin)
            .args(["status", "--json", "--config"])
            .arg(toml)
            .env_remove("ARBORSYNC_CONFIG")
            .output()
            .map_err(ioe)?;
        if !output.status.success() {
            return Err(HarnessError::Io(format!(
                "slave:{slave} status failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|err| HarnessError::Io(format!("parse slave:{slave} status json: {err}")))
    }

    pub(crate) fn sync_wait_slave(&self, slave: usize, timeout_secs: u64) -> Result<i32, HarnessError> {
        let toml = &self.slaves[slave].toml_path;
        let output = Command::new(&self.bin)
            .args(["sync", "--wait", "--timeout"])
            .arg(timeout_secs.max(1).to_string())
            .arg("--config")
            .arg(toml)
            .env_remove("ARBORSYNC_CONFIG")
            .output()
            .map_err(ioe)?;
        Ok(output.status.code().unwrap_or(2))
    }

    /// Write `bytes` to `rel` inside `actor`'s tree via a same-filesystem temp
    /// file, `fsync`, and atomic `rename`. Returns `Ok(true)` ONLY if the rename
    /// succeeded; returns `Ok(false)` on out-of-space or file/dir collision.
    pub(crate) fn atomic_write_file(
        &self,
        actor: Actor,
        rel: &RelPath,
        bytes: &[u8],
    ) -> Result<bool, HarnessError> {
        let root = self.tree_root(actor);
        let host = host_path(root, rel)?;
        let stage_dir = match actor {
            Actor::Slave(ix) if ix.get() == 0 => self
                .disk_full_tmp
                .as_deref()
                .unwrap_or(&self.harness_tmp),
            _ => &self.harness_tmp,
        };
        if let Some(parent) = host.parent() {
            match fs::create_dir_all(parent) {
                Ok(()) => {}
                Err(err) if is_benign_live_fs_err(&err) => return Ok(false),
                Err(err) => return Err(ioe(err)),
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&host) {
            if meta.file_type().is_dir() {
                return Ok(false);
            }
        }
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = stage_dir.join(format!("w-{}-{seq}.tmp", std::process::id()));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(err) if is_benign_live_fs_err(&err) => return Ok(false),
            Err(err) => return Err(ioe(err)),
        };
        if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            if is_benign_live_fs_err(&err) {
                return Ok(false);
            }
            return Err(ioe(err));
        }
        drop(file);
        match fs::rename(&tmp_path, &host) {
            Ok(()) => Ok(true),
            Err(err) if is_benign_live_fs_err(&err) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(false)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(ioe(err))
            }
        }
    }

    pub(crate) fn live_unlink(&self, actor: Actor, rel: &RelPath) -> Result<bool, HarnessError> {
        let root = self.tree_root(actor);
        let host = host_path(root, rel)?;
        let Ok(meta) = fs::symlink_metadata(&host) else {
            return Ok(false);
        };
        if meta.file_type().is_dir() {
            return Ok(false);
        }
        match fs::remove_file(&host) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound || is_benign_live_fs_err(&err) => {
                Ok(false)
            }
            Err(err) => Err(ioe(err)),
        }
    }

    pub(crate) fn live_rename(
        &self,
        actor: Actor,
        from: &RelPath,
        to: &RelPath,
    ) -> Result<Option<Vec<u8>>, HarnessError> {
        if from == to {
            return Ok(None);
        }
        let root = self.tree_root(actor);
        let src = host_path(root, from)?;
        let dst = host_path(root, to)?;
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            return Ok(None);
        };
        if !src_meta.file_type().is_file() {
            return Ok(None);
        }
        if let Some(parent) = dst.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                if is_benign_live_fs_err(&err) {
                    return Ok(None);
                }
                return Err(ioe(err));
            }
        }
        if let Ok(dst_meta) = fs::symlink_metadata(&dst) {
            if dst_meta.file_type().is_dir() {
                return Ok(None);
            }
        }
        match fs::rename(&src, &dst) {
            Ok(()) => match fs::read(&dst) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(ioe(err)),
            },
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound || is_benign_live_fs_err(&err) =>
            {
                Ok(None)
            }
            Err(err) => Err(ioe(err)),
        }
    }

    pub(crate) fn live_mkdir(&self, actor: Actor, rel: &RelPath) -> Result<bool, HarnessError> {
        let root = self.tree_root(actor);
        let host = host_path(root, rel)?;
        if host.symlink_metadata().is_ok() {
            return Ok(false);
        }
        match fs::create_dir_all(&host) {
            Ok(()) => Ok(true),
            Err(err) if is_benign_live_fs_err(&err) => Ok(false),
            Err(err) => Err(ioe(err)),
        }
    }

    #[cfg(test)]
    pub(crate) fn log_path(&self, actor: Actor) -> &Path {
        match actor {
            Actor::Master => &self.master_log,
            Actor::Slave(ix) => &self.slaves[ix.get() as usize].log_path,
        }
    }

    pub(crate) fn spawn(&mut self) -> Result<Boot, HarnessError> {
        if self.phase != Phase::Claimed {
            return Err(HarnessError::Sandbox(
                "spawn requires a claimed world".into(),
            ));
        }
        let addr = match self.boot_master()? {
            Ok(addr) => addr,
            Err(found) => return Ok(Boot::Failed(found)),
        };
        self.phase = Phase::MasterBound;
        if self.options.use_tcp_proxy {
            self.proxies.clear();
            for _ in 0..self.slaves.len() {
                self.proxies.push(TcpProxy::start(Some(addr.addr()))?);
            }
        }
        for index in 0..self.slaves.len() {
            let connect_addr = if self.options.use_tcp_proxy {
                BoundAddr::new(self.proxies[index].local_addr())
                    .expect("proxy loopback bound addr")
            } else {
                addr
            };
            if let Some(found) = self.boot_slave(index, connect_addr)? {
                return Ok(Boot::Failed(found));
            }
        }
        self.phase = Phase::Live;
        Ok(Boot::Up)
    }

    fn boot_master(&mut self) -> Result<Result<BoundAddr, Finding>, HarnessError> {
        let daemon = self.spawn_daemon(
            Actor::Master,
            &self.master_toml.clone(),
            &self.master_log.clone(),
        )?;
        match wait_ready(&mut self.daemons, daemon, "listening on ", Actor::Master)? {
            Ok(text) => {
                let addr = parse_listening(&text).ok_or_else(|| {
                    HarnessError::Sandbox(format!("master log has no bound address: {text}"))
                })?;
                self.addr = Some(addr);
                Ok(Ok(addr))
            }
            Err(found) => Ok(Err(found)),
        }
    }

    fn boot_slave(
        &mut self,
        index: usize,
        addr: BoundAddr,
    ) -> Result<Option<Finding>, HarnessError> {
        self.write_slave_toml(index, addr)?;
        self.boot_slave_existing(index)
    }

    fn boot_slave_existing(&mut self, index: usize) -> Result<Option<Finding>, HarnessError> {
        let toml = self.slaves[index].toml_path.clone();
        let log = self.slaves[index].log_path.clone();
        let actor = Actor::Slave(crate::schedule::SlaveIx::new(
            index as u8,
            self.layout.slave_count(),
        )?);
        let daemon = self.spawn_daemon(actor, &toml, &log)?;
        Ok(wait_ready(&mut self.daemons, daemon, "connected to ", actor)?.err())
    }

    pub(crate) fn freeze(&mut self, actor: Actor) -> Result<FreezeToken, HarnessError> {
        self.require_live()?;
        if self.frozen.contains(&actor) {
            return Err(HarnessError::Sandbox(format!(
                "{} is already frozen",
                actor.label()
            )));
        }
        let daemon = self.daemon_mut(actor)?;
        daemon.signal(libc::SIGSTOP)?;
        if !daemon.wait_stopped()? {
            return Err(HarnessError::Sandbox(format!(
                "{} exited while freezing",
                actor.label()
            )));
        }
        self.frozen.insert(actor);
        Ok(FreezeToken { actor })
    }

    pub(crate) fn apply(
        &mut self,
        token: &FreezeToken,
        op: &DiskOp,
    ) -> Result<LocalSnap, HarnessError> {
        self.require_live()?;
        if token.actor != op.actor() || !self.frozen.contains(&token.actor) {
            return Err(HarnessError::Sandbox(
                "apply requires the freeze token for that actor".into(),
            ));
        }
        let root = self.tree_root(token.actor).to_path_buf();
        let yard = self.yard_path.clone();
        apply_disk(&root, &yard, op)
    }

    pub(crate) fn thaw(&mut self, token: FreezeToken) -> Result<(), HarnessError> {
        self.require_live()?;
        if !self.frozen.remove(&token.actor) {
            return Err(HarnessError::Sandbox(format!(
                "{} is not frozen",
                token.actor.label()
            )));
        }
        let daemon = self.daemon_mut(token.actor)?;
        if daemon.try_wait()? {
            return Ok(());
        }
        signal(daemon.pid, libc::SIGCONT)?;
        let _ = daemon.wait_continued()?;
        Ok(())
    }

    pub(crate) fn probe(&mut self, op: &WorldOp) -> Result<Boot, HarnessError> {
        self.require_live()?;
        match op {
            WorldOp::Grammar(_) | WorldOp::BadBulk { .. } => Err(HarnessError::Sandbox(
                "grammar and bad bulk are not injected in this unit".into(),
            )),
            WorldOp::StruckReload => self.struck_reload(),
            WorldOp::Restore { epoch } => self.restore(*epoch),
            WorldOp::KillMaster { restart_delay_ms } => self.kill_master(*restart_delay_ms),
            WorldOp::KillSlave {
                slave,
                restart_delay_ms,
            } => self.kill_slave(*slave, *restart_delay_ms),
            WorldOp::Pause { slave, secs } => self.pause_slave(*slave, *secs),
            WorldOp::NetDrop { slave, secs } => self.net_drop(*slave, *secs),
            WorldOp::DiskFull { secs, mode } => self.disk_full(*secs, *mode),
            WorldOp::IndexReset { target } => self.index_reset(*target),
        }
    }

    pub(crate) fn kill_master(&mut self, restart_delay_ms: u64) -> Result<Boot, HarnessError> {
        self.require_live()?;
        self.stop_actor(Actor::Master)?;
        for proxy in &self.proxies {
            proxy.set_upstream(None);
        }
        if restart_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(restart_delay_ms));
        }
        let addr = match self.boot_master()? {
            Ok(addr) => addr,
            Err(found) => return Ok(Boot::Failed(found)),
        };
        if self.options.use_tcp_proxy {
            for proxy in &self.proxies {
                proxy.set_upstream(Some(addr.addr()));
            }
        } else {
            for index in 0..self.slaves.len() {
                let actor = Actor::Slave(crate::schedule::SlaveIx::new(
                    index as u8,
                    self.layout.slave_count(),
                )?);
                self.stop_actor(actor)?;
                if let Some(found) = self.boot_slave(index, addr)? {
                    return Ok(Boot::Failed(found));
                }
            }
        }
        Ok(Boot::Up)
    }

    pub(crate) fn kill_slave(
        &mut self,
        slave: usize,
        restart_delay_ms: u64,
    ) -> Result<Boot, HarnessError> {
        self.require_live()?;
        let actor = Actor::Slave(crate::schedule::SlaveIx::new(
            slave as u8,
            self.layout.slave_count(),
        )?);
        self.stop_actor(actor)?;
        if restart_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(restart_delay_ms));
        }
        match self.boot_slave_existing(slave)? {
            Some(found) => Ok(Boot::Failed(found)),
            None => Ok(Boot::Up),
        }
    }

    pub(crate) fn pause_slave_start(&mut self, slave: usize) -> Result<FreezeToken, HarnessError> {
        let actor = Actor::Slave(crate::schedule::SlaveIx::new(
            slave as u8,
            self.layout.slave_count(),
        )?);
        self.freeze(actor)
    }

    pub(crate) fn pause_slave_end(&mut self, token: FreezeToken) -> Result<(), HarnessError> {
        self.thaw(token)
    }

    fn pause_slave(&mut self, slave: usize, secs: u64) -> Result<Boot, HarnessError> {
        let token = self.pause_slave_start(slave)?;
        std::thread::sleep(Duration::from_secs(secs));
        self.pause_slave_end(token)?;
        Ok(Boot::Up)
    }

    pub(crate) fn net_drop_start(&mut self, slave: usize) -> Result<(), HarnessError> {
        self.require_live()?;
        let proxy = self.proxies.get(slave).ok_or_else(|| {
            HarnessError::Sandbox(format!("no tcp proxy for slave:{slave}"))
        })?;
        proxy.set_dropping(true);
        Ok(())
    }

    pub(crate) fn net_drop_end(&mut self, slave: usize) -> Result<(), HarnessError> {
        self.require_live()?;
        let proxy = self.proxies.get(slave).ok_or_else(|| {
            HarnessError::Sandbox(format!("no tcp proxy for slave:{slave}"))
        })?;
        proxy.set_dropping(false);
        Ok(())
    }

    fn net_drop(&mut self, slave: usize, secs: u64) -> Result<Boot, HarnessError> {
        self.net_drop_start(slave)?;
        std::thread::sleep(Duration::from_secs(secs));
        self.net_drop_end(slave)?;
        Ok(Boot::Up)
    }

    pub(crate) fn disk_full_fill(&self, mode: DiskFullMode) -> Result<(), HarnessError> {
        let dir = self.options.disk_full_dir.as_deref().ok_or_else(|| {
            HarnessError::Sandbox("DiskFull requires --disk-full-dir".into())
        })?;
        let filler = dir.join("filler");
        let _ = fs::remove_file(&filler);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&filler)
            .map_err(ioe)?;
        let cap_guard = fs_total_capacity(dir)
            .unwrap_or(2 * 1024 * 1024 * 1024)
            .saturating_add(64 * 1024 * 1024);
        let block_1m = vec![0u8; 1024 * 1024];
        let mut written = 0u64;
        match mode {
            DiskFullMode::Soft => {
                let target_free = DISK_RESERVE / 2;
                while available_bytes(dir).map_err(ioe)? > target_free && written < cap_guard {
                    match file.write_all(&block_1m) {
                        Ok(()) => written += block_1m.len() as u64,
                        Err(err) if is_out_of_space(&err) => break,
                        Err(err) => return Err(ioe(err)),
                    }
                }
                if let Err(err) = file.sync_all() {
                    if !is_out_of_space(&err) {
                        return Err(ioe(err));
                    }
                }
            }
            DiskFullMode::Hard => {
                let block_64k = vec![0u8; 64 * 1024];
                let block_4k = vec![0u8; 4 * 1024];
                for block in [&block_1m, &block_64k, &block_4k] {
                    while written < cap_guard {
                        match file.write_all(block) {
                            Ok(()) => written += block.len() as u64,
                            Err(err) if is_out_of_space(&err) => break,
                            Err(err) => return Err(ioe(err)),
                        }
                    }
                }
                let _ = file.sync_all();
            }
        }
        Ok(())
    }

    pub(crate) fn disk_full_free(&self) -> Result<(), HarnessError> {
        let Some(dir) = self.options.disk_full_dir.as_deref() else {
            return Ok(());
        };
        let filler = dir.join("filler");
        match fs::remove_file(&filler) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ioe(err)),
        }
    }

    fn disk_full(&mut self, secs: u64, mode: DiskFullMode) -> Result<Boot, HarnessError> {
        self.disk_full_fill(mode)?;
        std::thread::sleep(Duration::from_secs(secs));
        self.disk_full_free()?;
        Ok(Boot::Up)
    }

    pub(crate) fn index_reset(&mut self, target: ResetTarget) -> Result<Boot, HarnessError> {
        self.require_live()?;
        match target {
            ResetTarget::Master => {
                self.stop_actor(Actor::Master)?;
                for proxy in &self.proxies {
                    proxy.set_upstream(None);
                }
                if let Err(err) = fs::remove_file(&self.master_db) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(ioe(err));
                    }
                }
                let addr = match self.boot_master()? {
                    Ok(addr) => addr,
                    Err(found) => return Ok(Boot::Failed(found)),
                };
                if self.options.use_tcp_proxy {
                    for proxy in &self.proxies {
                        proxy.set_upstream(Some(addr.addr()));
                    }
                } else {
                    for index in 0..self.slaves.len() {
                        let actor = Actor::Slave(crate::schedule::SlaveIx::new(
                            index as u8,
                            self.layout.slave_count(),
                        )?);
                        self.stop_actor(actor)?;
                        if let Some(found) = self.boot_slave(index, addr)? {
                            return Ok(Boot::Failed(found));
                        }
                    }
                }
                Ok(Boot::Up)
            }
            ResetTarget::Slave(slave) => {
                let actor = Actor::Slave(crate::schedule::SlaveIx::new(
                    slave as u8,
                    self.layout.slave_count(),
                )?);
                self.stop_actor(actor)?;
                let db = self.slaves[slave].db_path.clone();
                if let Err(err) = fs::remove_file(&db) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(ioe(err));
                    }
                }
                match self.boot_slave_existing(slave)? {
                    Some(found) => Ok(Boot::Failed(found)),
                    None => Ok(Boot::Up),
                }
            }
        }
    }

    pub(crate) fn wait_idle(&mut self) -> Result<Wait, HarnessError> {
        self.require_live()?;
        let _ = self.pump_logs()?;
        let thawed = self.thawed_actors();
        let mut quiet: BTreeMap<Actor, StatusSnap> = BTreeMap::new();
        let start: Vec<(Actor, u64)> = thawed
            .iter()
            .filter_map(|actor| {
                self.daemons
                    .iter()
                    .find(|daemon| daemon.actor == *actor)
                    .map(|daemon| (*actor, daemon.rescan_sum))
            })
            .collect();
        if thawed.is_empty() {
            return Ok(Wait::Idle(self.observe()?));
        }
        let deadline = Instant::now() + SETTLE_LIMIT;
        loop {
            if let Some(actor) = self.dead_thawed(&thawed)? {
                return Ok(Wait::Failed(Finding::Crash {
                    actor: actor.label(),
                    note: "process exited".into(),
                }));
            }
            for (actor, sum, status) in self.pump_logs()? {
                if matches!(status.health, Health::Stuck | Health::Failed) {
                    return Ok(Wait::Failed(Finding::Protocol {
                        actor: actor.label(),
                        token: status.last_error,
                    }));
                }
                let Some((_, baseline)) = start.iter().find(|(name, _)| *name == actor) else {
                    continue;
                };
                // Require at least two rescans since entry (the first may have
                // started before Freeze/wait_idle and merely flushed on the next
                // 1s status tick) and a subsequent rescan-free settled tick so
                // any ChangesAvailable emitted by that rescan can propagate.
                if sum >= baseline.saturating_add(2)
                    && status.rescan == 0
                    && status_settled(actor, &status)
                {
                    quiet.insert(actor, status);
                } else {
                    quiet.remove(&actor);
                }
            }
            let ready = start.iter().all(|(actor, _)| quiet.contains_key(actor));
            if ready {
                for daemon in &mut self.daemons {
                    if let Some(status) = quiet.get(&daemon.actor) {
                        daemon.status = Some(status.clone());
                    }
                }
                return Ok(Wait::Idle(self.observe()?));
            }
            if Instant::now() >= deadline {
                let (actor, status) = self
                    .daemons
                    .iter()
                    .find(|daemon| {
                        thawed.contains(&daemon.actor) && !quiet.contains_key(&daemon.actor)
                    })
                    .map(|daemon| {
                        (
                            daemon.actor,
                            daemon
                                .status
                                .as_ref()
                                .map(|status| format!("{:?}", status.health))
                                .unwrap_or_else(|| "no status".into()),
                        )
                    })
                    .unwrap_or((Actor::Master, "no status".into()));
                let stuck = self.daemons.iter().any(|daemon| {
                    thawed.contains(&daemon.actor)
                        && matches!(
                            daemon.status.as_ref().map(|status| &status.health),
                            Some(Health::Stuck | Health::Failed)
                        )
                });
                if stuck {
                    return Ok(Wait::Failed(Finding::Protocol {
                        actor: actor.label(),
                        token: status,
                    }));
                }
                return Ok(Wait::Failed(Finding::Hang {
                    actor: actor.label(),
                    last_status: status,
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(crate) fn seal_epoch(&mut self, epoch: u32) -> Result<(), HarnessError> {
        let dest = self.root.path().join("epochs").join(epoch.to_string());
        if dest.exists() {
            fs::remove_dir_all(&dest).map_err(ioe)?;
        }
        copy_tree(&self.central_tree, &dest)?;
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        if self.phase == Phase::Closed {
            return;
        }
        let daemons = std::mem::take(&mut self.daemons);
        for mut daemon in daemons {
            daemon.kill_and_reap();
        }
        self.proxies.clear();
        self.frozen.clear();
        if let Some(ref df_dir) = self.options.disk_full_dir {
            let _ = fs::remove_file(df_dir.join("filler"));
            let _ = remove_dir_tree(&df_dir.join("s0"));
            let _ = remove_dir_tree(&df_dir.join(".harness-tmp"));
        }
        let _ = remove_dir_tree(self.root.path());
        self.phase = Phase::Closed;
    }

    fn require_live(&self) -> Result<(), HarnessError> {
        if self.phase == Phase::Live {
            Ok(())
        } else {
            Err(HarnessError::Sandbox("world is not live".into()))
        }
    }

    fn daemon_mut(&mut self, actor: Actor) -> Result<&mut Daemon, HarnessError> {
        self.daemons
            .iter_mut()
            .find(|daemon| daemon.actor == actor)
            .ok_or_else(|| HarnessError::Sandbox(format!("no daemon for {}", actor.label())))
    }

    fn thawed_actors(&self) -> Vec<Actor> {
        self.daemons
            .iter()
            .map(|daemon| daemon.actor)
            .filter(|actor| !self.frozen.contains(actor))
            .collect()
    }

    fn dead_thawed(&mut self, thawed: &[Actor]) -> Result<Option<Actor>, HarnessError> {
        for daemon in &mut self.daemons {
            if !thawed.contains(&daemon.actor) {
                continue;
            }
            if daemon.try_wait()? {
                return Ok(Some(daemon.actor));
            }
        }
        Ok(None)
    }

    fn pump_logs(&mut self) -> Result<Vec<(Actor, u64, StatusSnap)>, HarnessError> {
        let mut seen = Vec::new();
        for daemon in &mut self.daemons {
            for (sum, status) in pump_log_file(
                &daemon.log_path,
                &mut daemon.log_offset,
                &mut daemon.rescan_sum,
                &mut daemon.status,
            )? {
                seen.push((daemon.actor, sum, status));
            }
        }
        Ok(seen)
    }

    fn observe(&mut self) -> Result<Observed, HarnessError> {
        let mut dead = Vec::new();
        for daemon in &mut self.daemons {
            if daemon.try_wait()? || !pid_alive(daemon.pid) {
                dead.push(daemon.actor);
            }
        }
        let master = self.actor_view(Actor::Master, "src/")?;
        let mut slaves = Vec::new();
        for draft in &self.slaves {
            let actor = Actor::Slave(
                crate::schedule::SlaveIx::new(draft.index, self.layout.slave_count())
                    .expect("draft index"),
            );
            let prefix = strip_prefix_for(&draft.central);
            slaves.push(self.actor_view(actor, &prefix)?);
        }
        let yard = hash_bytes(&fs::read(&self.yard_path).unwrap_or_default()).into_bytes();
        Ok(Observed {
            master,
            slaves,
            yard,
            dead,
        })
    }

    fn actor_view(&self, actor: Actor, strip: &str) -> Result<ActorView, HarnessError> {
        let tree = walk_tree(self.tree_root(actor))?;
        let conflicts = match actor {
            Actor::Master => self.central_root.join(".arborsync-conflicts"),
            Actor::Slave(ix) => self.slaves[ix.get() as usize]
                .checkout
                .join(".arborsync-conflicts"),
        };
        let sidecars = read_sidecars(&conflicts, strip)?;
        let status = self
            .daemons
            .iter()
            .find(|daemon| daemon.actor == actor)
            .and_then(|daemon| daemon.status.clone())
            .unwrap_or(StatusSnap {
                health: Health::Other("absent".into()),
                pending: u64::MAX,
                rescan: 0,
                last_error: "-".into(),
            });
        Ok(ActorView {
            tree,
            sidecars,
            status,
        })
    }

    fn spawn_daemon(&self, actor: Actor, config: &Path, log: &Path) -> Result<Daemon, HarnessError> {
        let start = fs::metadata(log).map(|meta| meta.len()).unwrap_or(0);
        let manifest = std::ffi::CString::new(self.manifest.as_os_str().as_bytes())
            .map_err(|err| HarnessError::Io(err.to_string()))?;
        let role = if actor == Actor::Master { "master" } else { "slave" };
        let mut cmd = Command::new(&self.bin);
        cmd.arg(role)
            .arg("--config")
            .arg(config)
            .current_dir(self.root.path())
            .env("TMPDIR", &self.child_tmp)
            .env("ARBORSYNC_LOG_LEVEL", "info")
            .env_remove("ARBORSYNC_CONFIG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file(log)?);
        // pre_exec runs after fork, so the pid record has to be async-signal-safe.
        unsafe {
            cmd.pre_exec(move || append_pid_raw(&manifest));
        }
        let child = cmd.spawn().map_err(|err| {
            HarnessError::Io(format!("spawn {role}: {err}"))
        })?;
        Ok(Daemon {
            actor,
            pid: child.id(),
            log_path: log.to_path_buf(),
            log_offset: start,
            rescan_sum: 0,
            status: None,
            child,
            reaped: false,
        })
    }

    fn write_slave_toml(&self, index: usize, addr: BoundAddr) -> Result<(), HarnessError> {
        let draft = &self.slaves[index];
        let extra = self.options.disk_full_dir.as_deref();
        guard_config_path_any(self.root.path(), extra, &draft.toml_path)?;
        guard_config_path_any(self.root.path(), extra, &draft.key_path)?;
        guard_config_path_any(self.root.path(), extra, &draft.db_path)?;
        guard_config_path_any(self.root.path(), extra, &draft.checkout)?;
        guard_config_path_any(self.root.path(), extra, &draft.control_socket)?;
        let cfg = SlaveConfig {
            slave_id: draft.id.clone(),
            master_addr: addr.addr().to_string(),
            transport: if self.options.use_tcp_proxy {
                TransportKind::Tcp
            } else {
                TransportKind::Quic
            },
            slave_key_path: draft.key_path.to_string_lossy().into_owned(),
            master_public_keys: vec![self.master_public.clone()],
            db_path: draft.db_path.to_string_lossy().into_owned(),
            log_level: "info".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 2,
            status_interval_seconds: 1,
            control_socket: Some(draft.control_socket.to_string_lossy().into_owned()),
            control_socket_mode: None,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: draft.central.clone(),
                local: draft.checkout.to_string_lossy().into_owned(),
                ignore: Vec::new(),
            }],
            tune: TuneSpec::default(),
        };
        let toml = cfg
            .to_toml()
            .map_err(|err| HarnessError::Io(err.to_string()))?;
        write_mode(&draft.toml_path, &toml, 0o600)
    }

    fn struck_reload(&mut self) -> Result<Boot, HarnessError> {
        let struck = format!("quic_idle_timeout_ms = 1\n{}", self.master_toml_clean);
        write_mode(&self.master_toml, &struck, 0o600)?;
        if self.daemon_mut(Actor::Master)?.try_wait()? {
            return Ok(Boot::Failed(Finding::Crash {
                actor: "master".into(),
                note: "exited during struck reload".into(),
            }));
        }
        Ok(Boot::Up)
    }

    fn restore(&mut self, epoch: u32) -> Result<Boot, HarnessError> {
        let source = self.root.path().join("epochs").join(epoch.to_string());
        if !source.is_dir() {
            return Err(HarnessError::Sandbox(format!(
                "epoch {} was not sealed",
                epoch
            )));
        }
        self.stop_actor(Actor::Master)?;
        // Roll back any prior StruckReload poisoning before restoring central and booting master.
        write_mode(&self.master_toml, &self.master_toml_clean, 0o600)?;
        let dst = self.central_tree.clone();
        if dst.exists() {
            restore_dir_perms(&dst);
            fs::remove_dir_all(&dst).map_err(ioe)?;
        }
        copy_tree(&source, &dst)?;
        let addr = match self.boot_master()? {
            Ok(addr) => addr,
            Err(found) => return Ok(Boot::Failed(found)),
        };
        if self.options.use_tcp_proxy {
            for proxy in &self.proxies {
                proxy.set_upstream(Some(addr.addr()));
            }
            for index in 0..self.slaves.len() {
                let actor = Actor::Slave(crate::schedule::SlaveIx::new(
                    index as u8,
                    self.layout.slave_count(),
                )?);
                self.stop_actor(actor)?;
                if let Some(found) = self.boot_slave_existing(index)? {
                    return Ok(Boot::Failed(found));
                }
            }
        } else {
            // master_addr is RestartRequired, so the slave process has to be replaced.
            for index in 0..self.slaves.len() {
                let actor = Actor::Slave(crate::schedule::SlaveIx::new(
                    index as u8,
                    self.layout.slave_count(),
                )?);
                self.stop_actor(actor)?;
                if let Some(found) = self.boot_slave(index, addr)? {
                    return Ok(Boot::Failed(found));
                }
            }
        }
        Ok(Boot::Up)
    }

    fn stop_actor(&mut self, actor: Actor) -> Result<(), HarnessError> {
        let Some(pos) = self.daemons.iter().position(|daemon| daemon.actor == actor) else {
            return Ok(());
        };
        let mut daemon = self.daemons.remove(pos);
        daemon.kill_and_reap();
        self.frozen.remove(&actor);
        self.rewrite_manifest()
    }

    fn rewrite_manifest(&self) -> Result<(), HarnessError> {
        let mut body = format!("owner {}\n", self.owner);
        for daemon in &self.daemons {
            body.push_str(&format!("pid {}\n", daemon.pid));
        }
        write_mode(&self.manifest, &body, 0o600)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.close();
    }
}

enum LineWait {
    Found(String),
    Died(String),
    TimedOut(String),
}

fn wait_ready(
    daemons: &mut Vec<Daemon>,
    mut daemon: Daemon,
    needle: &str,
    actor: Actor,
) -> Result<Result<String, Finding>, HarnessError> {
    let ready = wait_line(&mut daemon, needle, Duration::from_secs(15))?;
    daemons.push(daemon);
    Ok(match ready {
        LineWait::Found(text) => Ok(text),
        LineWait::Died(note) => Err(Finding::Crash {
            actor: actor.label(),
            note,
        }),
        LineWait::TimedOut(last_status) => Err(Finding::Hang {
            actor: actor.label(),
            last_status,
        }),
    })
}

fn pump_log_file(
    log_path: &Path,
    log_offset: &mut u64,
    rescan_sum: &mut u64,
    last_status: &mut Option<StatusSnap>,
) -> Result<Vec<(u64, StatusSnap)>, HarnessError> {
    let mut file = match File::open(log_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(HarnessError::Io(err.to_string())),
    };
    let len = file.metadata().map_err(ioe)?.len();
    if len < *log_offset {
        *log_offset = 0;
    }
    file.seek(SeekFrom::Start(*log_offset)).map_err(ioe)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(ioe)?;
    // Only advance the offset through the last complete newline so a partial
    // line being written concurrently is never dropped or corrupted.
    let Some(last_nl) = raw.iter().rposition(|&b| b == b'\n') else {
        return Ok(Vec::new());
    };
    let consumed = last_nl + 1;
    *log_offset += consumed as u64;
    let text = String::from_utf8_lossy(&raw[..consumed]);
    let mut seen = Vec::new();
    for line in text.lines() {
        if let Some(status) = parse_status(line) {
            // The product logs rescan as a per-window delta, so the
            // post-mutation bump is the sum of windows after entry.
            *rescan_sum = rescan_sum.saturating_add(status.rescan);
            *last_status = Some(status.clone());
            seen.push((*rescan_sum, status));
        }
    }
    Ok(seen)
}

fn wait_line(daemon: &mut Daemon, needle: &str, timeout: Duration) -> Result<LineWait, HarnessError> {
    let start = Instant::now();
    let begin = daemon.log_offset as usize;
    loop {
        if daemon.try_wait()? {
            let raw = fs::read(&daemon.log_path).unwrap_or_default();
            let text = String::from_utf8_lossy(&raw);
            return Ok(LineWait::Died(tail(&text)));
        }
        let raw = fs::read(&daemon.log_path).unwrap_or_default();
        let slice_bytes = if begin < raw.len() { &raw[begin..] } else { &[] };
        let slice = String::from_utf8_lossy(slice_bytes);
        if let Some(pos) = slice.find(needle) {
            let line = slice[pos..].lines().next().unwrap_or(&slice);
            return Ok(LineWait::Found(line.to_string()));
        }
        if start.elapsed() > timeout {
            let text = String::from_utf8_lossy(&raw);
            return Ok(LineWait::TimedOut(tail(&text)));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tail(text: &str) -> String {
    let mut start = text.len().saturating_sub(800);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

fn log_file(path: &Path) -> Result<Stdio, HarnessError> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(ioe)?;
    Ok(Stdio::from(file))
}

fn append_pid_raw(manifest: &std::ffi::CString) -> std::io::Result<()> {
    let pid = unsafe { libc::getpid() };
    let mut buf = [0u8; 32];
    let line = format_pid_line(pid as u32, &mut buf);
    let fd = unsafe {
        libc::open(
            manifest.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::other("pid record failed"));
    }
    let mut off = 0;
    while off < line.len() {
        let n = unsafe { libc::write(fd, line[off..].as_ptr().cast(), line.len() - off) };
        if n < 0 {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::other("pid record failed"));
        }
        off += n as usize;
    }
    unsafe { libc::close(fd) };
    Ok(())
}

fn format_pid_line(pid: u32, buf: &mut [u8; 32]) -> &[u8] {
    buf[0] = b'p';
    buf[1] = b'i';
    buf[2] = b'd';
    buf[3] = b' ';
    let mut n = pid;
    let mut tmp = [0u8; 10];
    let mut len = 0;
    if n == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while n > 0 {
            tmp[len] = b'0' + (n % 10) as u8;
            n /= 10;
            len += 1;
        }
    }
    let mut pos = 4;
    for digit in tmp[..len].iter().rev() {
        buf[pos] = *digit;
        pos += 1;
    }
    buf[pos] = b'\n';
    &buf[..pos + 1]
}

static ROOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_root() -> Result<PrivateRoot, HarnessError> {
    let temp = std::env::temp_dir();
    let temp = temp.canonicalize().map_err(ioe)?;
    let mut tries = 0u32;
    loop {
        let seq = ROOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = temp.join(format!("arborsync-fuzz-{:x}-{seq:x}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => {
                let canon = path.canonicalize().map_err(ioe)?;
                if !canon.starts_with(&temp) {
                    let _ = fs::remove_dir_all(&canon);
                    return Err(HarnessError::Sandbox(
                        "private root escaped the temp dir".into(),
                    ));
                }
                let name = canon.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.starts_with("arborsync-fuzz-") {
                    let _ = fs::remove_dir_all(&canon);
                    return Err(HarnessError::Sandbox("private root has the wrong name".into()));
                }
                return Ok(PrivateRoot { path: canon });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                tries += 1;
                if tries > 100 {
                    return Err(HarnessError::Io("could not mint a private root".into()));
                }
            }
            Err(err) => return Err(HarnessError::Io(format!("create temp root: {err}"))),
        }
    }
}

fn guard_config_path_any(
    root: &Path,
    extra: Option<&Path>,
    path: &Path,
) -> Result<(), HarnessError> {
    if ends_with_test_master(path) || forbidden(path) {
        return Err(HarnessError::Sandbox(format!(
            "refusing config path {}",
            path.display()
        )));
    }
    let canon = canonicalize_file(path)?;
    let in_root = canon.starts_with(root);
    let in_extra = extra.is_some_and(|dir| canon.starts_with(dir));
    if ends_with_test_master(&canon) || forbidden(&canon) || (!in_root && !in_extra) {
        return Err(HarnessError::Sandbox(format!(
            "refusing config path {}",
            canon.display()
        )));
    }
    Ok(())
}

#[allow(clippy::unnecessary_cast)]
pub(crate) fn fs_total_capacity(dir: &Path) -> Result<u64, HarnessError> {
    let c_dir = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| HarnessError::Io("NUL byte in path".into()))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_dir.as_ptr(), &mut st) } != 0 {
        return Err(ioe(std::io::Error::last_os_error()));
    }
    let block = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    Ok((st.f_blocks as u64).saturating_mul(block))
}

fn is_benign_live_fs_err(err: &std::io::Error) -> bool {
    is_out_of_space(err)
        || matches!(
            err.raw_os_error(),
            Some(libc::EISDIR | libc::ENOTDIR | libc::EEXIST | libc::ENOTEMPTY | libc::EINVAL)
        )
}

fn ends_with_test_master(path: &Path) -> bool {
    let mut parts = path.components();
    let file = parts.next_back();
    let dir = parts.next_back();
    matches!(
        (dir, file),
        (
            Some(std::path::Component::Normal(dir)),
            Some(std::path::Component::Normal(file))
        ) if dir == "nix" && file == "test-master.toml"
    )
}

fn forbidden(path: &Path) -> bool {
    let mut banned = vec![PathBuf::from("/etc/arborsync")];
    if let Some(home) = std::env::var_os("HOME") {
        banned.push(PathBuf::from(home).join(".config/arborsync"));
    }
    banned.iter().any(|dir| path == dir || path.starts_with(dir))
}

fn canonicalize_file(path: &Path) -> Result<PathBuf, HarnessError> {
    if path.exists() {
        return path.canonicalize().map_err(ioe);
    }
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| {
        HarnessError::Sandbox(format!("config path {} has no name", path.display()))
    })?;
    let parent = parent.canonicalize().map_err(ioe)?;
    Ok(parent.join(name))
}

fn keygen(bin: &Path, out: &Path) -> Result<String, HarnessError> {
    let output = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(out)
        .env_remove("ARBORSYNC_CONFIG")
        .output()
        .map_err(ioe)?;
    if !output.status.success() {
        return Err(HarnessError::Bin(format!(
            "keygen: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let mode = fs::metadata(out).map_err(ioe)?.permissions().mode() & 0o777;
    if mode != 0o600 {
        let mut perms = fs::metadata(out).map_err(ioe)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(out, perms).map_err(ioe)?;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !text.starts_with("hex:") || text.len() != 68 {
        return Err(HarnessError::Bin(format!("keygen stdout {text}")));
    }
    Ok(text)
}

fn write_mode(path: &Path, text: &str, mode: u32) -> Result<(), HarnessError> {
    fs::write(path, text).map_err(ioe)?;
    let mut perms = fs::metadata(path).map_err(ioe)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).map_err(ioe)?;
    Ok(())
}

fn slave_id(index: u8) -> &'static str {
    match index {
        0 => "dev-alice",
        _ => "dev-bob",
    }
}

fn central_prefix(layout: &Layout, index: u8) -> &'static str {
    if matches!(
        layout,
        Layout::Two {
            second: SecondView::Nested
        }
    ) && index == 1
    {
        "/src/nested"
    } else {
        "/src"
    }
}

fn strip_prefix_for(central: &str) -> String {
    format!("{}/", central.trim_start_matches('/'))
}

fn signal(pid: u32, sig: i32) -> Result<(), HarnessError> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(HarnessError::Io(format!(
            "signal {sig} to {pid}: {}",
            std::io::Error::last_os_error()
        )))
    }
}

/// Portable POSIX waitpid poll for SIGSTOP (`expect_stopped = true`) and
/// SIGCONT (`expect_stopped = false`).
///
/// Returns `Ok(true)` once the child reaches the requested stopped/continued
/// state, or `Ok(false)` (marking `*reaped = true`) if the child exited before
/// reaching that state so callers never double-reap or signal a reused PID.
fn wait_child_state(
    pid: u32,
    expect_stopped: bool,
    reaped: &mut bool,
) -> Result<bool, HarnessError> {
    if *reaped {
        return Ok(false);
    }
    let flags = if expect_stopped {
        libc::WUNTRACED | libc::WNOHANG
    } else {
        libc::WCONTINUED | libc::WNOHANG
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, flags) };
        if rc == pid as libc::pid_t {
            if expect_stopped && libc::WIFSTOPPED(status) {
                return Ok(true);
            }
            if !expect_stopped && libc::WIFCONTINUED(status) {
                return Ok(true);
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                *reaped = true;
                return Ok(false);
            }
        } else if rc < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => {
                    *reaped = true;
                    return Ok(false);
                }
                _ => return Err(HarnessError::Io(format!("waitpid({pid}): {err}"))),
            }
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Sandbox(format!(
                "pid {pid} did not reach stopped={expect_stopped}"
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ensure_dir_components(root: &Path, parts: &[String]) -> Result<bool, HarnessError> {
    let mut cur = root.to_path_buf();
    for part in parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Ok(false);
                    }
                    Err(err) => return Err(ioe(err)),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(false),
            Err(err) => return Err(ioe(err)),
        }
    }
    Ok(true)
}

fn ensure_parent_dirs(root: &Path, path: &RelPath) -> Result<bool, HarnessError> {
    let parts = path.parts();
    if parts.len() <= 1 {
        return Ok(true);
    }
    ensure_dir_components(root, &parts[..parts.len() - 1])
}

fn has_non_dir_ancestor(root: &Path, path: &RelPath) -> bool {
    let parts = path.parts();
    if parts.len() <= 1 {
        return false;
    }
    let mut cur = root.to_path_buf();
    for part in &parts[..parts.len() - 1] {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => return true,
        }
    }
    false
}

fn apply_disk(root: &Path, yard: &Path, op: &DiskOp) -> Result<LocalSnap, HarnessError> {
    match op {
        DiskOp::Put {
            path,
            bytes,
            mode,
            mtime,
            ..
        } => {
            let host = host_path(root, path)?;
            if !ensure_parent_dirs(root, path)? {
                return Ok(LocalSnap::Skipped);
            }
            if let Ok(meta) = fs::symlink_metadata(&host) {
                if meta.file_type().is_dir() {
                    return Ok(LocalSnap::Skipped);
                }
                if !meta.file_type().is_file() || (meta.mode() & 0o200) == 0 {
                    // Never follow symlinks (e.g. EscapeLink -> yard), block on FIFOs,
                    // or fail on a prior Deny's read-only file.
                    fs::remove_file(&host).map_err(ioe)?;
                }
            }
            fs::write(&host, bytes).map_err(ioe)?;
            set_mode(&host, mode.bits())?;
            set_mtime(&host, mtime.get())?;
            Ok(LocalSnap::Applied(snap_file(&host)?))
        }
        DiskOp::RetouchSameStamp { path, bytes, .. } => {
            if has_non_dir_ancestor(root, path) {
                return Ok(LocalSnap::Skipped);
            }
            let host = host_path(root, path)?;
            let meta = match fs::symlink_metadata(&host) {
                Ok(meta) if meta.file_type().is_file() => meta,
                _ => return Ok(LocalSnap::Skipped),
            };
            if meta.len() as usize != bytes.len() {
                return Ok(LocalSnap::Skipped);
            }
            let stamp = mtime_of(&meta);
            fs::write(&host, bytes).map_err(ioe)?;
            set_mode(&host, meta.mode() & 0o7777)?;
            set_mtime(&host, stamp.get())?;
            Ok(LocalSnap::Applied(snap_file(&host)?))
        }
        DiskOp::Chmod { path, mode, .. } => {
            if has_non_dir_ancestor(root, path) {
                return Ok(LocalSnap::Skipped);
            }
            let host = host_path(root, path)?;
            let meta = match fs::symlink_metadata(&host) {
                Ok(meta) if meta.file_type().is_file() || meta.file_type().is_dir() => meta,
                _ => return Ok(LocalSnap::Skipped),
            };
            let _ = meta;
            set_mode(&host, mode.bits())?;
            Ok(LocalSnap::Applied(snap_any(&host)?))
        }
        DiskOp::Symlink { path, target, .. } => {
            if target.contains(&0) {
                return Ok(LocalSnap::Skipped);
            }
            let host = host_path(root, path)?;
            if !ensure_parent_dirs(root, path)? {
                return Ok(LocalSnap::Skipped);
            }
            if let Ok(meta) = fs::symlink_metadata(&host) {
                if meta.file_type().is_dir() {
                    return Ok(LocalSnap::Skipped);
                }
                fs::remove_file(&host).map_err(ioe)?;
            }
            let target = std::ffi::OsStr::from_bytes(target);
            std::os::unix::fs::symlink(target, &host).map_err(ioe)?;
            Ok(LocalSnap::Applied(snap_any(&host)?))
        }
        DiskOp::Unlink { path, .. } => {
            if has_non_dir_ancestor(root, path) {
                return Ok(LocalSnap::Skipped);
            }
            let host = host_path(root, path)?;
            let Ok(meta) = fs::symlink_metadata(&host) else {
                return Ok(LocalSnap::Skipped);
            };
            if meta.file_type().is_dir() {
                remove_dir_tree(&host).map_err(ioe)?;
            } else {
                fs::remove_file(&host).map_err(ioe)?;
            }
            Ok(LocalSnap::Applied(SnapBody::Absent))
        }
        DiskOp::Rename { from, to, .. } => {
            if from == to || to.parts().starts_with(from.parts()) {
                return Ok(LocalSnap::Skipped);
            }
            if has_non_dir_ancestor(root, from) {
                return Ok(LocalSnap::Skipped);
            }
            let src = host_path(root, from)?;
            let dst = host_path(root, to)?;
            let Ok(src_meta) = fs::symlink_metadata(&src) else {
                return Ok(LocalSnap::Skipped);
            };
            if !ensure_parent_dirs(root, to)? {
                return Ok(LocalSnap::Skipped);
            }
            if let Ok(dst_meta) = fs::symlink_metadata(&dst) {
                if src_meta.file_type().is_dir() != dst_meta.file_type().is_dir() {
                    return Ok(LocalSnap::Skipped);
                }
            }
            match fs::rename(&src, &dst) {
                Ok(()) => Ok(LocalSnap::Applied(snap_any(&dst)?)),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(
                            libc::ENOTEMPTY
                                | libc::EEXIST
                                | libc::EISDIR
                                | libc::ENOTDIR
                                | libc::EINVAL
                        )
                    ) =>
                {
                    Ok(LocalSnap::Skipped)
                }
                Err(err) => Err(ioe(err)),
            }
        }
        DiskOp::Mkdir { path, mode, .. } => {
            let host = host_path(root, path)?;
            if !ensure_parent_dirs(root, path)? {
                return Ok(LocalSnap::Skipped);
            }
            match fs::symlink_metadata(&host) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => return Ok(LocalSnap::Skipped),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&host).map_err(ioe)?;
                }
                Err(err) => return Err(ioe(err)),
            }
            set_mode(&host, mode.bits())?;
            let mut body = snap_any(&host)?;
            if let SnapBody::Dir {
                meta_authoritative, ..
            } = &mut body
            {
                *meta_authoritative = true;
            }
            Ok(LocalSnap::Applied(body))
        }
        DiskOp::Special { path, kind, .. } => apply_special(root, path, *kind),
        DiskOp::NonUtf8 { parent, name, .. } => {
            if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
                return Ok(LocalSnap::Skipped);
            }
            if !ensure_dir_components(root, parent.parts())? {
                return Ok(LocalSnap::Skipped);
            }
            let dir = host_path(root, parent)?;
            let host = dir.join(std::ffi::OsStr::from_bytes(name));
            if let Ok(meta) = fs::symlink_metadata(&host) {
                if !meta.file_type().is_file() {
                    return Ok(LocalSnap::Skipped);
                }
            }
            match fs::write(&host, b"x") {
                Ok(()) => Ok(LocalSnap::Applied(SnapBody::Residue(Residue::NonUtf8))),
                // macOS APFS rejects non-UTF-8 filenames with EILSEQ (and sandboxed macOS
                // with EPERM; other strict filesystems may return EINVAL).
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EILSEQ | libc::EINVAL | libc::EPERM)
                    ) =>
                {
                    Ok(LocalSnap::Skipped)
                }
                Err(err) => Err(ioe(err)),
            }
        }
        DiskOp::HardLink { from, to, .. } => {
            if from == to || has_non_dir_ancestor(root, from) {
                return Ok(LocalSnap::Skipped);
            }
            let src = host_path(root, from)?;
            let dst = host_path(root, to)?;
            match fs::symlink_metadata(&src) {
                Ok(meta) if meta.file_type().is_file() => {}
                _ => return Ok(LocalSnap::Skipped),
            }
            if !ensure_parent_dirs(root, to)? {
                return Ok(LocalSnap::Skipped);
            }
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.file_type().is_dir() {
                    return Ok(LocalSnap::Skipped);
                }
                fs::remove_file(&dst).map_err(ioe)?;
            }
            fs::hard_link(&src, &dst).map_err(ioe)?;
            Ok(LocalSnap::Applied(snap_file(&dst)?))
        }
        DiskOp::EscapeLink { path, .. } => {
            let host = host_path(root, path)?;
            if !ensure_parent_dirs(root, path)? {
                return Ok(LocalSnap::Skipped);
            }
            if let Ok(meta) = fs::symlink_metadata(&host) {
                if meta.file_type().is_dir() {
                    return Ok(LocalSnap::Skipped);
                }
                fs::remove_file(&host).map_err(ioe)?;
            }
            std::os::unix::fs::symlink(yard, &host).map_err(ioe)?;
            Ok(LocalSnap::Applied(snap_any(&host)?))
        }
        DiskOp::Deny { path, .. } => {
            if has_non_dir_ancestor(root, path) {
                return Ok(LocalSnap::Skipped);
            }
            let host = host_path(root, path)?;
            let meta = match fs::symlink_metadata(&host) {
                Ok(meta) if meta.file_type().is_file() || meta.file_type().is_dir() => meta,
                _ => return Ok(LocalSnap::Skipped),
            };
            let next = (meta.mode() & 0o7777) & !0o500;
            set_mode(&host, next)?;
            Ok(LocalSnap::Applied(snap_any(&host).unwrap_or(SnapBody::Absent)))
        }
    }
}

fn apply_special(root: &Path, path: &RelPath, kind: SpecialFile) -> Result<LocalSnap, HarnessError> {
    let host = host_path(root, path)?;
    if !ensure_parent_dirs(root, path)? {
        return Ok(LocalSnap::Skipped);
    }
    if host.symlink_metadata().is_ok() {
        return Ok(LocalSnap::Skipped);
    }
    let c_path = std::ffi::CString::new(host.as_os_str().as_bytes())
        .map_err(|err| HarnessError::Io(err.to_string()))?;
    let rc = match kind {
        SpecialFile::Fifo => unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) },
        SpecialFile::Socket => match std::os::unix::net::UnixListener::bind(&host) {
            Ok(listener) => {
                drop(listener);
                0
            }
            Err(err)
                if err.raw_os_error() == Some(libc::EPERM)
                    || err.raw_os_error() == Some(libc::ENAMETOOLONG)
                    || err.kind() == std::io::ErrorKind::InvalidInput =>
            {
                return Ok(LocalSnap::Skipped);
            }
            Err(err) => return Err(HarnessError::Io(err.to_string())),
        },
        SpecialFile::Device => unsafe {
            libc::mknod(
                c_path.as_ptr(),
                (libc::S_IFCHR | 0o666) as libc::mode_t,
                0 as libc::dev_t,
            )
        },
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            return Ok(LocalSnap::Skipped);
        }
        return Err(HarnessError::Io(err.to_string()));
    }
    let residue = match kind {
        SpecialFile::Fifo => Residue::Fifo,
        SpecialFile::Socket => Residue::Socket,
        SpecialFile::Device => Residue::Device,
    };
    Ok(LocalSnap::Applied(SnapBody::Residue(residue)))
}

fn host_path(root: &Path, path: &RelPath) -> Result<PathBuf, HarnessError> {
    let mut host = root.to_path_buf();
    for part in path.parts() {
        if part.contains('/') || part == "." || part == ".." {
            return Err(HarnessError::Sandbox(format!("bad path {path}")));
        }
        host.push(part);
    }
    Ok(host)
}

fn snap_file(path: &Path) -> Result<SnapBody, HarnessError> {
    let meta = fs::symlink_metadata(path).map_err(ioe)?;
    Ok(snap_meta(path, &meta, false)?.expect("file snap"))
}

fn snap_any(path: &Path) -> Result<SnapBody, HarnessError> {
    let meta = fs::symlink_metadata(path).map_err(ioe)?;
    Ok(snap_meta(path, &meta, false)?.expect("any snap"))
}

fn snap_meta(
    path: &Path,
    meta: &fs::Metadata,
    skip_eperm: bool,
) -> Result<Option<SnapBody>, HarnessError> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(path).map_err(ioe)?;
        return Ok(Some(SnapBody::Symlink {
            target: target.as_os_str().as_bytes().to_vec(),
        }));
    }
    if ft.is_dir() {
        return Ok(Some(SnapBody::Dir {
            mode: UnixMode::new(meta.mode() & 0o7777).expect("mode mask"),
            mtime: mtime_of(meta),
            meta_authoritative: false,
        }));
    }
    if ft.is_fifo() {
        return Ok(Some(SnapBody::Residue(Residue::Fifo)));
    }
    if ft.is_socket() {
        return Ok(Some(SnapBody::Residue(Residue::Socket)));
    }
    if ft.is_char_device() || ft.is_block_device() {
        return Ok(Some(SnapBody::Residue(Residue::Device)));
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(SnapBody::File {
            bytes,
            mode: UnixMode::new(meta.mode() & 0o7777).expect("mode mask"),
            mtime: mtime_of(meta),
        })),
        Err(err) if skip_eperm && err.kind() == std::io::ErrorKind::PermissionDenied => Ok(None),
        Err(err) => Err(ioe(err)),
    }
}

fn mtime_of(meta: &fs::Metadata) -> MtimeNs {
    MtimeNs::new(meta.mtime() * 1_000_000_000 + meta.mtime_nsec())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), HarnessError> {
    let mut perms = fs::symlink_metadata(path).map_err(ioe)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).map_err(ioe)?;
    Ok(())
}

fn set_mtime(path: &Path, ns: i64) -> Result<(), HarnessError> {
    let sec = ns.div_euclid(1_000_000_000);
    let nsec = ns.rem_euclid(1_000_000_000) as u32;
    let ft = filetime::FileTime::from_unix_time(sec, nsec);
    filetime::set_file_times(path, ft, ft).map_err(ioe)
}

fn walk_tree(root: &Path) -> Result<TreeSnap, HarnessError> {
    let mut nodes = std::collections::BTreeMap::new();
    walk_into(root, root, &mut nodes)?;
    Ok(TreeSnap { nodes })
}

fn walk_into(
    root: &Path,
    dir: &Path,
    nodes: &mut std::collections::BTreeMap<EntryKey, SnapBody>,
) -> Result<(), HarnessError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(HarnessError::Io(err.to_string())),
    };
    for entry in entries {
        let entry = entry.map_err(ioe)?;
        let name = entry.file_name();
        let rel_dir = dir.strip_prefix(root).unwrap_or(Path::new(""));
        if rel_dir.as_os_str().is_empty()
            && (name == ".arborsync-tmp" || name == ".arborsync-conflicts")
        {
            continue;
        }
        let host = entry.path();
        if name.to_str().is_none() {
            if let Some(parent) = rel_path(rel_dir) {
                nodes.insert(
                    EntryKey::Raw {
                        parent,
                        name: name.as_bytes().to_vec(),
                    },
                    SnapBody::Residue(Residue::NonUtf8),
                );
            }
            continue;
        }
        let meta = match fs::symlink_metadata(&host) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(err) => return Err(HarnessError::Io(err.to_string())),
        };
        let rel = rel_path(host.strip_prefix(root).unwrap_or(&host))
            .ok_or_else(|| HarnessError::Io("empty relative path".into()))?;
        let is_dir = meta.file_type().is_dir();
        if let Some(body) = snap_meta(&host, &meta, true)? {
            nodes.insert(EntryKey::Path(rel), body);
        }
        if is_dir {
            walk_into(root, &host, nodes)?;
        }
    }
    Ok(())
}

fn rel_path(path: &Path) -> Option<RelPath> {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    RelPath::new(parts).ok()
}

fn read_sidecars(dir: &Path, strip: &str) -> Result<Vec<crate::oracle::Sidecar>, HarnessError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current).map_err(ioe)? {
            let entry = entry.map_err(ioe)?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path.strip_prefix(dir).unwrap_or(&path);
            let Some((canonical, _)) = split_sidecar(rel) else {
                let bytes = fs::read(&path).unwrap_or_default();
                if let Ok(canonical) = RelPath::new(vec!["unknown".into()]) {
                    out.push(crate::oracle::Sidecar {
                        canonical,
                        losing_hash: hash_bytes(&bytes).into_bytes(),
                        bytes,
                    });
                }
                continue;
            };
            let trimmed = canonical
                .strip_prefix(strip)
                .unwrap_or(canonical.as_str());
            let Ok(canonical) = RelPath::new(trimmed.split('/').map(|p| p.to_string()).collect()) else {
                continue;
            };
            let bytes = fs::read(&path).map_err(ioe)?;
            out.push(crate::oracle::Sidecar {
                canonical,
                losing_hash: hash_bytes(&bytes).into_bytes(),
                bytes,
            });
        }
    }
    Ok(out)
}

fn split_sidecar(rel: &Path) -> Option<(String, String)> {
    let name = rel.file_name()?.to_str()?;
    let (stem, hex) = name.rsplit_once("--")?;
    if hex.len() != 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let parent = rel.parent().unwrap_or(Path::new(""));
    let canonical = if parent.as_os_str().is_empty() {
        stem.to_string()
    } else {
        format!("{}/{}", parent.to_string_lossy(), stem)
    };
    Some((canonical, hex.to_string()))
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), HarnessError> {
    fs::create_dir_all(dst).map_err(ioe)?;
    let entries = match fs::read_dir(src) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(ioe(err)),
    };
    for entry in entries {
        let entry = entry.map_err(ioe)?;
        let name = entry.file_name();
        if name == ".arborsync-tmp" || name == ".arborsync-conflicts" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let meta = match fs::symlink_metadata(&from) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(err) => return Err(ioe(err)),
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&from).map_err(ioe)?;
            std::os::unix::fs::symlink(target, &to).map_err(ioe)?;
        } else if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_file() {
            match fs::copy(&from, &to) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
                Err(err) => return Err(ioe(err)),
            }
            let mut perms = fs::metadata(&to).map_err(ioe)?.permissions();
            perms.set_mode(meta.mode() & 0o7777);
            fs::set_permissions(&to, perms).map_err(ioe)?;
        }
    }
    Ok(())
}

fn remove_dir_tree(root: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(root) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }
    restore_dir_perms(root);
    match fs::remove_dir_all(root) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn restore_dir_perms(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mut perms = meta.permissions();
    perms.set_mode((meta.mode() & 0o7777) | 0o700);
    let _ = fs::set_permissions(dir, perms);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(m) = fs::symlink_metadata(&path) {
            if m.file_type().is_dir() {
                restore_dir_perms(&path);
            }
        }
    }
}

fn ioe(err: impl std::fmt::Display) -> HarnessError {
    HarnessError::Io(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reap_abandoned_kills_a_dead_owners_child_and_is_idempotent() {
        let mut sleep = Command::new("sleep").arg("120").spawn().expect("sleep");
        let pid = sleep.id();
        let dir = std::env::temp_dir().join(format!(
            "arborsync-fuzz-reap-{}-{}",
            std::process::id(),
            pid
        ));
        fs::create_dir(&dir).expect("reap dir");
        let dead_owner = 2_000_000_000u32;
        assert!(!pid_alive(dead_owner), "fake owner must be dead");
        fs::write(
            dir.join("manifest"),
            format!("owner {dead_owner}\npid {pid}\n"),
        )
        .expect("manifest");
        reap_abandoned().expect("reap");
        let _ = sleep.kill();
        let _ = sleep.wait();
        assert!(!pid_alive(pid), "sleep pid still alive");
        assert!(!dir.exists(), "reaped directory still exists");
        reap_abandoned().expect("second reap");
    }

    #[test]
    fn parse_listening_accepts_loopback_and_rejects_port_zero_and_wildcard() {
        let addr = parse_listening("listening on 127.0.0.1:12345").expect("loopback");
        assert_eq!(addr.addr(), "127.0.0.1:12345".parse().unwrap());
        assert!(parse_listening("listening on 127.0.0.1:0").is_none());
        assert!(parse_listening("listening on 0.0.0.0:9").is_none());
    }

    #[test]
    fn tail_handles_multibyte_utf8_without_panicking() {
        // Test every byte alignment (0..4) against 2-, 3-, and 4-byte UTF-8 chars
        // so `len - 800` is guaranteed to land mid-codepoint.
        for ch in ["é", "中", "🌳"] {
            for pad in 0..4 {
                let mut text = "a".repeat(pad);
                while text.len() < 1200 {
                    text.push_str(ch);
                }
                let out = tail(&text);
                assert!(out.len() <= 800);
                assert!(text.ends_with(&out));
                assert!(!out.is_empty());
            }
        }
    }

    #[test]
    fn pump_logs_preserves_incomplete_trailing_line_until_newline() {
        let root = create_root().expect("temp root");
        let log_path = root.path().join("daemon.log");
        let line1 = "status 1s health=idle pending=0 rescan=1 last_error=-\n";
        let line2_head = "status 1s health=busy pending=0 ";
        let line2_tail = "rescan=2 last_error=-\n";

        fs::write(&log_path, format!("{line1}{line2_head}")).expect("write partial log");

        let mut offset = 0u64;
        let mut rescan_sum = 0u64;
        let mut status = None;
        let first = pump_log_file(&log_path, &mut offset, &mut rescan_sum, &mut status).expect("pump 1");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, 1);
        assert_eq!(first[0].1.health, Health::Idle);
        assert_eq!(
            offset,
            line1.len() as u64,
            "offset must stop after the last complete newline"
        );

        // Pumping again before the newline arrives must not advance or drop anything.
        let again = pump_log_file(&log_path, &mut offset, &mut rescan_sum, &mut status).expect("pump 2");
        assert!(again.is_empty());
        assert_eq!(offset, line1.len() as u64);

        // Finish writing line 2; the next pump must parse it cleanly.
        let mut file = OpenOptions::new().append(true).open(&log_path).expect("append");
        std::io::Write::write_all(&mut file, line2_tail.as_bytes()).expect("write tail");
        drop(file);

        let second = pump_log_file(&log_path, &mut offset, &mut rescan_sum, &mut status).expect("pump 3");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].0, 3);
        assert_eq!(second[0].1.health, Health::Busy);
        assert_eq!(offset, (line1.len() + line2_head.len() + line2_tail.len()) as u64);

        let _ = remove_dir_tree(root.path());
    }

    #[test]
    fn wait_child_state_stops_continues_and_tracks_reaped_exit() {
        let mut child = Command::new("sleep").arg("60").spawn().expect("sleep");
        let pid = child.id();
        let mut reaped = false;

        signal(pid, libc::SIGSTOP).expect("SIGSTOP");
        assert!(
            wait_child_state(pid, true, &mut reaped).expect("wait stopped"),
            "child should reach stopped state"
        );
        assert!(!reaped);

        signal(pid, libc::SIGCONT).expect("SIGCONT");
        assert!(
            wait_child_state(pid, false, &mut reaped).expect("wait continued"),
            "child should reach continued state"
        );
        assert!(!reaped);

        let _ = child.kill();
        let _ = child.wait();

        // A child that exits before stopping must be detected and marked reaped.
        let mut short = Command::new("true").spawn().expect("true");
        let short_pid = short.id();
        let mut short_reaped = false;
        assert!(
            !wait_child_state(short_pid, true, &mut short_reaped).expect("wait exited"),
            "exited child should report Ok(false)"
        );
        assert!(short_reaped, "exited child must be marked reaped");
        let _ = short.wait();
    }

    #[test]
    fn apply_disk_chmod_and_hardlink_never_follow_symlinks_into_yard() {
        let root = create_root().expect("temp root");
        let tree = root.path().join("tree");
        let yard_dir = root.path().join("yard");
        fs::create_dir_all(&tree).expect("tree");
        fs::create_dir_all(&yard_dir).expect("yard");
        let yard = yard_dir.join("marker");
        fs::write(&yard, b"yard-marker-v1").expect("yard marker");
        set_mode(&yard, 0o644).expect("yard mode");

        let link_path = RelPath::new(vec!["esc".into()]).unwrap();
        let hl_dest = RelPath::new(vec!["hl".into()]).unwrap();

        let snap = apply_disk(
            &tree,
            &yard,
            &DiskOp::EscapeLink {
                actor: Actor::Master,
                path: link_path.clone(),
            },
        )
        .expect("escape link");
        assert!(matches!(snap, LocalSnap::Applied(SnapBody::Symlink { .. })));

        // Chmod must skip symlinks and leave yard mode untouched.
        let chmod_snap = apply_disk(
            &tree,
            &yard,
            &DiskOp::Chmod {
                actor: Actor::Master,
                path: link_path.clone(),
                mode: UnixMode::new(0o777).unwrap(),
            },
        )
        .expect("chmod on symlink");
        assert_eq!(chmod_snap, LocalSnap::Skipped);
        assert_eq!(fs::metadata(&yard).unwrap().mode() & 0o7777, 0o644);

        // HardLink must skip symlinks and never hard-link yard/marker into tree.
        let hl_snap = apply_disk(
            &tree,
            &yard,
            &DiskOp::HardLink {
                actor: Actor::Master,
                from: link_path.clone(),
                to: hl_dest.clone(),
            },
        )
        .expect("hardlink from symlink");
        assert_eq!(hl_snap, LocalSnap::Skipped);
        assert!(!tree.join("hl").exists());
        assert_eq!(fs::metadata(&yard).unwrap().nlink(), 1);

        // Deny must skip symlinks and leave yard mode untouched.
        let deny_snap = apply_disk(
            &tree,
            &yard,
            &DiskOp::Deny {
                actor: Actor::Master,
                path: link_path.clone(),
            },
        )
        .expect("deny on symlink");
        assert_eq!(deny_snap, LocalSnap::Skipped);
        assert_eq!(fs::metadata(&yard).unwrap().mode() & 0o7777, 0o644);

        // Put over a symlink must replace the link without modifying yard/marker.
        let put_snap = apply_disk(
            &tree,
            &yard,
            &DiskOp::Put {
                actor: Actor::Master,
                path: link_path.clone(),
                bytes: b"local-file".to_vec(),
                mode: UnixMode::new(0o600).unwrap(),
                mtime: MtimeNs::new(1_700_000_000_000_000_000),
            },
        )
        .expect("put over symlink");
        assert!(matches!(put_snap, LocalSnap::Applied(SnapBody::File { .. })));
        assert_eq!(fs::read(&yard).unwrap(), b"yard-marker-v1");
        assert_eq!(fs::metadata(&yard).unwrap().mode() & 0o7777, 0o644);

        let _ = remove_dir_tree(root.path());
    }

    #[test]
    fn apply_disk_handles_file_dir_collisions_and_non_utf8_cleanly() {
        let root = create_root().expect("temp root");
        let tree = root.path().join("tree");
        let yard = root.path().join("yard-marker");
        fs::create_dir_all(&tree).expect("tree");
        fs::write(&yard, b"yard").expect("yard");

        let a = RelPath::new(vec!["a".into()]).unwrap();
        let d = RelPath::new(vec!["d".into()]).unwrap();
        let under_a = RelPath::new(vec!["a".into(), "child".into()]).unwrap();

        // Create file "a" and dir "d".
        assert!(matches!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Put {
                    actor: Actor::Master,
                    path: a.clone(),
                    bytes: b"hi".to_vec(),
                    mode: UnixMode::new(0o644).unwrap(),
                    mtime: MtimeNs::new(1_700_000_000_000_000_000),
                },
            )
            .unwrap(),
            LocalSnap::Applied(SnapBody::File { .. })
        ));
        assert!(matches!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Mkdir {
                    actor: Actor::Master,
                    path: d.clone(),
                    mode: UnixMode::new(0o755).unwrap(),
                },
            )
            .unwrap(),
            LocalSnap::Applied(SnapBody::Dir { .. })
        ));

        // Mkdir over file, Put over dir, Put under file, Rename file<->dir, HardLink over dir.
        assert_eq!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Mkdir {
                    actor: Actor::Master,
                    path: a.clone(),
                    mode: UnixMode::new(0o755).unwrap(),
                },
            )
            .unwrap(),
            LocalSnap::Skipped
        );
        assert_eq!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Put {
                    actor: Actor::Master,
                    path: d.clone(),
                    bytes: b"x".to_vec(),
                    mode: UnixMode::new(0o644).unwrap(),
                    mtime: MtimeNs::new(1_700_000_000_000_000_000),
                },
            )
            .unwrap(),
            LocalSnap::Skipped
        );
        assert_eq!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Put {
                    actor: Actor::Master,
                    path: under_a,
                    bytes: b"x".to_vec(),
                    mode: UnixMode::new(0o644).unwrap(),
                    mtime: MtimeNs::new(1_700_000_000_000_000_000),
                },
            )
            .unwrap(),
            LocalSnap::Skipped
        );
        assert_eq!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::Rename {
                    actor: Actor::Master,
                    from: a.clone(),
                    to: d.clone(),
                },
            )
            .unwrap(),
            LocalSnap::Skipped
        );
        assert_eq!(
            apply_disk(
                &tree,
                &yard,
                &DiskOp::HardLink {
                    actor: Actor::Master,
                    from: a.clone(),
                    to: d.clone(),
                },
            )
            .unwrap(),
            LocalSnap::Skipped
        );

        // NonUtf8 must succeed (Linux/ext4) or return Skipped cleanly (macOS APFS EILSEQ).
        let non_utf8 = apply_disk(
            &tree,
            &yard,
            &DiskOp::NonUtf8 {
                actor: Actor::Master,
                parent: d,
                name: vec![0xff, 0xfe],
            },
        )
        .expect("NonUtf8 must not error on APFS");
        assert!(matches!(
            non_utf8,
            LocalSnap::Skipped | LocalSnap::Applied(SnapBody::Residue(Residue::NonUtf8))
        ));

        let _ = remove_dir_tree(root.path());
    }

    #[test]
    fn short_socket_path_and_remove_dir_tree_with_denied_subdir() {
        let root = create_root().expect("temp root");
        let sock = root.path().join("p0.sock");
        assert!(
            sock.as_os_str().as_bytes().len() < 104,
            "peer socket path {} exceeds macOS 104-byte sun_path limit",
            sock.display()
        );
        // Ensure remove_dir_tree cleans up directories even after Deny strips r+x.
        let locked = root.path().join("locked");
        fs::create_dir(&locked).expect("locked dir");
        fs::write(locked.join("f"), b"x").expect("file");
        set_mode(&locked, 0o200).expect("strip rx");
        remove_dir_tree(root.path()).expect("cleanup locked tree");
        assert!(!root.path().exists());
    }
}
