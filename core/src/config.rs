use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ignore::{DEFAULT_IGNORES, IgnoreRules};
use crate::keys::parse_hex_key;
use crate::path::{CanonicalPath, PathError, local_paths_overlap, resolve_existing_ancestor};
use crate::storage::CheckoutId;
use crate::tune::{Tune, TuneRole, TuneSpec, project_tune};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Quic,
    Tcp,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quic => f.write_str("quic"),
            Self::Tcp => f.write_str("tcp"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MasterTransport {
    #[default]
    Both,
    Quic,
    Tcp,
}

impl From<TransportKind> for MasterTransport {
    fn from(kind: TransportKind) -> Self {
        match kind {
            TransportKind::Quic => Self::Quic,
            TransportKind::Tcp => Self::Tcp,
        }
    }
}

impl fmt::Display for MasterTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Both => f.write_str("both"),
            Self::Quic => f.write_str("quic"),
            Self::Tcp => f.write_str("tcp"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlaveAcl {
    pub id: String,
    pub public_keys: Vec<String>,
    pub allowed_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MasterConfig {
    pub central_root: String,
    pub listen_addr: String,
    #[serde(default)]
    pub transport: MasterTransport,
    pub master_key_path: String,
    pub db_path: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_debounce_ms")]
    pub watcher_debounce_ms: u64,
    #[serde(default = "default_rescan_seconds")]
    pub rescan_interval_seconds: u64,
    #[serde(default = "default_status_seconds")]
    pub status_interval_seconds: u64,
    #[serde(default = "default_max_checkouts")]
    pub max_checkouts_per_slave: u32,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default = "default_max_attempts")]
    pub max_connection_attempts_per_minute: u32,
    /// Unix socket for local admin/recovery commands. Omitted means `control.sock` beside `db_path`.
    #[serde(default)]
    pub control_socket: Option<String>,
    /// Octal mode for `control_socket`. Omitted means `600`.
    #[serde(default)]
    pub control_socket_mode: Option<String>,
    #[serde(default = "default_ignores")]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub slaves: Vec<SlaveAcl>,
    #[serde(default)]
    pub tune: TuneSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckoutConfig {
    pub id: String,
    pub central: String,
    pub local: String,
    #[serde(default)]
    pub ignore: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlaveConfig {
    pub slave_id: String,
    pub master_addr: String,
    #[serde(default)]
    pub transport: TransportKind,
    pub slave_key_path: String,
    pub master_public_keys: Vec<String>,
    pub db_path: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_max_checkouts")]
    pub max_checkouts_per_slave: u32,
    #[serde(default = "default_debounce_ms")]
    pub watcher_debounce_ms: u64,
    #[serde(default = "default_rescan_seconds")]
    pub rescan_interval_seconds: u64,
    #[serde(default = "default_status_seconds")]
    pub status_interval_seconds: u64,
    /// Unix socket for local admin/recovery commands. Omitted means `control.sock` beside `db_path`.
    #[serde(default)]
    pub control_socket: Option<String>,
    /// Octal mode for `control_socket`. Omitted means `600`.
    #[serde(default)]
    pub control_socket_mode: Option<String>,
    #[serde(default)]
    pub checkouts: Vec<CheckoutConfig>,
    #[serde(default)]
    pub tune: TuneSpec,
}

fn default_log_level() -> String { "info".into() }
fn default_debounce_ms() -> u64 { 200 }
fn default_rescan_seconds() -> u64 { 900 }
fn default_status_seconds() -> u64 { 5 }
fn default_max_checkouts() -> u32 { 100 }
fn default_max_connections() -> u32 { 100 }
fn default_max_attempts() -> u32 { 60 }
fn default_ignores() -> Vec<String> { DEFAULT_IGNORES.iter().map(|s| (*s).into()).collect() }

impl MasterConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> { toml::to_string_pretty(self) }
    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> { toml::from_str(s) }
}

impl SlaveConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> { toml::to_string_pretty(self) }
    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> { toml::from_str(s) }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("parse {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("watcher_debounce_ms {value} not in 200..=500")]
    DebounceOutOfRange { value: u64 },
    #[error("unknown log_level {value}")]
    BadLogLevel { value: String },
    #[error("status_interval_seconds {value} exceeds 3600")]
    StatusIntervalOutOfRange { value: u64 },
    #[error("rescan_interval_seconds must be at least 1")]
    RescanIntervalZero,
    #[error("invalid pin at {field}")]
    BadPin { field: String },
    #[error("invalid prefix at {field}: {source}")]
    BadPrefix {
        field: String,
        #[source]
        source: PathError,
    },
    #[error("prefix at {field} is not canonical: {value} normalizes to {normalized}")]
    NonNormalizedPrefix {
        field: String,
        value: String,
        normalized: String,
    },
    #[error("invalid id at {field}: {value}")]
    BadId { field: String, value: String },
    #[error("duplicate id {value} at {field}")]
    DuplicateId { field: String, value: String },
    #[error("duplicate public key at {field}")]
    DuplicatePin { field: String },
    #[error("empty key list at {field}")]
    EmptyPins { field: String },
    #[error("local paths overlap: {a} and {b}")]
    LocalOverlap { a: String, b: String },
    #[error("{count} checkouts exceed max_checkouts_per_slave {max}")]
    TooManyCheckouts { count: usize, max: u32 },
    #[error("invalid listen_addr {value}")]
    BadListenAddr { value: String },
    #[error("invalid master_addr {value}")]
    BadMasterAddr { value: String },
    #[error("invalid host path at {field}: {value}")]
    BadHostPath { field: String, value: String },
    #[error("insecure mode {mode:o} on {path}")]
    InsecureMode { path: PathBuf, mode: u32 },
    #[error("tune.hashing.workers {value} not in 1..=256")]
    WorkersOutOfRange { value: u16 },
    #[error("tune.fulfill_parked.inflight {value} not in 1..=64")]
    InflightOutOfRange { value: u16 },
    #[error("{field} is not valid on {role}")]
    TuneNotOnRole { field: String, role: &'static str },
    #[error("socket mode {value} is not an octal mode 000..=777")]
    BadSocketMode { value: String },
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ReloadError {
    #[error("restart required to change {fields:?}")]
    RestartRequired { fields: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterReload {
    pub log_level: String,
    pub watcher_debounce_ms: u64,
    pub rescan_interval_seconds: u64,
    pub status_interval_seconds: u64,
    pub max_checkouts_per_slave: u32,
    pub max_connections: u32,
    pub max_connection_attempts_per_minute: u32,
    pub drop_slave_ids: Vec<String>,
    pub drop_peers: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaveReload {
    pub log_level: String,
    pub watcher_debounce_ms: u64,
    pub rescan_interval_seconds: u64,
    pub status_interval_seconds: u64,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub resubscribe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedMaster {
    slaves: Vec<LoadedAcl>,
    by_key: HashMap<[u8; 32], usize>,
    listen_addr: SocketAddr,
    transport: MasterTransport,
    central_root: PathBuf,
    master_key_path: PathBuf,
    db_path: PathBuf,
    log_level: String,
    watcher_debounce_ms: u64,
    rescan_interval_seconds: u64,
    status_interval_seconds: u64,
    max_checkouts_per_slave: u32,
    max_connections: u32,
    max_connection_attempts_per_minute: u32,
    control_socket: PathBuf,
    control_socket_mode: u32,
    ignore_patterns: Vec<String>,
    ignores: IgnoreRules,
    tune: Tune,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedAcl {
    id: String,
    public_keys: Vec<[u8; 32]>,
    allowed_prefixes: Vec<CanonicalPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSlave {
    slave_id: String,
    master_addr: String,
    transport: TransportKind,
    master_public_keys: Vec<[u8; 32]>,
    checkouts: Vec<LoadedCheckout>,
    slave_key_path: PathBuf,
    db_path: PathBuf,
    log_level: String,
    watcher_debounce_ms: u64,
    rescan_interval_seconds: u64,
    status_interval_seconds: u64,
    control_socket: PathBuf,
    control_socket_mode: u32,
    max_checkouts_per_slave: u32,
    tune: Tune,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedCheckout {
    id: CheckoutId,
    central: CanonicalPath,
    local: PathBuf,
    ignore_patterns: Vec<String>,
    ignores: IgnoreRules,
}

macro_rules! getters {
    ($( $vis:vis fn $name:ident(&$self:ident) -> $ret:ty { $body:expr } )*) => {
        $( $vis fn $name(&$self) -> $ret { $body } )*
    };
}

const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn load_config_file<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Result<T, ConfigError>,
) -> Result<T, ConfigError> {
    let io_err = |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io_err)?;
    let metadata = file.metadata().map_err(io_err)?;
    if !metadata.file_type().is_file() {
        return Err(io_err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "config path is not a regular file",
        )));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(ConfigError::InsecureMode {
            path: path.to_path_buf(),
            mode,
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(io_err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("config file exceeds {MAX_CONFIG_FILE_BYTES} bytes"),
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|err| io_err(io::Error::new(io::ErrorKind::InvalidData, err)))?;
    match parse(&text) {
        Ok(loaded) => Ok(loaded),
        Err(ConfigError::Toml { source, .. }) => Err(ConfigError::Toml {
            path: path.to_path_buf(),
            source,
        }),
        Err(err) => Err(err),
    }
}

fn check_immutable(checks: &[(&str, bool)]) -> Result<(), ReloadError> {
    let mut fields: Vec<String> = checks
        .iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| (*name).into())
        .collect();
    if fields.is_empty() {
        return Ok(());
    }
    fields.sort();
    Err(ReloadError::RestartRequired { fields })
}

impl LoadedMaster {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        let config = MasterConfig::from_toml(s).map_err(|source| ConfigError::Toml {
            path: PathBuf::from("<input>"),
            source,
        })?;
        project_master(config)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        load_config_file(path.as_ref(), Self::parse)
    }

    getters! {
        pub fn slaves(&self) -> &[LoadedAcl] { &self.slaves }
        pub fn listen_addr(&self) -> SocketAddr { self.listen_addr }
        pub fn transport(&self) -> MasterTransport { self.transport }
        pub fn central_root(&self) -> &Path { &self.central_root }
        pub fn master_key_path(&self) -> &Path { &self.master_key_path }
        pub fn db_path(&self) -> &Path { &self.db_path }
        pub fn log_level(&self) -> &str { &self.log_level }
        pub fn watcher_debounce_ms(&self) -> u64 { self.watcher_debounce_ms }
        pub fn rescan_interval_seconds(&self) -> u64 { self.rescan_interval_seconds }
        pub fn status_interval_seconds(&self) -> u64 { self.status_interval_seconds }
        pub fn max_checkouts_per_slave(&self) -> u32 { self.max_checkouts_per_slave }
        pub fn max_connections(&self) -> u32 { self.max_connections }
        pub fn max_connection_attempts_per_minute(&self) -> u32 { self.max_connection_attempts_per_minute }
        pub fn control_socket(&self) -> &Path { &self.control_socket }
        pub fn control_socket_mode(&self) -> u32 { self.control_socket_mode }
        pub fn ignore_patterns(&self) -> &[String] { &self.ignore_patterns }
        pub fn ignores(&self) -> &IgnoreRules { &self.ignores }
        pub fn tune(&self) -> &Tune { &self.tune }
    }

    pub fn acl_for_public_key(&self, pin: &[u8; 32]) -> Option<&LoadedAcl> {
        self.by_key.get(pin).map(|&i| &self.slaves[i])
    }

    pub fn acl_for_id(&self, id: &str) -> Option<&LoadedAcl> {
        self.slaves.iter().find(|acl| acl.id == id)
    }

    pub fn plan_reload(&self, next: &Self) -> Result<MasterReload, ReloadError> {
        check_immutable(&[
            ("listen_addr", self.listen_addr != next.listen_addr),
            ("transport", self.transport != next.transport),
            ("db_path", self.db_path != next.db_path),
            ("central_root", self.central_root != next.central_root),
            ("master_key_path", self.master_key_path != next.master_key_path),
            ("control_socket", self.control_socket != next.control_socket),
            ("control_socket_mode", self.control_socket_mode != next.control_socket_mode),
        ])?;

        let next_ids: HashSet<&str> = next.slaves.iter().map(|acl| acl.id.as_str()).collect();
        let mut drop_slave_ids: Vec<String> = self
            .slaves
            .iter()
            .filter(|acl| !next_ids.contains(acl.id.as_str()))
            .map(|acl| acl.id.clone())
            .collect();
        drop_slave_ids.sort();

        Ok(MasterReload {
            log_level: next.log_level.clone(),
            watcher_debounce_ms: next.watcher_debounce_ms,
            rescan_interval_seconds: next.rescan_interval_seconds,
            status_interval_seconds: next.status_interval_seconds,
            max_checkouts_per_slave: next.max_checkouts_per_slave,
            max_connections: next.max_connections,
            max_connection_attempts_per_minute: next.max_connection_attempts_per_minute,
            drop_slave_ids,
            drop_peers: Vec::new(),
        })
    }
}

impl LoadedAcl {
    getters! {
        pub fn id(&self) -> &str { &self.id }
        pub fn public_keys(&self) -> &[[u8; 32]] { &self.public_keys }
        pub fn allowed_prefixes(&self) -> &[CanonicalPath] { &self.allowed_prefixes }
    }

    pub fn allows_central(&self, central: &CanonicalPath) -> bool {
        self.allowed_prefixes
            .iter()
            .any(|prefix| prefix.covers(central))
    }
}

impl LoadedSlave {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        let config = SlaveConfig::from_toml(s).map_err(|source| ConfigError::Toml {
            path: PathBuf::from("<input>"),
            source,
        })?;
        project_slave(config)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        load_config_file(path.as_ref(), Self::parse)
    }

    getters! {
        pub fn slave_id(&self) -> &str { &self.slave_id }
        pub fn master_addr(&self) -> &str { &self.master_addr }
        pub fn transport(&self) -> TransportKind { self.transport }
        pub fn pins_master(&self) -> &[[u8; 32]] { &self.master_public_keys }
        pub fn checkouts(&self) -> &[LoadedCheckout] { &self.checkouts }
        pub fn slave_key_path(&self) -> &Path { &self.slave_key_path }
        pub fn db_path(&self) -> &Path { &self.db_path }
        pub fn log_level(&self) -> &str { &self.log_level }
        pub fn watcher_debounce_ms(&self) -> u64 { self.watcher_debounce_ms }
        pub fn rescan_interval_seconds(&self) -> u64 { self.rescan_interval_seconds }
        pub fn status_interval_seconds(&self) -> u64 { self.status_interval_seconds }
        pub fn control_socket(&self) -> &Path { &self.control_socket }
        pub fn control_socket_mode(&self) -> u32 { self.control_socket_mode }
        pub fn max_checkouts_per_slave(&self) -> u32 { self.max_checkouts_per_slave }
        pub fn tune(&self) -> &Tune { &self.tune }
    }

    pub fn checkout(&self, id: &str) -> Option<&LoadedCheckout> {
        self.checkouts.iter().find(|c| c.id.as_str() == id)
    }

    pub fn owning_local(&self, host_path: &Path) -> Option<&LoadedCheckout> {
        self.checkouts
            .iter()
            .find(|c| host_path.starts_with(&c.local))
    }

    pub fn plan_reload(&self, next: &Self) -> Result<SlaveReload, ReloadError> {
        check_immutable(&[
            ("master_addr", self.master_addr != next.master_addr),
            ("transport", self.transport != next.transport),
            ("db_path", self.db_path != next.db_path),
            ("slave_key_path", self.slave_key_path != next.slave_key_path),
            ("slave_id", self.slave_id != next.slave_id),
            ("control_socket", self.control_socket != next.control_socket),
            ("control_socket_mode", self.control_socket_mode != next.control_socket_mode),
        ])?;

        let same = |a: &LoadedCheckout, b: &LoadedCheckout| a.id == b.id && a.central == b.central && a.local == b.local;
        let diff_ids = |from: &[LoadedCheckout], against: &[LoadedCheckout]| {
            let mut ids: Vec<String> = from.iter().filter(|c| !against.iter().any(|o| same(c, o))).map(|c| c.id.as_str().into()).collect();
            ids.sort();
            ids
        };
        let (removed, added) = (diff_ids(&self.checkouts, &next.checkouts), diff_ids(&next.checkouts, &self.checkouts));
        let unignored = self.checkouts.iter().any(|old| {
            next.checkouts.iter().find(|n| same(old, n)).is_some_and(|n| old.ignore_patterns.iter().any(|p| !n.ignore_patterns.contains(p)))
        });
        let resubscribe = !added.is_empty() || !removed.is_empty() || unignored;
        Ok(SlaveReload {
            log_level: next.log_level.clone(),
            watcher_debounce_ms: next.watcher_debounce_ms,
            rescan_interval_seconds: next.rescan_interval_seconds,
            status_interval_seconds: next.status_interval_seconds,
            added,
            removed,
            resubscribe,
        })
    }
}

impl LoadedCheckout {
    getters! {
        pub fn id(&self) -> &CheckoutId { &self.id }
        pub fn central(&self) -> &CanonicalPath { &self.central }
        pub fn local(&self) -> &Path { &self.local }
        pub fn ignore_patterns(&self) -> &[String] { &self.ignore_patterns }
        pub fn ignores(&self) -> &IgnoreRules { &self.ignores }
    }
}

fn validate_common(
    debounce_ms: u64,
    rescan_seconds: u64,
    status_seconds: u64,
    log_level: &str,
) -> Result<(), ConfigError> {
    if !(200..=500).contains(&debounce_ms) {
        return Err(ConfigError::DebounceOutOfRange { value: debounce_ms });
    }
    if rescan_seconds == 0 {
        return Err(ConfigError::RescanIntervalZero);
    }
    if status_seconds > 3600 {
        return Err(ConfigError::StatusIntervalOutOfRange {
            value: status_seconds,
        });
    }
    if log_level_filter(log_level).is_none() {
        return Err(ConfigError::BadLogLevel {
            value: log_level.into(),
        });
    }
    Ok(())
}

fn parse_pins(
    field_prefix: &str,
    raw: &[String],
    mut accept: impl FnMut([u8; 32]) -> bool,
) -> Result<Vec<[u8; 32]>, ConfigError> {
    if raw.is_empty() {
        return Err(ConfigError::EmptyPins {
            field: field_prefix.into(),
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    for (j, pin) in raw.iter().enumerate() {
        let field = format!("{field_prefix}[{j}]");
        let bytes = parse_hex_key(pin).map_err(|_| ConfigError::BadPin {
            field: field.clone(),
        })?;
        if !accept(bytes) {
            return Err(ConfigError::DuplicatePin { field });
        }
        out.push(bytes);
    }
    Ok(out)
}

fn project_master(config: MasterConfig) -> Result<LoadedMaster, ConfigError> {
    validate_common(
        config.watcher_debounce_ms,
        config.rescan_interval_seconds,
        config.status_interval_seconds,
        &config.log_level,
    )?;
    let listen_addr =
        config
            .listen_addr
            .parse::<SocketAddr>()
            .map_err(|_| ConfigError::BadListenAddr {
                value: config.listen_addr.clone(),
            })?;
    let central_root = expand_host_path("central_root", &config.central_root)?;
    let master_key_path = expand_host_path("master_key_path", &config.master_key_path)?;
    let db_path = expand_host_path("db_path", &config.db_path)?;
    let control_socket = match config.control_socket {
        Some(raw) => expand_host_path("control_socket", &raw)?,
        None => db_path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join("control.sock"),
    };
    let control_socket_mode = check_socket_mode_default(config.control_socket_mode.as_deref(), 0o600)?;
    let tune = project_tune(config.tune, TuneRole::Master)?;

    let mut slaves = Vec::with_capacity(config.slaves.len());
    let mut by_key = HashMap::new();
    let mut seen_ids = HashSet::new();
    for (i, acl) in config.slaves.into_iter().enumerate() {
        let field_id = format!("slaves[{i}].id");
        check_id(&field_id, &acl.id)?;
        if !seen_ids.insert(acl.id.clone()) {
            return Err(ConfigError::DuplicateId {
                field: field_id,
                value: acl.id,
            });
        }
        let idx = slaves.len();
        let public_keys = parse_pins(&format!("slaves[{i}].public_keys"), &acl.public_keys, |k| {
            by_key.insert(k, idx).is_none()
        })?;
        let mut allowed_prefixes = Vec::with_capacity(acl.allowed_prefixes.len());
        for (j, prefix) in acl.allowed_prefixes.iter().enumerate() {
            allowed_prefixes.push(check_prefix(
                &format!("slaves[{i}].allowed_prefixes[{j}]"),
                prefix,
            )?);
        }
        slaves.push(LoadedAcl {
            id: acl.id,
            public_keys,
            allowed_prefixes,
        });
    }

    Ok(LoadedMaster {
        slaves,
        by_key,
        listen_addr,
        transport: config.transport,
        central_root,
        master_key_path,
        db_path,
        log_level: config.log_level,
        watcher_debounce_ms: config.watcher_debounce_ms,
        rescan_interval_seconds: config.rescan_interval_seconds,
        status_interval_seconds: config.status_interval_seconds,
        max_checkouts_per_slave: config.max_checkouts_per_slave,
        max_connections: config.max_connections,
        max_connection_attempts_per_minute: config.max_connection_attempts_per_minute,
        control_socket,
        control_socket_mode,
        ignores: IgnoreRules::compile(&config.ignore),
        ignore_patterns: config.ignore,
        tune,
    })
}

fn project_slave(config: SlaveConfig) -> Result<LoadedSlave, ConfigError> {
    check_id("slave_id", &config.slave_id)?;
    check_master_addr(&config.master_addr)?;
    let slave_key_path = expand_host_path("slave_key_path", &config.slave_key_path)?;
    let mut seen_pins = HashSet::new();
    let master_public_keys = parse_pins("master_public_keys", &config.master_public_keys, |k| {
        seen_pins.insert(k)
    })?;
    let db_path = expand_host_path("db_path", &config.db_path)?;
    let control_socket = match config.control_socket {
        Some(raw) => expand_host_path("control_socket", &raw)?,
        None => db_path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join("control.sock"),
    };
    let control_socket_mode = check_socket_mode_default(config.control_socket_mode.as_deref(), 0o600)?;
    validate_common(
        config.watcher_debounce_ms,
        config.rescan_interval_seconds,
        config.status_interval_seconds,
        &config.log_level,
    )?;
    let tune = project_tune(config.tune, TuneRole::Slave)?;

    if config.checkouts.len() > config.max_checkouts_per_slave as usize {
        return Err(ConfigError::TooManyCheckouts {
            count: config.checkouts.len(),
            max: config.max_checkouts_per_slave,
        });
    }

    let mut checkouts = Vec::with_capacity(config.checkouts.len());
    let mut seen_ids = HashSet::new();
    for (i, ck) in config.checkouts.into_iter().enumerate() {
        let field_id = format!("checkouts[{i}].id");
        check_id(&field_id, &ck.id)?;
        if !seen_ids.insert(ck.id.clone()) {
            return Err(ConfigError::DuplicateId {
                field: field_id,
                value: ck.id,
            });
        }
        let central = check_prefix(&format!("checkouts[{i}].central"), &ck.central)?;
        let local = resolve_existing_local(expand_host_path(
            &format!("checkouts[{i}].local"),
            &ck.local,
        )?)?;
        checkouts.push(LoadedCheckout {
            id: CheckoutId::new(ck.id),
            central,
            local,
            ignores: IgnoreRules::compile(&ck.ignore),
            ignore_patterns: ck.ignore,
        });
    }

    for (i, a) in checkouts.iter().enumerate() {
        for b in checkouts.iter().skip(i + 1) {
            if local_paths_overlap(&a.local, &b.local) {
                return Err(ConfigError::LocalOverlap {
                    a: a.local.display().to_string(),
                    b: b.local.display().to_string(),
                });
            }
        }
    }

    Ok(LoadedSlave {
        slave_id: config.slave_id,
        master_addr: config.master_addr,
        transport: config.transport,
        master_public_keys,
        checkouts,
        slave_key_path,
        db_path,
        log_level: config.log_level,
        watcher_debounce_ms: config.watcher_debounce_ms,
        rescan_interval_seconds: config.rescan_interval_seconds,
        status_interval_seconds: config.status_interval_seconds,
        control_socket,
        control_socket_mode,
        max_checkouts_per_slave: config.max_checkouts_per_slave,
        tune,
    })
}

fn resolve_existing_local(path: PathBuf) -> Result<PathBuf, ConfigError> {
    resolve_existing_ancestor(&path).map_err(|source| ConfigError::Io { path, source })
}

fn expand_host_path(field: &str, raw: &str) -> Result<PathBuf, ConfigError> {
    let path = if raw == "~" {
        home_dir(field, raw)?
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir(field, raw)?.join(rest)
    } else {
        PathBuf::from(raw)
    };
    if !path.is_absolute() {
        return Err(ConfigError::BadHostPath {
            field: field.into(),
            value: raw.into(),
        });
    }
    Ok(path)
}

fn home_dir(field: &str, raw: &str) -> Result<PathBuf, ConfigError> {
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home)),
        _ => Err(ConfigError::BadHostPath {
            field: field.into(),
            value: raw.into(),
        }),
    }
}

pub(crate) fn is_slave_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

fn check_id(field: &str, value: &str) -> Result<(), ConfigError> {
    if is_slave_id(value) {
        Ok(())
    } else {
        Err(ConfigError::BadId {
            field: field.into(),
            value: value.into(),
        })
    }
}

pub fn log_level_filter(level: &str) -> Option<log::LevelFilter> {
    match level {
        "error" => Some(log::LevelFilter::Error),
        "warn" => Some(log::LevelFilter::Warn),
        "info" => Some(log::LevelFilter::Info),
        "debug" => Some(log::LevelFilter::Debug),
        "trace" => Some(log::LevelFilter::Trace),
        _ => None,
    }
}

fn check_socket_mode_default(raw: Option<&str>, default: u32) -> Result<u32, ConfigError> {
    let Some(raw) = raw else {
        return Ok(default);
    };
    let bad = || ConfigError::BadSocketMode {
        value: raw.to_string(),
    };
    if raw.is_empty() || raw.len() > 4 || !raw.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(bad());
    }
    let mode = u32::from_str_radix(raw, 8).map_err(|_| bad())?;
    if mode > 0o777 {
        return Err(bad());
    }
    Ok(mode)
}

fn check_master_addr(value: &str) -> Result<(), ConfigError> {
    let bad = || ConfigError::BadMasterAddr {
        value: value.into(),
    };
    if let Ok(sock) = value.parse::<SocketAddr>() {
        return if sock.port() > 0 { Ok(()) } else { Err(bad()) };
    }
    let (host, port) = value.rsplit_once(':').ok_or_else(bad)?;
    if !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return Err(bad());
    }
    let host_no_dot = host.strip_suffix('.').unwrap_or(host);
    if host_no_dot.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || host_no_dot.split('.').any(|label| label.is_empty())
    {
        return Err(bad());
    }
    Ok(())
}

fn check_prefix(field: &str, value: &str) -> Result<CanonicalPath, ConfigError> {
    match CanonicalPath::parse(value) {
        Ok(prefix) => Ok(prefix),
        Err(PathError::NonCanonical { value, normalized }) => {
            Err(ConfigError::NonNormalizedPrefix {
                field: field.into(),
                value,
                normalized,
            })
        }
        Err(source) => Err(ConfigError::BadPrefix {
            field: field.into(),
            source,
        }),
    }
}
