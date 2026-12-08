mod cli;
mod hash_pump;
mod keygen;
mod master;
mod path_dump;
mod recompute;
mod reload;
mod restore;
mod slave;
mod status;
mod watch;

use std::path::{Path, PathBuf};

use anyhow::Context;
use arborsync_core::protocol::FrameError;
use arborsync_core::transport::TransportError;
use arborsync_core::{LoadedMaster, RedbStorage};
use clap::Parser;

use cli::Cli;

pub(crate) const DEFAULT_MASTER_CONFIG: &str = "/etc/arborsync/master.toml";

pub(crate) fn load_master_config(
    config: Option<PathBuf>,
) -> anyhow::Result<(PathBuf, LoadedMaster)> {
    let path = config.unwrap_or_else(|| PathBuf::from(DEFAULT_MASTER_CONFIG));
    let cfg = LoadedMaster::load(&path).with_context(|| format!("load {}", path.display()))?;
    Ok((path, cfg))
}

pub(crate) fn open_db(path: &Path, label: &str) -> anyhow::Result<RedbStorage> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    RedbStorage::open(path).with_context(|| format!("open {label} {}", path.display()))
}

pub(crate) fn is_bad_peer(err: &TransportError) -> bool {
    matches!(err, TransportError::Frame(FrameError::BadPeer))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_logger();
    cli.run()
}

fn init_logger() {
    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if let Ok(level) = std::env::var("ARBORSYNC_LOG_LEVEL") {
        builder.parse_filters(&level);
    } else {
        builder.filter_level(log::LevelFilter::Trace);
    }
    let _ = builder.try_init();
    if std::env::var_os("ARBORSYNC_LOG_LEVEL").is_none() {
        log::set_max_level(log::LevelFilter::Info);
    }
}
