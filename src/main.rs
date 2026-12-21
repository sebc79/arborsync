mod actor;
mod cli;
mod daemon;
mod hash_pump;
mod keygen;
mod master;
mod path_dump;
mod recompute;
mod reload;
mod slave;
mod status;
mod watch;

use std::path::{Path, PathBuf};

use anyhow::Context;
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

pub(crate) struct Shutdown {
    rx: tokio::sync::watch::Receiver<bool>,
}

impl Shutdown {
    pub(crate) fn install() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        #[cfg(unix)]
        let mut sigterm =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(sig) => Some(sig),
                Err(err) => {
                    log::warn!("SIGTERM signal handler failed: {err}");
                    None
                }
            };
        tokio::spawn(async move {
            let ctrl_c = async {
                if let Err(err) = tokio::signal::ctrl_c().await {
                    log::warn!("SIGINT signal handler failed: {err}");
                    std::future::pending::<()>().await;
                }
            };
            #[cfg(unix)]
            let terminate = async {
                match sigterm.as_mut() {
                    Some(sig) => {
                        sig.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            #[cfg(not(unix))]
            let terminate = std::future::pending::<()>();

            tokio::select! {
                _ = ctrl_c => log::info!("received SIGINT, shutting down"),
                _ = terminate => log::info!("received SIGTERM, shutting down"),
            }
            let _ = tx.send(true);
        });
        Self { rx }
    }

    #[cfg(test)]
    pub(crate) fn from_watch(rx: tokio::sync::watch::Receiver<bool>) -> Self {
        Self { rx }
    }

    pub(crate) fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    pub(crate) async fn recv(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        let _ = self.rx.changed().await;
    }
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    init_logger();
    match cli.run() {
        Ok(code) => std::process::ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("Error: {err:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

pub(crate) fn has_env_log_override() -> bool {
    std::env::var_os("ARBORSYNC_LOG_LEVEL").is_some()
        || std::env::var("RUST_LOG").is_ok_and(|value| !value.is_empty())
}

fn init_logger() {
    if let Ok(level) = std::env::var("ARBORSYNC_LOG_LEVEL") {
        let mut builder = env_logger::Builder::new();
        builder.parse_filters(&level);
        let _ = builder.try_init();
        return;
    }
    if std::env::var("RUST_LOG").is_ok_and(|value| !value.is_empty()) {
        let mut builder =
            env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
        let _ = builder.try_init();
        return;
    }
    let mut builder = env_logger::Builder::new();
    builder
        .filter_level(log::LevelFilter::Warn)
        .filter_module("arborsync", log::LevelFilter::Trace)
        .filter_module("arborsync_core", log::LevelFilter::Trace);
    let _ = builder.try_init();
    log::set_max_level(log::LevelFilter::Info);
}
