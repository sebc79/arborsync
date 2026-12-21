use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::{keygen, master, path_dump, recompute, slave, status};

#[derive(Parser, Debug)]
#[command(
    name = "arborsync",
    version,
    about = "Selective subtree file synchronization daemon"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the master daemon
    Master { #[arg(long)] config: Option<PathBuf> },
    /// Run the slave daemon
    Slave {
        #[arg(long)] config: Option<PathBuf>,
        /// Preview the sync plan without modifying local files or committing to master
        #[arg(long)] safe: bool,
    },
    /// Write a 32-byte Ed25519 secret and print the public key
    Keygen { #[arg(long)] out: PathBuf },
    /// Recompute master directory hashes from indexed children
    Recompute { #[arg(long)] config: Option<PathBuf> },
    /// Print disk, index, directory hash, and last_synced for one path
    Path {
        #[arg(long)] config: Option<PathBuf>,
        /// Host path under the central root or a checkout, or a canonical path
        path: PathBuf,
    },
    /// Print live status from a running master or slave daemon
    Status {
        #[arg(long)] config: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)] json: bool,
    },
    /// Flush local writes and wait until local and central state have converged (slave)
    Sync {
        /// Wait for a full end-to-end barrier
        #[arg(long)] wait: bool,
        /// Timeout in seconds
        #[arg(long, default_value_t = 300)] timeout: u64,
        #[arg(long)] config: Option<PathBuf>,
        /// Optional path inside a checkout
        path: Option<PathBuf>,
    },
}

impl Cli {
    pub fn run(self) -> anyhow::Result<i32> {
        match self.command {
            Command::Master { config } => master::run(resolve_config(config)).map(|()| 0),
            Command::Slave { config, safe } => slave::run(resolve_config(config), safe).map(|()| 0),
            Command::Keygen { out } => keygen::run(&out).map(|()| 0),
            Command::Recompute { config } => recompute::run(resolve_config(config)).map(|()| 0),
            Command::Path { config, path } => path_dump::run(resolve_config(config), path).map(|()| 0),
            Command::Status { config, json } => status::run_status(resolve_config(config), json),
            Command::Sync { wait, timeout, config, path } => {
                status::run_sync(resolve_config(config), wait, timeout, path)
            }
        }
    }
}

fn resolve_config(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os("ARBORSYNC_CONFIG").map(PathBuf::from))
}
