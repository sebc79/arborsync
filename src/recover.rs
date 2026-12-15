use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use arborsync_core::LoadedSlave;
use arborsync_core::control::{
    MasterControlReq, MasterControlResp, SlaveControlReq, SlaveControlResp, send_master_control,
    send_slave_control,
};
use arborsync_core::master::{abort_recovery_offline, offline_recovery_status as master_offline_status};
use arborsync_core::path::CanonicalPath;
use arborsync_core::recovery::{
    AbortPolicy, MasterRecoveryView, RecoveryPhaseView, SlaveCheckoutRecoveryView, SourceRecovery,
    random_token, valid_token,
};
use arborsync_core::slave::offline_recovery_status as slave_offline_status;
use arborsync_core::storage::RedbStorage;
use clap::Subcommand;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Subcommand, Debug)]
pub enum RecoverAction {
    /// Arm a slave checkout as the authoritative recovery push source
    Push {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Checkout id in slave.toml
        #[arg(long)]
        checkout: String,
        /// Optional sub-prefix within the checkout (defaults to the checkout's central)
        #[arg(long, value_parser = parse_prefix)]
        prefix: Option<CanonicalPath>,
        /// Explicit confirmation token (defaults to a random token)
        #[arg(long)]
        token: Option<String>,
    },
    /// Disarm authoritative source recovery on a slave checkout
    Cancel {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Checkout id in slave.toml
        #[arg(long)]
        checkout: String,
    },
    /// Release quarantine on a fresh non-empty checkout and adopt central's recovered tree
    AdoptCentral {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Checkout id in slave.toml
        #[arg(long)]
        checkout: String,
        /// Optional specific quarantined prefix (defaults to all quarantined prefixes on the checkout)
        #[arg(long, value_parser = parse_prefix)]
        prefix: Option<CanonicalPath>,
        /// Discard conflicting local files instead of saving `.arborsync-conflicts/` sidecars
        #[arg(long)]
        no_sidecar: bool,
    },
    /// Start online recovery on master, authorizing one slave checkout as the sole writer
    Start {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Authorized source slave id
        #[arg(long)]
        slave: String,
        /// Authorized checkout id on that slave
        #[arg(long)]
        checkout: String,
        /// Canonical prefix to recover (`/` for the whole central tree)
        #[arg(long, default_value = "/", value_parser = parse_prefix)]
        prefix: CanonicalPath,
        /// Confirmation token printed by `arborsync recover push`
        #[arg(long)]
        token: Option<String>,
        /// Block until central converges and seals
        #[arg(long)]
        wait: bool,
        /// With `--wait`, also wait until all connected non-quarantined slaves converge
        #[arg(long)]
        include_connected_slaves: bool,
        /// Replace an existing overlapping active recovery
        #[arg(long)]
        replace: bool,
        /// Timeout in seconds when `--wait` is passed (0 = wait forever)
        #[arg(long, default_value_t = 0)]
        timeout: u64,
    },
    /// Abort an active recovery (or clear an interrupted offline restore mark)
    Abort {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "/", value_parser = parse_prefix)]
        prefix: CanonicalPath,
        /// If writes already landed on central, seal central's current partial tree as a new epoch
        #[arg(long, conflicts_with = "resume_steady")]
        seal_partial: bool,
        /// If writes already landed on central, release the lock and resume normal 3-way sync
        #[arg(long, conflicts_with = "seal_partial")]
        resume_steady: bool,
    },
    /// Show recovery, fencing, and quarantine status (auto-detects master or slave config)
    Status {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Wait for an active or sealed recovery on master to converge
    Wait {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "/", value_parser = parse_prefix)]
        prefix: CanonicalPath,
        /// Also wait until all connected non-quarantined slaves converge
        #[arg(long)]
        include_connected_slaves: bool,
        /// Timeout in seconds (0 = wait forever)
        #[arg(long, default_value_t = 0)]
        timeout: u64,
    },
    /// List active and sealed recovery epochs and per-slave convergence on master
    Epochs {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn parse_prefix(raw: &str) -> Result<CanonicalPath, String> {
    CanonicalPath::parse(raw).map_err(|err| err.to_string())
}

pub fn run(action: RecoverAction) -> anyhow::Result<()> {
    match action {
        RecoverAction::Push {
            config,
            checkout,
            prefix,
            token,
        } => cmd_push(resolve_opt(config), checkout, prefix, token),
        RecoverAction::Cancel { config, checkout } => cmd_cancel(resolve_opt(config), checkout),
        RecoverAction::AdoptCentral {
            config,
            checkout,
            prefix,
            no_sidecar,
        } => cmd_adopt_central(resolve_opt(config), checkout, prefix, !no_sidecar),
        RecoverAction::Start {
            config,
            slave,
            checkout,
            prefix,
            token,
            wait,
            include_connected_slaves,
            replace,
            timeout,
        } => {
            let (_, cfg) = crate::load_master_config(resolve_opt(config))?;
            let req = MasterControlReq::StartRecovery {
                prefix: prefix.clone(),
                source_slave: slave.clone(),
                source_checkout: checkout.clone(),
                token: token.clone(),
                replace,
            };
            let (view, armed) = match call_master(cfg.control_socket(), &req)? {
                MasterControlResp::Started {
                    view,
                    source_already_armed,
                } => (view, source_already_armed),
                other => bail!("unexpected control response: {other:?}"),
            };
            println!(
                "recovery started on {} (epoch {}, id {}, source {}:{})",
                view.prefix.as_str(),
                view.seq,
                view.epoch_id.short_hex(),
                slave,
                checkout
            );
            if !armed {
                println!("waiting for source slave to arm recovery push. On {slave}, run:");
                let tok_flag = token.map_or(String::new(), |t| format!(" --token {t}"));
                println!(
                    "  arborsync recover push --checkout {checkout} --prefix {}{tok_flag}",
                    view.prefix.as_str()
                );
            }
            if wait {
                wait_on_master(
                    cfg.control_socket(),
                    &prefix,
                    include_connected_slaves,
                    timeout,
                )?;
            }
            Ok(())
        }
        RecoverAction::Abort {
            config,
            prefix,
            seal_partial,
            resume_steady,
        } => {
            let policy = if seal_partial {
                AbortPolicy::SealPartial
            } else if resume_steady {
                AbortPolicy::ResumeSteady
            } else {
                AbortPolicy::CleanOnly
            };
            cmd_abort(resolve_opt(config), prefix, policy)
        }
        RecoverAction::Status { config } => cmd_status(resolve_opt(config)),
        RecoverAction::Wait {
            config,
            prefix,
            include_connected_slaves,
            timeout,
        } => {
            let (_, cfg) = crate::load_master_config(resolve_opt(config))?;
            wait_on_master(
                cfg.control_socket(),
                &prefix,
                include_connected_slaves,
                timeout,
            )
        }
        RecoverAction::Epochs { config } => cmd_epochs(resolve_opt(config)),
    }
}

fn resolve_opt(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os("ARBORSYNC_CONFIG").map(PathBuf::from))
}

fn default_slave_config_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config/arborsync/slave.toml"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/slave.toml"))
}

fn load_slave_config(config: Option<PathBuf>) -> anyhow::Result<LoadedSlave> {
    let path = config.unwrap_or_else(default_slave_config_path);
    LoadedSlave::load(&path).with_context(|| format!("load {}", path.display()))
}

fn call_master(socket: &Path, req: &MasterControlReq) -> anyhow::Result<MasterControlResp> {
    match send_master_control(socket, req, CONTROL_TIMEOUT).with_context(|| {
        format!(
            "contact master control socket {} (is the master daemon running?)",
            socket.display()
        )
    })? {
        MasterControlResp::Error(msg) => bail!("{msg}"),
        resp => Ok(resp),
    }
}

fn try_master(socket: &Path, req: &MasterControlReq) -> anyhow::Result<Option<MasterControlResp>> {
    match send_master_control(socket, req, CONTROL_TIMEOUT) {
        Ok(MasterControlResp::Error(msg)) => bail!("{msg}"),
        Ok(resp) => Ok(Some(resp)),
        Err(err) if err.is_offline() => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("contact master control socket {}", socket.display()))
        }
    }
}

fn try_slave(socket: &Path, req: &SlaveControlReq) -> anyhow::Result<Option<SlaveControlResp>> {
    match send_slave_control(socket, req, CONTROL_TIMEOUT) {
        Ok(SlaveControlResp::Error(msg)) => bail!("{msg}"),
        Ok(resp) => Ok(Some(resp)),
        Err(err) if err.is_offline() => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("contact slave control socket {}", socket.display()))
        }
    }
}

fn cmd_push(
    config: Option<PathBuf>,
    checkout: String,
    prefix: Option<CanonicalPath>,
    token: Option<String>,
) -> anyhow::Result<()> {
    let cfg = load_slave_config(config)?;
    let loaded_ck = cfg
        .checkout(&checkout)
        .with_context(|| format!("unknown checkout {checkout} in slave config"))?;
    let eff_prefix = prefix.unwrap_or_else(|| loaded_ck.central().clone());
    if !loaded_ck.central().covers(&eff_prefix) {
        bail!(
            "prefix {} is outside checkout {} central {}",
            eff_prefix.as_str(),
            checkout,
            loaded_ck.central().as_str()
        );
    }
    if token.as_deref().is_some_and(|tok| !valid_token(tok)) {
        bail!("invalid recovery token {}", token.unwrap_or_default());
    }

    let req = SlaveControlReq::ArmPush {
        checkout_id: checkout.clone(),
        prefix: Some(eff_prefix.clone()),
        token: token.clone(),
    };
    let (sr, offline) = match try_slave(cfg.control_socket(), &req)? {
        Some(SlaveControlResp::Armed(sr)) => (sr, false),
        Some(other) => bail!("unexpected control response: {other:?}"),
        None => {
            let store = crate::open_db(cfg.db_path(), "cache")?;
            let sr = SourceRecovery {
                checkout_id: checkout,
                prefix: eff_prefix,
                token: token.unwrap_or_else(random_token),
                active_epoch_id: None,
            };
            store
                .put_source_recovery(loaded_ck.id(), &sr)
                .context("persist source recovery in cache.redb")?;
            (sr, true)
        }
    };

    println!(
        "armed authoritative recovery push\n  slave:    {}\n  checkout: {}\n  prefix:   {}\n  token:    {}",
        cfg.slave_id(),
        sr.checkout_id,
        sr.prefix.as_str(),
        sr.token
    );
    if offline {
        println!(
            "  note:     slave daemon is offline; shield persisted in cache.redb and takes effect on start"
        );
    }
    println!(
        "central changes overlapping {} will be refused until recovery seals or is cancelled.\nnext, run on master:\n  arborsync recover start --slave {} --checkout {} --prefix {} --token {}",
        sr.prefix.as_str(),
        cfg.slave_id(),
        sr.checkout_id,
        sr.prefix.as_str(),
        sr.token
    );
    Ok(())
}

fn cmd_cancel(config: Option<PathBuf>, checkout: String) -> anyhow::Result<()> {
    let cfg = load_slave_config(config)?;
    let loaded_ck = cfg
        .checkout(&checkout)
        .with_context(|| format!("unknown checkout {checkout} in slave config"))?;

    let (had, offline) = match try_slave(
        cfg.control_socket(),
        &SlaveControlReq::CancelPush {
            checkout_id: checkout.clone(),
        },
    )? {
        Some(SlaveControlResp::Cancelled(had)) => (had, false),
        Some(other) => bail!("unexpected control response: {other:?}"),
        None => {
            let store = crate::open_db(cfg.db_path(), "cache")?;
            let had = store
                .source_recovery(loaded_ck.id())
                .context("read source recovery")?
                .is_some();
            store
                .delete_source_recovery(loaded_ck.id())
                .context("delete source recovery")?;
            (had, true)
        }
    };

    if had {
        println!(
            "cancelled authoritative recovery push on checkout {checkout}{}",
            if offline { " (daemon offline)" } else { "" }
        );
    } else {
        println!("checkout {checkout} was not armed for recovery push");
    }
    Ok(())
}

fn cmd_adopt_central(
    config: Option<PathBuf>,
    checkout: String,
    prefix: Option<CanonicalPath>,
    sidecar: bool,
) -> anyhow::Result<()> {
    let cfg = load_slave_config(config)?;
    if cfg.checkout(&checkout).is_none() {
        bail!("unknown checkout {checkout} in slave config");
    }
    let req = SlaveControlReq::AdoptCentral {
        checkout_id: checkout.clone(),
        prefix,
        sidecar,
    };
    let resp = try_slave(cfg.control_socket(), &req)?.with_context(|| {
        format!(
            "contact slave control socket {} (is the slave daemon running?)",
            cfg.control_socket().display()
        )
    })?;
    match resp {
        SlaveControlResp::Adopted(0) => {
            println!("checkout {checkout} has no quarantined prefixes");
        }
        SlaveControlResp::Adopted(n) => {
            let mode = if sidecar {
                "conflicting local files saved to .arborsync-conflicts/"
            } else {
                "sidecars disabled"
            };
            println!(
                "released quarantine on {n} prefix(es) for checkout {checkout}; adopting central tree ({mode})"
            );
        }
        other => bail!("unexpected control response: {other:?}"),
    }
    Ok(())
}

fn cmd_abort(
    config: Option<PathBuf>,
    prefix: CanonicalPath,
    policy: AbortPolicy,
) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    let req = MasterControlReq::AbortRecovery {
        prefix: prefix.clone(),
        policy,
    };
    match try_master(cfg.control_socket(), &req)? {
        Some(MasterControlResp::Aborted(msg)) => println!("{msg}"),
        Some(other) => bail!("unexpected control response: {other:?}"),
        None => {
            let store = RedbStorage::open_existing(cfg.db_path())
                .with_context(|| format!("open master index {}", cfg.db_path().display()))?;
            println!(
                "{} (master daemon offline)",
                abort_recovery_offline(&store, &prefix, policy)?
            );
        }
    }
    Ok(())
}

fn wait_on_master(
    socket: &Path,
    prefix: &CanonicalPath,
    include_connected_slaves: bool,
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let deadline = (timeout_secs > 0).then(|| Instant::now() + Duration::from_secs(timeout_secs));
    let mut last_line = String::new();
    loop {
        let views = match call_master(socket, &MasterControlReq::RecoveryStatus)? {
            MasterControlResp::Status(views) => views,
            other => bail!("unexpected control response: {other:?}"),
        };
        let Some(view) = views.iter().find(|v| &v.prefix == prefix) else {
            bail!("no recovery record found for {}", prefix.as_str());
        };
        let line = format!(
            "prefix={} epoch={} phase={} writes={} pending_bulks={}",
            view.prefix.as_str(),
            view.seq,
            view.phase.as_str(),
            view.writes_applied,
            view.pending_bulks
        );
        if line != last_line {
            println!("{line}");
            last_line = line;
        }
        let done = view.phase == RecoveryPhaseView::Sealed
            && (!include_connected_slaves
                || view.slaves.iter().all(|s| {
                    !s.connected
                        || s.quarantined
                        || matches!(
                            s.state.as_str(),
                            "converged" | "connected (no overlapping checkout)"
                        )
                }));
        if done {
            print_master_view(view);
            return Ok(());
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            print_master_view(view);
            bail!(
                "timed out waiting for recovery on {} to converge",
                prefix.as_str()
            );
        }
        std::thread::sleep(WAIT_POLL_INTERVAL);
    }
}

fn cmd_epochs(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    match try_master(cfg.control_socket(), &MasterControlReq::RecoveryStatus)? {
        Some(MasterControlResp::Status(views)) => print_master_views(&views, false),
        Some(other) => bail!("unexpected control response: {other:?}"),
        None => {
            let views = match open_offline_store(cfg.db_path(), cfg.control_socket())? {
                Some(store) => master_offline_status(&cfg, &store)?,
                None => Vec::new(),
            };
            print_master_views(&views, true);
        }
    }
    Ok(())
}

fn cmd_status(config: Option<PathBuf>) -> anyhow::Result<()> {
    let config_path = config.unwrap_or_else(|| {
        let master_default = PathBuf::from(crate::DEFAULT_MASTER_CONFIG);
        if master_default.exists() {
            master_default
        } else {
            default_slave_config_path()
        }
    });
    let text = fs::read_to_string(&config_path)
        .with_context(|| format!("read {}", config_path.display()))?;
    let table: toml::Table = toml::from_str(&text).context("parse TOML config")?;
    match (
        table.contains_key("central_root"),
        table.contains_key("slave_id"),
    ) {
        (true, false) => cmd_epochs(Some(config_path)),
        (false, true) => {
            let cfg = LoadedSlave::load(&config_path)
                .with_context(|| format!("load {}", config_path.display()))?;
            match try_slave(cfg.control_socket(), &SlaveControlReq::RecoveryStatus)? {
                Some(SlaveControlResp::Status(views)) => {
                    print_slave_views(cfg.slave_id(), &views, false)
                }
                Some(other) => bail!("unexpected control response: {other:?}"),
                None => {
                    let store = open_offline_store(cfg.db_path(), cfg.control_socket())?;
                    let views = slave_offline_status(&cfg, store.as_ref())?;
                    print_slave_views(cfg.slave_id(), &views, true);
                }
            }
            Ok(())
        }
        _ => bail!(
            "{} is neither a master nor a slave config",
            config_path.display()
        ),
    }
}

fn print_master_views(views: &[MasterRecoveryView], offline: bool) {
    if offline {
        println!("role=master (daemon offline; showing persisted index state)");
    }
    if views.is_empty() {
        println!("no active or sealed recovery epochs");
        return;
    }
    for view in views {
        print_master_view(view);
    }
}

fn print_master_view(view: &MasterRecoveryView) {
    print!(
        "prefix={} epoch={} id={} phase={}",
        view.prefix.as_str(),
        view.seq,
        view.epoch_id.short_hex(),
        view.phase.as_str()
    );
    if let (Some(slave), Some(ck)) = (&view.source_slave, &view.source_checkout) {
        print!(" source={slave}:{ck}");
    }
    if view.phase != RecoveryPhaseView::Sealed {
        print!(
            " writes={} pending_bulks={}",
            view.writes_applied, view.pending_bulks
        );
    }
    println!();
    for s in &view.slaves {
        let cleared = s
            .cleared_seq
            .map_or_else(|| "-".to_string(), |seq| seq.to_string());
        println!(
            "  slave={} role={} connected={} cleared_epoch={} state={}",
            s.slave_id, s.role, s.connected, cleared, s.state
        );
    }
}

fn print_joined<T>(label: &str, items: &[T], fmt: impl Fn(&T) -> String) {
    if !items.is_empty() {
        let joined = items.iter().map(fmt).collect::<Vec<_>>().join(", ");
        println!("  {label}={joined}");
    }
}

fn print_slave_views(slave_id: &str, views: &[SlaveCheckoutRecoveryView], offline: bool) {
    println!(
        "role=slave slave_id={slave_id}{}",
        if offline { " (daemon offline)" } else { "" }
    );
    for view in views {
        println!(
            "checkout={} central={}",
            view.checkout_id,
            view.central.as_str()
        );
        if let Some(sr) = &view.source {
            let state = if sr.active_epoch_id.is_some() {
                "active"
            } else {
                "armed"
            };
            println!(
                "  source_push={state} prefix={} token={}",
                sr.prefix.as_str(),
                sr.token
            );
        }
        print_joined("quarantined", &view.quarantined_prefixes, |p| {
            p.as_str().to_string()
        });
        print_joined("fenced", &view.fenced_prefixes, |(p, seq)| {
            format!("{}@{seq}", p.as_str())
        });
        print_joined("applied_epochs", &view.applied_epochs, |e| {
            format!("{}@{}({})", e.prefix.as_str(), e.seq, e.epoch_id.short_hex())
        });
    }
}

fn open_offline_store(db: &Path, control_socket: &Path) -> anyhow::Result<Option<RedbStorage>> {
    if !db.exists() {
        return Ok(None);
    }
    match RedbStorage::open_existing(db) {
        Ok(store) => Ok(Some(store)),
        Err(err) if err.is_index_locked() => bail!(
            "index {} is locked by another process and control socket {} is unavailable",
            db.display(),
            control_socket.display()
        ),
        Err(err) => Err(err).with_context(|| format!("open index {}", db.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_offline_store_handles_absent_unlocked_and_locked_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let sock = dir.path().join("control.sock");

        assert!(open_offline_store(&db_path, &sock).unwrap().is_none());

        {
            let _created = RedbStorage::open(&db_path).unwrap();
        }
        assert!(open_offline_store(&db_path, &sock).unwrap().is_some());

        let _held = RedbStorage::open(&db_path).unwrap();
        let Err(err) = open_offline_store(&db_path, &sock) else {
            panic!("expected locked index error");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("locked") && msg.contains("control socket"),
            "unexpected locked error: {msg}"
        );
    }
}
