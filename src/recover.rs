use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use arborsync_core::control::{
    MasterControlReq, MasterControlResp, SlaveControlReq, SlaveControlResp, send_master_control,
    send_slave_control,
};
use arborsync_core::path::CanonicalPath;
use arborsync_core::recovery::{
    AbortPolicy, AppliedEpochEntry, MasterRecoveryMark, MasterRecoveryView, PreviewAction,
    RecoveryPhaseView, RecoveryPreview, SealedEpoch, SlaveCheckoutRecoveryView, SourceRecovery,
    master_subtree_root_opt, random_token, unix_now, valid_token,
};
use arborsync_core::storage::RedbStorage;
use arborsync_core::{LoadedMaster, LoadedSlave};
use clap::Subcommand;

const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const PREVIEW_CONTROL_TIMEOUT: Duration = Duration::from_secs(35);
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
        /// Preview changes from the armed source without mutating central
        #[arg(long)]
        dry_run: bool,
        /// Pause after convergence instead of auto-sealing (seal manually with `recover finish`)
        #[arg(long)]
        hold: bool,
        /// Block until central converges (and seals, unless `--hold`)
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
    /// Seal a converged recovery that was started with `--hold`
    Finish {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "/", value_parser = parse_prefix)]
        prefix: CanonicalPath,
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
            dry_run,
            hold,
            wait,
            include_connected_slaves,
            replace,
            timeout,
        } => cmd_start(
            resolve_opt(config),
            slave,
            checkout,
            prefix,
            token,
            dry_run,
            hold,
            wait,
            include_connected_slaves,
            replace,
            timeout,
        ),
        RecoverAction::Finish { config, prefix } => cmd_finish(resolve_opt(config), prefix),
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
        } => cmd_wait(
            resolve_opt(config),
            prefix,
            include_connected_slaves,
            timeout,
        ),
        RecoverAction::Epochs { config } => cmd_epochs(resolve_opt(config)),
    }
}

fn resolve_opt(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os("ARBORSYNC_CONFIG").map(PathBuf::from))
}

fn default_slave_config_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".config/arborsync/slave.toml"),
        None => PathBuf::from("/nonexistent/slave.toml"),
    }
}

fn load_slave_config(config: Option<PathBuf>) -> anyhow::Result<(PathBuf, LoadedSlave)> {
    let path = config.unwrap_or_else(default_slave_config_path);
    let cfg = LoadedSlave::load(&path).with_context(|| format!("load {}", path.display()))?;
    Ok((path, cfg))
}

fn cmd_push(
    config: Option<PathBuf>,
    checkout: String,
    prefix: Option<CanonicalPath>,
    token: Option<String>,
) -> anyhow::Result<()> {
    let (_, cfg) = load_slave_config(config)?;
    let loaded_ck = cfg
        .checkout(&checkout)
        .with_context(|| format!("unknown checkout {checkout} in slave config"))?;
    let eff_prefix = prefix.clone().unwrap_or_else(|| loaded_ck.central().clone());
    if !loaded_ck.central().covers(&eff_prefix) {
        bail!(
            "prefix {} is outside checkout {} central {}",
            eff_prefix.as_str(),
            checkout,
            loaded_ck.central().as_str()
        );
    }
    if let Some(ref tok) = token {
        if !valid_token(tok) {
            bail!("invalid recovery token {tok}");
        }
    }

    let req = SlaveControlReq::ArmPush {
        checkout_id: checkout.clone(),
        prefix: Some(eff_prefix.clone()),
        token: token.clone(),
    };
    let (sr, offline) = match send_slave_control(cfg.control_socket(), &req, DEFAULT_CONTROL_TIMEOUT)
    {
        Ok(SlaveControlResp::Armed(sr)) => (sr, false),
        Ok(SlaveControlResp::Error(msg)) => bail!("{msg}"),
        Ok(other) => bail!("unexpected control response: {other:?}"),
        Err(err) if err.is_offline() => {
            let store = crate::open_db(cfg.db_path(), "cache")?;
            let sr = SourceRecovery {
                checkout_id: checkout.clone(),
                prefix: eff_prefix.clone(),
                token: token.unwrap_or_else(random_token),
                active_epoch_id: None,
            };
            store
                .put_source_recovery(loaded_ck.id(), &sr)
                .context("persist source recovery in cache.redb")?;
            (sr, true)
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!("contact slave control socket {}", cfg.control_socket().display())
            });
        }
    };

    println!("armed authoritative recovery push");
    println!("  slave:    {}", cfg.slave_id());
    println!("  checkout: {}", sr.checkout_id);
    println!("  prefix:   {}", sr.prefix.as_str());
    println!("  token:    {}", sr.token);
    if offline {
        println!("  note:     slave daemon is offline; shield persisted in cache.redb and takes effect on start");
    }
    println!(
        "central changes overlapping {} will be refused until recovery seals or is cancelled.",
        sr.prefix.as_str()
    );
    println!("next, run on master:");
    println!(
        "  arborsync recover start --slave {} --checkout {} --prefix {} --token {}",
        cfg.slave_id(),
        sr.checkout_id,
        sr.prefix.as_str(),
        sr.token
    );
    Ok(())
}

fn cmd_cancel(config: Option<PathBuf>, checkout: String) -> anyhow::Result<()> {
    let (_, cfg) = load_slave_config(config)?;
    let loaded_ck = cfg
        .checkout(&checkout)
        .with_context(|| format!("unknown checkout {checkout} in slave config"))?;

    let req = SlaveControlReq::CancelPush {
        checkout_id: checkout.clone(),
    };
    let (had, offline) =
        match send_slave_control(cfg.control_socket(), &req, DEFAULT_CONTROL_TIMEOUT) {
            Ok(SlaveControlResp::Cancelled(had)) => (had, false),
            Ok(SlaveControlResp::Error(msg)) => bail!("{msg}"),
            Ok(other) => bail!("unexpected control response: {other:?}"),
            Err(err) if err.is_offline() => {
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
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("contact slave control socket {}", cfg.control_socket().display())
                });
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
    let (_, cfg) = load_slave_config(config)?;
    if cfg.checkout(&checkout).is_none() {
        bail!("unknown checkout {checkout} in slave config");
    }
    let req = SlaveControlReq::AdoptCentral {
        checkout_id: checkout.clone(),
        prefix,
        sidecar,
    };
    match send_slave_control(cfg.control_socket(), &req, DEFAULT_CONTROL_TIMEOUT).with_context(
        || {
            format!(
                "contact slave control socket {} (is the slave daemon running?)",
                cfg.control_socket().display()
            )
        },
    )? {
        SlaveControlResp::Adopted(0) => {
            println!("checkout {checkout} has no quarantined prefixes");
        }
        SlaveControlResp::Adopted(n) => {
            println!(
                "released quarantine on {n} prefix(es) for checkout {checkout}; adopting central tree ({})",
                if sidecar {
                    "conflicting local files saved to .arborsync-conflicts/"
                } else {
                    "sidecars disabled"
                }
            );
        }
        SlaveControlResp::Error(msg) => bail!("{msg}"),
        other => bail!("unexpected control response: {other:?}"),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_start(
    config: Option<PathBuf>,
    slave: String,
    checkout: String,
    prefix: CanonicalPath,
    token: Option<String>,
    dry_run: bool,
    hold: bool,
    wait: bool,
    include_connected_slaves: bool,
    replace: bool,
    timeout: u64,
) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    if dry_run {
        let req = MasterControlReq::PreviewRecovery {
            prefix,
            source_slave: slave,
            source_checkout: checkout,
            token,
        };
        match send_master_control(cfg.control_socket(), &req, PREVIEW_CONTROL_TIMEOUT)
            .with_context(|| {
                format!(
                    "contact master control socket {} (is the master daemon running?)",
                    cfg.control_socket().display()
                )
            })? {
            MasterControlResp::Preview(preview) => {
                print_preview(&preview);
                return Ok(());
            }
            MasterControlResp::Error(msg) => bail!("{msg}"),
            other => bail!("unexpected control response: {other:?}"),
        }
    }

    let req = MasterControlReq::StartRecovery {
        prefix: prefix.clone(),
        source_slave: slave.clone(),
        source_checkout: checkout.clone(),
        token: token.clone(),
        hold,
        replace,
    };
    let (view, armed) = match send_master_control(
        cfg.control_socket(),
        &req,
        DEFAULT_CONTROL_TIMEOUT,
    )
    .with_context(|| {
        format!(
            "contact master control socket {} (is the master daemon running?)",
            cfg.control_socket().display()
        )
    })? {
        MasterControlResp::Started {
            view,
            source_already_armed,
        } => (view, source_already_armed),
        MasterControlResp::Error(msg) => bail!("{msg}"),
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
        match token {
            Some(tok) => println!(
                "  arborsync recover push --checkout {checkout} --prefix {} --token {tok}",
                view.prefix.as_str()
            ),
            None => println!(
                "  arborsync recover push --checkout {checkout} --prefix {}",
                view.prefix.as_str()
            ),
        }
    }
    if hold {
        println!(
            "hold enabled: recovery will pause after convergence until you run `arborsync recover finish --prefix {}`",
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

fn cmd_finish(config: Option<PathBuf>, prefix: CanonicalPath) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    let req = MasterControlReq::FinishRecovery { prefix };
    match send_master_control(cfg.control_socket(), &req, DEFAULT_CONTROL_TIMEOUT).with_context(
        || {
            format!(
                "contact master control socket {} (is the master daemon running?)",
                cfg.control_socket().display()
            )
        },
    )? {
        MasterControlResp::Finished(view) => {
            println!(
                "recovery sealed on {} at epoch {} ({})",
                view.prefix.as_str(),
                view.seq,
                view.epoch_id.short_hex()
            );
            Ok(())
        }
        MasterControlResp::Error(msg) => bail!("{msg}"),
        other => bail!("unexpected control response: {other:?}"),
    }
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
    match send_master_control(cfg.control_socket(), &req, DEFAULT_CONTROL_TIMEOUT) {
        Ok(MasterControlResp::Aborted(msg)) => {
            println!("{msg}");
            Ok(())
        }
        Ok(MasterControlResp::Error(msg)) => bail!("{msg}"),
        Ok(other) => bail!("unexpected control response: {other:?}"),
        Err(err) if err.is_offline() => {
            let msg = abort_master_offline(cfg.db_path(), &prefix, policy)?;
            println!("{msg} (master daemon offline)");
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "contact master control socket {}",
                cfg.control_socket().display()
            )
        }),
    }
}

fn abort_master_offline(
    db_path: &Path,
    prefix: &CanonicalPath,
    policy: AbortPolicy,
) -> anyhow::Result<String> {
    let store = RedbStorage::open_existing(db_path)
        .with_context(|| format!("open master index {}", db_path.display()))?;
    match store.recovery_mark(prefix).context("read recovery mark")? {
        Some(MasterRecoveryMark::Recovering {
            seq,
            epoch_id,
            writes_applied,
            previous_sealed,
            ..
        }) => {
            if writes_applied > 0 && policy == AbortPolicy::CleanOnly {
                bail!(
                    "recovery at {} already applied {} change(s) to central; re-run abort with --seal-partial or --resume-steady",
                    prefix.as_str(),
                    writes_applied
                );
            }
            if writes_applied > 0 && policy == AbortPolicy::SealPartial {
                let sealed_root = master_subtree_root_opt(&store, prefix)
                    .context("read master subtree root")?;
                let sealed = SealedEpoch {
                    seq,
                    epoch_id,
                    sealed_root,
                    sealed_at_unix: unix_now(),
                };
                store
                    .seal_recovery_epoch(prefix, &sealed, None)
                    .context("seal partial recovery")?;
                return Ok(format!(
                    "sealed partial recovery on {} at epoch {} ({writes_applied} writes applied)",
                    prefix.as_str(),
                    seq
                ));
            }
            match previous_sealed {
                Some(prev) => store
                    .put_recovery_mark(prefix, &MasterRecoveryMark::Sealed(prev))
                    .context("restore previous sealed epoch")?,
                None => store
                    .delete_recovery_mark(prefix)
                    .context("delete recovery mark")?,
            }
            Ok(format!(
                "aborted recovery on {} (epoch {}, {} writes applied)",
                prefix.as_str(),
                seq,
                writes_applied
            ))
        }
        Some(MasterRecoveryMark::Replacing { .. }) => {
            store
                .delete_recovery_mark(prefix)
                .context("clear replacing restore mark")?;
            Ok(format!(
                "cleared interrupted restore mark on {}",
                prefix.as_str()
            ))
        }
        _ => {
            bail!("no active recovery at {}", prefix.as_str());
        }
    }
}

fn cmd_wait(
    config: Option<PathBuf>,
    prefix: CanonicalPath,
    include_connected_slaves: bool,
    timeout: u64,
) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    wait_on_master(
        cfg.control_socket(),
        &prefix,
        include_connected_slaves,
        timeout,
    )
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
        let views = match send_master_control(
            socket,
            &MasterControlReq::RecoveryStatus,
            DEFAULT_CONTROL_TIMEOUT,
        )
        .with_context(|| format!("contact master control socket {}", socket.display()))?
        {
            MasterControlResp::Status(views) => views,
            MasterControlResp::Error(msg) => bail!("{msg}"),
            other => bail!("unexpected control response: {other:?}"),
        };
        let Some(view) = views.iter().find(|v| &v.prefix == prefix) else {
            bail!("no recovery record found for {}", prefix.as_str());
        };
        let line = format!(
            "prefix={} epoch={} phase={} writes={} pending_bulks={} active_wipes={}",
            view.prefix.as_str(),
            view.seq,
            view.phase.as_str(),
            view.writes_applied,
            view.pending_bulks,
            view.active_wipes
        );
        if line != last_line {
            println!("{line}");
            last_line = line;
        }

        let central_done = match view.phase {
            RecoveryPhaseView::Sealed => true,
            RecoveryPhaseView::Converged if view.hold => true,
            _ => false,
        };
        if central_done {
            if !include_connected_slaves || view.hold {
                print_master_view(view);
                return Ok(());
            }
            let all_connected_done = view.slaves.iter().all(|s| {
                !s.connected
                    || s.quarantined
                    || s.state == "converged"
                    || s.state == "connected (no overlapping checkout)"
            });
            if all_connected_done {
                print_master_view(view);
                return Ok(());
            }
        }

        if let Some(deadline) = deadline {
            if Instant::now() >= deadline {
                print_master_view(view);
                bail!(
                    "timed out waiting for recovery on {} to converge",
                    prefix.as_str()
                );
            }
        }
        std::thread::sleep(WAIT_POLL_INTERVAL);
    }
}

fn cmd_epochs(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    match send_master_control(
        cfg.control_socket(),
        &MasterControlReq::RecoveryStatus,
        DEFAULT_CONTROL_TIMEOUT,
    ) {
        Ok(MasterControlResp::Status(views)) => {
            print_master_views(&views, false);
            Ok(())
        }
        Ok(MasterControlResp::Error(msg)) => bail!("{msg}"),
        Ok(other) => bail!("unexpected control response: {other:?}"),
        Err(err) if err.is_offline() => {
            let views = offline_master_views(&cfg)?;
            print_master_views(&views, true);
            Ok(())
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "contact master control socket {}",
                cfg.control_socket().display()
            )
        }),
    }
}

fn cmd_status(config: Option<PathBuf>) -> anyhow::Result<()> {
    let config_path = match config {
        Some(p) => p,
        None => {
            let master_default = PathBuf::from(crate::DEFAULT_MASTER_CONFIG);
            if master_default.exists() {
                master_default
            } else {
                default_slave_config_path()
            }
        }
    };
    let text = fs::read_to_string(&config_path)
        .with_context(|| format!("read {}", config_path.display()))?;
    let table: toml::Table = toml::from_str(&text).context("parse TOML config")?;
    let is_master = table.contains_key("central_root");
    let is_slave = table.contains_key("slave_id");
    match (is_master, is_slave) {
        (true, false) => cmd_epochs(Some(config_path)),
        (false, true) => {
            let cfg = LoadedSlave::load(&config_path)
                .with_context(|| format!("load {}", config_path.display()))?;
            match send_slave_control(
                cfg.control_socket(),
                &SlaveControlReq::RecoveryStatus,
                DEFAULT_CONTROL_TIMEOUT,
            ) {
                Ok(SlaveControlResp::Status(views)) => {
                    print_slave_views(cfg.slave_id(), &views, false);
                    Ok(())
                }
                Ok(SlaveControlResp::Error(msg)) => bail!("{msg}"),
                Ok(other) => bail!("unexpected control response: {other:?}"),
                Err(err) if err.is_offline() => {
                    let views = offline_slave_views(&cfg)?;
                    print_slave_views(cfg.slave_id(), &views, true);
                    Ok(())
                }
                Err(err) => Err(err).with_context(|| {
                    format!(
                        "contact slave control socket {}",
                        cfg.control_socket().display()
                    )
                }),
            }
        }
        _ => bail!(
            "{} is neither a master nor a slave config",
            config_path.display()
        ),
    }
}

fn print_preview(preview: &RecoveryPreview) {
    println!(
        "dry-run recovery preview for {} from {}:{}",
        preview.prefix.as_str(),
        preview.source_slave,
        preview.source_checkout
    );
    println!(
        "  creates: {}  replaces: {}  deletes: {}",
        preview.creates, preview.replaces, preview.deletes
    );
    if preview.sample.is_empty() {
        println!("  central already matches authoritative slave");
        return;
    }
    let total = preview.creates + preview.replaces + preview.deletes;
    println!("  changes (showing {} of {total}):", preview.sample.len());
    for change in &preview.sample {
        let verb = match change.action {
            PreviewAction::Create => "create ",
            PreviewAction::Replace => "replace",
            PreviewAction::Delete => "delete ",
        };
        println!("    {verb} {}", change.path.as_str());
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
    if view.hold {
        print!(" hold=true");
    }
    if view.phase != RecoveryPhaseView::Sealed {
        print!(
            " writes={} pending_bulks={} active_wipes={}",
            view.writes_applied, view.pending_bulks, view.active_wipes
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
                "  source_push={} prefix={} token={}",
                state,
                sr.prefix.as_str(),
                sr.token
            );
        }
        if !view.quarantined_prefixes.is_empty() {
            let list = view
                .quarantined_prefixes
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!("  quarantined={list}");
        }
        if !view.fenced_prefixes.is_empty() {
            let list = view
                .fenced_prefixes
                .iter()
                .map(|(p, seq)| format!("{}@{seq}", p.as_str()))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  fenced={list}");
        }
        if !view.applied_epochs.is_empty() {
            let list = view
                .applied_epochs
                .iter()
                .map(|e| format!("{}@{}({})", e.prefix.as_str(), e.seq, e.epoch_id.short_hex()))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  applied_epochs={list}");
        }
    }
}

struct Snapshot {
    store: RedbStorage,
    _copy: Option<tempfile::TempPath>,
}

fn open_snapshot(db: &Path) -> anyhow::Result<Option<Snapshot>> {
    if !db.exists() {
        return Ok(None);
    }
    match RedbStorage::open_existing(db) {
        Ok(store) => Ok(Some(Snapshot { store, _copy: None })),
        Err(err) if err.is_index_locked() => {
            let mut tmp = tempfile::Builder::new()
                .prefix("arborsync-recover-")
                .suffix(".redb")
                .tempfile()
                .context("create temporary index snapshot")?;
            let mut src =
                fs::File::open(db).with_context(|| format!("open locked index {}", db.display()))?;
            std::io::copy(&mut src, tmp.as_file_mut())
                .with_context(|| format!("copy locked index {}", db.display()))?;
            let copy = tmp.into_temp_path();
            let store = RedbStorage::open_existing(&copy)
                .with_context(|| format!("open copy of {}", db.display()))?;
            Ok(Some(Snapshot {
                store,
                _copy: Some(copy),
            }))
        }
        Err(err) => Err(err).with_context(|| format!("open index {}", db.display())),
    }
}

fn offline_master_views(cfg: &LoadedMaster) -> anyhow::Result<Vec<MasterRecoveryView>> {
    let Some(snap) = open_snapshot(cfg.db_path())? else {
        return Ok(Vec::new());
    };
    let marks = snap
        .store
        .recovery_marks()
        .context("read recovery marks")?;
    let slave_epochs = snap
        .store
        .list_slave_epochs()
        .context("read slave epochs")?;
    let mut out = Vec::new();
    for (prefix, mark) in marks {
        let (seq, epoch_id, phase, source_slave, source_checkout, hold, writes_applied) =
            match mark {
                MasterRecoveryMark::Recovering {
                    seq,
                    epoch_id,
                    source_slave,
                    source_checkout,
                    hold,
                    writes_applied,
                    ..
                } => (
                    seq,
                    epoch_id,
                    RecoveryPhaseView::WaitingForSource,
                    Some(source_slave),
                    Some(source_checkout),
                    hold,
                    writes_applied,
                ),
                MasterRecoveryMark::Replacing { seq, epoch_id } => (
                    seq,
                    epoch_id,
                    RecoveryPhaseView::Surveying,
                    None,
                    None,
                    false,
                    0,
                ),
                MasterRecoveryMark::Sealed(s) => (
                    s.seq,
                    s.epoch_id,
                    RecoveryPhaseView::Sealed,
                    None,
                    None,
                    false,
                    0,
                ),
            };
        let mut slaves = Vec::new();
        for acl in cfg.slaves() {
            if !acl
                .allowed_prefixes()
                .iter()
                .any(|p| arborsync_core::recovery::prefixes_overlap(p, &prefix))
            {
                continue;
            }
            let cleared_seq = slave_epochs
                .iter()
                .filter(|(s, _, p, _)| s == acl.id() && p == &prefix)
                .map(|(_, _, _, rec)| rec.seq)
                .max();
            let is_source = source_slave.as_deref() == Some(acl.id());
            let role = if is_source { "source" } else { "follower" }.to_string();
            let state = if is_source {
                "offline (source)".to_string()
            } else if cleared_seq == Some(seq) && phase == RecoveryPhaseView::Sealed {
                "offline (converged)".to_string()
            } else {
                "offline (fenced on reconnect)".to_string()
            };
            slaves.push(arborsync_core::recovery::SlaveConvergenceView {
                slave_id: acl.id().to_string(),
                connected: false,
                role,
                state,
                cleared_seq,
                quarantined: false,
            });
        }
        slaves.sort_by(|a, b| a.slave_id.cmp(&b.slave_id));
        out.push(MasterRecoveryView {
            prefix,
            seq,
            epoch_id,
            phase,
            source_slave,
            source_checkout,
            hold,
            writes_applied,
            pending_bulks: 0,
            active_wipes: 0,
            slaves,
        });
    }
    Ok(out)
}

fn offline_slave_views(cfg: &LoadedSlave) -> anyhow::Result<Vec<SlaveCheckoutRecoveryView>> {
    let snap = open_snapshot(cfg.db_path())?;
    let mut out = Vec::new();
    for ck in cfg.checkouts() {
        let (source, applied_epochs) = match &snap {
            Some(snap) => {
                let source = snap
                    .store
                    .source_recovery(ck.id())
                    .context("read source recovery")?;
                let applied = snap
                    .store
                    .list_applied_recovery(ck.id())
                    .context("read applied recovery")?
                    .into_iter()
                    .map(|(prefix, rec)| AppliedEpochEntry {
                        prefix,
                        epoch_id: rec.epoch_id,
                        seq: rec.seq,
                    })
                    .collect();
                (source, applied)
            }
            None => (None, Vec::new()),
        };
        out.push(SlaveCheckoutRecoveryView {
            checkout_id: ck.id().as_str().to_string(),
            central: ck.central().clone(),
            source,
            fenced_prefixes: Vec::new(),
            quarantined_prefixes: Vec::new(),
            applied_epochs,
        });
    }
    out.sort_by(|a, b| a.checkout_id.cmp(&b.checkout_id));
    Ok(out)
}
