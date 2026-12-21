use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arborsync_core::disk::DISK_RESERVE;
use arborsync_core::ignore::{DEFAULT_IGNORES, IgnoreRules};
use serde::{Deserialize, Serialize};

use crate::oracle::{
    LedgerEntry, SoakOracleInput, SoakOracleReport, judge_soak, replicas_equal,
};
use crate::schedule::{Actor, Bin, DiskFullMode, Layout, RelPath, ResetTarget, Rng, SecondView, SlaveIx};
use crate::types::{Finding, Fingerprint, HarnessError, Verdict};
use crate::world::{Boot, World, WorldOptions, fs_total_capacity, reap_abandoned};

const MAX_DISK_FULL_FS_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(15 * 60);
const DISK_FULL_RECOVERY_LIMIT: Duration = Duration::from_secs(60);
const QUIESCE_LIMIT: Duration = Duration::from_secs(90);
const SOAK_SHRINK_BUDGET: usize = 6;
const SOAK_ARTIFACT_FORMAT: &str = "arborsync-soak-v1";

pub struct SoakConfig {
    pub bin: Bin,
    pub duration: Duration,
    pub seed: u64,
    pub slaves: u8,
    pub out: PathBuf,
    pub disk_full_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FaultCounts {
    pub kill_master: u64,
    pub kill_slave: u64,
    pub pause: u64,
    pub net_drop: u64,
    pub disk_full_soft: u64,
    pub disk_full_hard: u64,
    pub index_reset_master: u64,
    pub index_reset_slave: u64,
}

impl FaultCounts {
    fn format_inline(&self) -> String {
        format!(
            "kill_master={},kill_slave={},pause={},net_drop={},disk_full_soft={},disk_full_hard={},index_reset_master={},index_reset_slave={}",
            self.kill_master,
            self.kill_slave,
            self.pause,
            self.net_drop,
            self.disk_full_soft,
            self.disk_full_hard,
            self.index_reset_master,
            self.index_reset_slave,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SoakSummary {
    pub pass: bool,
    pub seed: u64,
    pub slaves: u8,
    pub duration_requested_s: u64,
    pub elapsed_s: u64,
    pub disk_full_enabled: bool,
    pub checkpoints: u64,
    pub findings: u64,
    pub finding_files: Vec<String>,
    pub file_ops: u64,
    pub faults: FaultCounts,
    pub max_tmp_bytes: u64,
    pub db_bytes: BTreeMap<String, u64>,
    pub peak_fds: BTreeMap<String, u64>,
    pub peak_rss_kib: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BaselineFile {
    pub path: String,
    pub content_seed: u64,
    pub len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum SoakAction {
    Put {
        actor: String,
        path: String,
        content_seed: u64,
        len: usize,
    },
    Unlink {
        actor: String,
        path: String,
    },
    Rename {
        actor: String,
        from: String,
        to: String,
    },
    Mkdir {
        actor: String,
        path: String,
    },
    WriteIgnored {
        actor: String,
        path: String,
        content_seed: u64,
        len: usize,
    },
    KillMaster {
        restart_delay_ms: u64,
    },
    KillSlave {
        slave: usize,
        restart_delay_ms: u64,
    },
    Pause {
        slave: usize,
        secs: u64,
        during: Vec<SoakAction>,
    },
    NetDrop {
        slave: usize,
        secs: u64,
        during: Vec<SoakAction>,
    },
    DiskFull {
        secs: u64,
        mode: DiskFullMode,
        during: Vec<SoakAction>,
    },
    IndexReset {
        target: ResetTarget,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SoakArtifact {
    pub format: String,
    pub seed: u64,
    pub slaves: u8,
    pub baseline: Vec<BaselineFile>,
    pub actions: Vec<SoakAction>,
}

impl SoakArtifact {
    pub(crate) fn parse_if_soak(bytes: &[u8]) -> Option<Result<Self, HarnessError>> {
        let text = std::str::from_utf8(bytes).ok()?;
        if !text.contains(SOAK_ARTIFACT_FORMAT) {
            return None;
        }
        Some(
            serde_json::from_str::<Self>(text)
                .map_err(|err| HarnessError::Artifact(format!("soak artifact json: {err}"))),
        )
    }

    pub(crate) fn uses_disk_full(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, SoakAction::DiskFull { .. }))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DiskFullDirInfo {
    pub path: PathBuf,
    pub tree_cap: u64,
}

/// Parse `<N>s`, `<N>m`, or `<N>h` duration strings (e.g. `20s`, `10m`, `6h`, `72h`).
pub fn parse_duration(raw: &str) -> Result<Duration, HarnessError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(HarnessError::Limits(format!(
            "invalid duration '{raw}' (expected Ns, Nm, or Nh)"
        )));
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_str.parse().map_err(|_| {
        HarnessError::Limits(format!(
            "invalid duration '{raw}' (expected Ns, Nm, or Nh)"
        ))
    })?;
    if value == 0 {
        return Err(HarnessError::Limits("duration must be greater than 0".into()));
    }
    let secs = match unit {
        "s" | "S" => Some(value),
        "m" | "M" => value.checked_mul(60),
        "h" | "H" => value.checked_mul(3600),
        _ => None,
    }
    .ok_or_else(|| {
        HarnessError::Limits(format!(
            "invalid duration '{raw}' (expected Ns, Nm, or Nh)"
        ))
    })?;
    Ok(Duration::from_secs(secs))
}

/// Validate `--disk-full-dir DIR` before starting any daemons.
///
/// Startup checks (exit 2 on failure):
/// 1. `DIR` exists and is a directory.
/// 2. `DIR` is empty (`read_dir` has 0 entries).
/// 3. `DIR` is on a different filesystem from `--out` (`st_dev` differs).
/// 4. `DIR`'s filesystem total capacity (`f_blocks * unit`) is `<= 2 GiB`.
pub(crate) fn validate_disk_full_dir(
    dir: &Path,
    out: &Path,
) -> Result<DiskFullDirInfo, HarnessError> {
    let meta = fs::metadata(dir).map_err(|err| {
        HarnessError::Limits(format!(
            "--disk-full-dir {} does not exist or is unreadable: {err}",
            dir.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(HarnessError::Limits(format!(
            "--disk-full-dir {} is not a directory",
            dir.display()
        )));
    }
    let mut entries = fs::read_dir(dir).map_err(|err| {
        HarnessError::Limits(format!("read --disk-full-dir {}: {err}", dir.display()))
    })?;
    if entries.next().is_some() {
        return Err(HarnessError::Limits(format!(
            "--disk-full-dir {} must be empty",
            dir.display()
        )));
    }
    let out_probe = nearest_existing_dir(out)?;
    let out_meta = fs::metadata(&out_probe).map_err(|err| {
        HarnessError::Limits(format!("stat --out {}: {err}", out_probe.display()))
    })?;
    if meta.dev() == out_meta.dev() {
        return Err(HarnessError::Limits(format!(
            "--disk-full-dir {} is on the same filesystem (st_dev={}) as --out {}",
            dir.display(),
            meta.dev(),
            out.display()
        )));
    }
    let total_capacity = fs_total_capacity(dir)?;
    if total_capacity == 0 || total_capacity > MAX_DISK_FULL_FS_BYTES {
        return Err(HarnessError::Limits(format!(
            "--disk-full-dir {} filesystem capacity ({total_capacity} bytes) must be in 1..={MAX_DISK_FULL_FS_BYTES} (<= 2 GiB)",
            dir.display()
        )));
    }
    let half_cap = total_capacity / 2;
    let headroom_cap = total_capacity
        .saturating_sub(DISK_RESERVE.saturating_add(24 * 1024 * 1024))
        .max(4 * 1024 * 1024);
    let tree_cap = half_cap.min(headroom_cap);
    Ok(DiskFullDirInfo {
        path: dir.canonicalize().map_err(|e| HarnessError::Io(e.to_string()))?,
        tree_cap,
    })
}

fn nearest_existing_dir(path: &Path) -> Result<PathBuf, HarnessError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| HarnessError::Io(e.to_string()))?
            .join(path)
    };
    let mut cur = abs.as_path();
    while !cur.exists() {
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    Ok(cur.to_path_buf())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultKind {
    KillMaster,
    KillSlave,
    Pause,
    NetDrop,
    DiskFullSoft,
    DiskFullHard,
    IndexResetMaster,
    IndexResetSlave,
}

fn soak_ignore_patterns() -> Vec<String> {
    let mut pats: Vec<String> = DEFAULT_IGNORES.iter().map(|s| (*s).to_string()).collect();
    pats.push("ignored/".into());
    pats
}

fn soak_layout(slaves: u8) -> Result<Layout, HarnessError> {
    match slaves {
        1 => Ok(Layout::One),
        2 => Ok(Layout::Two {
            second: SecondView::Whole,
        }),
        _ => Err(HarnessError::Limits("slaves must be 1 or 2".into())),
    }
}

fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for chunk in out.chunks_mut(8) {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn parse_actor_str(raw: &str, slaves: u8) -> Result<Actor, HarnessError> {
    if raw == "master" {
        return Ok(Actor::Master);
    }
    if let Some(idx_s) = raw.strip_prefix("slave:") {
        let idx: u8 = idx_s
            .parse()
            .map_err(|_| HarnessError::Artifact(format!("bad actor {raw}")))?;
        let layout = soak_layout(slaves)?;
        return Ok(Actor::Slave(SlaveIx::new(idx, layout.slave_count())?));
    }
    Err(HarnessError::Artifact(format!("bad actor {raw}")))
}

fn parse_rel(raw: &str) -> Result<RelPath, HarnessError> {
    RelPath::new(raw.split('/').map(|p| p.to_string()).collect())
}

struct DeferredShrink {
    path: PathBuf,
    artifact: SoakArtifact,
    fingerprint: Fingerprint,
}

pub fn run_soak(config: SoakConfig) -> Result<SoakSummary, HarnessError> {
    let layout = soak_layout(config.slaves)?;
    let disk_full_info = match &config.disk_full_dir {
        Some(dir) => Some(validate_disk_full_dir(dir, &config.out)?),
        None => None,
    };
    let tree_cap = disk_full_info
        .as_ref()
        .map(|i| i.tree_cap)
        .unwrap_or(32 * 1024 * 1024);

    fs::create_dir_all(&config.out).map_err(|e| HarnessError::Io(e.to_string()))?;
    let progress_path = config.out.join("progress.log");
    let mut progress_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&progress_path)
        .map_err(|e| HarnessError::Io(e.to_string()))?;

    if disk_full_info.is_none() {
        let note = "note DiskFull skipped: --disk-full-dir was not supplied";
        writeln!(progress_file, "{note}").map_err(|e| HarnessError::Io(e.to_string()))?;
        let _ = progress_file.flush();
        eprintln!("{note}");
    }

    reap_abandoned()?;
    let ignore_patterns = soak_ignore_patterns();
    let ignores = IgnoreRules::compile(&ignore_patterns);
    let mut world = World::claim_with(
        &config.bin,
        &layout,
        WorldOptions {
            use_tcp_proxy: true,
            disk_full_dir: disk_full_info.as_ref().map(|i| i.path.clone()),
            ignore_patterns,
            max_connection_attempts_per_minute: Some(600),
        },
    )?;
    if let Boot::Failed(found) = world.spawn()? {
        world.close();
        return Err(HarnessError::Sandbox(format!("initial cluster boot failed: {found}")));
    }

    let mut rng = Rng::new(config.seed);
    let mut ledger: BTreeMap<RelPath, LedgerEntry> = BTreeMap::new();
    let mut baseline_map: BTreeMap<String, BaselineFile> = BTreeMap::new();
    let mut window_actions: Vec<SoakAction> = Vec::new();
    let mut file_ops = 0u64;
    let mut faults = FaultCounts::default();
    let mut checkpoints = 0u64;
    let mut findings_count = 0u64;
    let mut finding_files: Vec<String> = Vec::new();
    let mut deferred_shrinks: Vec<DeferredShrink> = Vec::new();
    let mut peak_fds: BTreeMap<String, u64> = BTreeMap::new();
    let mut peak_rss_kib: BTreeMap<String, u64> = BTreeMap::new();
    let mut max_tmp_bytes_seen = 0u64;

    let run_start = Instant::now();
    let mut next_checkpoint = run_start + CHECKPOINT_INTERVAL;

    // Seed an initial set of files so the tree is non-empty from the start.
    for i in 0..6 {
        let rel = file_pool_path(i);
        let content_seed = rng.next_u64();
        let len = 512 + rng.below(4096);
        let bytes = pattern_bytes(len, content_seed);
        if world.atomic_write_file(Actor::Master, &rel, &bytes)? {
            ledger.insert(rel.clone(), LedgerEntry::from_bytes(&bytes));
            baseline_map.insert(
                rel.join(),
                BaselineFile {
                    path: rel.join(),
                    content_seed,
                    len,
                },
            );
            file_ops += 1;
        }
    }
    let _ = quiesce_cluster(&mut world, QUIESCE_LIMIT)?;
    sample_world_metrics(&world, &mut peak_fds, &mut peak_rss_kib);

    let short_run = config.duration <= Duration::from_secs(10 * 60);
    let mut deck: Vec<FaultKind> = Vec::new();

    while run_start.elapsed() < config.duration {
        // Check periodic 15-minute checkpoint.
        if Instant::now() >= next_checkpoint {
            checkpoints += 1;
            let ck = run_checkpoint(
                &mut world,
                &ignores,
                &ledger,
                &mut peak_fds,
                &mut peak_rss_kib,
            )?;
            max_tmp_bytes_seen = max_tmp_bytes_seen.max(ck.max_tmp_bytes);
            let oracle_str = match &ck.finding {
                None => "PASS".to_string(),
                Some(found) => {
                    findings_count += 1;
                    record_soak_finding(
                        &config,
                        found,
                        findings_count,
                        &baseline_map,
                        &window_actions,
                        &mut finding_files,
                        &mut deferred_shrinks,
                        disk_full_info.is_some(),
                    )?;
                    format!("FAIL({found})")
                }
            };
            append_progress_line(
                &mut progress_file,
                checkpoints,
                run_start.elapsed().as_secs(),
                &oracle_str,
                file_ops,
                &faults,
                ck.max_tmp_bytes,
                &ck.db_bytes,
                &peak_fds,
                &peak_rss_kib,
            )?;
            if ck.finding.is_none() {
                window_actions.clear();
            }
            next_checkpoint = Instant::now() + CHECKPOINT_INTERVAL;
            if run_start.elapsed() >= config.duration {
                break;
            }
        }

        // Run a burst of live file operations before the next fault.
        let burst_count = if short_run { 6 } else { 12 };
        for _ in 0..burst_count {
            if run_start.elapsed() >= config.duration {
                break;
            }
            let action = generate_live_op(&mut rng, config.slaves, &ledger, tree_cap, None);
            if execute_live_op(&world, &action, config.slaves, &mut ledger)? {
                file_ops += 1;
                window_actions.push(action);
            }
            std::thread::sleep(Duration::from_millis(if short_run { 80 } else { 200 }));
        }
        sample_world_metrics(&world, &mut peak_fds, &mut peak_rss_kib);

        if let Some(crash) = world.check_unexpected_exits()? {
            findings_count += 1;
            record_soak_finding(
                &config,
                &crash,
                findings_count,
                &baseline_map,
                &window_actions,
                &mut finding_files,
                &mut deferred_shrinks,
                disk_full_info.is_some(),
            )?;
            revive_dead_actors(&mut world)?;
        }

        let remaining = config.duration.saturating_sub(run_start.elapsed());
        if remaining < Duration::from_secs(3) {
            break;
        }

        // Refill shuffled fault deck so every fault kind fires evenly without starvation.
        if deck.is_empty() {
            deck = build_fault_deck(disk_full_info.is_some());
            rng.shuffle(&mut deck);
        }

        // Select a fault from the deck that fits cleanly inside the remaining run duration.
        let chosen_pos = pick_fitting_fault(&deck, remaining);
        let Some(pos) = chosen_pos else {
            // Only very brief time left; do a short sleep and finish cleanly.
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        let kind = deck.remove(pos);

        let fault_finding = execute_soak_fault(
            &mut world,
            kind,
            short_run,
            remaining,
            config.slaves,
            tree_cap,
            &ignores,
            &mut rng,
            &mut ledger,
            &mut file_ops,
            &mut faults,
            &mut window_actions,
            &mut peak_fds,
            &mut peak_rss_kib,
        )?;
        sample_world_metrics(&world, &mut peak_fds, &mut peak_rss_kib);

        if let Some(found) = fault_finding {
            findings_count += 1;
            record_soak_finding(
                &config,
                &found,
                findings_count,
                &baseline_map,
                &window_actions,
                &mut finding_files,
                &mut deferred_shrinks,
                disk_full_info.is_some(),
            )?;
            // Keep running after recording the finding; revive any exited daemon.
            let _ = world.disk_full_free();
            revive_dead_actors(&mut world)?;
        }
    }

    // Final checkpoint at end of run.
    checkpoints += 1;
    let final_ck = run_checkpoint(
        &mut world,
        &ignores,
        &ledger,
        &mut peak_fds,
        &mut peak_rss_kib,
    )?;
    max_tmp_bytes_seen = max_tmp_bytes_seen.max(final_ck.max_tmp_bytes);
    let final_db_bytes: BTreeMap<String, u64> = final_ck.db_bytes.iter().cloned().collect();
    let final_oracle = match &final_ck.finding {
        None => "PASS".to_string(),
        Some(found) => {
            findings_count += 1;
            record_soak_finding(
                &config,
                found,
                findings_count,
                &baseline_map,
                &window_actions,
                &mut finding_files,
                &mut deferred_shrinks,
                disk_full_info.is_some(),
            )?;
            format!("FAIL({found})")
        }
    };
    append_progress_line(
        &mut progress_file,
        checkpoints,
        run_start.elapsed().as_secs(),
        &final_oracle,
        file_ops,
        &faults,
        final_ck.max_tmp_bytes,
        &final_ck.db_bytes,
        &peak_fds,
        &peak_rss_kib,
    )?;

    world.close();

    // Now that the live World has closed and freed `--disk-full-dir`, shrink any
    // DiskFull-dependent findings and atomically update their finding JSONs.
    for item in deferred_shrinks {
        if let Ok(shrunk) = shrink_soak_artifact(
            &config.bin,
            item.artifact,
            item.fingerprint,
            disk_full_info.as_ref().map(|i| i.path.as_path()),
        ) {
            let _ = write_json_atomic(&item.path, &shrunk);
        }
    }

    let summary = SoakSummary {
        pass: findings_count == 0,
        seed: config.seed,
        slaves: config.slaves,
        duration_requested_s: config.duration.as_secs(),
        elapsed_s: run_start.elapsed().as_secs(),
        disk_full_enabled: disk_full_info.is_some(),
        checkpoints,
        findings: findings_count,
        finding_files,
        file_ops,
        faults,
        max_tmp_bytes: max_tmp_bytes_seen,
        db_bytes: final_db_bytes,
        peak_fds,
        peak_rss_kib,
    };
    write_json_atomic(&config.out.join("summary.json"), &summary)?;
    Ok(summary)
}

fn build_fault_deck(disk_full_enabled: bool) -> Vec<FaultKind> {
    let mut deck = vec![
        FaultKind::KillMaster,
        FaultKind::KillSlave,
        FaultKind::Pause,
        FaultKind::NetDrop,
        FaultKind::IndexResetMaster,
        FaultKind::IndexResetSlave,
    ];
    if disk_full_enabled {
        // Exact 50/50 split of Soft and Hard DiskFull faults in every deck.
        deck.push(FaultKind::DiskFullSoft);
        deck.push(FaultKind::DiskFullHard);
    }
    deck
}

fn pick_fitting_fault(deck: &[FaultKind], remaining: Duration) -> Option<usize> {
    let rem_s = remaining.as_secs();
    deck.iter().position(|kind| match kind {
        FaultKind::Pause => rem_s >= 34,
        FaultKind::DiskFullSoft | FaultKind::DiskFullHard => rem_s >= 34,
        FaultKind::NetDrop => rem_s >= 6,
        FaultKind::KillMaster
        | FaultKind::KillSlave
        | FaultKind::IndexResetMaster
        | FaultKind::IndexResetSlave => rem_s >= 3,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_soak_fault(
    world: &mut World,
    kind: FaultKind,
    short_run: bool,
    remaining: Duration,
    slaves: u8,
    tree_cap: u64,
    ignores: &IgnoreRules,
    rng: &mut Rng,
    ledger: &mut BTreeMap<RelPath, LedgerEntry>,
    file_ops: &mut u64,
    faults: &mut FaultCounts,
    window_actions: &mut Vec<SoakAction>,
    peak_fds: &mut BTreeMap<String, u64>,
    peak_rss_kib: &mut BTreeMap<String, u64>,
) -> Result<Option<Finding>, HarnessError> {
    match kind {
        FaultKind::KillMaster => {
            let delay_ms = if short_run {
                rng.range_inclusive(100, 800)
            } else {
                rng.range_inclusive(100, 3000)
            };
            faults.kill_master += 1;
            window_actions.push(SoakAction::KillMaster {
                restart_delay_ms: delay_ms,
            });
            match world.kill_master(delay_ms)? {
                Boot::Up => Ok(None),
                Boot::Failed(f) => Ok(Some(f)),
            }
        }
        FaultKind::KillSlave => {
            let slave = rng.below(slaves as usize);
            let delay_ms = if short_run {
                rng.range_inclusive(100, 800)
            } else {
                rng.range_inclusive(100, 3000)
            };
            faults.kill_slave += 1;
            window_actions.push(SoakAction::KillSlave {
                slave,
                restart_delay_ms: delay_ms,
            });
            match world.kill_slave(slave, delay_ms)? {
                Boot::Up => Ok(None),
                Boot::Failed(f) => Ok(Some(f)),
            }
        }
        FaultKind::Pause => {
            let slave = rng.below(slaves as usize);
            let secs = if short_run {
                rng.range_inclusive(32, 35)
            } else {
                rng.range_inclusive(32, 45)
            };
            faults.pause += 1;
            let token = world.pause_slave_start(slave)?;
            let mut during = Vec::new();
            let hold_start = Instant::now();
            let mut next_edit = Instant::now() + Duration::from_secs(2);
            let mut crash = None;
            while hold_start.elapsed() < Duration::from_secs(secs) {
                if let Some(c) = world.check_unexpected_exits()? {
                    crash = Some(c);
                    break;
                }
                if Instant::now() >= next_edit {
                    let act = generate_live_op(rng, slaves, ledger, tree_cap, None);
                    if execute_live_op(world, &act, slaves, ledger)? {
                        *file_ops += 1;
                        during.push(act);
                    }
                    sample_world_metrics(world, peak_fds, peak_rss_kib);
                    next_edit = Instant::now() + Duration::from_secs(4);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            world.pause_slave_end(token)?;
            window_actions.push(SoakAction::Pause {
                slave,
                secs,
                during,
            });
            Ok(crash)
        }
        FaultKind::NetDrop => {
            let slave = rng.below(slaves as usize);
            let max_s = remaining.as_secs().saturating_sub(2).min(if short_run { 10 } else { 25 });
            let min_s = max_s.min(if short_run { 6 } else { 10 }).max(3);
            let secs = rng.range_inclusive(min_s, max_s.max(min_s));
            faults.net_drop += 1;
            world.net_drop_start(slave)?;
            let mut during = Vec::new();
            let hold_start = Instant::now();
            let mut next_edit = Instant::now() + Duration::from_secs(1);
            let mut crash = None;
            while hold_start.elapsed() < Duration::from_secs(secs) {
                if let Some(c) = world.check_unexpected_exits()? {
                    crash = Some(c);
                    break;
                }
                if Instant::now() >= next_edit {
                    let act = generate_live_op(rng, slaves, ledger, tree_cap, None);
                    if execute_live_op(world, &act, slaves, ledger)? {
                        *file_ops += 1;
                        during.push(act);
                    }
                    sample_world_metrics(world, peak_fds, peak_rss_kib);
                    next_edit = Instant::now() + Duration::from_secs(2);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            world.net_drop_end(slave)?;
            window_actions.push(SoakAction::NetDrop {
                slave,
                secs,
                during,
            });
            Ok(crash)
        }
        FaultKind::DiskFullSoft | FaultKind::DiskFullHard => {
            let mode = if kind == FaultKind::DiskFullSoft {
                faults.disk_full_soft += 1;
                DiskFullMode::Soft
            } else {
                faults.disk_full_hard += 1;
                DiskFullMode::Hard
            };
            let secs = if short_run {
                rng.range_inclusive(30, 34)
            } else {
                rng.range_inclusive(30, 300)
            };
            let (during, finding) = run_disk_full_fault(
                world,
                mode,
                secs,
                slaves,
                tree_cap,
                ignores,
                rng,
                ledger,
                file_ops,
                peak_fds,
                peak_rss_kib,
            )?;
            window_actions.push(SoakAction::DiskFull { secs, mode, during });
            Ok(finding)
        }
        FaultKind::IndexResetMaster => {
            faults.index_reset_master += 1;
            window_actions.push(SoakAction::IndexReset {
                target: ResetTarget::Master,
            });
            match world.index_reset(ResetTarget::Master)? {
                Boot::Up => Ok(None),
                Boot::Failed(f) => Ok(Some(f)),
            }
        }
        FaultKind::IndexResetSlave => {
            let slave = rng.below(slaves as usize);
            faults.index_reset_slave += 1;
            window_actions.push(SoakAction::IndexReset {
                target: ResetTarget::Slave(slave),
            });
            match world.index_reset(ResetTarget::Slave(slave))? {
                Boot::Up => Ok(None),
                Boot::Failed(f) => Ok(Some(f)),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_disk_full_fault(
    world: &mut World,
    mode: DiskFullMode,
    secs: u64,
    slaves: u8,
    tree_cap: u64,
    ignores: &IgnoreRules,
    rng: &mut Rng,
    ledger: &mut BTreeMap<RelPath, LedgerEntry>,
    file_ops: &mut u64,
    peak_fds: &mut BTreeMap<String, u64>,
    peak_rss_kib: &mut BTreeMap<String, u64>,
) -> Result<(Vec<SoakAction>, Option<Finding>), HarnessError> {
    world.disk_full_fill(mode)?;
    let mut during = Vec::new();
    let other_actor = if slaves >= 2 { "slave:1" } else { "master" };

    // Immediately write a substantial file on another actor so slave:0 must download it.
    let trigger_path = file_pool_path(rng.below(10));
    let trigger_len = (256 * 1024).min((tree_cap / 8).max(4096) as usize);
    let trigger_action = SoakAction::Put {
        actor: other_actor.to_string(),
        path: trigger_path.join(),
        content_seed: rng.next_u64(),
        len: trigger_len,
    };
    if execute_live_op(world, &trigger_action, slaves, ledger)? {
        *file_ops += 1;
        during.push(trigger_action);
    }

    let hold_start = Instant::now();
    let mut next_edit = Instant::now() + Duration::from_secs(3);
    let mut saw_status = false;
    let mut last_status_desc = String::from("no status response");
    let mut finding: Option<Finding> = None;

    while hold_start.elapsed() < Duration::from_secs(secs) {
        if let Some(c) = world.check_unexpected_exits()? {
            finding = Some(c);
            break;
        }
        match world.slave_status_json(0) {
            Ok(st) => {
                let df = st.checkouts.iter().any(|c| c.disk_full.is_some());
                let sf = st.storage_failed.is_some();
                if df || sf {
                    saw_status = true;
                }
                last_status_desc = format!(
                    "health={:?} link={} disk_full={df} storage_failed={sf}",
                    st.health, st.link
                );
            }
            Err(err) => {
                last_status_desc = err.to_string();
            }
        }
        if Instant::now() >= next_edit {
            // Edit on other actor (download pressure for slave:0).
            let remote_act = generate_live_op(rng, slaves, ledger, tree_cap, Some(other_actor));
            if execute_live_op(world, &remote_act, slaves, ledger)? {
                *file_ops += 1;
                during.push(remote_act);
            }
            // Also attempt an atomic edit directly into slave:0's checkout;
            // only recorded in ledger if atomic rename succeeded.
            let local_act = SoakAction::Put {
                actor: "slave:0".to_string(),
                path: file_pool_path(10 + rng.below(10)).join(),
                content_seed: rng.next_u64(),
                len: 1024 + rng.below(3072),
            };
            if execute_live_op(world, &local_act, slaves, ledger)? {
                *file_ops += 1;
                during.push(local_act);
            }
            sample_world_metrics(world, peak_fds, peak_rss_kib);
            next_edit = Instant::now() + Duration::from_secs(4);
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    if finding.is_none() && !saw_status {
        finding = Some(Finding::DiskFullStatus {
            detail: format!(
                "slave:0 reported neither disk_full nor storage_failed during {secs}s {mode:?} hold ({last_status_desc})"
            ),
        });
    }

    // Free DIR/filler and verify slave:0 converges within 60 seconds.
    world.disk_full_free()?;
    if finding.is_none() {
        finding = wait_disk_full_convergence(world, ignores, DISK_FULL_RECOVERY_LIMIT)?;
    }

    Ok((during, finding))
}

fn wait_disk_full_convergence(
    world: &mut World,
    ignores: &IgnoreRules,
    limit: Duration,
) -> Result<Option<Finding>, HarnessError> {
    let deadline = Instant::now() + limit;
    let mut last_state = String::from("waiting for recovery");
    while Instant::now() < deadline {
        if let Some(c) = world.check_unexpected_exits()? {
            return Ok(Some(c));
        }
        let s0_ready = match world.slave_status_json(0) {
            Ok(st) => {
                let clear = st.storage_failed.is_none()
                    && st.link == "connected"
                    && st
                        .checkouts
                        .iter()
                        .all(|c| c.disk_full.is_none() && c.central_disk_full.is_none());
                last_state = format!(
                    "link={} storage_failed={} disk_full={} lag={}",
                    st.link,
                    st.storage_failed.is_some(),
                    st.checkouts.iter().any(|c| c.disk_full.is_some()),
                    st.checkouts.first().map(|c| c.lag).unwrap_or(0)
                );
                clear
            }
            Err(err) => {
                last_state = err.to_string();
                false
            }
        };
        if !s0_ready {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1);
        // Flush other slaves first so master has their hold-time edits, then sync slave:0.
        let mut all_ok = true;
        for idx in (1..world.slave_count()).chain(std::iter::once(0)) {
            let code = world.sync_wait_slave(idx, rem.min(15))?;
            if code != 0 && code != 4 {
                last_state = format!("slave:{idx} sync --wait exited {code}");
                all_ok = false;
                break;
            }
        }
        if all_ok {
            let slave0_checkout = world.tree_root(Actor::Slave(SlaveIx::from_raw(0)));
            let central_tree = world.tree_root(Actor::Master);
            if replicas_equal(central_tree, slave0_checkout, ignores)?.is_none() {
                return Ok(None);
            }
            last_state = "slave:0 tree still diverging after sync --wait".into();
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(Some(Finding::Hang {
        actor: "slave:0".into(),
        last_status: format!(
            "did not converge within {}s after DiskFull free ({last_state})",
            limit.as_secs()
        ),
    }))
}

fn quiesce_cluster(world: &mut World, limit: Duration) -> Result<Option<Finding>, HarnessError> {
    let deadline = Instant::now() + limit;
    let rescan_start = world.master_rescan_sum()?;
    let mut last_status = String::from("master waiting");

    // 1. Wait until master has completed >= 2 rescans since we stopped mutating
    //    and all slaves are connected with no pending master work.
    loop {
        if let Some(c) = world.check_unexpected_exits()? {
            return Ok(Some(c));
        }
        let cur_rescan = world.master_rescan_sum()?;
        if let Ok(st) = world.master_status_json() {
            let ready = st.storage_failed.is_none()
                && st.disk_full.is_none()
                && st.connected == world.slave_count()
                && st.queues.pending == 0
                && st.queues.outbox == 0
                && cur_rescan >= rescan_start.saturating_add(2);
            last_status = format!(
                "master connected={}/{} pending={} outbox={} rescan_delta={}",
                st.connected,
                world.slave_count(),
                st.queues.pending,
                st.queues.outbox,
                cur_rescan.saturating_sub(rescan_start)
            );
            if ready {
                break;
            }
        }
        if Instant::now() >= deadline {
            return Ok(Some(Finding::Hang {
                actor: "master".into(),
                last_status,
            }));
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    // 2. Run two passes of `arborsync sync --wait` across all slaves so edits
    //    pushed by any slave during pass 1 are pulled by all other slaves in pass 2.
    while Instant::now() < deadline {
        if let Some(c) = world.check_unexpected_exits()? {
            return Ok(Some(c));
        }
        let mut all_barriers_ok = true;
        let passes = if world.slave_count() > 1 { 2 } else { 1 };
        'passes: for _ in 0..passes {
            for idx in 0..world.slave_count() {
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1);
                let code = world.sync_wait_slave(idx, rem.min(20))?;
                if code != 0 && code != 4 {
                    last_status = format!("slave:{idx} sync --wait exit={code}");
                    all_barriers_ok = false;
                    break 'passes;
                }
            }
        }
        if !all_barriers_ok {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        // Confirm master_seq == every slave's synced_seq with 0 dirty/pending/lag.
        if let Ok(mst) = world.master_status_json() {
            let mut settled = mst.storage_failed.is_none()
                && mst.disk_full.is_none()
                && mst.queues.pending == 0
                && mst.queues.outbox == 0;
            for idx in 0..world.slave_count() {
                match world.slave_status_json(idx) {
                    Ok(sst) => {
                        let ok = sst.storage_failed.is_none()
                            && sst.link == "connected"
                            && sst.checkouts.iter().all(|c| {
                                c.disk_full.is_none()
                                    && c.central_disk_full.is_none()
                                    && c.lag == 0
                                    && c.dirty == 0
                                    && c.in_flight_commits == 0
                                    && c.pending_downloads == 0
                                    && c.synced_seq == mst.master_seq
                            });
                        if !ok {
                            last_status = format!(
                                "slave:{idx} not settled (master_seq={}, ck={:?})",
                                mst.master_seq,
                                sst.checkouts.first().map(|c| (
                                    c.synced_seq,
                                    c.lag,
                                    c.dirty,
                                    c.in_flight_commits,
                                    c.pending_downloads
                                ))
                            );
                            settled = false;
                        }
                    }
                    Err(err) => {
                        last_status = err.to_string();
                        settled = false;
                    }
                }
            }
            if settled {
                return Ok(None);
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    Ok(Some(Finding::Hang {
        actor: "cluster".into(),
        last_status,
    }))
}

fn run_checkpoint(
    world: &mut World,
    ignores: &IgnoreRules,
    ledger: &BTreeMap<RelPath, LedgerEntry>,
    peak_fds: &mut BTreeMap<String, u64>,
    peak_rss_kib: &mut BTreeMap<String, u64>,
) -> Result<SoakOracleReport, HarnessError> {
    let quiesce_finding = quiesce_cluster(world, QUIESCE_LIMIT)?;
    sample_world_metrics(world, peak_fds, peak_rss_kib);
    let dead = collect_dead_actors(world)?;
    let dbs = world.db_paths();
    let slave_checkouts = world.slave_checkouts();
    let mut report = judge_soak(&SoakOracleInput {
        central_root: world.central_root(),
        central_tree: world.tree_root(Actor::Master),
        slave_checkouts: &slave_checkouts,
        db_paths: &dbs,
        ignores,
        ledger,
        dead: &dead,
    })?;
    if report.finding.is_none() {
        report.finding = quiesce_finding;
    }
    Ok(report)
}

fn collect_dead_actors(world: &mut World) -> Result<Vec<Actor>, HarnessError> {
    let mut dead = Vec::new();
    if let Some(Finding::Crash { actor, .. }) = world.check_unexpected_exits()? {
        if actor == "master" {
            dead.push(Actor::Master);
        } else if let Some(s) = actor.strip_prefix("slave:") {
            if let Ok(ix) = s.parse::<u8>() {
                dead.push(Actor::Slave(SlaveIx::from_raw(ix)));
            }
        }
    }
    Ok(dead)
}

fn revive_dead_actors(world: &mut World) -> Result<(), HarnessError> {
    if let Some(Finding::Crash { actor, .. }) = world.check_unexpected_exits()? {
        if actor == "master" {
            let _ = world.kill_master(100)?;
        } else if let Some(s) = actor.strip_prefix("slave:") {
            if let Ok(ix) = s.parse::<usize>() {
                let _ = world.kill_slave(ix, 100)?;
            }
        }
    }
    Ok(())
}

fn file_pool_path(index: usize) -> RelPath {
    const POOL: &[&[&str]] = &[
        &["f00.bin"],
        &["f01.bin"],
        &["f02.bin"],
        &["f03.bin"],
        &["f04.bin"],
        &["f05.bin"],
        &["f06.bin"],
        &["f07.bin"],
        &["f08.bin"],
        &["f09.bin"],
        &["sub0", "a0.dat"],
        &["sub0", "a1.dat"],
        &["sub0", "a2.dat"],
        &["sub0", "a3.dat"],
        &["sub0", "a4.dat"],
        &["sub1", "b0.dat"],
        &["sub1", "b1.dat"],
        &["sub1", "b2.dat"],
        &["sub1", "b3.dat"],
        &["sub1", "b4.dat"],
        &["sub2", "deep", "c0.txt"],
        &["sub2", "deep", "c1.txt"],
        &["sub2", "deep", "c2.txt"],
        &["sub2", "deep", "c3.txt"],
    ];
    let parts = POOL[index % POOL.len()];
    RelPath::new(parts.iter().map(|s| (*s).to_string()).collect()).expect("static path")
}

fn dir_pool_path(index: usize) -> RelPath {
    const DIRS: &[&[&str]] = &[
        &["empty_d0"],
        &["empty_d1"],
        &["sub0", "nested_d0"],
        &["sub1", "nested_d1"],
    ];
    let parts = DIRS[index % DIRS.len()];
    RelPath::new(parts.iter().map(|s| (*s).to_string()).collect()).expect("static dir")
}

fn ignored_pool_path(index: usize) -> RelPath {
    const IGNORED: &[&[&str]] = &[
        &["scratch.swp"],
        &["ignored", "local0.bin"],
        &["ignored", "local1.bin"],
    ];
    let parts = IGNORED[index % IGNORED.len()];
    RelPath::new(parts.iter().map(|s| (*s).to_string()).collect()).expect("static ignored")
}

fn pick_actor_label(rng: &mut Rng, slaves: u8) -> String {
    let total = 1 + slaves as usize;
    match rng.below(total) {
        0 => "master".into(),
        i => format!("slave:{}", i - 1),
    }
}

fn generate_live_op(
    rng: &mut Rng,
    slaves: u8,
    ledger: &BTreeMap<RelPath, LedgerEntry>,
    tree_cap: u64,
    force_actor: Option<&str>,
) -> SoakAction {
    let actor = force_actor
        .map(str::to_string)
        .unwrap_or_else(|| pick_actor_label(rng, slaves));
    let est_bytes: u64 = ledger.values().map(|e| e.len).sum();
    let roll = rng.below(100);
    if roll < 70 {
        let path = file_pool_path(rng.below(24));
        let mut len = match rng.below(10) {
            0 => 0,
            1..=4 => 64 + rng.below(4096),
            5..=7 => 16 * 1024 + rng.below(64 * 1024),
            8 => 128 * 1024 + rng.below(128 * 1024),
            _ => 256 * 1024 + rng.below(256 * 1024),
        };
        if est_bytes.saturating_add(len as u64) > tree_cap {
            len = (1024).min(tree_cap as usize);
        }
        SoakAction::Put {
            actor,
            path: path.join(),
            content_seed: rng.next_u64(),
            len,
        }
    } else if roll < 82 {
        let path = file_pool_path(rng.below(24));
        SoakAction::Unlink {
            actor,
            path: path.join(),
        }
    } else if roll < 92 {
        let from_idx = rng.below(24);
        let to_idx = (from_idx + 1 + rng.below(23)) % 24;
        SoakAction::Rename {
            actor,
            from: file_pool_path(from_idx).join(),
            to: file_pool_path(to_idx).join(),
        }
    } else if roll < 96 {
        SoakAction::Mkdir {
            actor,
            path: dir_pool_path(rng.below(4)).join(),
        }
    } else {
        SoakAction::WriteIgnored {
            actor,
            path: ignored_pool_path(rng.below(3)).join(),
            content_seed: rng.next_u64(),
            len: 256 + rng.below(1024),
        }
    }
}

fn execute_live_op(
    world: &World,
    action: &SoakAction,
    slaves: u8,
    ledger: &mut BTreeMap<RelPath, LedgerEntry>,
) -> Result<bool, HarnessError> {
    match action {
        SoakAction::Put {
            actor,
            path,
            content_seed,
            len,
        } => {
            let actor = parse_actor_str(actor, slaves)?;
            let rel = parse_rel(path)?;
            let bytes = pattern_bytes(*len, *content_seed);
            let ok = world.atomic_write_file(actor, &rel, &bytes)?;
            if ok {
                ledger.insert(rel, LedgerEntry::from_bytes(&bytes));
            }
            Ok(ok)
        }
        SoakAction::Unlink { actor, path } => {
            let actor = parse_actor_str(actor, slaves)?;
            let rel = parse_rel(path)?;
            let ok = world.live_unlink(actor, &rel)?;
            if ok {
                ledger.remove(&rel);
            }
            Ok(ok)
        }
        SoakAction::Rename { actor, from, to } => {
            let actor = parse_actor_str(actor, slaves)?;
            let from_rel = parse_rel(from)?;
            let to_rel = parse_rel(to)?;
            if let Some(bytes) = world.live_rename(actor, &from_rel, &to_rel)? {
                ledger.remove(&from_rel);
                ledger.insert(to_rel, LedgerEntry::from_bytes(&bytes));
                Ok(true)
            } else {
                Ok(false)
            }
        }
        SoakAction::Mkdir { actor, path } => {
            let actor = parse_actor_str(actor, slaves)?;
            let rel = parse_rel(path)?;
            world.live_mkdir(actor, &rel)
        }
        SoakAction::WriteIgnored {
            actor,
            path,
            content_seed,
            len,
        } => {
            let actor = parse_actor_str(actor, slaves)?;
            let rel = parse_rel(path)?;
            let bytes = pattern_bytes(*len, *content_seed);
            // Ignored files are intentionally excluded from the edit ledger.
            world.atomic_write_file(actor, &rel, &bytes)
        }
        _ => Ok(false),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_soak_finding(
    config: &SoakConfig,
    found: &Finding,
    finding_num: u64,
    baseline_map: &BTreeMap<String, BaselineFile>,
    window_actions: &[SoakAction],
    finding_files: &mut Vec<String>,
    deferred_shrinks: &mut Vec<DeferredShrink>,
    disk_full_in_use: bool,
) -> Result<(), HarnessError> {
    let findings_dir = config.out.join("findings");
    fs::create_dir_all(&findings_dir).map_err(|e| HarnessError::Io(e.to_string()))?;
    let name = format!("{}-{finding_num}.json", found.kind());
    let path = findings_dir.join(&name);

    let artifact = SoakArtifact {
        format: SOAK_ARTIFACT_FORMAT.into(),
        seed: config.seed,
        slaves: config.slaves,
        baseline: baseline_map.values().cloned().collect(),
        actions: window_actions.to_vec(),
    };

    let to_save = if artifact.uses_disk_full() && disk_full_in_use {
        // Save full artifact immediately and defer DiskFull shrink until the live World closes.
        deferred_shrinks.push(DeferredShrink {
            path: path.clone(),
            artifact: artifact.clone(),
            fingerprint: found.fingerprint(),
        });
        artifact
    } else {
        shrink_soak_artifact(&config.bin, artifact.clone(), found.fingerprint(), None)
            .unwrap_or(artifact)
    };
    write_json_atomic(&path, &to_save)?;
    finding_files.push(format!("findings/{name}"));
    eprintln!("soak finding #{finding_num}: {found} -> {}", path.display());
    Ok(())
}

fn shrink_soak_artifact(
    bin: &Bin,
    artifact: SoakArtifact,
    fingerprint: Fingerprint,
    disk_full_dir: Option<&Path>,
) -> Result<SoakArtifact, HarnessError> {
    let mut best = artifact;
    let mut attempts = 0usize;
    let mut idx = 0usize;
    while idx < best.actions.len() && attempts < SOAK_SHRINK_BUDGET {
        let mut candidate = best.clone();
        candidate.actions.remove(idx);
        if candidate.uses_disk_full() && disk_full_dir.is_none() {
            idx += 1;
            continue;
        }
        attempts += 1;
        match run_soak_artifact_once(bin, &candidate, disk_full_dir)? {
            Some(found) if found.fingerprint() == fingerprint => {
                best = candidate;
            }
            _ => idx += 1,
        }
    }
    Ok(best)
}

pub(crate) fn replay_soak_artifact(
    bin: &Bin,
    artifact: &SoakArtifact,
    disk_full_dir: Option<&Path>,
) -> Result<Verdict, HarnessError> {
    if artifact.uses_disk_full() && disk_full_dir.is_none() {
        return Err(HarnessError::Limits(
            "artifact contains DiskFull actions; pass --disk-full-dir DIR to replay it".into(),
        ));
    }
    if let Some(dir) = disk_full_dir {
        let out_probe = std::env::temp_dir();
        let _ = validate_disk_full_dir(dir, &out_probe)?;
    }
    match run_soak_artifact_once(bin, artifact, disk_full_dir)? {
        None => Ok(Verdict::Clean),
        Some(found) => {
            let dir = Path::new("findings");
            fs::create_dir_all(dir).map_err(|e| HarnessError::Io(e.to_string()))?;
            let path = dir.join(format!("{}-{}.json", found.kind(), artifact.seed));
            write_json_atomic(&path, artifact)?;
            Ok(Verdict::Finding {
                found,
                artifact: path,
            })
        }
    }
}

fn run_soak_artifact_once(
    bin: &Bin,
    artifact: &SoakArtifact,
    disk_full_dir: Option<&Path>,
) -> Result<Option<Finding>, HarnessError> {
    reap_abandoned()?;
    let layout = soak_layout(artifact.slaves)?;
    let ignore_patterns = soak_ignore_patterns();
    let ignores = IgnoreRules::compile(&ignore_patterns);
    let mut world = World::claim_with(
        bin,
        &layout,
        WorldOptions {
            use_tcp_proxy: true,
            disk_full_dir: disk_full_dir.map(Path::to_path_buf),
            ignore_patterns,
            max_connection_attempts_per_minute: Some(600),
        },
    )?;
    if let Boot::Failed(found) = world.spawn()? {
        world.close();
        return Ok(Some(found));
    }

    let mut ledger = BTreeMap::new();
    for base in &artifact.baseline {
        let rel = parse_rel(&base.path)?;
        let bytes = pattern_bytes(base.len, base.content_seed);
        if world.atomic_write_file(Actor::Master, &rel, &bytes)? {
            ledger.insert(rel, LedgerEntry::from_bytes(&bytes));
        }
    }
    if !artifact.baseline.is_empty() {
        if let Some(found) = quiesce_cluster(&mut world, QUIESCE_LIMIT)? {
            world.close();
            return Ok(Some(found));
        }
    }

    for action in &artifact.actions {
        if let Some(c) = world.check_unexpected_exits()? {
            world.close();
            return Ok(Some(c));
        }
        match action {
            SoakAction::Put { .. }
            | SoakAction::Unlink { .. }
            | SoakAction::Rename { .. }
            | SoakAction::Mkdir { .. }
            | SoakAction::WriteIgnored { .. } => {
                let _ = execute_live_op(&world, action, artifact.slaves, &mut ledger)?;
            }
            SoakAction::KillMaster { restart_delay_ms } => {
                if let Boot::Failed(f) = world.kill_master(*restart_delay_ms)? {
                    world.close();
                    return Ok(Some(f));
                }
            }
            SoakAction::KillSlave {
                slave,
                restart_delay_ms,
            } => {
                if let Boot::Failed(f) = world.kill_slave(*slave, *restart_delay_ms)? {
                    world.close();
                    return Ok(Some(f));
                }
            }
            SoakAction::Pause {
                slave,
                secs,
                during,
            } => {
                let token = world.pause_slave_start(*slave)?;
                replay_during_hold(&world, *secs, during, artifact.slaves, &mut ledger)?;
                world.pause_slave_end(token)?;
            }
            SoakAction::NetDrop {
                slave,
                secs,
                during,
            } => {
                world.net_drop_start(*slave)?;
                replay_during_hold(&world, *secs, during, artifact.slaves, &mut ledger)?;
                world.net_drop_end(*slave)?;
            }
            SoakAction::DiskFull { secs, mode, during } => {
                world.disk_full_fill(*mode)?;
                let mut saw_status = false;
                let hold_start = Instant::now();
                let step_gap = if during.is_empty() {
                    Duration::from_secs(*secs)
                } else {
                    Duration::from_secs(*secs) / (during.len() as u32 + 1)
                };
                let mut next_idx = 0usize;
                let mut next_at = hold_start;
                while hold_start.elapsed() < Duration::from_secs(*secs) {
                    if next_idx < during.len() && Instant::now() >= next_at {
                        let _ = execute_live_op(
                            &world,
                            &during[next_idx],
                            artifact.slaves,
                            &mut ledger,
                        )?;
                        next_idx += 1;
                        next_at = Instant::now() + step_gap;
                    }
                    if let Ok(st) = world.slave_status_json(0) {
                        if st.storage_failed.is_some()
                            || st.checkouts.iter().any(|c| c.disk_full.is_some())
                        {
                            saw_status = true;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                world.disk_full_free()?;
                if !saw_status {
                    world.close();
                    return Ok(Some(Finding::DiskFullStatus {
                        detail: format!(
                            "slave:0 reported neither disk_full nor storage_failed during {secs}s {mode:?} replay hold"
                        ),
                    }));
                }
                if let Some(found) =
                    wait_disk_full_convergence(&mut world, &ignores, DISK_FULL_RECOVERY_LIMIT)?
                {
                    world.close();
                    return Ok(Some(found));
                }
            }
            SoakAction::IndexReset { target } => {
                if let Boot::Failed(f) = world.index_reset(*target)? {
                    world.close();
                    return Ok(Some(f));
                }
            }
        }
    }

    let mut dummy_fds = BTreeMap::new();
    let mut dummy_rss = BTreeMap::new();
    let report = run_checkpoint(
        &mut world,
        &ignores,
        &ledger,
        &mut dummy_fds,
        &mut dummy_rss,
    )?;
    world.close();
    Ok(report.finding)
}

fn replay_during_hold(
    world: &World,
    secs: u64,
    during: &[SoakAction],
    slaves: u8,
    ledger: &mut BTreeMap<RelPath, LedgerEntry>,
) -> Result<(), HarnessError> {
    let start = Instant::now();
    let total = Duration::from_secs(secs);
    let step_gap = if during.is_empty() {
        total
    } else {
        total / (during.len() as u32 + 1)
    };
    for op in during {
        let _ = execute_live_op(world, op, slaves, ledger)?;
        let rem = total.saturating_sub(start.elapsed());
        if !rem.is_zero() {
            std::thread::sleep(step_gap.min(rem));
        }
    }
    let rem = total.saturating_sub(start.elapsed());
    if !rem.is_zero() {
        std::thread::sleep(rem);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_progress_line(
    file: &mut fs::File,
    checkpoint: u64,
    elapsed_s: u64,
    oracle: &str,
    file_ops: u64,
    faults: &FaultCounts,
    max_tmp_bytes: u64,
    db_bytes: &[(String, u64)],
    peak_fds: &BTreeMap<String, u64>,
    peak_rss_kib: &BTreeMap<String, u64>,
) -> Result<(), HarnessError> {
    let dbs = db_bytes
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let fds = peak_fds
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let rss = peak_rss_kib
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    writeln!(
        file,
        "checkpoint={checkpoint} elapsed_s={elapsed_s} oracle={oracle} file_ops={file_ops} faults={{{}}} max_tmp_bytes={max_tmp_bytes} db_bytes={{{dbs}}} peak_fds={{{fds}}} peak_rss_kib={{{rss}}}",
        faults.format_inline()
    )
    .map_err(|e| HarnessError::Io(e.to_string()))?;
    file.flush().map_err(|e| HarnessError::Io(e.to_string()))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), HarnessError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| HarnessError::Io(format!("encode json: {e}")))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| HarnessError::Io(e.to_string()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.json");
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| HarnessError::Io(e.to_string()))?;
    file.write_all(&bytes)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| HarnessError::Io(e.to_string()))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        HarnessError::Io(e.to_string())
    })
}

fn sample_world_metrics(
    world: &World,
    peak_fds: &mut BTreeMap<String, u64>,
    peak_rss_kib: &mut BTreeMap<String, u64>,
) {
    for (actor, pid) in world.daemon_pids() {
        if let Some((fds, rss_kib)) = sample_proc_metrics(pid) {
            let key = actor.label();
            let fd_slot = peak_fds.entry(key.clone()).or_insert(0);
            if fds > *fd_slot {
                *fd_slot = fds;
            }
            let rss_slot = peak_rss_kib.entry(key).or_insert(0);
            if rss_kib > *rss_slot {
                *rss_slot = rss_kib;
            }
        }
    }
}

/// Sample `(open_fds, rss_kib)` for `pid`.
#[cfg(target_os = "linux")]
pub(crate) fn sample_proc_metrics(pid: u32) -> Option<(u64, u64)> {
    let fds = fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as u64;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss_kib = status
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("VmRSS:")?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .unwrap_or(0);
    Some((fds, rss_kib))
}

/// Sample `(open_fds, rss_kib)` for `pid` on macOS using Darwin `proc_pidinfo`.
#[cfg(target_os = "macos")]
pub(crate) fn sample_proc_metrics(pid: u32) -> Option<(u64, u64)> {
    let mut task_info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let task_size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut task_info as *mut libc::proc_taskinfo).cast(),
            task_size,
        )
    };
    if rc <= 0 {
        return None;
    }
    let rss_kib = task_info.pti_resident_size / 1024;

    let fd_bytes = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDLISTFDS,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    let fds = if fd_bytes > 0 {
        let mut buf = vec![0u8; fd_bytes as usize];
        let got = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDLISTFDS,
                0,
                buf.as_mut_ptr().cast(),
                fd_bytes,
            )
        };
        if got > 0 {
            (got as usize / std::mem::size_of::<libc::proc_fdinfo>()) as u64
        } else {
            0
        }
    } else {
        0
    };
    Some((fds, rss_kib))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn sample_proc_metrics(_pid: u32) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_handles_seconds_minutes_hours_and_rejects_bad() {
        assert_eq!(parse_duration("20s").unwrap(), Duration::from_secs(20));
        assert_eq!(parse_duration("10m").unwrap(), Duration::from_secs(600));
        assert_eq!(parse_duration("6h").unwrap(), Duration::from_secs(6 * 3600));
        assert_eq!(parse_duration("72h").unwrap(), Duration::from_secs(72 * 3600));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("10d").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn validate_disk_full_dir_rejects_missing_non_empty_and_same_fs() {
        let base = std::env::temp_dir().join(format!("arborsync-df-val-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let out = base.join("out");
        let missing = base.join("missing");
        assert!(validate_disk_full_dir(&missing, &out).is_err());

        let not_dir = base.join("file");
        fs::write(&not_dir, b"x").unwrap();
        assert!(validate_disk_full_dir(&not_dir, &out).is_err());

        let non_empty = base.join("non_empty");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("item"), b"1").unwrap();
        assert!(validate_disk_full_dir(&non_empty, &out).is_err());

        // Same filesystem as --out must fail st_dev check.
        let empty_same_fs = base.join("empty_same_fs");
        fs::create_dir_all(&empty_same_fs).unwrap();
        let err = validate_disk_full_dir(&empty_same_fs, &out).unwrap_err();
        assert!(
            err.to_string().contains("same filesystem"),
            "expected same filesystem error, got {err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sample_proc_metrics_reads_self_pid() {
        let (fds, rss_kib) = sample_proc_metrics(std::process::id()).expect("self metrics");
        assert!(fds >= 3, "expected at least stdin/stdout/stderr, got {fds}");
        assert!(rss_kib > 0, "expected non-zero rss_kib");
    }

    #[test]
    fn soak_artifact_round_trips_json_with_all_fault_actions() {
        let artifact = SoakArtifact {
            format: SOAK_ARTIFACT_FORMAT.into(),
            seed: 42,
            slaves: 2,
            baseline: vec![BaselineFile {
                path: "f00.bin".into(),
                content_seed: 7,
                len: 1024,
            }],
            actions: vec![
                SoakAction::Put {
                    actor: "master".into(),
                    path: "f01.bin".into(),
                    content_seed: 9,
                    len: 2048,
                },
                SoakAction::KillMaster {
                    restart_delay_ms: 250,
                },
                SoakAction::KillSlave {
                    slave: 1,
                    restart_delay_ms: 300,
                },
                SoakAction::Pause {
                    slave: 0,
                    secs: 35,
                    during: vec![],
                },
                SoakAction::NetDrop {
                    slave: 1,
                    secs: 10,
                    during: vec![],
                },
                SoakAction::DiskFull {
                    secs: 30,
                    mode: DiskFullMode::Hard,
                    during: vec![],
                },
                SoakAction::IndexReset {
                    target: ResetTarget::Master,
                },
                SoakAction::IndexReset {
                    target: ResetTarget::Slave(0),
                },
            ],
        };
        let bytes = serde_json::to_vec(&artifact).unwrap();
        let parsed = SoakArtifact::parse_if_soak(&bytes).unwrap().unwrap();
        assert_eq!(parsed, artifact);
        assert!(parsed.uses_disk_full());
    }
}
