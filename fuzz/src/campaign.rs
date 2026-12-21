use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::oracle::{self, Intent, judge, project};
use crate::schedule::{Actor, Bin, Schedule, Step};
use crate::soak::{SoakArtifact, replay_soak_artifact};
use crate::types::{Finding, Fingerprint, HarnessError, Verdict};
use crate::world::{Boot, FreezeToken, Wait, World, WorldOptions, reap_abandoned};

pub(crate) enum Shrink {
    On,
    Off,
}

pub(crate) struct Drive {
    #[cfg(test)]
    pub intent: Intent,
    #[cfg(test)]
    pub observed: Option<oracle::Observed>,
    pub finding: Option<Finding>,
    pub steps_ran: usize,
}

impl Drive {
    fn finish(
        intent: Intent,
        observed: Option<oracle::Observed>,
        finding: Option<Finding>,
        steps_ran: usize,
    ) -> Self {
        #[cfg(not(test))]
        {
            drop(intent);
            drop(observed);
        }
        Self {
            #[cfg(test)]
            intent,
            #[cfg(test)]
            observed,
            finding,
            steps_ran,
        }
    }
}

pub(crate) fn drive(world: &mut World, schedule: &Schedule) -> Result<Drive, HarnessError> {
    let mut intent = Intent::new(world.layout());
    intent.set_yard(world.yard());
    let mut tokens: HashMap<Actor, FreezeToken> = HashMap::new();
    let mut observed = None;
    let mut epoch = 0u32;
    for (index, step) in schedule.steps().iter().enumerate() {
        let steps_ran = index + 1;
        match step {
            Step::Freeze(actor) => {
                let token = world.freeze(*actor)?;
                tokens.insert(*actor, token);
                intent.push(oracle::Event::Freeze(*actor));
            }
            Step::Thaw(actor) => {
                let token = tokens.remove(actor).ok_or_else(|| {
                    HarnessError::Sandbox(format!("{} has no freeze token", actor.label()))
                })?;
                world.thaw(token)?;
                intent.push(oracle::Event::Thaw(*actor));
            }
            Step::Disk(op) => {
                let token = tokens.get(&op.actor()).ok_or_else(|| {
                    HarnessError::Sandbox(format!("{} is not frozen", op.actor().label()))
                })?;
                let snap = world.apply(token, op)?;
                intent.push(oracle::Event::Disk {
                    op: op.clone(),
                    snap,
                });
            }
            Step::World(op) => match world.probe(op)? {
                Boot::Up => intent.push(oracle::Event::World(op.clone())),
                Boot::Failed(found) => {
                    return Ok(Drive::finish(intent, observed, Some(found), steps_ran));
                }
            },
            Step::Quiesce => match world.wait_idle()? {
                Wait::Idle(_) => intent.push(oracle::Event::Quiesce),
                Wait::Failed(found) => {
                    return Ok(Drive::finish(intent, observed, Some(found), steps_ran));
                }
            },
            Step::Settle => match world.wait_idle()? {
                Wait::Failed(found) => {
                    return Ok(Drive::finish(intent, observed, Some(found), steps_ran));
                }
                Wait::Idle(obs) => {
                    intent.push(oracle::Event::Settle);
                    world.seal_epoch(epoch)?;
                    epoch += 1;
                    let projection = project(&intent);
                    if let Some(found) = judge(&projection, &obs) {
                        return Ok(Drive::finish(intent, Some(obs), Some(found), steps_ran));
                    }
                    observed = Some(obs);
                }
            },
        }
    }
    Ok(Drive::finish(
        intent,
        observed,
        None,
        schedule.steps().len(),
    ))
}

enum Run {
    Clean,
    Found { found: Finding, ran: Schedule },
}

pub(crate) fn execute_with(
    bin: &Bin,
    schedule: Schedule,
    shrink: Shrink,
) -> Result<Verdict, HarnessError> {
    let outcome = run_once(bin, &schedule)?;
    match outcome {
        Run::Clean => Ok(Verdict::Clean),
        Run::Found { found, ran } => {
            let ran = if matches!(shrink, Shrink::On) {
                shrink_to(bin, ran, found.fingerprint())?
            } else {
                ran
            };
            let artifact = write_artifact(&ran, &found)?;
            Ok(Verdict::Finding { found, artifact })
        }
    }
}

pub fn execute(bin: &Bin, schedule: Schedule) -> Result<Verdict, HarnessError> {
    execute_with(bin, schedule, Shrink::On)
}

pub fn replay(bin: &Bin, artifact: &Path) -> Result<Verdict, HarnessError> {
    replay_with(bin, artifact, None)
}

pub fn replay_with(
    bin: &Bin,
    artifact: &Path,
    disk_full_dir: Option<&Path>,
) -> Result<Verdict, HarnessError> {
    let bytes = std::fs::read(artifact).map_err(|err| {
        HarnessError::Artifact(format!("read {}: {err}", artifact.display()))
    })?;
    if let Some(parsed) = SoakArtifact::parse_if_soak(&bytes) {
        return replay_soak_artifact(bin, &parsed?, disk_full_dir);
    }
    let schedule = Schedule::from_bytes(&bytes)?;
    if schedule.uses_disk_full() && disk_full_dir.is_none() {
        return Err(HarnessError::Limits(
            "schedule contains DiskFull; pass --disk-full-dir DIR to replay it".into(),
        ));
    }
    execute_with_opts(bin, schedule, Shrink::Off, disk_full_dir)
}

fn execute_with_opts(
    bin: &Bin,
    schedule: Schedule,
    shrink: Shrink,
    disk_full_dir: Option<&Path>,
) -> Result<Verdict, HarnessError> {
    let outcome = run_once_with(bin, &schedule, disk_full_dir)?;
    match outcome {
        Run::Clean => Ok(Verdict::Clean),
        Run::Found { found, ran } => {
            let ran = if matches!(shrink, Shrink::On) {
                shrink_to(bin, ran, found.fingerprint())?
            } else {
                ran
            };
            let artifact = write_artifact(&ran, &found)?;
            Ok(Verdict::Finding { found, artifact })
        }
    }
}

fn run_once(bin: &Bin, schedule: &Schedule) -> Result<Run, HarnessError> {
    run_once_with(bin, schedule, None)
}

fn run_once_with(
    bin: &Bin,
    schedule: &Schedule,
    disk_full_dir: Option<&Path>,
) -> Result<Run, HarnessError> {
    reap_abandoned()?;
    let opts = WorldOptions {
        use_tcp_proxy: schedule.needs_tcp_proxy(),
        disk_full_dir: disk_full_dir.map(Path::to_path_buf),
        ignore_patterns: Vec::new(),
        max_connection_attempts_per_minute: if schedule.needs_tcp_proxy() {
            Some(600)
        } else {
            None
        },
    };
    let mut world = World::claim_with(bin, schedule.layout(), opts)?;
    match world.spawn()? {
        Boot::Failed(found) => {
            world.close();
            return Ok(Run::Found {
                found,
                ran: schedule.clone(),
            });
        }
        Boot::Up => {}
    }
    let driven = drive(&mut world, schedule)?;
    world.close();
    if let Some(found) = driven.finding {
        let ran = schedule
            .prefix(driven.steps_ran)
            .unwrap_or_else(|_| schedule.clone());
        Ok(Run::Found { found, ran })
    } else {
        Ok(Run::Clean)
    }
}

const SHRINK_BUDGET: usize = 6;
static ARTIFACT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn shrink_to(bin: &Bin, schedule: Schedule, fingerprint: Fingerprint) -> Result<Schedule, HarnessError> {
    shrink_with(schedule, fingerprint, |candidate| run_once(bin, candidate))
}

fn shrink_with<F>(
    schedule: Schedule,
    fingerprint: Fingerprint,
    mut runner: F,
) -> Result<Schedule, HarnessError>
where
    F: FnMut(&Schedule) -> Result<Run, HarnessError>,
{
    let mut best = schedule;
    let mut index = 0;
    let mut attempts = 0;
    while index < best.steps().len() && attempts < SHRINK_BUDGET {
        let mut steps = best.steps().to_vec();
        steps.remove(index);
        let Ok(candidate) = Schedule::try_from_parts(best.seed(), best.layout().clone(), steps)
        else {
            index += 1;
            continue;
        };
        attempts += 1;
        match runner(&candidate)? {
            Run::Found { found, .. } if found.fingerprint() == fingerprint => {
                best = candidate;
            }
            _ => index += 1,
        }
    }
    Ok(best)
}

fn artifact_tmp_path(dir: &Path, name: &str) -> PathBuf {
    let seq = ARTIFACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()))
}

fn write_artifact(schedule: &Schedule, found: &Finding) -> Result<PathBuf, HarnessError> {
    write_artifact_in(Path::new("findings"), schedule, found)
}

fn write_artifact_in(
    dir: &Path,
    schedule: &Schedule,
    found: &Finding,
) -> Result<PathBuf, HarnessError> {
    std::fs::create_dir_all(dir).map_err(|err| HarnessError::Io(err.to_string()))?;
    let name = format!("{}-{}.json", found.kind(), schedule.seed());
    let final_path = dir.join(&name);
    let bytes = schedule.to_bytes();
    let (tmp, mut file) = loop {
        let tmp = artifact_tmp_path(dir, &name);
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(HarnessError::Io(err.to_string())),
        }
    };
    if let Err(err) = file.write_all(&bytes) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(HarnessError::Io(err.to_string()));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, &final_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(HarnessError::Io(err.to_string()));
    }
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::*;
    use crate::oracle::{judge, project};
    use crate::schedule::{
        Actor, DiskOp, Layout, Limits, MtimeNs, RelPath, Schedule, SlaveIx, Step, UnixMode, WorldOp,
    };
    use crate::world::{Boot, World};

    static CWD: Mutex<()> = Mutex::new(());

    struct RestoreDir(PathBuf);
    impl Drop for RestoreDir {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    fn arborsync() -> Bin {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/debug/arborsync");
        Bin::new(path).expect("target/debug/arborsync")
    }

    fn hello_path() -> RelPath {
        RelPath::new(vec!["hello.txt".into()]).unwrap()
    }

    fn put_hello() -> DiskOp {
        DiskOp::Put {
            actor: Actor::Master,
            path: hello_path(),
            bytes: b"hello".to_vec(),
            mode: UnixMode::new(0o644).unwrap(),
            mtime: MtimeNs::new(1_700_000_000_000_000_000),
        }
    }

    fn in_temp_cwd() -> (RestoreDir, std::sync::MutexGuard<'static, ()>) {
        let lock = CWD.lock().unwrap_or_else(|err| err.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "arborsync-fuzz-cwd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        (RestoreDir(prev), lock)
    }

    fn run_live_hello(schedule: Schedule) -> Vec<u8> {
        let (_cwd, _lock) = in_temp_cwd();
        let bin = arborsync();
        let mut world = World::claim(&bin, schedule.layout()).unwrap();
        let slave = Actor::Slave(SlaveIx::new(0, Layout::One.slave_count()).unwrap());
        let dump_logs = |world: &World| {
            format!(
                "master:\n{}\nslave:\n{}",
                fs::read_to_string(world.log_path(Actor::Master)).unwrap_or_default(),
                fs::read_to_string(world.log_path(slave)).unwrap_or_default()
            )
        };
        if let Boot::Failed(found) = world.spawn().unwrap() {
            panic!("{found}\n{}", dump_logs(&world));
        }
        let driven = drive(&mut world, &schedule)
            .unwrap_or_else(|err| panic!("{err}\n{}", dump_logs(&world)));
        let bytes = fs::read(world.tree_root(slave).join("hello.txt"))
            .unwrap_or_else(|err| panic!("read hello: {err} finding={:?}\n{}", driven.finding, dump_logs(&world)));
        let projection = project(&driven.intent);
        assert_eq!(
            judge(&projection, driven.observed.as_ref().expect("observed")),
            None,
            "verdict clean"
        );
        assert!(driven.finding.is_none(), "verdict clean");
        world.close();
        bytes
    }

    #[test]
    fn live_put_replicates_hello_before_close() {
        let schedule = Schedule::try_from_parts(
            1,
            Layout::One,
            vec![
                Step::Freeze(Actor::Master),
                Step::Disk(put_hello()),
                Step::Thaw(Actor::Master),
                Step::Settle,
            ],
        )
        .unwrap();
        assert_eq!(run_live_hello(schedule), b"hello");
    }

    #[test]
    fn live_retouch_same_stamp_syncs_new_bytes() {
        let schedule = Schedule::try_from_parts(
            2,
            Layout::One,
            vec![
                Step::Freeze(Actor::Master),
                Step::Disk(put_hello()),
                Step::Thaw(Actor::Master),
                Step::Settle,
                Step::Freeze(Actor::Master),
                Step::Disk(DiskOp::RetouchSameStamp {
                    actor: Actor::Master,
                    path: hello_path(),
                    bytes: b"HELLO".to_vec(),
                }),
                Step::Thaw(Actor::Master),
                Step::Settle,
            ],
        )
        .unwrap();
        assert_eq!(run_live_hello(schedule), b"HELLO");
    }

    #[test]
    fn from_seed_schedule_round_trips_for_the_campaign_shape() {
        let schedule = Schedule::from_seed(1, Limits::new(8, 1).unwrap());
        assert!(schedule.steps().iter().all(|step| {
            !matches!(
                step,
                Step::World(WorldOp::Grammar(_)) | Step::World(WorldOp::BadBulk { .. })
            )
        }));
    }

    #[test]
    fn shrink_budget_only_counts_valid_schedules() {
        // Construct a schedule with 4 freeze/thaw pairs (= 8 steps where removing
        // any single Freeze or Thaw is invalid) followed by a removable Quiesce.
        // Removing any of the first 8 steps fails Schedule::validate(), so none
        // of them may consume the 6-attempt budget; the trailing Quiesce must
        // still be tried and removed!
        let steps = vec![
            Step::Freeze(Actor::Master),
            Step::Thaw(Actor::Master),
            Step::Freeze(Actor::Master),
            Step::Thaw(Actor::Master),
            Step::Freeze(Actor::Master),
            Step::Thaw(Actor::Master),
            Step::Freeze(Actor::Master),
            Step::Thaw(Actor::Master),
            Step::Quiesce,
        ];
        let schedule = Schedule::try_from_parts(42, Layout::One, steps).unwrap();
        let finding = Finding::Crash {
            actor: "master".into(),
            note: "boom".into(),
        };
        let fp = finding.fingerprint();
        let mut ran_count = 0usize;
        let shrunk = shrink_with(schedule, fp, |candidate| {
            ran_count += 1;
            Ok(Run::Found {
                found: finding.clone(),
                ran: candidate.clone(),
            })
        })
        .unwrap();

        assert_eq!(ran_count, 1, "only the single valid candidate should execute");
        assert_eq!(shrunk.steps().len(), 8, "trailing Quiesce must be shrunk away");
        assert!(!shrunk.steps().contains(&Step::Quiesce));
    }

    #[test]
    fn write_artifact_uses_unique_temp_paths_and_leaves_no_tmp() {
        let dir = std::env::temp_dir().join(format!(
            "arborsync-fuzz-artifact-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let t1 = artifact_tmp_path(&dir, "crash-1.json");
        let t2 = artifact_tmp_path(&dir, "crash-1.json");
        assert_ne!(t1, t2, "consecutive artifact temp paths must be unique");
        assert!(
            t1.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(&std::process::id().to_string()),
            "temp filename should include pid"
        );

        let schedule = Schedule::try_from_parts(7, Layout::One, vec![Step::Settle]).unwrap();
        let finding = Finding::Crash {
            actor: "master".into(),
            note: "test".into(),
        };
        let path = write_artifact_in(&dir, &schedule, &finding).unwrap();
        assert!(path.is_file());
        let loaded = Schedule::from_bytes(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(loaded, schedule);
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["crash-7.json".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
