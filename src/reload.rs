use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::thread::JoinHandle;
use std::time::Duration;

use notify::{Event, EventKind, RecursiveMode};
use notify_debouncer_full::new_debouncer;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(100);

pub struct ReloadTrigger {
    hangup: Signal,
    cfg_rx: UnboundedReceiver<()>,
    handle: Option<JoinHandle<()>>,
}

impl ReloadTrigger {
    pub fn new(path: PathBuf) -> anyhow::Result<Self> {
        let (mut trigger, handle) = Self::new_with_handle(path)?;
        trigger.handle = Some(handle);
        Ok(trigger)
    }

    fn new_with_handle(path: PathBuf) -> anyhow::Result<(Self, JoinHandle<()>)> {
        let hangup = signal(SignalKind::hangup())?;
        let (cfg_tx, cfg_rx) = unbounded_channel();
        let handle = spawn_config_watch(path, cfg_tx);
        Ok((
            Self {
                hangup,
                cfg_rx,
                handle: None,
            },
            handle,
        ))
    }

    pub async fn next(&mut self) {
        tokio::select! {
            _ = self.hangup.recv() => {}
            Some(()) = self.cfg_rx.recv() => {}
        }
    }

    pub fn stop(self) {
        let Self {
            hangup: _,
            cfg_rx,
            handle,
        } = self;
        drop(cfg_rx);
        if let Some(handle) = handle {
            if let Err(err) = handle.join() {
                log::warn!("config reload watch thread panicked: {err:?}");
            }
        }
    }
}

pub fn apply_file_log_level(level: &str) {
    if crate::has_env_log_override() {
        return;
    }
    if let Some(filter) = arborsync_core::log_level_filter(level) {
        log::set_max_level(filter);
    }
}

pub fn spawn_config_watch(path: PathBuf, tx: UnboundedSender<()>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut delay = config_watch_backoff(Duration::ZERO);
        loop {
            if tx.is_closed() {
                return;
            }
            match watch_config(&path, &tx) {
                Ok(()) => {
                    if !tx.is_closed() {
                        log::warn!("config watch stopped");
                    }
                    return;
                }
                Err(err) => {
                    if tx.is_closed() {
                        return;
                    }
                    log::warn!(
                        "config watch setup failed: {err}; retrying in {}ms",
                        delay.as_millis()
                    );
                    if sleep_or_closed(delay, &tx) {
                        return;
                    }
                    delay = config_watch_backoff(delay);
                }
            }
        }
    })
}

/// Sleep up to `delay`, returning `true` early if the reload receiver has been dropped.
fn sleep_or_closed(delay: Duration, tx: &UnboundedSender<()>) -> bool {
    const STEP: Duration = Duration::from_millis(50);
    let mut remaining = delay;
    while !remaining.is_zero() {
        if tx.is_closed() {
            return true;
        }
        let chunk = remaining.min(STEP);
        std::thread::sleep(chunk);
        remaining = remaining.saturating_sub(chunk);
    }
    tx.is_closed()
}

/// Backoff for a failed config-watch setup. Starts at 200 ms, doubles, caps at 30 s.
fn config_watch_backoff(prev: Duration) -> Duration {
    const INITIAL: Duration = Duration::from_millis(200);
    const MAX: Duration = Duration::from_secs(30);
    if prev.is_zero() {
        INITIAL
    } else {
        prev.saturating_mul(2).min(MAX)
    }
}

/// Resolve the directory to watch and target filename for a config file path.
/// Normalizes bare filenames (whose `Path::parent()` is `Some("")`) to `.`.
fn resolve_watch_target(path: &Path) -> anyhow::Result<(PathBuf, OsString)> {
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("config path {} has no file name", path.display()))?
        .to_owned();
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parent, file_name))
}

/// Decide whether a filesystem event should trigger a config reload.
/// Ignores access and other non-mutating events so reading the config does not self-trigger.
fn should_reload(event: &Event, target_name: &OsStr) -> bool {
    let is_change = matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    );
    is_change
        && event
            .paths
            .iter()
            .any(|path| path.file_name() == Some(target_name))
}

fn watch_config(path: &Path, tx: &UnboundedSender<()>) -> anyhow::Result<()> {
    let (parent, file_name) = resolve_watch_target(path)?;
    let (notify_tx, rx) = std::sync::mpsc::channel();
    let mut debouncer = new_debouncer(Duration::from_millis(200), None, notify_tx)?;
    debouncer.watch(&parent, RecursiveMode::NonRecursive)?;
    loop {
        if tx.is_closed() {
            return Ok(());
        }
        match rx.recv_timeout(WATCH_POLL_INTERVAL) {
            Ok(Ok(events)) => {
                if events.iter().any(|event| should_reload(event, &file_name))
                    && tx.send(()).is_err()
                {
                    return Ok(());
                }
            }
            Ok(Err(errs)) => log::warn!("config watch: {errs:?}"),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{
        AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RemoveKind, RenameMode,
    };
    use std::fs;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    fn make_event(kind: EventKind, paths: &[&str]) -> Event {
        let mut event = Event::new(kind);
        for path in paths {
            event = event.add_path(PathBuf::from(path));
        }
        event
    }

    fn wait_for_exit(handle: JoinHandle<()>, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            handle.is_finished(),
            "watcher thread did not exit within {}ms",
            timeout.as_millis()
        );
        handle.join().unwrap();
    }

    #[test]
    fn access_and_other_events_do_not_trigger_reload() {
        let target = OsStr::new("master.toml");
        for kind in [
            EventKind::Access(AccessKind::Open(AccessMode::Read)),
            EventKind::Access(AccessKind::Close(AccessMode::Read)),
            EventKind::Access(AccessKind::Any),
            EventKind::Other,
        ] {
            let ev = make_event(kind, &["/etc/arborsync/master.toml"]);
            assert!(
                !should_reload(&ev, target),
                "event kind {kind:?} must not trigger reload"
            );
        }
    }

    #[test]
    fn change_events_trigger_only_for_target_filename() {
        let target = OsStr::new("master.toml");
        let matching = [
            make_event(
                EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                &["/etc/arborsync/master.toml"],
            ),
            make_event(
                EventKind::Create(CreateKind::File),
                &["/etc/arborsync/master.toml"],
            ),
            make_event(
                EventKind::Remove(RemoveKind::File),
                &["/etc/arborsync/master.toml"],
            ),
            make_event(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &[
                    "/etc/arborsync/.master.toml.tmp",
                    "/etc/arborsync/master.toml",
                ],
            ),
            make_event(
                EventKind::Modify(ModifyKind::Name(RenameMode::To)),
                &["/etc/arborsync/master.toml"],
            ),
        ];
        for ev in &matching {
            assert!(
                should_reload(ev, target),
                "expected {ev:?} to trigger reload"
            );
        }

        let unrelated = [
            make_event(
                EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                &["/etc/arborsync/other.toml"],
            ),
            make_event(
                EventKind::Create(CreateKind::File),
                &["/etc/arborsync/other.toml"],
            ),
            make_event(
                EventKind::Remove(RemoveKind::File),
                &["/etc/arborsync/other.toml"],
            ),
            make_event(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &["/etc/arborsync/.other.tmp", "/etc/arborsync/other.toml"],
            ),
        ];
        for ev in &unrelated {
            assert!(
                !should_reload(ev, target),
                "unrelated event {ev:?} must not trigger reload"
            );
        }
    }

    #[test]
    fn resolve_watch_target_normalizes_bare_filename() {
        let (dir, name) = resolve_watch_target(Path::new("master.toml")).unwrap();
        assert_eq!(dir, Path::new("."));
        assert_eq!(name, OsStr::new("master.toml"));

        let (dir, name) = resolve_watch_target(Path::new("./master.toml")).unwrap();
        assert_eq!(dir, Path::new("."));
        assert_eq!(name, OsStr::new("master.toml"));

        let (dir, name) = resolve_watch_target(Path::new("/etc/arborsync/master.toml")).unwrap();
        assert_eq!(dir, Path::new("/etc/arborsync"));
        assert_eq!(name, OsStr::new("master.toml"));

        let (dir, name) = resolve_watch_target(Path::new("/master.toml")).unwrap();
        assert_eq!(dir, Path::new("/"));
        assert_eq!(name, OsStr::new("master.toml"));

        assert!(resolve_watch_target(Path::new("")).is_err());
        assert!(resolve_watch_target(Path::new("/")).is_err());
    }

    #[tokio::test]
    async fn dropping_reload_trigger_stops_watcher_thread() {
        let _guard = crate::watch::tests::LIVE_WATCH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("master.toml");
        fs::write(&cfg, "v1\n").unwrap();

        let (trigger, handle) = ReloadTrigger::new_with_handle(cfg).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(trigger);

        wait_for_exit(handle, Duration::from_secs(15));
    }

    #[test]
    fn dropping_receiver_stops_retrying_watcher_thread() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("missing").join("master.toml");
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = spawn_config_watch(cfg, tx);

        std::thread::sleep(Duration::from_millis(50));
        drop(rx);

        wait_for_exit(handle, Duration::from_secs(2));
    }

    #[test]
    fn config_watch_backoff_doubles_then_caps() {
        let first = config_watch_backoff(Duration::ZERO);
        assert_eq!(first, Duration::from_millis(200));
        let second = config_watch_backoff(first);
        assert_eq!(second, Duration::from_millis(400));
        let mut delay = Duration::from_secs(20);
        delay = config_watch_backoff(delay);
        assert_eq!(delay, Duration::from_secs(30));
        assert_eq!(config_watch_backoff(delay), Duration::from_secs(30));
    }

    #[test]
    fn config_watch_retries_until_parent_exists() {
        let _guard = crate::watch::tests::LIVE_WATCH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("later");
        let cfg = parent.join("cfg.toml");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = spawn_config_watch(cfg.clone(), tx);

        // First setups fail: parent is missing. Create it after the first backoff window.
        std::thread::sleep(Duration::from_millis(250));
        fs::create_dir_all(&parent).unwrap();
        fs::write(&cfg, "v1\n").unwrap();

        // Wait for a successful arm, then rewrite so notify fires.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut armed = false;
        let mut last_touch = Instant::now() - Duration::from_secs(1);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            // Space touches past the 200ms debounce window so rewrites never starve the debouncer.
            if last_touch.elapsed() >= Duration::from_millis(400) {
                fs::write(&cfg, format!("v{}\n", Instant::now().elapsed().as_millis())).unwrap();
                last_touch = Instant::now();
            }
            match rx.try_recv() {
                Ok(()) => {
                    armed = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    panic!("config watch sender dropped before delivering an event")
                }
            }
        }
        assert!(
            armed,
            "expected a config-change event after the parent appeared and the watch retried"
        );

        drop(rx);
        wait_for_exit(handle, Duration::from_secs(15));
    }
}
