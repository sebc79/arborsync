use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::CanonicalPath;
use arborsync_core::watch::{LocalEvent, WatchEvent, WatchKind, to_local_events};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode};
use notify_debouncer_full::{DebounceEventResult, new_debouncer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchCommand {
    Stop,
    Restart,
}

enum WatchSignal {
    Events {
        generation: u64,
        result: DebounceEventResult,
    },
    Command(WatchCommand),
}

struct WatchHandleInner {
    tx: mpsc::Sender<WatchSignal>,
}

impl Drop for WatchHandleInner {
    fn drop(&mut self) {
        let _ = self.tx.send(WatchSignal::Command(WatchCommand::Stop));
    }
}

/// Wakeable control handle for a [`run_watch_loop`] worker thread.
///
/// Dropping the last handle automatically sends [`WatchCommand::Stop`].
#[derive(Clone)]
pub struct WatchHandle {
    inner: Arc<WatchHandleInner>,
}

impl WatchHandle {
    pub fn stop(&self) {
        let _ = self.inner.tx.send(WatchSignal::Command(WatchCommand::Stop));
    }

    pub fn restart(&self) {
        let _ = self
            .inner
            .tx
            .send(WatchSignal::Command(WatchCommand::Restart));
    }
}

pub struct WatchControl {
    tx: mpsc::Sender<WatchSignal>,
    rx: mpsc::Receiver<WatchSignal>,
    generation: u64,
}

impl WatchControl {
    pub fn wait_backoff(&mut self, delay: Duration) -> Option<WatchCommand> {
        let deadline = Instant::now() + delay;
        loop {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return None;
            }
            match self.rx.recv_timeout(remain) {
                Ok(WatchSignal::Command(cmd)) => return Some(cmd),
                Ok(WatchSignal::Events { .. }) => continue,
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => return Some(WatchCommand::Stop),
            }
        }
    }

    fn drain_pending_command(&mut self) -> Option<WatchCommand> {
        loop {
            match self.rx.try_recv() {
                Ok(WatchSignal::Command(cmd)) => return Some(cmd),
                Ok(WatchSignal::Events { .. }) => continue,
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => return Some(WatchCommand::Stop),
            }
        }
    }
}

pub fn watch_channel() -> (WatchHandle, WatchControl) {
    let (tx, rx) = mpsc::channel();
    let handle = WatchHandle {
        inner: Arc::new(WatchHandleInner { tx: tx.clone() }),
    };
    let control = WatchControl {
        tx,
        rx,
        generation: 0,
    };
    (handle, control)
}

fn next_error_backoff(prev: Duration) -> Duration {
    const INITIAL: Duration = Duration::from_millis(200);
    const MAX: Duration = Duration::from_secs(10);
    if prev.is_zero() {
        INITIAL
    } else {
        prev.saturating_mul(2).min(MAX)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_watch_loop(
    root: &Path,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    err_label: &str,
    control: &mut WatchControl,
    map_path: impl FnMut(&Path) -> Option<CanonicalPath>,
    on_events: impl FnMut(Vec<LocalEvent>) -> anyhow::Result<()>,
    mut on_rescan: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<WatchCommand> {
    if let Some(cmd) = control.drain_pending_command() {
        return Ok(cmd);
    }
    control.generation = control.generation.wrapping_add(1);
    let current_gen = control.generation;
    let event_tx = control.tx.clone();
    let mut debouncer = new_debouncer(debounce, None, move |result: DebounceEventResult| {
        let _ = event_tx.send(WatchSignal::Events {
            generation: current_gen,
            result,
        });
    })?;
    debouncer
        .watch(root, RecursiveMode::Recursive)
        .with_context(|| format!("watch {}", root.display()))?;
    if rescan_on_arm {
        on_rescan()?;
    }
    run_signal_loop(
        control,
        current_gen,
        rescan_every,
        err_label,
        map_path,
        on_events,
        on_rescan,
    )
}

fn run_signal_loop(
    control: &mut WatchControl,
    current_gen: u64,
    rescan_every: Duration,
    err_label: &str,
    mut map_path: impl FnMut(&Path) -> Option<CanonicalPath>,
    mut on_events: impl FnMut(Vec<LocalEvent>) -> anyhow::Result<()>,
    mut on_rescan: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<WatchCommand> {
    let mut next_rescan = Instant::now() + rescan_every;
    let mut error_backoff = Duration::ZERO;
    loop {
        let now = Instant::now();
        if now >= next_rescan {
            on_rescan()?;
            next_rescan = Instant::now() + rescan_every;
            continue;
        }
        let wait = next_rescan.saturating_duration_since(now);
        match control.rx.recv_timeout(wait) {
            Ok(WatchSignal::Command(cmd)) => return Ok(cmd),
            Ok(WatchSignal::Events { generation, result }) => {
                if generation != current_gen {
                    continue;
                }
                match result {
                    Ok(events) => {
                        error_backoff = Duration::ZERO;
                        let (need_rescan, mapped) = classify(events);
                        if need_rescan {
                            on_rescan()?;
                            next_rescan = Instant::now() + rescan_every;
                        }
                        let batch = to_local_events(mapped, &mut map_path);
                        if !batch.is_empty() {
                            on_events(batch)?;
                        }
                        if Instant::now() >= next_rescan {
                            on_rescan()?;
                            next_rescan = Instant::now() + rescan_every;
                        }
                    }
                    Err(errs) => {
                        log::warn!("{err_label}: {errs:?}");
                        on_rescan()?;
                        next_rescan = Instant::now() + rescan_every;
                        error_backoff = next_error_backoff(error_backoff);
                        if let Some(cmd) = control.wait_backoff(error_backoff) {
                            return Ok(cmd);
                        }
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                on_rescan()?;
                next_rescan = Instant::now() + rescan_every;
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(WatchCommand::Stop),
        }
    }
}

pub fn classify(
    events: impl IntoIterator<Item = impl std::ops::Deref<Target = Event>>,
) -> (bool, Vec<WatchEvent>) {
    let mut need_rescan = false;
    let mut mapped = Vec::new();
    for event in events {
        let event = &*event;
        if event.need_rescan() {
            need_rescan = true;
            continue;
        }
        if let Some(watch) = from_notify(event) {
            mapped.push(watch);
        }
    }
    (need_rescan, mapped)
}

pub fn from_notify(event: &Event) -> Option<WatchEvent> {
    if event.need_rescan() {
        return None;
    }
    let path = event.paths.first()?.clone();
    let kind = match event.kind {
        EventKind::Create(_) => WatchKind::Create,
        EventKind::Modify(ModifyKind::Data(_)) => WatchKind::Write,
        EventKind::Modify(ModifyKind::Metadata(_)) => WatchKind::Metadata,
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => WatchKind::Rename {
            to: event.paths.get(1).cloned(),
        },
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => WatchKind::Rename { to: None },
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => WatchKind::Create,
        EventKind::Modify(ModifyKind::Name(RenameMode::Any | RenameMode::Other)) => {
            if event.paths.len() >= 2 {
                WatchKind::Rename {
                    to: event.paths.get(1).cloned(),
                }
            } else {
                WatchKind::Write
            }
        }
        EventKind::Remove(_) => WatchKind::Remove,
        EventKind::Modify(ModifyKind::Any | ModifyKind::Other) | EventKind::Any => WatchKind::Write,
        EventKind::Access(_) | EventKind::Other => return None,
    };
    Some(WatchEvent { path, kind })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use notify::event::{CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind, RenameMode};
    use notify::{Event, EventKind, RecursiveMode};
    use notify_debouncer_full::new_debouncer;

    use super::{classify, from_notify};
    use arborsync_core::master::MemoryContent;
    use arborsync_core::meta::hash_bytes;
    use arborsync_core::path::local_to_canonical;
    use arborsync_core::protocol::ProtocolMessage;
    use arborsync_core::test_support::{SyncSandbox, alice_slave, p};
    use arborsync_core::watch::{WatchKind, to_local_events};

    fn event(kind: EventKind, paths: &[&str]) -> Event {
        let mut event = Event::new(kind);
        for path in paths {
            event = event.add_path(PathBuf::from(path));
        }
        event
    }

    #[test]
    fn maps_notify_kinds() {
        let create = from_notify(&event(EventKind::Create(CreateKind::File), &["/a"])).unwrap();
        assert_eq!(create.path, PathBuf::from("/a"));
        assert_eq!(create.kind, WatchKind::Create);

        let write = from_notify(&event(
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            &["/w"],
        ))
        .unwrap();
        assert_eq!(write.kind, WatchKind::Write);

        let meta = from_notify(&event(
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Permissions)),
            &["/m"],
        ))
        .unwrap();
        assert_eq!(meta.kind, WatchKind::Metadata);

        let both = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &["/old", "/new"],
        ))
        .unwrap();
        assert_eq!(both.path, PathBuf::from("/old"));
        assert_eq!(
            both.kind,
            WatchKind::Rename {
                to: Some(PathBuf::from("/new"))
            }
        );

        let from_only = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::From)),
            &["/old"],
        ))
        .unwrap();
        assert_eq!(from_only.kind, WatchKind::Rename { to: None });

        let to_only = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::To)),
            &["/new"],
        ))
        .unwrap();
        assert_eq!(to_only.kind, WatchKind::Create);

        let any_pair = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            &["/old", "/new"],
        ))
        .unwrap();
        assert_eq!(
            any_pair.kind,
            WatchKind::Rename {
                to: Some(PathBuf::from("/new"))
            }
        );

        let any_one = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            &["/x"],
        ))
        .unwrap();
        assert_eq!(any_one.kind, WatchKind::Write);

        let remove = from_notify(&event(EventKind::Remove(RemoveKind::File), &["/gone"])).unwrap();
        assert_eq!(remove.kind, WatchKind::Remove);

        let any = from_notify(&event(EventKind::Any, &["/q"])).unwrap();
        assert_eq!(any.kind, WatchKind::Write);

        assert!(
            from_notify(&event(
                EventKind::Access(notify::event::AccessKind::Any),
                &["/a"]
            ))
            .is_none()
        );
        assert!(from_notify(&event(EventKind::Other, &["/a"])).is_none());
    }

    #[test]
    fn notify_thread_announces_file_written_after_arm() {
        let sandbox = SyncSandbox::new();
        let mut slave = alice_slave(&sandbox, MemoryContent::new());
        let checkout = slave
            .checkout_local("src")
            .expect("src checkout")
            .to_path_buf();
        let central = p("/src");

        let (tx, rx) = mpsc::channel();
        let mut debouncer = new_debouncer(Duration::from_millis(200), None, tx).expect("debouncer");
        debouncer
            .watch(&checkout, RecursiveMode::Recursive)
            .expect("watch armed");

        let live = checkout.join("hello.txt");
        fs::write(&live, b"notify-hello").expect("write after arm");

        let deadline = Instant::now() + Duration::from_secs(4);
        let mut announced = None;
        while Instant::now() < deadline {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Ok(events)) => {
                    let (_need_rescan, mapped) = classify(events);
                    let locals = to_local_events(mapped, |host| {
                        local_to_canonical(&checkout, &central, host).ok()
                    });
                    for event in locals {
                        for msg in slave
                            .note_local("src", event)
                            .expect("note_local after notify")
                        {
                            if let ProtocolMessage::FileAnnounce { path, new, .. } = msg {
                                if path.as_str() == "/src/hello.txt" {
                                    announced = Some(new.content_hash);
                                }
                            }
                        }
                    }
                    if announced.is_some() {
                        break;
                    }
                }
                Ok(Err(errs)) => panic!("watch errors after writing hello.txt: {errs:?}"),
                Err(_) => break,
            }
        }

        assert_eq!(
            announced,
            Some(hash_bytes(b"notify-hello")),
            "notify + note_local should FileAnnounce /src/hello.txt"
        );
    }

    #[test]
    fn watch_handle_stop_wakes_loop_promptly_below_long_rescan() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let (handle, mut control) = super::watch_channel();

        let thread = std::thread::spawn(move || {
            super::run_watch_loop(
                &root,
                Duration::from_millis(50),
                Duration::from_secs(3600),
                false,
                "test watch",
                &mut control,
                |_| None,
                |_| Ok(()),
                || Ok(()),
            )
        });

        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        handle.stop();
        let exit = thread.join().unwrap().unwrap();
        let elapsed = started.elapsed();

        assert_eq!(exit, super::WatchCommand::Stop);
        assert!(
            elapsed < Duration::from_secs(1),
            "WatchHandle::stop took {elapsed:?}, expected prompt wakeup well below 3600s rescan_every"
        );
    }

    #[test]
    fn fixed_rescan_deadline_fires_despite_continuous_events() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use notify_debouncer_full::DebouncedEvent;

        let (handle, mut control) = super::watch_channel();
        let event_tx = control.tx.clone();
        let keep_sending = Arc::new(AtomicBool::new(true));
        let keep_sending_bg = Arc::clone(&keep_sending);

        // Continuously feed events every 15ms while rescan_every is 100ms.
        // Without a fixed deadline, recv_timeout would reset on every event and starve rescans.
        let producer = std::thread::spawn(move || {
            while keep_sending_bg.load(Ordering::Relaxed) {
                let ev = DebouncedEvent::new(
                    event(
                        EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                        &["/root/busy.txt"],
                    ),
                    Instant::now(),
                );
                if event_tx
                    .send(super::WatchSignal::Events {
                        generation: 1,
                        result: Ok(vec![ev]),
                    })
                    .is_err()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        });

        let rescans = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(AtomicUsize::new(0));
        let rescans_loop = Arc::clone(&rescans);
        let events_loop = Arc::clone(&events);
        let stop_handle = handle.clone();

        let started = Instant::now();
        let exit = super::run_signal_loop(
            &mut control,
            1,
            Duration::from_millis(100),
            "test watch",
            |path| {
                path.strip_prefix("/root")
                    .ok()
                    .and_then(|rel| arborsync_core::CanonicalPath::parse(&format!("/{}", rel.display())).ok())
            },
            |batch| {
                events_loop.fetch_add(batch.len(), Ordering::Relaxed);
                Ok(())
            },
            || {
                if rescans_loop.fetch_add(1, Ordering::Relaxed) + 1 >= 2 {
                    stop_handle.stop();
                }
                Ok(())
            },
        )
        .unwrap();

        keep_sending.store(false, Ordering::Relaxed);
        producer.join().unwrap();

        assert_eq!(exit, super::WatchCommand::Stop);
        assert!(
            rescans.load(Ordering::Relaxed) >= 2,
            "expected at least 2 periodic rescans under steady events, got {}",
            rescans.load(Ordering::Relaxed)
        );
        assert!(
            events.load(Ordering::Relaxed) >= 3,
            "expected steady events to be processed alongside rescans, got {}",
            events.load(Ordering::Relaxed)
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "periodic rescans took too long ({:?}) under steady event stream",
            started.elapsed()
        );
    }
}
