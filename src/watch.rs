use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::{CanonicalPath, CheckoutId, RedbStorage};
use arborsync_core::watch::{LocalEvent, WatchEvent, WatchKind, to_local_events};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode};
use notify_debouncer_full::{DebounceEventResult, new_debouncer};

/// Optional persisted FSEvents cursor for macOS restart catch-up via `sinceWhen`.
#[derive(Clone)]
pub struct FseventsCursor {
    pub store: RedbStorage,
    pub checkout: CheckoutId,
}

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
    #[cfg(target_os = "macos")]
    FsEvents {
        generation: u64,
        need_rescan: bool,
        events: Vec<WatchEvent>,
        max_event_id: Option<u64>,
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
                #[cfg(target_os = "macos")]
                Ok(WatchSignal::FsEvents { .. }) => continue,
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
                #[cfg(target_os = "macos")]
                Ok(WatchSignal::FsEvents { .. }) => continue,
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
    on_rescan: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<WatchCommand> {
    run_watch_loop_with_cursor(
        root,
        debounce,
        rescan_every,
        rescan_on_arm,
        err_label,
        control,
        None,
        map_path,
        on_events,
        on_rescan,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_watch_loop_with_cursor(
    root: &Path,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    err_label: &str,
    control: &mut WatchControl,
    cursor: Option<FseventsCursor>,
    map_path: impl FnMut(&Path) -> Option<CanonicalPath>,
    on_events: impl FnMut(Vec<LocalEvent>) -> anyhow::Result<()>,
    mut on_rescan: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<WatchCommand> {
    if let Some(cmd) = control.drain_pending_command() {
        return Ok(cmd);
    }
    control.generation = control.generation.wrapping_add(1);
    let current_gen = control.generation;

    #[cfg(target_os = "macos")]
    if let Some(cursor) = cursor {
        let saved_id = match cursor.store.get_fsevents_cursor(&cursor.checkout) {
            Ok(id) => id,
            Err(err) => {
                log::warn!("{err_label}: failed reading FSEvents cursor: {err}");
                None
            }
        };
        let current_id = fsevents_macos::current_event_id();
        let (since_when, caught_up) = match saved_id {
            Some(id) if id > 0 && id <= current_id => (id, true),
            _ => (fsevents_macos::SINCE_NOW, false),
        };
        let _stream = fsevents_macos::FsEventsStream::start(
            root,
            since_when,
            debounce,
            current_gen,
            control.tx.clone(),
        )
        .with_context(|| format!("fsevents watch {}", root.display()))?;
        if !caught_up {
            if let Err(err) = cursor.store.set_fsevents_cursor(&cursor.checkout, current_id) {
                log::warn!("{err_label}: failed persisting initial FSEvents cursor: {err}");
            }
            if rescan_on_arm {
                on_rescan()?;
            }
        }
        return run_signal_loop(
            control,
            current_gen,
            rescan_every,
            err_label,
            Some(cursor),
            map_path,
            on_events,
            on_rescan,
        );
    }

    #[cfg(not(target_os = "macos"))]
    let _ = cursor;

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
        None,
        map_path,
        on_events,
        on_rescan,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_signal_loop(
    control: &mut WatchControl,
    current_gen: u64,
    rescan_every: Duration,
    err_label: &str,
    cursor: Option<FseventsCursor>,
    mut map_path: impl FnMut(&Path) -> Option<CanonicalPath>,
    mut on_events: impl FnMut(Vec<LocalEvent>) -> anyhow::Result<()>,
    mut on_rescan: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<WatchCommand> {
    #[cfg(not(target_os = "macos"))]
    let _ = cursor;
    let mut next_rescan = Instant::now() + rescan_every;
    let mut error_backoff = Duration::ZERO;
    #[cfg(target_os = "macos")]
    let mut last_persisted_id: u64 = cursor
        .as_ref()
        .and_then(|c| c.store.get_fsevents_cursor(&c.checkout).ok().flatten())
        .unwrap_or(0);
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
            #[cfg(target_os = "macos")]
            Ok(WatchSignal::FsEvents {
                generation,
                need_rescan,
                events,
                max_event_id,
            }) => {
                if generation != current_gen {
                    continue;
                }
                error_backoff = Duration::ZERO;
                if need_rescan {
                    on_rescan()?;
                    next_rescan = Instant::now() + rescan_every;
                }
                let batch = to_local_events(events, &mut map_path);
                if !batch.is_empty() {
                    on_events(batch)?;
                }
                if let (Some(cursor), Some(event_id)) = (cursor.as_ref(), max_event_id) {
                    if event_id > last_persisted_id {
                        if let Err(err) = cursor.store.set_fsevents_cursor(&cursor.checkout, event_id)
                        {
                            log::warn!("{err_label}: failed persisting FSEvents cursor: {err}");
                        } else {
                            last_persisted_id = event_id;
                        }
                    }
                }
                if Instant::now() >= next_rescan {
                    on_rescan()?;
                    next_rescan = Instant::now() + rescan_every;
                }
            }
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
        mapped.extend(from_notify(event));
    }
    (need_rescan, mapped)
}

pub fn from_notify(event: &Event) -> Vec<WatchEvent> {
    if event.need_rescan() {
        return Vec::new();
    }
    let Some(path) = event.paths.first().cloned() else {
        return Vec::new();
    };
    match event.kind {
        EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            vec![WatchEvent { path, kind: WatchKind::Create }]
        }
        EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Any | ModifyKind::Other)
        | EventKind::Any => vec![WatchEvent { path, kind: WatchKind::Write }],
        EventKind::Modify(ModifyKind::Metadata(_)) => {
            vec![WatchEvent { path, kind: WatchKind::Metadata }]
        }
        EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
            vec![WatchEvent { path, kind: WatchKind::Remove }]
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            let mut out = vec![WatchEvent { path, kind: WatchKind::Remove }];
            if let Some(to) = event.paths.get(1).cloned() {
                out.push(WatchEvent { path: to, kind: WatchKind::Create });
            }
            out
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Any | RenameMode::Other)) => {
            if let Some(to) = event.paths.get(1).cloned() {
                vec![
                    WatchEvent { path, kind: WatchKind::Remove },
                    WatchEvent { path: to, kind: WatchKind::Create },
                ]
            } else {
                vec![WatchEvent { path, kind: WatchKind::Write }]
            }
        }
        EventKind::Access(_) | EventKind::Other => Vec::new(),
    }
}

#[cfg(target_os = "macos")]
mod fsevents_macos {
    use std::ffi::{CStr, CString, OsStr, c_char, c_void};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use anyhow::{Context, bail};
    use arborsync_core::watch::{WatchEvent, WatchKind};
    use fsevent_sys as fs_sys;
    use fsevent_sys::core_foundation as cf;

    use super::WatchSignal;

    pub(super) const SINCE_NOW: u64 = fs_sys::kFSEventStreamEventIdSinceNow;

    pub(super) fn current_event_id() -> u64 {
        unsafe { fs_sys::FSEventsGetCurrentEventId() }
    }

    struct CallbackCtx {
        generation: u64,
        tx: mpsc::Sender<WatchSignal>,
    }

    pub(super) struct FsEventsStream {
        run_loop: usize,
        thread: Option<JoinHandle<()>>,
    }

    impl FsEventsStream {
        pub(super) fn start(
            root: &Path,
            since_when: u64,
            debounce: Duration,
            generation: u64,
            tx: mpsc::Sender<WatchSignal>,
        ) -> anyhow::Result<Self> {
            let canon = fs::canonicalize(root)
                .with_context(|| format!("canonicalize {}", root.display()))?;
            let c_root = CString::new(canon.as_os_str().as_bytes())
                .context("watch root contains NUL byte")?;
            let latency = debounce.as_secs_f64().max(0.01);

            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<usize, String>>(1);
            let thread = thread::Builder::new()
                .name("arborsync-fsevents".into())
                .spawn(move || {
                    let ctx = Box::new(CallbackCtx { generation, tx });
                    let ctx_ptr = Box::into_raw(ctx);
                    let stream_ctx = fs_sys::FSEventStreamContext {
                        version: 0,
                        info: ctx_ptr as *mut c_void,
                        retain: None,
                        release: None,
                        copy_description: None,
                    };

                    let stream = unsafe {
                        let cf_path = cf::CFStringCreateWithCString(
                            cf::kCFAllocatorDefault,
                            c_root.as_ptr(),
                            cf::kCFStringEncodingUTF8,
                        );
                        if cf_path.is_null() {
                            drop(Box::from_raw(ctx_ptr));
                            let _ = ready_tx.send(Err("CFStringCreateWithCString failed".into()));
                            return;
                        }
                        let paths_arr = cf::CFArrayCreateMutable(
                            cf::kCFAllocatorDefault,
                            1,
                            &cf::kCFTypeArrayCallBacks,
                        );
                        if paths_arr.is_null() {
                            cf::CFRelease(cf_path as cf::CFRef);
                            drop(Box::from_raw(ctx_ptr));
                            let _ = ready_tx.send(Err("CFArrayCreateMutable failed".into()));
                            return;
                        }
                        cf::CFArrayAppendValue(paths_arr, cf_path as cf::CFRef);
                        cf::CFRelease(cf_path as cf::CFRef);
                        let flags = fs_sys::kFSEventStreamCreateFlagFileEvents
                            | fs_sys::kFSEventStreamCreateFlagNoDefer;
                        let stream = fs_sys::FSEventStreamCreate(
                            cf::kCFAllocatorDefault,
                            fsevents_callback,
                            &stream_ctx,
                            paths_arr,
                            since_when,
                            latency,
                            flags,
                        );
                        cf::CFRelease(paths_arr as cf::CFRef);
                        stream
                    };

                    if stream.is_null() {
                        unsafe {
                            drop(Box::from_raw(ctx_ptr));
                        }
                        let _ = ready_tx.send(Err("FSEventStreamCreate returned null".into()));
                        return;
                    }

                    let run_loop = unsafe { cf::CFRunLoopGetCurrent() };
                    unsafe {
                        fs_sys::FSEventStreamScheduleWithRunLoop(
                            stream,
                            run_loop,
                            cf::kCFRunLoopDefaultMode,
                        );
                        if fs_sys::FSEventStreamStart(stream) == 0 {
                            fs_sys::FSEventStreamInvalidate(stream);
                            fs_sys::FSEventStreamRelease(stream);
                            drop(Box::from_raw(ctx_ptr));
                            let _ = ready_tx.send(Err("FSEventStreamStart failed".into()));
                            return;
                        }
                    }

                    let _ = ready_tx.send(Ok(run_loop as usize));
                    unsafe {
                        cf::CFRunLoopRun();
                        fs_sys::FSEventStreamStop(stream);
                        fs_sys::FSEventStreamInvalidate(stream);
                        fs_sys::FSEventStreamRelease(stream);
                        drop(Box::from_raw(ctx_ptr));
                    }
                })
                .context("spawn fsevents thread")?;

            match ready_rx.recv() {
                Ok(Ok(run_loop)) => Ok(Self {
                    run_loop,
                    thread: Some(thread),
                }),
                Ok(Err(msg)) => {
                    let _ = thread.join();
                    bail!("{msg}");
                }
                Err(_) => {
                    let _ = thread.join();
                    bail!("fsevents thread exited before arming");
                }
            }
        }
    }

    impl Drop for FsEventsStream {
        fn drop(&mut self) {
            if self.run_loop != 0 {
                #[link(name = "CoreFoundation", kind = "framework")]
                unsafe extern "C" {
                    fn CFRunLoopWakeUp(rl: cf::CFRunLoopRef);
                }
                unsafe {
                    let rl = self.run_loop as cf::CFRunLoopRef;
                    cf::CFRunLoopStop(rl);
                    CFRunLoopWakeUp(rl);
                }
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    extern "C" fn fsevents_callback(
        _stream_ref: fs_sys::FSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const fs_sys::FSEventStreamEventFlags,
        event_ids: *const fs_sys::FSEventStreamEventId,
    ) {
        if client_callback_info.is_null() || num_events == 0 {
            return;
        }
        let ctx = unsafe { &*(client_callback_info as *const CallbackCtx) };
        let paths = event_paths as *const *const c_char;
        let mut need_rescan = false;
        let mut events = Vec::with_capacity(num_events);
        let mut max_event_id: Option<u64> = None;

        const RESCAN_FLAGS: fs_sys::FSEventStreamEventFlags =
            fs_sys::kFSEventStreamEventFlagMustScanSubDirs
                | fs_sys::kFSEventStreamEventFlagUserDropped
                | fs_sys::kFSEventStreamEventFlagKernelDropped
                | fs_sys::kFSEventStreamEventFlagEventIdsWrapped
                | fs_sys::kFSEventStreamEventFlagRootChanged;

        for i in 0..num_events {
            let flag = unsafe { *event_flags.add(i) };
            let id = unsafe { *event_ids.add(i) };
            if id != 0 && id != u64::MAX {
                max_event_id = Some(max_event_id.map_or(id, |cur| cur.max(id)));
            }
            if flag & fs_sys::kFSEventStreamEventFlagHistoryDone != 0 {
                continue;
            }
            if flag & RESCAN_FLAGS != 0 {
                need_rescan = true;
                continue;
            }
            let c_ptr = unsafe { *paths.add(i) };
            if c_ptr.is_null() {
                continue;
            }
            let bytes = unsafe { CStr::from_ptr(c_ptr) }.to_bytes();
            let path = PathBuf::from(OsStr::from_bytes(bytes));
            let kind = classify_fsevent_flags(flag, &path);
            events.push(WatchEvent { path, kind });
        }

        if need_rescan || !events.is_empty() || max_event_id.is_some() {
            let _ = ctx.tx.send(WatchSignal::FsEvents {
                generation: ctx.generation,
                need_rescan,
                events,
                max_event_id,
            });
        }
    }

    fn classify_fsevent_flags(flag: fs_sys::FSEventStreamEventFlags, path: &Path) -> WatchKind {
        let removed = flag & fs_sys::kFSEventStreamEventFlagItemRemoved != 0;
        let created = flag & fs_sys::kFSEventStreamEventFlagItemCreated != 0;
        let modified = flag & fs_sys::kFSEventStreamEventFlagItemModified != 0;
        let renamed = flag & fs_sys::kFSEventStreamEventFlagItemRenamed != 0;
        let meta = flag
            & (fs_sys::kFSEventStreamEventFlagItemInodeMetaMod
                | fs_sys::kFSEventStreamEventFlagItemChangeOwner
                | fs_sys::kFSEventStreamEventFlagItemXattrMod)
            != 0;

        if renamed {
            if fs::symlink_metadata(path).is_ok() {
                WatchKind::Create
            } else {
                WatchKind::Remove
            }
        } else if removed && !created && !modified {
            WatchKind::Remove
        } else if created {
            WatchKind::Create
        } else if modified {
            WatchKind::Write
        } else if meta {
            WatchKind::Metadata
        } else {
            WatchKind::Write
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use notify::event::{CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind, RenameMode};
    use notify::{Event, EventKind, RecursiveMode};
    use notify_debouncer_full::new_debouncer;

    use super::{classify, from_notify};
    use arborsync_core::meta::hash_bytes;
    use arborsync_core::path::local_to_canonical;
    use arborsync_core::protocol::ProtocolMessage;
    use arborsync_core::test_support::{MemoryContent, SyncSandbox, alice_slave, p};
    use arborsync_core::watch::{WatchKind, to_local_events};

    pub(crate) static LIVE_WATCH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn event(kind: EventKind, paths: &[&str]) -> Event {
        let mut event = Event::new(kind);
        for path in paths {
            event = event.add_path(PathBuf::from(path));
        }
        event
    }

    #[test]
    fn maps_notify_kinds() {
        let create = from_notify(&event(EventKind::Create(CreateKind::File), &["/a"]));
        assert_eq!(create, vec![arborsync_core::watch::WatchEvent { path: PathBuf::from("/a"), kind: WatchKind::Create }]);

        let write = from_notify(&event(
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            &["/w"],
        ));
        assert_eq!(write[0].kind, WatchKind::Write);

        let meta = from_notify(&event(
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Permissions)),
            &["/m"],
        ));
        assert_eq!(meta[0].kind, WatchKind::Metadata);

        let both = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &["/old", "/new"],
        ));
        assert_eq!(both, vec![
            arborsync_core::watch::WatchEvent { path: PathBuf::from("/old"), kind: WatchKind::Remove },
            arborsync_core::watch::WatchEvent { path: PathBuf::from("/new"), kind: WatchKind::Create },
        ]);

        let from_only = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::From)),
            &["/old"],
        ));
        assert_eq!(from_only, vec![arborsync_core::watch::WatchEvent { path: PathBuf::from("/old"), kind: WatchKind::Remove }]);

        let to_only = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::To)),
            &["/new"],
        ));
        assert_eq!(to_only, vec![arborsync_core::watch::WatchEvent { path: PathBuf::from("/new"), kind: WatchKind::Create }]);

        let any_pair = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            &["/old", "/new"],
        ));
        assert_eq!(any_pair, vec![
            arborsync_core::watch::WatchEvent { path: PathBuf::from("/old"), kind: WatchKind::Remove },
            arborsync_core::watch::WatchEvent { path: PathBuf::from("/new"), kind: WatchKind::Create },
        ]);

        let any_one = from_notify(&event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            &["/x"],
        ));
        assert_eq!(any_one[0].kind, WatchKind::Write);

        let remove = from_notify(&event(EventKind::Remove(RemoveKind::File), &["/gone"]));
        assert_eq!(remove[0].kind, WatchKind::Remove);

        let any = from_notify(&event(EventKind::Any, &["/q"]));
        assert_eq!(any[0].kind, WatchKind::Write);

        assert!(
            from_notify(&event(
                EventKind::Access(notify::event::AccessKind::Any),
                &["/a"]
            ))
            .is_empty()
        );
        assert!(from_notify(&event(EventKind::Other, &["/a"])).is_empty());
    }

    #[test]
    fn notify_thread_announces_file_written_after_arm() {
        let _guard = LIVE_WATCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                        let out = slave
                            .note_local("src", event)
                            .expect("note_local after notify");
                        for msg in slave.settle_offers(out) {
                            if let ProtocolMessage::Commit { ops, .. } = msg {
                                if let Some(op) = ops.first() {
                                    if op.path.as_str() == "/src/hello.txt" {
                                        if let Some(new) = &op.new {
                                            announced = Some(new.content_hash());
                                        }
                                    }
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
        let _guard = LIVE_WATCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
            elapsed < Duration::from_secs(15),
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
            None,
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

    #[cfg(target_os = "macos")]
    #[test]
    fn fsevents_since_when_catches_up_offline_changes_without_rescan() {
        let _guard = LIVE_WATCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::thread;

        use arborsync_core::{CheckoutId, RedbStorage};

        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        let cursor = super::FseventsCursor {
            store: store.clone(),
            checkout: ck.clone(),
        };

        // 1. Start watcher, observe an initial file creation so a cursor is persisted.
        let (handle1, mut control1) = super::watch_channel();
        let seen1 = Arc::new(Mutex::new(Vec::new()));
        let seen1_loop = Arc::clone(&seen1);
        let root1 = root.clone();
        let cursor1 = cursor.clone();
        let t1 = thread::spawn(move || {
            let central = p("/src");
            super::run_watch_loop_with_cursor(
                &root1,
                Duration::from_millis(20),
                Duration::from_secs(3600),
                false,
                "test fsevents 1",
                &mut control1,
                Some(cursor1),
                |host| local_to_canonical(&root1, &central, host).ok(),
                |batch| {
                    seen1_loop.lock().unwrap().extend(batch);
                    Ok(())
                },
                || Ok(()),
            )
            .unwrap()
        });

        // Wait for the watcher to arm and persist the initial cursor before writing.
        let arm_deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < arm_deadline {
            if store.get_fsevents_cursor(&ck).unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            store.get_fsevents_cursor(&ck).unwrap().is_some(),
            "FSEvents watcher should persist initial cursor on arm"
        );

        let initial_file = root.join("initial.txt");
        let deadline = Instant::now() + Duration::from_secs(15);
        fs::write(&initial_file, b"v1").unwrap();
        while Instant::now() < deadline {
            if !seen1.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !seen1.lock().unwrap().is_empty(),
            "initial.txt event should be observed before stopping"
        );
        let saved_cursor = store
            .get_fsevents_cursor(&ck)
            .unwrap()
            .expect("FSEvents cursor should be persisted after initial event");
        assert!(saved_cursor > 0);
        handle1.stop();
        assert_eq!(t1.join().unwrap(), super::WatchCommand::Stop);

        // 2. While watcher is stopped, create a file on disk.
        let offline_file = root.join("offline_created.txt");
        fs::write(&offline_file, b"created-while-stopped").unwrap();
        // Give the kernel FSEvents journal a brief moment to record the event.
        thread::sleep(Duration::from_millis(50));

        // 3. Restart watcher with the persisted cursor and rescan_on_arm = false.
        let (handle2, mut control2) = super::watch_channel();
        let seen2 = Arc::new(Mutex::new(Vec::new()));
        let seen2_loop = Arc::clone(&seen2);
        let rescans2 = Arc::new(AtomicUsize::new(0));
        let rescans2_loop = Arc::clone(&rescans2);
        let root2 = root.clone();
        let cursor2 = cursor.clone();
        let t2 = thread::spawn(move || {
            let central = p("/src");
            super::run_watch_loop_with_cursor(
                &root2,
                Duration::from_millis(20),
                Duration::from_secs(3600),
                false,
                "test fsevents 2",
                &mut control2,
                Some(cursor2),
                |host| local_to_canonical(&root2, &central, host).ok(),
                |batch| {
                    seen2_loop.lock().unwrap().extend(batch);
                    Ok(())
                },
                || {
                    rescans2_loop.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .unwrap()
        });

        let deadline2 = Instant::now() + Duration::from_secs(15);
        let target = p("/src/offline_created.txt");
        let mut caught_up = false;
        while Instant::now() < deadline2 {
            let guard = seen2.lock().unwrap();
            if guard.iter().any(|ev| match ev {
                arborsync_core::LocalEvent::Changed(path)
                | arborsync_core::LocalEvent::Metadata(path) => path == &target,
                _ => false,
            }) {
                caught_up = true;
                break;
            }
            drop(guard);
            thread::sleep(Duration::from_millis(25));
        }
        handle2.stop();
        assert_eq!(t2.join().unwrap(), super::WatchCommand::Stop);

        assert!(
            caught_up,
            "expected FSEvents sinceWhen to deliver offline_created.txt, got {:?}",
            seen2.lock().unwrap()
        );
        assert_eq!(
            rescans2.load(Ordering::Relaxed),
            0,
            "catch-up via sinceWhen should not require a full tree rescan"
        );
        let updated_cursor = store.get_fsevents_cursor(&ck).unwrap().unwrap();
        assert!(updated_cursor >= saved_cursor);
    }
}
