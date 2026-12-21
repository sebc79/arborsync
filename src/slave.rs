use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use arborsync_core::LocalEvent;
use arborsync_core::control::{SlaveControlReq, SlaveControlResp, SyncWaitResult};
use arborsync_core::hash::ContentHash;
use arborsync_core::ignore::CombinedIgnores;
use arborsync_core::path::local_to_canonical;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::slave::{
    FulfillJob, LinkState, Reply, RescanStat, RescanStated, Slave, SlaveError, SlaveStep,
};
use arborsync_core::status::SlaveStatus;
use arborsync_core::transport::{
    self, ClientEndpoint, Connection, ControlReader, SendStream, client_endpoint_with, connect,
};
use arborsync_core::tune::FulfillAdmission;
use arborsync_core::{CanonicalPath, LoadedSlave, ReloadError, SlaveReload, TransportKind};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::actor::Actor;
use crate::daemon::{
    self, CoreSlot, CoreState, DISK_POLL_INTERVAL, FulfillSent, HANDSHAKE_TIMEOUT, MAX_INBOUND_BULK,
};
use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

type SlaveHandle = Actor<Slave>;
type ControlOutboundSlot = Arc<Mutex<Option<UnboundedSender<Vec<ProtocolMessage>>>>>;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(15);
const WAKE_TICK: Duration = Duration::from_secs(2);
const WAKE_DRIFT: Duration = Duration::from_secs(5);
const MAX_QUEUED_LOCAL_EVENTS: usize = 4096;
const MAX_URGENT_BURST: usize = 8;

struct ControlSlotGuard(ControlOutboundSlot);
impl Drop for ControlSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = None;
        }
    }
}

#[derive(Debug)]
enum Work {
    LocalBatch { checkout: String, events: Vec<LocalEvent> },
    Rescan { checkout: String },
}

enum SessionExit { Shutdown, HostWake }

struct WatcherEntry {
    handle: WatchHandle,
    thread: std::thread::JoinHandle<()>,
}

#[derive(Default)]
struct CheckoutWatchers {
    entries: HashMap<String, WatcherEntry>,
}

impl CheckoutWatchers {
    async fn spawn_many(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        slave: &SlaveHandle,
        work_tx: &WorkSender,
    ) {
        let watched = slave.call(|s| s.watched_checkouts()).await;
        let store = slave.call(|s| s.storage()).await;
        for id in ids {
            let Some((_, local, central, ignores)) = watched.iter().find(|(cid, ..)| cid == &id) else {
                continue;
            };
            self.stop_ids(std::iter::once(id.as_str()));
            let (handle, control) = watch_channel();
            let (local, central, ignores) = (local.clone(), central.clone(), Arc::clone(ignores));
            let (work_tx, work_tx_check, checkout_id) = (work_tx.clone(), work_tx.clone(), id.clone());
            let cursor = crate::watch::FseventsCursor {
                store: store.clone(),
                checkout: arborsync_core::CheckoutId::new(&id),
            };
            let thread = daemon::spawn_watch_thread(
                slave.clone(),
                false,
                format!("watch {checkout_id} stopped"),
                false,
                control,
                |s| (Duration::from_millis(s.watcher_debounce_ms()), Duration::from_secs(s.rescan_interval_seconds())),
                move || work_tx_check.is_closed(),
                move |debounce, rescan_every, rescan_on_arm, ctrl| {
                    watch_checkout(&checkout_id, &local, &central, &ignores, debounce, rescan_every, rescan_on_arm, Some(cursor.clone()), &work_tx, ctrl)
                },
            );
            self.entries.insert(id, WatcherEntry { handle, thread });
        }
    }

    fn stop_ids<'a>(&mut self, ids: impl IntoIterator<Item = &'a str>) {
        let stopped: Vec<_> = ids
            .into_iter()
            .filter_map(|id| self.entries.remove(id).map(|e| (id.to_owned(), e)))
            .collect();
        Self::join_stopped(stopped);
    }

    fn restart_all(&self) {
        for entry in self.entries.values() {
            entry.handle.restart();
        }
    }

    fn stop_all(&mut self) {
        Self::join_stopped(self.entries.drain().collect());
    }

    fn join_stopped(entries: Vec<(String, WatcherEntry)>) {
        for (_, entry) in &entries {
            entry.handle.stop();
        }
        for (id, entry) in entries {
            if let Err(err) = entry.thread.join() {
                log::warn!("checkout watcher {id} panicked: {err:?}");
            }
        }
    }
}

struct WorkBuffer {
    max_locals: usize,
    offline: bool,
    rescans: HashSet<String>,
    locals: VecDeque<(String, LocalEvent)>,
    senders: usize,
    receiver_dropped: bool,
}

impl WorkBuffer {
    fn coalesce_all_to_rescans(&mut self) {
        while let Some((checkout, _)) = self.locals.pop_front() {
            self.rescans.insert(checkout);
        }
    }

    fn push(&mut self, work: Work) -> anyhow::Result<()> {
        if self.receiver_dropped {
            anyhow::bail!("work receiver dropped");
        }
        match work {
            Work::Rescan { checkout } => {
                if !self.offline {
                    self.locals.retain(|(c, _)| c != &checkout);
                }
                self.rescans.insert(checkout);
            }
            Work::LocalBatch { checkout, events } if !events.is_empty() => {
                if self.offline {
                    self.rescans.insert(checkout);
                } else if !self.rescans.contains(&checkout) {
                    if self.locals.len().saturating_add(events.len()) > self.max_locals {
                        self.locals.retain(|(c, _)| c != &checkout);
                        self.rescans.insert(checkout);
                        if self.locals.len() >= self.max_locals {
                            self.coalesce_all_to_rescans();
                        }
                    } else {
                        for event in events {
                            self.locals.push_back((checkout.clone(), event));
                        }
                    }
                }
            }
            Work::LocalBatch { .. } => {}
        }
        Ok(())
    }

    fn pop_next(&mut self) -> Option<Work> {
        if let Some((checkout, first)) = self.locals.pop_front() {
            let mut events = vec![first];
            while self.locals.front().is_some_and(|(next_ck, _)| next_ck == &checkout) {
                events.push(self.locals.pop_front().expect("checked front").1);
            }
            return Some(Work::LocalBatch { checkout, events });
        }
        let checkout = self.rescans.iter().next().cloned()?;
        self.rescans.remove(&checkout);
        Some(Work::Rescan { checkout })
    }
}

struct WorkSender {
    buf: Arc<Mutex<WorkBuffer>>,
    notify: Arc<Notify>,
}

impl Clone for WorkSender {
    fn clone(&self) -> Self {
        self.buf.lock().expect("work buffer").senders += 1;
        Self { buf: Arc::clone(&self.buf), notify: Arc::clone(&self.notify) }
    }
}

impl Drop for WorkSender {
    fn drop(&mut self) {
        let notify = {
            let mut buf = self.buf.lock().expect("work buffer");
            buf.senders = buf.senders.saturating_sub(1);
            buf.senders == 0
        };
        if notify {
            self.notify.notify_waiters();
        }
    }
}

impl WorkSender {
    fn send(&self, work: Work) -> anyhow::Result<()> {
        self.buf.lock().expect("work buffer").push(work)?;
        self.notify.notify_one();
        Ok(())
    }

    fn send_batch(&self, checkout: &str, events: Vec<LocalEvent>) -> anyhow::Result<()> {
        self.send(Work::LocalBatch { checkout: checkout.into(), events })
    }

    fn is_closed(&self) -> bool { self.buf.lock().expect("work buffer").receiver_dropped }
    fn len(&self) -> usize { let b = self.buf.lock().expect("work buffer"); b.locals.len() + b.rescans.len() }
    fn has_pending_for(&self, ck: &str) -> bool {
        let b = self.buf.lock().expect("work buffer");
        b.rescans.contains(ck) || b.locals.iter().any(|(c, _)| c == ck)
    }
}

struct WorkReceiver {
    buf: Arc<Mutex<WorkBuffer>>,
    notify: Arc<Notify>,
}

impl Drop for WorkReceiver {
    fn drop(&mut self) {
        let mut buf = self.buf.lock().expect("work buffer");
        buf.receiver_dropped = true;
        buf.locals.clear();
        buf.rescans.clear();
    }
}

impl WorkReceiver {
    fn len(&self) -> usize {
        let buf = self.buf.lock().expect("work buffer");
        buf.locals.len() + buf.rescans.len()
    }

    fn set_offline(&self, offline: bool) {
        let mut buf = self.buf.lock().expect("work buffer");
        buf.offline = offline;
        if offline {
            buf.coalesce_all_to_rescans();
        }
    }

    async fn recv(&mut self) -> Option<Work> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut buf = self.buf.lock().expect("work buffer");
                if let Some(work) = buf.pop_next() {
                    return Some(work);
                }
                if buf.senders == 0 {
                    return None;
                }
            }
            notified.await;
        }
    }
}

fn work_channel(max_locals: usize) -> (WorkSender, WorkReceiver) {
    let buf = Arc::new(Mutex::new(WorkBuffer {
        max_locals: max_locals.max(1),
        offline: true,
        rescans: HashSet::new(),
        locals: VecDeque::new(),
        senders: 1,
        receiver_dropped: false,
    }));
    let notify = Arc::new(Notify::new());
    (WorkSender { buf: Arc::clone(&buf), notify: Arc::clone(&notify) }, WorkReceiver { buf, notify })
}

struct ReconnectBackoff {
    current: Duration,
}

impl ReconnectBackoff {
    fn new() -> Self {
        Self { current: INITIAL_BACKOFF }
    }
    fn reset(&mut self) {
        self.current = INITIAL_BACKOFF;
    }
    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 2).min(MAX_BACKOFF);
        delay
    }
}

struct WakeDetector {
    wall: SystemTime,
    mono: Instant,
    tick: Option<tokio::time::Interval>,
}
impl WakeDetector {
    fn new() -> Self { Self { wall: SystemTime::now(), mono: Instant::now(), tick: None } }
    fn check(&mut self) -> bool { self.check_at(SystemTime::now(), Instant::now()) }
    fn check_at(&mut self, wall: SystemTime, mono: Instant) -> bool {
        let mono_elapsed = mono.saturating_duration_since(self.mono);
        let wall_elapsed = wall.duration_since(self.wall).unwrap_or(Duration::ZERO);
        (self.wall, self.mono) = (wall, mono);
        wall_elapsed > mono_elapsed.saturating_add(WAKE_DRIFT)
    }
    async fn wait(&mut self) {
        loop {
            let tick = self.tick.get_or_insert_with(|| tokio::time::interval(WAKE_TICK));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            if self.check() { return; }
        }
    }
}

fn on_host_wake<'a>(backoff: &mut ReconnectBackoff, checkouts: impl IntoIterator<Item = &'a str>, work_tx: &WorkSender) {
    log::info!("host wake detected; reconnecting and rescanning checkouts");
    backoff.reset();
    for ck in checkouts { let _ = work_tx.send(Work::Rescan { checkout: ck.into() }); }
}

struct SessionConnGuard {
    endpoint: ClientEndpoint,
    conn: Connection,
    reason: &'static [u8],
}

impl Drop for SessionConnGuard {
    fn drop(&mut self) {
        self.conn.close(self.reason);
        self.endpoint.close(self.reason);
    }
}

struct StatBatchDone {
    generation: u64,
    checkout_id: String,
    result: Result<Vec<RescanStated>, String>,
}

#[derive(Clone)]
struct SlaveControlCtx {
    core: CoreSlot<Slave>,
    control_out: ControlOutboundSlot,
    work_tx: WorkSender,
    link: Arc<Mutex<LinkState>>,
    progress: Arc<Notify>,
}

pub fn run(config: Option<PathBuf>, safe_mode: bool) -> anyhow::Result<()> {
    daemon::run_tokio(run_async(config, safe_mode))
}

async fn run_async(config: Option<PathBuf>, safe_mode: bool) -> anyhow::Result<()> {
    run_async_with(config, safe_mode, crate::Shutdown::install()).await
}

pub(crate) async fn run_async_with(
    config: Option<PathBuf>,
    safe_mode: bool,
    mut shutdown: crate::Shutdown,
) -> anyhow::Result<()> {
    let config_path = config.unwrap_or_else(daemon::default_slave_config_path);
    let cfg = LoadedSlave::load(&config_path)
        .with_context(|| format!("load {}", config_path.display()))?;
    apply_file_log_level(cfg.log_level());
    let db_path = cfg.db_path().to_path_buf();
    let secret = daemon::load_static_key(cfg.slave_key_path(), "slave")?;
    let store = crate::open_db(&db_path, "cache")?;

    let (mut slave, mut actor_thread) = Actor::spawn(
        "slave-actor",
        Slave::open_with_mode(cfg, store, safe_mode)?,
    );
    let core: CoreSlot<Slave> = Arc::new(Mutex::new(CoreState::Running(slave.clone())));
    let control_out: ControlOutboundSlot = Arc::new(Mutex::new(None));
    let (work_tx, mut work_rx) = work_channel(MAX_QUEUED_LOCAL_EVENTS);
    let live_link = Arc::new(Mutex::new(LinkState::offline(0)));
    let progress = Arc::new(Notify::new());
    let (socket, mode, workers, workers_spec, transport, slave_id, watched) = slave
        .call(|s| {
            (
                s.control_socket().to_path_buf(),
                s.control_socket_mode(),
                s.tune().hashing_workers().get(),
                s.tune().hashing_workers_spec().to_string(),
                s.transport(),
                s.slave_id().to_string(),
                s.watched_checkouts(),
            )
        })
        .await;

    let ctrl_ctx = SlaveControlCtx {
        core: Arc::clone(&core),
        control_out: Arc::clone(&control_out),
        work_tx: work_tx.clone(),
        link: Arc::clone(&live_link),
        progress: Arc::clone(&progress),
    };
    let _control_socket = daemon::spawn_control_socket(socket, mode, move |req| {
        handle_slave_control(ctrl_ctx.clone(), req)
    });
    log::info!("tune hashing.workers={workers} from={workers_spec}");
    log::info!("slave transport {transport}");
    log::info!("slave {slave_id} ready");

    let mut watchers = CheckoutWatchers::default();
    watchers.spawn_many(watched.into_iter().map(|(id, ..)| id), &slave, &work_tx).await;
    let mut reload = ReloadTrigger::new(config_path.clone())?;
    let mut backoff = ReconnectBackoff::new();
    let mut wake = WakeDetector::new();

    'outer: loop {
        if shutdown.is_triggered() { break; }
        let (err_text, storage_failed) = match session(
            &secret, &slave, &control_out, &live_link, &progress, &mut work_rx, &mut reload,
            &config_path, &work_tx, &mut watchers, &mut backoff, &mut wake, &mut shutdown,
        ).await {
            Ok(SessionExit::Shutdown) => break,
            Ok(SessionExit::HostWake) => (None, None),
            Err(err) => {
                let sf = err.chain().find_map(|e| e.downcast_ref::<SlaveError>().and_then(SlaveError::storage_failed_reason)).map(str::to_owned);
                let t = format!("{err:#}");
                log::warn!("{t}");
                (Some(t), sf)
            }
        };
        work_rx.set_offline(true);
        *live_link.lock().expect("live_link") = LinkState::offline(work_rx.len());
        if let Some(reason) = storage_failed {
            log::error!("slave database write failed: {reason}; dropping state and waiting for disk space");
            *core.lock().expect("core") = CoreState::StorageFailed(reason);
            progress.notify_waiters();
            watchers.stop_all();
            drop(slave);
            let _ = tokio::task::spawn_blocking(move || actor_thread.join()).await;
            let Some(new_slave) = daemon::wait_storage_recovery("slave", &db_path, &mut shutdown, || {
                let cfg = LoadedSlave::load(&config_path)?;
                let store = crate::open_db(cfg.db_path(), "cache")?;
                Ok(Slave::open_with_mode(cfg, store, safe_mode)?)
            }).await else {
                reload.stop();
                drop(_control_socket);
                return Ok(());
            };
            let (h, t) = Actor::spawn("slave-actor", new_slave);
            (slave, actor_thread) = (h, t);
            *core.lock().expect("core") = CoreState::Running(slave.clone());
            let watched = slave.call(|s| s.watched_checkouts()).await;
            watchers.spawn_many(watched.into_iter().map(|(id, ..)| id), &slave, &work_tx).await;
            on_host_wake(&mut backoff, watchers.entries.keys().map(String::as_str), &work_tx);
            progress.notify_waiters();
            continue 'outer;
        }
        let mut woke = err_text.is_none() || wake.check();
        let status_every = slave.call(move |s| {
            s.reset_session_state();
            if let Some(t) = err_text { s.note_status_error(None, t); }
            s.status_interval_seconds()
        }).await;
        progress.notify_waiters();
        if !woke {
            let reconnect_sleep = tokio::time::sleep(backoff.next_delay());
            tokio::pin!(reconnect_sleep);
            let mut status_clock = crate::status::Clock::new(status_every);
            loop {
                tokio::select! {
                    _ = shutdown.recv() => break 'outer,
                    _ = &mut reconnect_sleep => break,
                    _ = wake.wait() => { woke = true; break; }
                    _ = status_clock.tick() => {
                        emit_slave_status(&slave, LinkState::offline(work_rx.len())).await;
                    }
                    _ = reload.next() => {
                        if let Some(plan) = reload_slave_from_disk(&config_path, &slave, &work_tx, &mut watchers).await {
                            status_clock.set_interval(plan.status_interval_seconds);
                        }
                        break;
                    }
                }
            }
            woke = woke || wake.check();
        }
        if woke { on_host_wake(&mut backoff, watchers.entries.keys().map(String::as_str), &work_tx); }
    }

    watchers.stop_all();
    reload.stop();
    drop(_control_socket);
    *core.lock().expect("core") = CoreState::Stopped;
    drop(slave);
    let _ = tokio::task::spawn_blocking(move || actor_thread.join()).await;
    Ok(())
}

fn send_to_control_out(control_out: &ControlOutboundSlot, msgs: Vec<ProtocolMessage>) -> bool {
    control_out.lock().ok().and_then(|s| s.as_ref().map(|tx| tx.send(msgs).is_ok())).unwrap_or(false)
}

async fn handle_slave_control(ctx: SlaveControlCtx, req: SlaveControlReq) -> SlaveControlResp {
    let slave = match ctx.core.lock().expect("core").clone() {
        CoreState::Running(s) => s,
        CoreState::StorageFailed(reason) => return match req {
            SlaveControlReq::Status => SlaveControlResp::Status(Box::new(SlaveStatus::storage_failed(reason))),
            SlaveControlReq::SyncWait { .. } => SlaveControlResp::SyncWait(SyncWaitResult::DiskFull),
            _ => SlaveControlResp::Error(format!("storage failed: {reason}")),
        },
        CoreState::Stopped => return SlaveControlResp::Error("slave stopping".into()),
    };
    match req {
        SlaveControlReq::PathDump { checkout_id, path } => match slave.try_call(move |s| s.path_snapshot(&checkout_id, &path)).await {
            Some(Ok(snap)) => SlaveControlResp::PathDump(snap),
            Some(Err(err)) => SlaveControlResp::Error(err.to_string()),
            None => SlaveControlResp::Error("slave restarting".into()),
        },
        SlaveControlReq::GetPlan { checkout_id } => match slave.try_call(move |s| s.plans(checkout_id.as_deref())).await {
            Some(plans) => SlaveControlResp::PlanResp(plans),
            None => SlaveControlResp::Error("slave restarting".into()),
        },
        SlaveControlReq::Status => {
            let mut link = ctx.link.lock().expect("live_link").clone();
            link.work_depth = ctx.work_tx.len();
            match slave.try_call(move |s| s.status_snapshot(link)).await {
                Some(st) => SlaveControlResp::Status(Box::new(st)),
                None => match ctx.core.lock().expect("core").clone() {
                    CoreState::StorageFailed(r) => SlaveControlResp::Status(Box::new(SlaveStatus::storage_failed(r))),
                    CoreState::Running(_) | CoreState::Stopped => SlaveControlResp::Error("slave restarting".into()),
                },
            }
        }
        SlaveControlReq::SyncWait { path, cwd, timeout_secs } => handle_sync_wait(ctx, path, cwd, timeout_secs).await,
    }
}

async fn handle_sync_wait(
    ctx: SlaveControlCtx,
    path: Option<PathBuf>,
    cwd: Option<PathBuf>,
    timeout_secs: u64,
) -> SlaveControlResp {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let slave = match ctx.core.lock().expect("core").clone() {
        CoreState::Running(s) => s,
        CoreState::StorageFailed(_) => return SlaveControlResp::SyncWait(SyncWaitResult::DiskFull),
        CoreState::Stopped => return SlaveControlResp::SyncWait(SyncWaitResult::NotConnected),
    };
    let Some(init) = slave.try_call(move |s| {
        let resolved = s.resolve_sync_targets(path.as_deref(), cwd.as_deref())?;
        if resolved.checkouts.iter().any(|id| s.is_disk_full(id)) { return Ok(Err(SyncWaitResult::DiskFull)); }
        if !s.is_subscribed() { return Ok(Err(SyncWaitResult::NotConnected)); }
        if resolved.checkouts.iter().any(|id| !s.is_checkout_live(id)) { return Ok(Err(SyncWaitResult::Held)); }
        let conflicts = resolved.checkouts.iter().map(|id| s.checkout_conflicts(id)).sum::<u64>();
        Ok::<_, String>(Ok((resolved.checkouts, resolved.path, conflicts)))
    }).await else {
        return SlaveControlResp::SyncWait(SyncWaitResult::DiskFull);
    };
    let (targets, mut target_path, conflicts_before) = match init {
        Err(msg) => return SlaveControlResp::Error(msg),
        Ok(Err(res)) => return SlaveControlResp::SyncWait(res),
        Ok(Ok(ok)) => ok,
    };
    if targets.is_empty() { return SlaveControlResp::SyncWait(SyncWaitResult::Synced); }

    enum Step { Wait, Reset, Send(Vec<ProtocolMessage>, Option<Vec<(String, u64)>>), Reply(SlaveControlResp) }
    let (mut observed, mut probes): (bool, Option<Vec<(String, u64)>>) = (false, None);
    loop {
        let notified = ctx.progress.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let slave = match ctx.core.lock().expect("core").clone() {
            CoreState::Running(s) => s,
            CoreState::StorageFailed(_) => return SlaveControlResp::SyncWait(SyncWaitResult::DiskFull),
            CoreState::Stopped => return SlaveControlResp::SyncWait(SyncWaitResult::NotConnected),
        };
        let has_work = targets.iter().any(|id| ctx.work_tx.has_pending_for(id));
        let (t, cur, tp) = (targets.clone(), probes.clone(), target_path.take());
        let Some(step) = slave.try_call(move |s| {
            if t.iter().any(|id| s.is_disk_full(id)) { return Step::Reply(SlaveControlResp::SyncWait(SyncWaitResult::DiskFull)); }
            if !observed {
                if let Some((ck, canon)) = tp {
                    return match s.observe_path_for_sync(&ck, canon) {
                        Ok(msgs) => Step::Send(msgs, None),
                        Err(e) if e.storage_failed_reason().is_some() => Step::Reply(SlaveControlResp::SyncWait(SyncWaitResult::DiskFull)),
                        Err(e) => Step::Reply(SlaveControlResp::Error(e.to_string())),
                    };
                }
                if !s.is_subscribed() || has_work || t.iter().any(|id| s.is_rescanning(id)) { return Step::Wait; }
                if t.iter().any(|id| !s.is_checkout_live(id)) { return Step::Reply(SlaveControlResp::SyncWait(SyncWaitResult::Held)); }
                for id in &t {
                    if let Err(e) = s.request_rescan(id) {
                        return if e.storage_failed_reason().is_some() {
                            Step::Reply(SlaveControlResp::SyncWait(SyncWaitResult::DiskFull))
                        } else {
                            Step::Reply(SlaveControlResp::Error(e.to_string()))
                        };
                    }
                }
                return Step::Send(Vec::new(), None);
            }
            if !s.is_subscribed() { return Step::Reset; }
            if t.iter().any(|id| !s.is_checkout_live(id)) { return Step::Reply(SlaveControlResp::SyncWait(SyncWaitResult::Held)); }
            match cur {
                None => {
                    if has_work || t.iter().any(|id| !s.is_checkout_settled(id, None)) { return Step::Wait; }
                    let (mut launched, mut msgs) = (Vec::with_capacity(t.len()), Vec::with_capacity(t.len()));
                    for id in &t {
                        let Some((before, msg)) = s.probe_master_seq(id) else { return Step::Wait; };
                        launched.push((id.clone(), before));
                        msgs.push(msg);
                    }
                    Step::Send(msgs, Some(launched))
                }
                Some(ref expected) => {
                    if has_work || expected.iter().any(|(id, min)| !s.is_checkout_settled(id, Some(*min))) { return Step::Wait; }
                    let after: u64 = t.iter().map(|id| s.checkout_conflicts(id)).sum();
                    let res = if after > conflicts_before {
                        SyncWaitResult::SyncedWithConflicts { count: after - conflicts_before }
                    } else {
                        SyncWaitResult::Synced
                    };
                    Step::Reply(SlaveControlResp::SyncWait(res))
                }
            }
        }).await else {
            return SlaveControlResp::SyncWait(SyncWaitResult::DiskFull);
        };
        match step {
            Step::Reply(resp) => return resp,
            Step::Reset => probes = None,
            Step::Send(msgs, launched) => {
                let ok = send_to_control_out(&ctx.control_out, msgs);
                if launched.is_none() { observed = true; } else { probes = ok.then_some(launched).flatten(); }
            }
            Step::Wait => {}
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return SlaveControlResp::SyncWait(SyncWaitResult::TimedOut);
        }
    }
}

async fn reload_slave_from_disk(
    path: &Path,
    slave: &SlaveHandle,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
) -> Option<SlaveReload> {
    let next = daemon::load_config_async(path, LoadedSlave::load).await?;
    let result = slave
        .call(move |s| {
            let old = (s.watcher_debounce_ms(), s.rescan_interval_seconds());
            s.reload(next).map(|plan| (plan, old))
        })
        .await;
    match result {
        Ok((plan, (old_debounce, old_rescan))) => {
            apply_file_log_level(&plan.log_level);
            watchers.stop_ids(plan.removed.iter().map(String::as_str));
            if plan.watcher_debounce_ms != old_debounce || plan.rescan_interval_seconds != old_rescan {
                watchers.restart_all();
            }
            watchers.spawn_many(plan.added.iter().cloned(), slave, work_tx).await;
            Some(plan)
        }
        Err(SlaveError::Reload(ReloadError::RestartRequired { fields })) => {
            log::warn!("reload requires restart: {}", fields.join(", "));
            None
        }
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            None
        }
    }
}

struct OpenedSession {
    addr_text: String,
    status_every: u64,
    peer: [u8; 32],
    conn_guard: SessionConnGuard,
    send: SendStream,
    recv: ControlReader,
    deadline: tokio::time::Instant,
}

async fn connect_and_open(
    secret: &[u8; 32],
    slave: &SlaveHandle,
    shutdown: &mut crate::Shutdown,
) -> anyhow::Result<Option<OpenedSession>> {
    let (addr_text, kind, pins, subscribe, status_every) = slave
        .call(|s| {
            let _ = s.poll_disk_full();
            (
                s.master_addr().to_string(),
                s.transport(),
                s.pins_master().to_vec(),
                s.subscribe(),
                s.status_interval_seconds(),
            )
        })
        .await;
    let addrs: Vec<SocketAddr> = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(None),
        looked = tokio::net::lookup_host(&addr_text) => looked.with_context(|| format!("resolve {addr_text}"))?.collect(),
    };
    if addrs.is_empty() {
        anyhow::bail!("no address for {addr_text}");
    }
    let (endpoint, conn) = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(None),
        connected = connect_any(kind, &addrs, secret, &pins) => connected?,
    };
    let mut conn_guard = SessionConnGuard { endpoint, conn: conn.clone(), reason: b"session_end" };
    let peer = conn.peer_public_key()?;
    if let Err(Reply::Hangup { reason }) = slave.call(move |s| s.pin_check(peer)).await {
        anyhow::bail!("{reason}");
    }
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let (mut send, recv) = tokio::select! {
        biased;
        _ = shutdown.recv() => { conn_guard.reason = b"shutdown"; return Ok(None); }
        opened = tokio::time::timeout_at(deadline, transport::open_control(&conn)) => {
            opened.map_err(|_| anyhow::anyhow!("open control stream timed out"))??
        }
    };
    tokio::time::timeout_at(deadline, transport::write_frame(&mut send, &subscribe))
        .await
        .map_err(|_| anyhow::anyhow!("write Subscribe timed out"))??;
    Ok(Some(OpenedSession { addr_text, status_every, peer, conn_guard, send, recv, deadline }))
}

#[allow(clippy::too_many_arguments)]
async fn session(
    secret: &[u8; 32],
    slave: &SlaveHandle,
    control_out: &ControlOutboundSlot,
    live_link: &Mutex<LinkState>,
    progress: &Notify,
    work: &mut WorkReceiver,
    reload: &mut ReloadTrigger,
    config_path: &Path,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
    backoff: &mut ReconnectBackoff,
    wake: &mut WakeDetector,
    shutdown: &mut crate::Shutdown,
) -> anyhow::Result<SessionExit> {
    let Some(OpenedSession {
        addr_text, status_every, peer, mut conn_guard, mut send, mut recv, deadline,
    }) = connect_and_open(secret, slave, shutdown).await? else {
        return Ok(SessionExit::Shutdown);
    };
    let conn = conn_guard.conn.clone();
    let endpoint = conn_guard.endpoint.clone();

    let (urgent_tx, mut urgent_rx) = unbounded_channel::<ProtocolMessage>();
    let (walk_tx, mut walk_rx) = unbounded_channel::<ProtocolMessage>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    tokio::spawn(async move {
        let mut urgent_streak = 0usize;
        while let Some(msg) = next_outbound(&mut urgent_rx, &mut walk_rx, &mut urgent_streak).await {
            if let Err(err) = transport::write_frame(&mut send, &msg).await {
                let _ = write_err_tx.send(err);
                return;
            }
        }
    });

    let (bulk_tx, mut bulk_rx) = unbounded_channel();
    let (mut crawl, mut stat_rx) = CrawlDriver::new();
    let mut hasher = HashPump::new();
    let mut outbound = Outbound::new(urgent_tx, walk_tx, bulk_tx);

    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown.recv() => { conn_guard.reason = b"shutdown"; return Ok(SessionExit::Shutdown); }
            _ = wake.wait() => { conn_guard.reason = b"host_wake"; return Ok(SessionExit::HostWake); }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            frame = tokio::time::timeout_at(deadline, transport::read_frame(&mut recv)) => {
                frame.map_err(|_| anyhow::anyhow!("initial SubscribeAck timed out"))??
            }
        };
        let is_ack = matches!(frame, ProtocolMessage::SubscribeAck { .. });
        outbound.ingest(slave, &conn, frame).await?;
        if is_ack {
            backoff.reset();
            break;
        }
    }

    let (ctrl_tx, mut ctrl_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    *control_out.lock().expect("control_out") = Some(ctrl_tx);
    let _control_slot_guard = ControlSlotGuard(Arc::clone(control_out));
    work.set_offline(false);
    crawl.kick(slave, &mut outbound).await?;
    log::info!("connected to {addr_text}");

    let mut status_clock = crate::status::Clock::new(status_every);
    let mut disk_poll = tokio::time::interval_at(tokio::time::Instant::now() + DISK_POLL_INTERVAL, DISK_POLL_INTERVAL);
    disk_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    loop {
        let work_depth = work.len();
        *live_link.lock().expect("live_link") = LinkState {
            connected: true,
            parked: outbound.parked.len(),
            sending: outbound.sending.len(),
            work_depth,
        };
        progress.notify_waiters();
        let stat_busy = crawl.is_stat_busy();
        let (crawl_ready, hash_needs, hash_cap) = slave
            .call(move |s| {
                (
                    crawl_readiness(s, stat_busy).is_some(),
                    s.take_hash_jobs(),
                    s.tune().hashing_workers().get(),
                )
            })
            .await;
        hasher.offer(hash_needs, hash_cap);

        tokio::select! {
            _ = shutdown.recv() => {
                conn_guard.reason = b"shutdown";
                conn.close(b"shutdown");
                endpoint.close(b"shutdown");
                let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
                return Ok(SessionExit::Shutdown);
            }
            _ = wake.wait() => { conn_guard.reason = b"host_wake"; return Ok(SessionExit::HostWake); }
            frame = transport::read_frame(&mut recv) => {
                let msg = frame?;
                if matches!(msg, ProtocolMessage::SubscribeAck { .. }) {
                    backoff.reset();
                }
                outbound.ingest(slave, &conn, msg).await?;
                if slave.call(|s| s.is_safe_mode() && s.safe_plans_ready()).await {
                    let plans = slave.call(|s| s.plans(None)).await;
                    for plan in plans {
                        print!("{}", plan.format_report());
                    }
                    conn_guard.reason = b"safe-plan-done";
                    conn.close(b"safe-plan-done");
                    endpoint.close(b"safe-plan-done");
                    let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
                    return Ok(SessionExit::Shutdown);
                }
            }
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (recv, permit) = incoming?;
                bulk_in.spawn(daemon::receive_bulk_stream(slave.clone(), (), recv, permit));
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined.map_err(|err| anyhow::anyhow!("slave bulk task join: {err}"))??;
                outbound.push_reply(reply)?;
            }
            Some(result) = bulk_rx.recv() => outbound.on_bulk_done(slave, &conn, result).await?,
            Some(ctrl_msgs) = ctrl_rx.recv() => {
                outbound.enqueue(ctrl_msgs)?;
                crawl.kick(slave, &mut outbound).await?;
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            Some(first) = hasher.next_done(), if hasher.has_inflight() => {
                if let Some(dones) = daemon::finish_hash_step(slave, &mut hasher, first).await {
                    let outs = slave.call(move |s| s.commit_hashed_batch(dones)).await?;
                    outbound.enqueue(outs)?;
                    crawl.kick(slave, &mut outbound).await?;
                }
            }
            Some(done) = stat_rx.recv() => {
                crawl.on_stat_done(done.generation);
                match done.result {
                    Ok(stated) => outbound.enqueue(slave.call(move |s| s.apply_rescan_stats(stated)).await?)?,
                    Err(err) => {
                        log::warn!("rescan stat worker failed for {}: {err}", done.checkout_id);
                        let cid = done.checkout_id;
                        slave.send(move |s| s.abort_rescan(&cid));
                    }
                }
                crawl.kick(slave, &mut outbound).await?;
            }
            _ = std::future::ready(()), if crawl_ready => crawl.kick(slave, &mut outbound).await?,
            work = work.recv() => handle_work(slave, &mut outbound, &mut hasher, work).await?,
            _ = reload.next() => {
                if apply_live_slave_reload(
                    config_path, slave, work_tx, watchers, peer, &outbound.urgent_tx, &mut status_clock,
                ).await? {
                    crawl.clear_active_stat();
                }
            }
            _ = disk_poll.tick() => {
                for step in slave.call(Slave::poll_disk_full).await {
                    if let SlaveStep::Reply(reply) = step { outbound.push_reply(reply)?; }
                }
            }
            _ = status_clock.tick() => {
                let link = LinkState {
                    connected: true,
                    parked: outbound.parked.len(),
                    sending: outbound.sending.len(),
                    work_depth,
                };
                emit_slave_status(slave, link).await;
            }
        }
    }
}

async fn handle_work(
    slave: &SlaveHandle,
    outbound: &mut Outbound,
    hasher: &mut HashPump,
    work: Option<Work>,
) -> anyhow::Result<()> {
    let Some(work) = work else {
        anyhow::bail!("watch channel closed");
    };
    match work {
        Work::LocalBatch { checkout, events } => {
            let planned = slave
                .call(move |s| if s.has_checkout(&checkout) { s.plan_local_batch(&checkout, events).map(Some) } else { Ok(None) })
                .await;
            match planned {
                Ok(Some(plan)) => {
                    outbound.enqueue(plan.send)?;
                    daemon::offer_hashes(slave, hasher, plan.hash).await;
                }
                Ok(None) | Err(SlaveError::UnknownCheckout(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Work::Rescan { checkout } => {
            let res = slave
                .call(move |s| if s.has_checkout(&checkout) { s.request_rescan(&checkout) } else { Ok(()) })
                .await;
            match res {
                Ok(()) | Err(SlaveError::UnknownCheckout(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

async fn connect_any(
    kind: TransportKind,
    addrs: &[SocketAddr],
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
) -> anyhow::Result<(ClientEndpoint, Connection)> {
    let mut last_err = None;
    for &addr in addrs {
        match client_endpoint_with(kind, addr, secret, pinned_masters) {
            Ok(endpoint) => match connect(&endpoint, addr).await {
                Ok(conn) => return Ok((endpoint, conn)),
                Err(err) => last_err = Some(anyhow::Error::new(err).context(format!("connect {addr}"))),
            },
            Err(err) => last_err = Some(anyhow::Error::new(err).context(format!("bind for {addr}"))),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no address to connect")))
}

#[derive(Copy, Clone)]
enum CrawlKind {
    Step,
    Stat,
}

fn crawl_readiness(slave: &Slave, stat_busy: bool) -> Option<CrawlKind> {
    if stat_busy {
        None
    } else if slave.rescan_wants_stat() {
        Some(CrawlKind::Stat)
    } else if slave.should_step_crawl() {
        Some(CrawlKind::Step)
    } else {
        None
    }
}

enum CrawlAction {
    Idle,
    Send(Vec<ProtocolMessage>),
    Stat(Vec<RescanStat>),
}

struct CrawlDriver {
    stat_gen: u64,
    active_stat_gen: Option<u64>,
    stat_tx: UnboundedSender<StatBatchDone>,
}

impl CrawlDriver {
    fn new() -> (Self, UnboundedReceiver<StatBatchDone>) {
        let (stat_tx, stat_rx) = unbounded_channel();
        (Self { stat_gen: 0, active_stat_gen: None, stat_tx }, stat_rx)
    }
    fn is_stat_busy(&self) -> bool {
        self.active_stat_gen.is_some()
    }
    fn on_stat_done(&mut self, generation: u64) {
        if self.active_stat_gen == Some(generation) {
            self.active_stat_gen = None;
        }
    }
    fn clear_active_stat(&mut self) {
        self.active_stat_gen = None;
    }

    async fn kick(&mut self, slave: &SlaveHandle, outbound: &mut Outbound) -> anyhow::Result<()> {
        let stat_busy = self.is_stat_busy();
        let action = slave
            .call(move |s| match crawl_readiness(s, stat_busy) {
                None => Ok(CrawlAction::Idle),
                Some(CrawlKind::Step) => match s.crawl_step() {
                    Ok(outs) => Ok(CrawlAction::Send(outs)),
                    Err(SlaveError::UnknownCheckout(_)) => Ok(CrawlAction::Idle),
                    Err(err) => Err(err),
                },
                Some(CrawlKind::Stat) => match s.take_rescan_stats() {
                    Ok(batch) => Ok(CrawlAction::Stat(batch)),
                    Err(SlaveError::UnknownCheckout(_)) => Ok(CrawlAction::Idle),
                    Err(err) => Err(err),
                },
            })
            .await?;
        match action {
            CrawlAction::Idle => Ok(()),
            CrawlAction::Send(outs) => outbound.enqueue(outs),
            CrawlAction::Stat(batch) => {
                let Some(checkout_id) = batch.first().map(|s| s.checkout_id().to_string()) else {
                    return Ok(());
                };
                self.stat_gen = self.stat_gen.wrapping_add(1);
                let generation = self.stat_gen;
                self.active_stat_gen = Some(generation);
                let tx = self.stat_tx.clone();
                tokio::spawn(async move {
                    let result = tokio::task::spawn_blocking(move || {
                        batch.into_iter().map(RescanStat::inspect).collect()
                    })
                    .await
                    .map_err(|err| err.to_string());
                    if tx.send(StatBatchDone { generation, checkout_id, result }).is_err() {
                        log::warn!("rescan stat channel closed");
                    }
                });
                Ok(())
            }
        }
    }
}

async fn next_outbound(
    urgent: &mut UnboundedReceiver<ProtocolMessage>,
    walk: &mut UnboundedReceiver<ProtocolMessage>,
    urgent_streak: &mut usize,
) -> Option<ProtocolMessage> {
    if *urgent_streak >= MAX_URGENT_BURST {
        if let Ok(msg) = walk.try_recv() {
            *urgent_streak = 0;
            return Some(msg);
        }
    }
    tokio::select! {
        biased;
        msg = urgent.recv() => match msg {
            Some(m) => {
                *urgent_streak = urgent_streak.saturating_add(1);
                Some(m)
            }
            None => {
                *urgent_streak = 0;
                walk.recv().await
            }
        },
        msg = walk.recv() => match msg {
            Some(m) => {
                *urgent_streak = 0;
                Some(m)
            }
            None => urgent.recv().await,
        },
    }
}

async fn emit_slave_status(slave: &SlaveHandle, link: LinkState) {
    let lines = slave
        .call(move |s| match s.status_interval_seconds() {
            0 => Vec::new(),
            period => s.take_status(link).lines(period),
        })
        .await;
    for line in lines {
        log::info!("{line}");
    }
}

async fn apply_live_slave_reload(
    config_path: &Path,
    slave: &SlaveHandle,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
    peer: [u8; 32],
    urgent_tx: &UnboundedSender<ProtocolMessage>,
    status_clock: &mut crate::status::Clock,
) -> anyhow::Result<bool> {
    let Some(plan) = reload_slave_from_disk(config_path, slave, work_tx, watchers).await else {
        return Ok(false);
    };
    status_clock.set_interval(plan.status_interval_seconds);
    if let Err(Reply::Hangup { reason }) = slave.call(move |s| s.pin_check(peer)).await {
        anyhow::bail!("{reason}");
    }
    if plan.resubscribe {
        log::info!("resubscribe after reload");
        let subscribe = slave.call(|s| s.subscribe()).await;
        daemon::send_control(urgent_tx, subscribe)?;
    }
    Ok(plan.resubscribe)
}

type AskKey = ContentHash;
type IsLarge = bool;

struct ParkedAsk {
    job: FulfillJob,
    size: Option<u64>,
}

#[derive(Default)]
struct ParkedQueue {
    next_seq: u64,
    by_key: HashMap<AskKey, u64>,
    by_seq: BTreeMap<u64, (AskKey, ParkedAsk)>,
}

impl ParkedQueue {
    fn len(&self) -> usize {
        self.by_key.len()
    }
    fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
    fn contains(&self, key: &AskKey) -> bool {
        self.by_key.contains_key(key)
    }

    fn insert(&mut self, key: AskKey, ask: ParkedAsk) {
        if let Some(old) = self.by_key.remove(&key) {
            self.by_seq.remove(&old);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_key.insert(key, seq);
        self.by_seq.insert(seq, (key, ask));
    }

    fn pop_first_where(&mut self, mut pred: impl FnMut(&ParkedAsk) -> bool) -> Option<ParkedAsk> {
        let seq = self.by_seq.iter().find_map(|(&seq, (_, ask))| pred(ask).then_some(seq))?;
        let (key, ask) = self.by_seq.remove(&seq)?;
        self.by_key.remove(&key);
        Some(ask)
    }
}

struct BulkDone {
    result: anyhow::Result<()>,
    key: AskKey,
    control: Vec<ProtocolMessage>,
}

struct Outbound {
    urgent_tx: UnboundedSender<ProtocolMessage>,
    walk_tx: UnboundedSender<ProtocolMessage>,
    parked: ParkedQueue,
    sending: HashMap<AskKey, IsLarge>,
    bulk_tx: UnboundedSender<BulkDone>,
}

impl Outbound {
    fn new(
        urgent_tx: UnboundedSender<ProtocolMessage>,
        walk_tx: UnboundedSender<ProtocolMessage>,
        bulk_tx: UnboundedSender<BulkDone>,
    ) -> Self {
        Self {
            urgent_tx,
            walk_tx,
            parked: ParkedQueue::default(),
            sending: HashMap::new(),
            bulk_tx,
        }
    }

    async fn ingest(&mut self, slave: &SlaveHandle, conn: &Connection, msg: ProtocolMessage) -> anyhow::Result<()> {
        let (step, admission) = slave
            .call(move |s| {
                let step = s.step(msg)?;
                let admission = matches!(step, SlaveStep::FulfillBulk { .. })
                    .then(|| s.tune().fulfill_admission().expect("slave role"));
                Ok::<_, SlaveError>((step, admission))
            })
            .await?;
        match step {
            SlaveStep::Reply(reply) => self.push_reply(reply),
            SlaveStep::FulfillBulk { job, size } => {
                let key = job.content_hash;
                if self.suppress_ask(&key) {
                    return Ok(());
                }
                if !self.admits(admission.expect("admission"), size) {
                    self.parked.insert(key, ParkedAsk { job, size });
                    return Ok(());
                }
                self.start_ask(slave, conn, job, size);
                Ok(())
            }
        }
    }

    fn enqueue(&mut self, msgs: Vec<ProtocolMessage>) -> anyhow::Result<()> {
        for msg in msgs {
            let tx = if matches!(
                msg,
                ProtocolMessage::NeedBlob { .. }
                    | ProtocolMessage::NeedChunks { .. }
                    | ProtocolMessage::BlobOffer { .. }
                    | ProtocolMessage::TransferResult(_)
            ) {
                &self.urgent_tx
            } else {
                &self.walk_tx
            };
            daemon::send_control(tx, msg)?;
        }
        Ok(())
    }

    fn push_reply(&mut self, reply: Reply) -> anyhow::Result<()> {
        match reply {
            Reply::Hangup { reason } => anyhow::bail!("{reason}"),
            Reply::Send(msgs) => self.enqueue(msgs),
            Reply::Bulk(_) => anyhow::bail!("bulk reply must start via start_ask"),
        }
    }

    fn suppress_ask(&self, key: &AskKey) -> bool {
        self.sending.contains_key(key) || self.parked.contains(key)
    }

    fn admits(&self, admission: FulfillAdmission, size: Option<u64>) -> bool {
        admission.admits(self.sending.len(), self.sending.values().any(|&large| large), size)
    }

    fn start_ask(&mut self, slave: &SlaveHandle, conn: &Connection, job: FulfillJob, size: Option<u64>) {
        let key = job.content_hash;
        self.sending.insert(key, size.is_some_and(FulfillAdmission::is_large));
        let (conn, tx, status) = (conn.clone(), self.bulk_tx.clone(), slave.clone());
        tokio::spawn(async move {
            let sent = daemon::send_prepared_fulfill(
                &conn,
                job,
                move |bytes| status.send(move |s| s.note_bulk_out(bytes)),
            ).await;
            let (result, control) = match sent {
                Ok(FulfillSent::Bulk) => (Ok(()), Vec::new()),
                Ok(FulfillSent::Control(msg)) => (Ok(()), vec![*msg]),
                Err(err) => (Err(err), Vec::new()),
            };
            let _ = tx.send(BulkDone { result, key, control });
        });
    }

    async fn on_bulk_done(&mut self, slave: &SlaveHandle, conn: &Connection, done: BulkDone) -> anyhow::Result<()> {
        self.sending.remove(&done.key);
        done.result?;
        let aborted = done
            .control
            .iter()
            .any(|m| matches!(m, ProtocolMessage::BlobMissing { .. }));
        let content_hash = done.key;
        let control = slave
            .call(move |s| {
                let mut control = done.control;
                for msg in &control {
                    s.note_outbound(msg);
                }
                if aborted {
                    control.extend(s.on_outbound_blob_aborted(content_hash)?);
                }
                Ok::<_, SlaveError>(control)
            })
            .await?;
        self.enqueue(control)?;
        self.kick(slave, conn).await
    }

    async fn kick(&mut self, slave: &SlaveHandle, conn: &Connection) -> anyhow::Result<()> {
        if self.parked.is_empty() {
            return Ok(());
        }
        let admission = slave.call(|s| s.tune().fulfill_admission().expect("slave role")).await;
        loop {
            let (sending, any_large) = (self.sending.len(), self.sending.values().any(|&l| l));
            let Some(ask) = self.parked.pop_first_where(|a| admission.admits(sending, any_large, a.size)) else {
                return Ok(());
            };
            self.start_ask(slave, conn, ask.job, ask.size);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn watch_checkout(
    checkout: &str,
    local: &Path,
    central: &CanonicalPath,
    ignores: &RwLock<CombinedIgnores>,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    cursor: Option<crate::watch::FseventsCursor>,
    tx: &WorkSender,
    control: &mut WatchControl,
) -> anyhow::Result<WatchCommand> {
    let label = format!("watch {checkout}");
    crate::watch::run_watch_loop_with_cursor(
        local, debounce, rescan_every, rescan_on_arm, &label, control, cursor,
        |host| {
            let path = local_to_canonical(local, central, host).ok()?;
            let rel = arborsync_core::path::strip_central(central, &path).ok()?;
            let is_dir = std::fs::symlink_metadata(host).is_ok_and(|m| m.file_type().is_dir());
            (!rel.has_reserved_root_name() && !ignores.read().expect("ignores").is_ignored(&path, is_dir)).then_some(path)
        },
        |events| tx.send_batch(checkout, events).context("session dropped"),
        || tx.send(Work::Rescan { checkout: checkout.into() }).context("session dropped"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finished_ask_is_not_suppressed() {
        let (urgent_tx, _urgent_rx) = unbounded_channel();
        let (walk_tx, _walk_rx) = unbounded_channel();
        let (bulk_tx, _bulk_rx) = unbounded_channel();
        let mut outbound = Outbound::new(urgent_tx, walk_tx, bulk_tx);
        let key = ContentHash::ZERO;
        assert!(!outbound.suppress_ask(&key));
        outbound.sending.insert(key, false);
        assert!(outbound.suppress_ask(&key));
        outbound.sending.remove(&key);
        assert!(
            !outbound.suppress_ask(&key),
            "a send that finished must accept a subsequent chunk request"
        );
        outbound.parked.insert(
            key,
            ParkedAsk {
                job: FulfillJob {
                    content_hash: key,
                    missing: Vec::new(),
                    sources: vec![
                        arborsync_core::HostPath::resolve(
                            std::path::Path::new("/tmp"),
                            &arborsync_core::CanonicalPath::parse("/a.txt").unwrap(),
                        )
                        .unwrap(),
                    ],
                },
                size: None,
            },
        );
        assert!(outbound.suppress_ask(&key));
    }

    #[tokio::test]
    async fn next_outbound_yields_to_walk_after_urgent_burst() {
        let (urgent_tx, mut urgent_rx) = unbounded_channel();
        let (walk_tx, mut walk_rx) = unbounded_channel();
        for i in 1..=20u8 {
            urgent_tx
                .send(ProtocolMessage::NeedBlob {
                    content_hash: ContentHash::from_bytes([i; 32]),
                })
                .unwrap();
        }
        walk_tx
            .send(ProtocolMessage::GetChanges {
                checkout_id: "knowledge".into(),
                since_seq: 0,
                after_path: None,
                max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            })
            .unwrap();

        let mut streak = 0usize;
        let mut saw_walk_at = None;
        for step in 0..=MAX_URGENT_BURST {
            let msg = next_outbound(&mut urgent_rx, &mut walk_rx, &mut streak)
                .await
                .unwrap();
            if matches!(msg, ProtocolMessage::GetChanges { .. }) {
                saw_walk_at = Some(step);
                break;
            }
        }
        assert_eq!(
            saw_walk_at,
            Some(MAX_URGENT_BURST),
            "walk message must be serviced right after MAX_URGENT_BURST urgent frames"
        );
    }

    #[test]
    fn reconnect_backoff_grows_caps_and_resets_after_subscribe_ack() {
        let mut backoff = ReconnectBackoff::new();
        let expected = [1, 2, 4, 8, 15, 15];
        for secs in expected {
            assert_eq!(backoff.next_delay(), Duration::from_secs(secs));
        }
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
        assert_eq!(backoff.next_delay(), Duration::from_secs(2));
    }

    #[test]
    fn wake_detector_triggers_only_above_drift_threshold() {
        let mut wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mut mono = Instant::now();
        let mut wake = WakeDetector { wall, mono, tick: None };

        // Normal 2 s tick -> false
        wall += Duration::from_secs(2);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // 4 s extra wall drift (6 s wall vs 2 s mono) -> false
        wall += Duration::from_secs(6);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // Exact 5 s drift (7 s wall vs 2 s mono) -> false
        wall += Duration::from_secs(7);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // >5 s drift (8 s wall vs 2 s mono) -> true
        wall += Duration::from_secs(8);
        mono += Duration::from_secs(2);
        assert!(wake.check_at(wall, mono));

        // Subsequent normal tick after wake -> false (baseline advanced)
        wall += Duration::from_secs(2);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // Backward wall-clock jump (NTP adjustment) -> false
        wall -= Duration::from_secs(30);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // Normal tick after backward jump -> false (baseline updated to stepped-back wall)
        wall += Duration::from_secs(2);
        mono += Duration::from_secs(2);
        assert!(!wake.check_at(wall, mono));

        // Barely above 5 s drift (7.001 s wall vs 2 s mono) -> true
        wall += Duration::from_millis(7_001);
        mono += Duration::from_secs(2);
        assert!(wake.check_at(wall, mono));
    }

    #[tokio::test]
    async fn host_wake_resets_backoff_and_queues_rescan_for_all_checkouts() {
        let mut backoff = ReconnectBackoff::new();
        for _ in 0..4 {
            backoff.next_delay();
        }
        assert_eq!(backoff.next_delay(), MAX_BACKOFF);

        let (tx, mut rx) = work_channel(8);
        on_host_wake(&mut backoff, ["src", "docs"], &tx);
        assert_eq!(backoff.next_delay(), INITIAL_BACKOFF);

        rx.set_offline(false);
        let mut rescans = HashSet::new();
        for _ in 0..2 {
            match rx.recv().await.unwrap() {
                Work::Rescan { checkout } => { rescans.insert(checkout); }
                other => panic!("expected Rescan on wake, got {other:?}"),
            }
        }
        assert_eq!(rescans, HashSet::from(["src".to_string(), "docs".to_string()]));
        assert_eq!(rx.len(), 0);
    }

    #[tokio::test]
    async fn work_channel_coalesces_offline_events_and_bounds_online_queue() {
        let (tx, mut rx) = work_channel(4);

        for i in 0..200 {
            tx.send_batch(
                "src",
                vec![LocalEvent::Changed(
                    CanonicalPath::parse(&format!("/src/f{i}.txt")).unwrap(),
                )],
            )
            .unwrap();
        }
        for i in 0..50 {
            tx.send_batch(
                "docs",
                vec![LocalEvent::Changed(
                    CanonicalPath::parse(&format!("/docs/d{i}.txt")).unwrap(),
                )],
            )
            .unwrap();
        }
        assert_eq!(rx.len(), 2);

        rx.set_offline(false);
        let mut rescans = HashSet::new();
        for _ in 0..2 {
            match rx.recv().await.unwrap() {
                Work::Rescan { checkout } => {
                    rescans.insert(checkout);
                }
                other => panic!("expected coalesced Rescan, got {other:?}"),
            }
        }
        assert_eq!(
            rescans,
            HashSet::from(["src".to_string(), "docs".to_string()])
        );
        assert_eq!(rx.len(), 0);

        tx.send_batch(
            "src",
            vec![
                LocalEvent::Changed(CanonicalPath::parse("/src/one.txt").unwrap()),
                LocalEvent::Removed(CanonicalPath::parse("/src/old").unwrap()),
            ],
        )
        .unwrap();
        assert_eq!(rx.len(), 2);
        match rx.recv().await.unwrap() {
            Work::LocalBatch { checkout, events } => {
                assert_eq!(checkout, "src");
                assert_eq!(events.len(), 2);
            }
            other => panic!("expected LocalBatch, got {other:?}"),
        }
        assert_eq!(rx.len(), 0);

        for i in 0..25 {
            tx.send_batch(
                "src",
                vec![LocalEvent::Changed(
                    CanonicalPath::parse(&format!("/src/live{i}.txt")).unwrap(),
                )],
            )
            .unwrap();
        }
        assert_eq!(rx.len(), 1);
        match rx.recv().await.unwrap() {
            Work::Rescan { checkout } => assert_eq!(checkout, "src"),
            other => panic!("expected overflow Rescan, got {other:?}"),
        }

        tx.send_batch(
            "src",
            vec![
                LocalEvent::Changed(CanonicalPath::parse("/src/a.txt").unwrap()),
                LocalEvent::Changed(CanonicalPath::parse("/src/b.txt").unwrap()),
            ],
        )
        .unwrap();
        assert_eq!(rx.len(), 2);
        rx.set_offline(true);
        assert_eq!(rx.len(), 1);
    }

    #[test]
    fn daemon_disk_full_sync_wait_5_and_storage_failed_recovery() {
        let _watch_guard = crate::watch::tests::LIVE_WATCH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
        use arborsync_core::config::{CheckoutConfig, MasterConfig, MasterTransport, SlaveAcl, SlaveConfig};
        use arborsync_core::control::{
            MasterControlReq, MasterControlResp, SlaveControlReq, SlaveControlResp,
            send_master_control, send_slave_control,
        };
        use arborsync_core::keys::{format_hex_key, write_static_key};
        use arborsync_core::test_support::SyncSandbox;
        use arborsync_core::test_support::io_faults::IoFaults;
        use arborsync_core::tune::TuneSpec;

        let sandbox = SyncSandbox::new();
        let faults = IoFaults::new();
        let local = sandbox.add_checkout("dev-alice", "src");
        let master_key = sandbox.path().join("master/master.key");
        let slave_key = sandbox.slave_root("dev-alice").join("slave.key");
        std::fs::create_dir_all(master_key.parent().unwrap()).unwrap();
        std::fs::create_dir_all(slave_key.parent().unwrap()).unwrap();
        let m_pub = write_static_key(&master_key).unwrap();
        let s_pub = write_static_key(&slave_key).unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let listen = format!("127.0.0.1:{port}");

        let master_db = sandbox.master_db();
        let slave_db = sandbox.slave_db("dev-alice");
        std::fs::create_dir_all(master_db.parent().unwrap()).unwrap();
        std::fs::create_dir_all(slave_db.parent().unwrap()).unwrap();
        faults.watch_db(&master_db);
        faults.watch_db(&slave_db);

        let master_sock = master_db.parent().unwrap().join("control.sock");
        let slave_sock = slave_db.parent().unwrap().join("control.sock");

        let m_cfg = MasterConfig {
            central_root: sandbox.central_root().to_string_lossy().into_owned(),
            listen_addr: listen.clone(),
            transport: MasterTransport::Tcp,
            master_key_path: master_key.to_string_lossy().into_owned(),
            db_path: master_db.to_string_lossy().into_owned(),
            log_level: "warn".into(),
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 3600,
            status_interval_seconds: 0,
            max_checkouts_per_slave: 100,
            max_connections: 100,
            max_connection_attempts_per_minute: 60,
            control_socket: Some(master_sock.to_string_lossy().into_owned()),
            control_socket_mode: None,
            ignore: Vec::new(),
            slaves: vec![SlaveAcl {
                id: "dev-alice".into(),
                public_keys: vec![format_hex_key(&s_pub)],
                allowed_prefixes: vec!["/src".into()],
            }],
            tune: TuneSpec::default(),
        };
        let m_cfg_path = sandbox.master_config_path();
        std::fs::write(&m_cfg_path, m_cfg.to_toml().unwrap()).unwrap();
        std::fs::set_permissions(&m_cfg_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();

        let s_cfg = SlaveConfig {
            slave_id: "dev-alice".into(),
            master_addr: listen,
            transport: TransportKind::Tcp,
            slave_key_path: slave_key.to_string_lossy().into_owned(),
            master_public_keys: vec![format_hex_key(&m_pub)],
            db_path: slave_db.to_string_lossy().into_owned(),
            log_level: "warn".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 3600,
            status_interval_seconds: 0,
            control_socket: Some(slave_sock.to_string_lossy().into_owned()),
            control_socket_mode: None,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: local.to_string_lossy().into_owned(),
                ignore: Vec::new(),
            }],
            tune: TuneSpec::default(),
        };
        let s_cfg_path = sandbox.slave_root("dev-alice").join("slave.toml");
        std::fs::write(&s_cfg_path, s_cfg.to_toml().unwrap()).unwrap();
        std::fs::set_permissions(&s_cfg_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();

        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        struct ShutOnDrop(tokio::sync::watch::Sender<bool>);
        impl Drop for ShutOnDrop { fn drop(&mut self) { let _ = self.0.send(true); } }
        let _shut_guard = ShutOnDrop(shut_tx.clone());
        let m_task = tokio::spawn(crate::master::run_async_with(Some(m_cfg_path), crate::Shutdown::from_watch(shut_rx.clone())));
        let s_task = tokio::spawn(run_async_with(Some(s_cfg_path), false, crate::Shutdown::from_watch(shut_rx)));

        let get_slave_status = |sock: &Path| {
            let sock = sock.to_path_buf();
            tokio::task::spawn_blocking(move || send_slave_control(&sock, &SlaveControlReq::Status, Duration::from_secs(5)))
        };
        let get_master_status = |sock: &Path| {
            let sock = sock.to_path_buf();
            tokio::task::spawn_blocking(move || send_master_control(&sock, &MasterControlReq::Status, Duration::from_secs(5)))
        };
        let sync_wait = |sock: &Path| {
            let sock = sock.to_path_buf();
            tokio::task::spawn_blocking(move || {
                send_slave_control(&sock, &SlaveControlReq::SyncWait { path: None, cwd: None, timeout_secs: 15 }, Duration::from_secs(20))
            })
        };

        // Wait until slave is connected & synced.
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(15), "slave failed to connect");
            if let Ok(Ok(SlaveControlResp::SyncWait(SyncWaitResult::Synced))) = sync_wait(&slave_sock).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Part A (Test 3 end-to-end): Slave disk fills during download -> sync --wait returns 5 immediately,
        // then clears and arrives within 10s with sync --wait returning 0!
        let local_canon = std::fs::canonicalize(&local).unwrap();
        let central_src = sandbox.central_root().join("src");
        std::fs::create_dir_all(&central_src).unwrap();
        // Wait until master's live watcher is armed and replicates base.txt to the slave.
        let t_arm = Instant::now();
        let mut n = 0u32;
        loop {
            assert!(t_arm.elapsed() < Duration::from_secs(45), "master watcher did not arm / sync base.txt");
            if std::fs::read(local_canon.join("base.txt")).is_ok() {
                break;
            }
            n += 1;
            std::fs::write(central_src.join("base.txt"), format!("keep-me-{n}")).unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(sync_wait(&slave_sock).await.unwrap().unwrap().exit_code_if_sync(), Some(0));

        faults.fail_part_write_after(&local_canon, 256 * 1024);
        faults.set_free_bytes(&local_canon, arborsync_core::disk::DISK_RESERVE / 2);
        let big = vec![0x5Au8; 2 * 1024 * 1024];
        std::fs::write(central_src.join("big_dl.bin"), &big).unwrap();

        let wait_df = Instant::now();
        loop {
            if wait_df.elapsed() >= Duration::from_secs(10) {
                let mst = get_master_status(&master_sock).await;
                let sst = get_slave_status(&slave_sock).await;
                panic!("slave did not enter disk_full; master={mst:?} slave={sst:?} m_done={} s_done={}", m_task.is_finished(), s_task.is_finished());
            }
            if let Ok(Ok(SlaveControlResp::Status(st))) = get_slave_status(&slave_sock).await {
                if st.checkouts.iter().any(|c| c.disk_full.is_some()) { break; }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // sync --wait returns exit code 5 IMMEDIATELY without waiting for timeout!
        let t_sw = Instant::now();
        let sw = sync_wait(&slave_sock).await.unwrap().unwrap();
        assert!(matches!(sw, SlaveControlResp::SyncWait(SyncWaitResult::DiskFull)), "expected DiskFull, got {sw:?}");
        assert!(t_sw.elapsed() < Duration::from_secs(3), "sync --wait must return 5 immediately");

        // Clear fault -> arrives within 10s and sync --wait returns 0!
        faults.clear_part_write(&local_canon);
        faults.clear_free_bytes(&local_canon);
        let t_rec = Instant::now();
        loop {
            assert!(t_rec.elapsed() < Duration::from_secs(10), "download did not recover within 10s");
            if std::fs::read(local_canon.join("big_dl.bin")).ok().as_deref() == Some(big.as_slice()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert_eq!(sync_wait(&slave_sock).await.unwrap().unwrap().exit_code_if_sync(), Some(0));

        // Part B (Test 7 - Slave DB failure): fail redb write on slave -> daemon stays running,
        // Status shows storage_failed, SyncWait returns 5 -> clear -> reopens & converges!
        faults.set_db_fail(&slave_db, true);
        faults.set_free_bytes(slave_db.parent().unwrap(), arborsync_core::disk::DISK_RESERVE / 2);
        std::fs::write(local_canon.join("after_slave_db_fail.txt"), b"slave-survives").unwrap();

        let t_sf = Instant::now();
        loop {
            assert!(t_sf.elapsed() < Duration::from_secs(10), "slave did not enter storage_failed");
            assert!(!s_task.is_finished(), "slave daemon must NOT exit on storage_failed");
            if let Ok(Ok(SlaveControlResp::Status(st))) = get_slave_status(&slave_sock).await {
                if st.storage_failed.is_some() { break; }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let sw = sync_wait(&slave_sock).await.unwrap().unwrap();
        assert!(matches!(sw, SlaveControlResp::SyncWait(SyncWaitResult::DiskFull)), "expected DiskFull on storage_failed, got {sw:?}");

        faults.set_db_fail(&slave_db, false);
        faults.clear_free_bytes(slave_db.parent().unwrap());
        let t_srec = Instant::now();
        loop {
            assert!(t_srec.elapsed() < Duration::from_secs(15), "slave did not recover from storage_failed");
            if std::fs::read(central_src.join("after_slave_db_fail.txt")).ok().as_deref() == Some(b"slave-survives".as_slice()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert_eq!(sync_wait(&slave_sock).await.unwrap().unwrap().exit_code_if_sync(), Some(0));

        // Part C (Test 7 - Master DB failure): fail redb write on central -> daemon stays running,
        // Master Status shows storage_failed -> clear -> reopens & converges with no lost edit!
        faults.set_db_fail(&master_db, true);
        faults.set_free_bytes(master_db.parent().unwrap(), arborsync_core::disk::DISK_RESERVE / 2);
        std::fs::write(central_src.join("after_master_db_fail.txt"), b"master-survives").unwrap();

        let t_mf = Instant::now();
        loop {
            assert!(t_mf.elapsed() < Duration::from_secs(10), "master did not enter storage_failed");
            assert!(!m_task.is_finished(), "master daemon must NOT exit on storage_failed");
            if let Ok(Ok(MasterControlResp::Status(st))) = get_master_status(&master_sock).await {
                if st.storage_failed.is_some() { break; }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        faults.set_db_fail(&master_db, false);
        faults.clear_free_bytes(master_db.parent().unwrap());
        let t_mrec = Instant::now();
        loop {
            assert!(t_mrec.elapsed() < Duration::from_secs(30), "master did not recover from storage_failed");
            if std::fs::read(local_canon.join("after_master_db_fail.txt")).ok().as_deref() == Some(b"master-survives".as_slice()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert_eq!(sync_wait(&slave_sock).await.unwrap().unwrap().exit_code_if_sync(), Some(0));

        let _ = shut_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), s_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), m_task).await;
        });
    }

    trait SyncRespExt {
        fn exit_code_if_sync(&self) -> Option<i32>;
    }
    impl SyncRespExt for SlaveControlResp {
        fn exit_code_if_sync(&self) -> Option<i32> {
            match self { SlaveControlResp::SyncWait(r) => Some(r.exit_code()), _ => None }
        }
    }
}
