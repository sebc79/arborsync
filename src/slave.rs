use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use arborsync_core::LocalEvent;
use arborsync_core::control::{self, SlaveControlReq, SlaveControlResp};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::{HashKey, HashNeed};
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::path::local_to_canonical;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::slave::{
    ApplyBulkPlan, HandlePlan, LinkState, Reply, RescanStat, RescanStated, Slave, SlaveError,
    prepare_fulfill_from_host,
};
use arborsync_core::status::SlaveStatus;
use arborsync_core::transfer::PreparedFulfill;
use arborsync_core::transport::{
    self, ClientEndpoint, Connection, client_endpoint_with, connect, copy_bulk_body_async,
    read_bulk_header,
};
use arborsync_core::tune::FulfillAdmission;
use arborsync_core::{CanonicalPath, LoadedSlave, ReloadError, SlaveReload, TransportKind};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::actor::Actor;
use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

type SlaveHandle = Actor<Slave>;
type ControlOutboundSlot = Arc<Mutex<Option<UnboundedSender<Vec<ProtocolMessage>>>>>;

struct ControlSlotGuard {
    slot: ControlOutboundSlot,
}

impl Drop for ControlSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = None;
        }
    }
}

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const MAX_QUEUED_LOCAL_EVENTS: usize = 4096;
const MAX_INBOUND_BULK: usize = 16;
const MAX_SIGNATURES: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
enum Work {
    LocalBatch {
        checkout: String,
        events: Vec<LocalEvent>,
    },
    Rescan {
        checkout: String,
    },
}

enum SessionExit {
    Shutdown,
}

struct ControlSocketGuard {
    socket: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ControlSocketGuard {
    fn drop(&mut self) {
        self.task.abort();
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if let Ok(meta) = std::fs::symlink_metadata(&self.socket) {
                if meta.file_type().is_socket() {
                    let _ = std::fs::remove_file(&self.socket);
                }
            }
        }
    }
}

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
        for id in ids {
            let Some((_, local, central)) = watched.iter().find(|(cid, ..)| cid == &id) else {
                continue;
            };
            self.stop_ids(std::iter::once(id.as_str()));
            let (handle, mut control) = watch_channel();
            let local = local.clone();
            let central = central.clone();
            let slave = slave.clone();
            let work_tx = work_tx.clone();
            let checkout_id = id.clone();
            let thread = std::thread::spawn(move || {
                let mut rescan_on_arm = false;
                loop {
                    let Some((debounce, rescan_every)) = slave.call_blocking(|s| {
                        (
                            Duration::from_millis(s.watcher_debounce_ms()),
                            Duration::from_secs(s.rescan_interval_seconds()),
                        )
                    }) else {
                        return;
                    };
                    match watch_checkout(
                        &checkout_id,
                        &local,
                        &central,
                        debounce,
                        rescan_every,
                        rescan_on_arm,
                        &work_tx,
                        &mut control,
                    ) {
                        Ok(WatchCommand::Stop) => return,
                        Ok(WatchCommand::Restart) => {
                            rescan_on_arm = true;
                        }
                        Err(err) => {
                            if work_tx.is_closed() {
                                return;
                            }
                            log::warn!("watch {checkout_id} stopped: {err}");
                            if control.wait_backoff(Duration::from_secs(1))
                                == Some(WatchCommand::Stop)
                            {
                                return;
                            }
                            rescan_on_arm = true;
                        }
                    }
                }
            });
            self.entries.insert(id, WatcherEntry { handle, thread });
        }
    }

    fn stop_ids<'a>(&mut self, ids: impl IntoIterator<Item = &'a str>) {
        let mut stopped = Vec::new();
        for id in ids {
            if let Some(entry) = self.entries.remove(id) {
                entry.handle.stop();
                stopped.push((id.to_owned(), entry.thread));
            }
        }
        for (id, thread) in stopped {
            if let Err(err) = thread.join() {
                log::warn!("checkout watcher {id} panicked: {err:?}");
            }
        }
    }

    fn restart_all(&self) {
        for entry in self.entries.values() {
            entry.handle.restart();
        }
    }

    fn stop_all(&mut self) {
        let entries: Vec<(String, WatcherEntry)> = self.entries.drain().collect();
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

#[derive(Debug)]
struct WorkClosed;

impl fmt::Display for WorkClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("work receiver dropped")
    }
}

impl std::error::Error for WorkClosed {}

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

    fn push(&mut self, work: Work) -> Result<(), WorkClosed> {
        if self.receiver_dropped {
            return Err(WorkClosed);
        }
        if self.offline {
            let checkout = match work {
                Work::LocalBatch { checkout, .. } | Work::Rescan { checkout } => checkout,
            };
            self.rescans.insert(checkout);
            return Ok(());
        }
        match work {
            Work::Rescan { checkout } => {
                self.locals.retain(|(c, _)| c != &checkout);
                self.rescans.insert(checkout);
            }
            Work::LocalBatch { checkout, events } => {
                return self.push_batch(&checkout, events);
            }
        }
        Ok(())
    }

    fn push_batch(&mut self, checkout: &str, events: Vec<LocalEvent>) -> Result<(), WorkClosed> {
        if self.receiver_dropped {
            return Err(WorkClosed);
        }
        if events.is_empty() {
            return Ok(());
        }
        if self.offline {
            self.rescans.insert(checkout.into());
            return Ok(());
        }
        if self.rescans.contains(checkout) {
            return Ok(());
        }
        if self.locals.len().saturating_add(events.len()) > self.max_locals {
            self.locals.retain(|(c, _)| c != checkout);
            self.rescans.insert(checkout.into());
            if self.locals.len() >= self.max_locals {
                self.coalesce_all_to_rescans();
            }
            return Ok(());
        }
        for event in events {
            self.locals.push_back((checkout.into(), event));
        }
        Ok(())
    }

    fn pop_next(&mut self) -> Option<Work> {
        if let Some((checkout, first)) = self.locals.pop_front() {
            let mut events = vec![first];
            while self
                .locals
                .front()
                .is_some_and(|(next_ck, _)| next_ck == &checkout)
            {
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
        Self {
            buf: Arc::clone(&self.buf),
            notify: Arc::clone(&self.notify),
        }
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
    fn send(&self, work: Work) -> Result<(), WorkClosed> {
        self.buf.lock().expect("work buffer").push(work)?;
        self.notify.notify_one();
        Ok(())
    }

    fn send_batch(&self, checkout: &str, events: Vec<LocalEvent>) -> Result<(), WorkClosed> {
        self.buf
            .lock()
            .expect("work buffer")
            .push_batch(checkout, events)?;
        self.notify.notify_one();
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.buf.lock().expect("work buffer").receiver_dropped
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
    (
        WorkSender {
            buf: Arc::clone(&buf),
            notify: Arc::clone(&notify),
        },
        WorkReceiver { buf, notify },
    )
}

struct ReconnectBackoff {
    current: Duration,
}

impl ReconnectBackoff {
    fn new() -> Self {
        Self {
            current: INITIAL_BACKOFF,
        }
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

async fn offer_slave_hashes(slave: &SlaveHandle, hasher: &mut HashPump, needs: Vec<HashNeed>) {
    if needs.is_empty() {
        return;
    }
    let Some(cap) = slave
        .try_call(|s| s.tune().hashing_workers().get())
        .await
    else {
        return;
    };
    let mut started: Vec<HashKey> = Vec::new();
    hasher.offer(needs, cap, |key| started.push(key.clone()));
    if !started.is_empty() {
        slave.send(move |s| {
            for key in &started {
                s.start_hashed(key);
            }
        });
    }
}

async fn kick_slave_hashes(slave: &SlaveHandle, hasher: &mut HashPump) {
    let Some(cap) = slave
        .try_call(|s| s.tune().hashing_workers().get())
        .await
    else {
        return;
    };
    let mut started: Vec<HashKey> = Vec::new();
    hasher.kick(cap, |key| started.push(key.clone()));
    if !started.is_empty() {
        slave.send(move |s| {
            for key in &started {
                s.start_hashed(key);
            }
        });
    }
}

async fn offer_pending_hashes(slave: &SlaveHandle, hasher: &mut HashPump) {
    let Some((needs, cap)) = slave
        .try_call(|s| (s.take_hash_jobs(), s.tune().hashing_workers().get()))
        .await
    else {
        return;
    };
    if needs.is_empty() {
        return;
    }
    let mut started: Vec<HashKey> = Vec::new();
    hasher.offer(needs, cap, |key| started.push(key.clone()));
    if !started.is_empty() {
        slave.send(move |s| {
            for key in &started {
                s.start_hashed(key);
            }
        });
    }
}

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    tokio::runtime::Runtime::new()?.block_on(run_async(config))
}

async fn run_async(config: Option<PathBuf>) -> anyhow::Result<()> {
    let config_path = config.unwrap_or_else(default_config_path);
    let cfg = LoadedSlave::load(&config_path)
        .with_context(|| format!("load {}", config_path.display()))?;
    apply_file_log_level(cfg.log_level());

    let secret = read_static_key(cfg.slave_key_path())
        .with_context(|| format!("read {}", cfg.slave_key_path().display()))?;
    let pin = format_hex_key(&public_from_secret(&secret));
    log::info!("slave public key {pin}");

    let store = crate::open_db(cfg.db_path(), "cache")?;

    let mut shutdown = crate::Shutdown::install();
    let (slave, _actor_thread) = Actor::spawn("slave-actor", Slave::open(cfg, store)?);
    let control_out: ControlOutboundSlot = Arc::new(Mutex::new(None));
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

    let _control_socket = {
        let ctrl_slave = slave.clone();
        let ctrl_out = Arc::clone(&control_out);
        match control::serve_control(socket.clone(), mode, move |req| {
            handle_slave_control(ctrl_slave.clone(), Arc::clone(&ctrl_out), req)
        }) {
            Ok(task) => Some(ControlSocketGuard { socket, task }),
            Err(err) => {
                log::warn!("control socket {}: {err}", socket.display());
                None
            }
        }
    };
    log::info!("tune hashing.workers={workers} from={workers_spec}");
    log::info!("slave transport {transport}");
    log::info!("slave {slave_id} ready");

    let (work_tx, mut work_rx) = work_channel(MAX_QUEUED_LOCAL_EVENTS);
    let mut watchers = CheckoutWatchers::default();
    watchers
        .spawn_many(watched.into_iter().map(|(id, _, _)| id), &slave, &work_tx)
        .await;

    let mut reload = ReloadTrigger::new(config_path.clone())?;

    let mut backoff = ReconnectBackoff::new();
    'outer: loop {
        if shutdown.is_triggered() {
            break;
        }
        let err = match session(
            &secret,
            &slave,
            &control_out,
            &mut work_rx,
            &mut reload,
            &config_path,
            &work_tx,
            &mut watchers,
            &mut backoff,
            &mut shutdown,
        )
        .await
        {
            Ok(SessionExit::Shutdown) => break,
            Err(err) => err,
        };
        work_rx.set_offline(true);
        log::warn!("{err:#}");
        let err_text = format!("{err:#}");
        let status_every = slave
            .call(move |s| {
                s.reset_session_state();
                s.note_status_error(None, err_text);
                s.status_interval_seconds()
            })
            .await;
        let delay = backoff.next_delay();
        let reconnect_sleep = tokio::time::sleep(delay);
        tokio::pin!(reconnect_sleep);
        let mut status_clock = crate::status::Clock::new(status_every);
        loop {
            tokio::select! {
                _ = shutdown.recv() => break 'outer,
                _ = &mut reconnect_sleep => break,
                _ = status_clock.tick() => {
                    let _ = emit_slave_status(&slave, LinkState::offline(work_rx.len())).await;
                }
                _ = reload.next() => {
                    if let Some(plan) =
                        reload_slave_from_disk(&config_path, &slave, &work_tx, &mut watchers).await
                    {
                        status_clock.set_interval(plan.status_interval_seconds);
                    }
                    break;
                }
            }
        }
    }

    watchers.stop_all();
    reload.stop();
    drop(_control_socket);
    drop(slave);
    Ok(())
}

async fn handle_slave_control(
    slave: SlaveHandle,
    control_out: ControlOutboundSlot,
    req: SlaveControlReq,
) -> SlaveControlResp {
    let (resp, msgs) = slave
        .call(move |s| match req {
            SlaveControlReq::ArmPush {
                checkout_id,
                prefix,
                token,
            } => match s.arm_source_recovery(&checkout_id, prefix, token) {
                Ok((sr, msgs)) => (SlaveControlResp::Armed(sr), msgs),
                Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
            },
            SlaveControlReq::CancelPush { checkout_id } => {
                match s.cancel_source_recovery(&checkout_id) {
                    Ok((had, msgs)) => (SlaveControlResp::Cancelled(had), msgs),
                    Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
                }
            }
            SlaveControlReq::AdoptCentral {
                checkout_id,
                prefix,
                sidecar,
            } => match s.adopt_central(&checkout_id, prefix, sidecar) {
                Ok((count, msgs)) => (SlaveControlResp::Adopted(count), msgs),
                Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
            },
            SlaveControlReq::RecoveryStatus => {
                (SlaveControlResp::Status(s.recovery_status()), Vec::new())
            }
        })
        .await;
    if !msgs.is_empty() {
        if let Ok(slot) = control_out.lock() {
            if let Some(tx) = slot.as_ref() {
                let _ = tx.send(msgs);
            }
        }
    }
    resp
}

async fn reload_slave_from_disk(
    path: &Path,
    slave: &SlaveHandle,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
) -> Option<SlaveReload> {
    let path_buf = path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || LoadedSlave::load(&path_buf)).await;
    let next = match loaded {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(err)) => {
            log::warn!("reload {}: {err}", path.display());
            return None;
        }
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            return None;
        }
    };
    let result = slave
        .call(move |s| {
            let old_debounce = s.watcher_debounce_ms();
            let old_rescan = s.rescan_interval_seconds();
            s.reload(next).map(|plan| (plan, old_debounce, old_rescan))
        })
        .await;
    match result {
        Ok((plan, old_debounce, old_rescan)) => {
            apply_file_log_level(&plan.log_level);
            let watcher_timing_changed = plan.watcher_debounce_ms != old_debounce
                || plan.rescan_interval_seconds != old_rescan;
            watchers.stop_ids(plan.removed.iter().map(String::as_str));
            if watcher_timing_changed {
                watchers.restart_all();
            }
            watchers
                .spawn_many(plan.added.iter().cloned(), slave, work_tx)
                .await;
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

#[allow(clippy::too_many_arguments)]
async fn session(
    secret: &[u8; 32],
    slave: &SlaveHandle,
    control_out: &ControlOutboundSlot,
    work: &mut WorkReceiver,
    reload: &mut ReloadTrigger,
    config_path: &Path,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
    backoff: &mut ReconnectBackoff,
    shutdown: &mut crate::Shutdown,
) -> anyhow::Result<SessionExit> {
    let (addr_text, transport_kind, pinned_masters, subscribe, epoch_report, status_every) = slave
        .call(|s| {
            let addr = s.master_addr().to_string();
            let kind = s.transport();
            let pins = s.pins_master().to_vec();
            let sub = s.subscribe();
            let report = s.epoch_report();
            s.note_outbound(&report);
            (addr, kind, pins, sub, report, s.status_interval_seconds())
        })
        .await;
    let addrs: Vec<SocketAddr> = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(SessionExit::Shutdown),
        looked = tokio::net::lookup_host(&addr_text) => {
            looked.with_context(|| format!("resolve {addr_text}"))?.collect()
        }
    };
    if addrs.is_empty() {
        anyhow::bail!("no address for {addr_text}");
    }

    let (endpoint, conn) = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(SessionExit::Shutdown),
        connected = connect_any(transport_kind, &addrs, secret, &pinned_masters) => connected?,
    };
    let mut conn_guard = SessionConnGuard {
        endpoint: endpoint.clone(),
        conn: conn.clone(),
        reason: b"session_end",
    };
    let peer = transport::peer_static_key(&conn)?;
    if let Err(Reply::Hangup { reason }) = slave.call(move |s| s.pin_check(peer)).await {
        anyhow::bail!("{reason}");
    }

    let handshake_deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let (mut send, mut recv) = tokio::select! {
        biased;
        _ = shutdown.recv() => {
            conn_guard.reason = b"shutdown";
            return Ok(SessionExit::Shutdown);
        }
        opened = tokio::time::timeout_at(handshake_deadline, transport::open_control(&conn)) => {
            match opened {
                Ok(res) => res?,
                Err(_) => anyhow::bail!("open control stream timed out"),
            }
        }
    };
    tokio::time::timeout_at(
        handshake_deadline,
        transport::write_frame(&mut send, &subscribe),
    )
    .await
    .map_err(|_| anyhow::anyhow!("write Subscribe timed out"))??;
    tokio::time::timeout_at(
        handshake_deadline,
        transport::write_frame(&mut send, &epoch_report),
    )
    .await
    .map_err(|_| anyhow::anyhow!("write EpochReport timed out"))??;
    let (urgent_tx, mut urgent_rx) = unbounded_channel::<ProtocolMessage>();
    let (walk_tx, mut walk_rx) = unbounded_channel::<ProtocolMessage>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    tokio::spawn(async move {
        while let Some(msg) = next_outbound(&mut urgent_rx, &mut walk_rx).await {
            if let Err(err) = transport::write_frame(&mut send, &msg).await {
                let _ = write_err_tx.send(err);
                return;
            }
        }
    });
    let (bulk_tx, mut bulk_rx) = unbounded_channel();
    let (stat_tx, mut stat_rx) = unbounded_channel::<StatBatchDone>();
    let mut hasher = HashPump::new();
    let mut outbound = Outbound::new(urgent_tx, walk_tx.clone(), bulk_tx);
    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown.recv() => {
                conn_guard.reason = b"shutdown";
                return Ok(SessionExit::Shutdown);
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            frame = tokio::time::timeout_at(handshake_deadline, transport::read_frame(&mut recv)) => {
                match frame {
                    Ok(frame) => frame,
                    Err(_) => anyhow::bail!("initial SubscribeAck timed out"),
                }
            }
        };
        let msg = frame?;
        let is_ack = matches!(msg, ProtocolMessage::SubscribeAck { .. });
        let is_reject = matches!(msg, ProtocolMessage::SubscribeReject { .. });
        outbound.ingest(slave, &conn, msg).await?;
        if is_ack {
            backoff.reset();
            break;
        }
        if is_reject {
            let report = slave
                .call(|s| {
                    let r = s.epoch_report();
                    s.note_outbound(&r);
                    r
                })
                .await;
            outbound.enqueue(vec![report])?;
        }
    }
    let (ctrl_tx, mut ctrl_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    {
        *control_out.lock().expect("control_out") = Some(ctrl_tx);
    }
    let _control_slot_guard = ControlSlotGuard {
        slot: Arc::clone(control_out),
    };
    work.set_offline(false);
    offer_pending_hashes(slave, &mut hasher).await;
    let mut stat_gen = 0u64;
    let mut active_stat_gen: Option<u64> = None;
    kick_crawl(
        slave,
        &mut outbound,
        &mut hasher,
        &mut stat_gen,
        &mut active_stat_gen,
        &stat_tx,
    )
    .await?;
    log::info!("connected to {addr_text}");

    let mut status_clock = crate::status::Clock::new(status_every);
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    loop {
        let work_depth = work.len();
        let stat_busy = active_stat_gen.is_some();
        let serving = outbound.serving();
        let crawl_ready = slave
            .call(move |s| !matches!(crawl_readiness(s, serving, stat_busy), CrawlReady::Idle))
            .await;
        tokio::select! {
            _ = shutdown.recv() => {
                conn_guard.reason = b"shutdown";
                conn.close(b"shutdown");
                endpoint.close(b"shutdown");
                let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
                return Ok(SessionExit::Shutdown);
            }
            frame = transport::read_frame(&mut recv) => {
                let msg = frame?;
                let is_ack = matches!(msg, ProtocolMessage::SubscribeAck { .. });
                outbound.ingest(slave, &conn, msg).await?;
                if is_ack {
                    backoff.reset();
                }
                offer_pending_hashes(slave, &mut hasher).await;
            }
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (mut recv, permit) = incoming?;
                let slave_bg = slave.clone();
                bulk_in.spawn(async move {
                    let _permit = permit;
                    let header = read_bulk_header(&mut recv).await?;
                    let header_for_prep = header.clone();
                    let plan = slave_bg
                        .call(move |s| {
                            s.begin_apply_bulk(header_for_prep.size);
                            s.prepare_apply_bulk(header_for_prep)
                        })
                        .await?;
                    let reply = match plan {
                        ApplyBulkPlan::Done(reply) => {
                            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink())
                                .await?;
                            slave_bg
                                .call(move |s| {
                                    s.end_apply_bulk(&reply);
                                    reply
                                })
                                .await
                        }
                        ApplyBulkPlan::Reconstruct(job) => {
                            let outcome =
                                transport::receive_bulk_outcome(&mut recv, header.size, job)
                                    .await?;
                            slave_bg
                                .call(move |s| {
                                    let reply = s.finish_apply_bulk(outcome)?;
                                    s.end_apply_bulk(&reply);
                                    Ok::<_, SlaveError>(reply)
                                })
                                .await?
                        }
                    };
                    Ok(reply)
                });
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined
                    .map_err(|err| anyhow::anyhow!("slave bulk task join: {err}"))??;
                outbound.push_reply(&conn, reply)?;
                offer_pending_hashes(slave, &mut hasher).await;
            }
            Some(result) = bulk_rx.recv() => {
                outbound.on_bulk_done(slave, &conn, result).await?;
                offer_pending_hashes(slave, &mut hasher).await;
            }
            Some(ctrl_msgs) = ctrl_rx.recv() => {
                outbound.enqueue(ctrl_msgs)?;
                offer_pending_hashes(slave, &mut hasher).await;
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )
                .await?;
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            Some(first) = hasher.next_done(), if hasher.has_inflight() => {
                hasher.absorb_ready(first);
                kick_slave_hashes(slave, &mut hasher).await;
                offer_pending_hashes(slave, &mut hasher).await;
                if let Some(dones) = hasher.take_ready_batch() {
                    let outs = slave.call(move |s| s.commit_hashed_batch(dones)).await?;
                    outbound.enqueue(outs)?;
                    offer_pending_hashes(slave, &mut hasher).await;
                    kick_crawl(
                        slave,
                        &mut outbound,
                        &mut hasher,
                        &mut stat_gen,
                        &mut active_stat_gen,
                        &stat_tx,
                    )
                    .await?;
                }
            }
            Some(done) = stat_rx.recv() => {
                if active_stat_gen == Some(done.generation) {
                    active_stat_gen = None;
                }
                match done.result {
                    Ok(stated) => {
                        let outs = slave.call(move |s| s.apply_rescan_stats(stated)).await?;
                        outbound.enqueue(outs)?;
                        offer_pending_hashes(slave, &mut hasher).await;
                    }
                    Err(err) => {
                        log::warn!("rescan stat worker failed for {}: {err}", done.checkout_id);
                        let cid = done.checkout_id;
                        slave.send(move |s| s.abort_rescan(&cid));
                    }
                }
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )
                .await?;
            }
            _ = std::future::ready(()), if crawl_ready => {
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )
                .await?;
            }
            work = work.recv() => {
                let Some(work) = work else {
                    anyhow::bail!("watch channel closed");
                };
                match work {
                    Work::LocalBatch { checkout, events } => {
                        let planned = slave
                            .call(move |s| {
                                if !s.has_checkout(&checkout) {
                                    return Ok(None);
                                }
                                s.plan_local_batch(&checkout, events).map(Some)
                            })
                            .await;
                        match planned {
                            Ok(Some(plan)) => {
                                outbound.enqueue(plan.send)?;
                                offer_slave_hashes(slave, &mut hasher, plan.hash).await;
                            }
                            Ok(None) | Err(SlaveError::UnknownCheckout(_)) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Work::Rescan { checkout } => {
                        let res = slave
                            .call(move |s| {
                                if !s.has_checkout(&checkout) {
                                    return Ok(());
                                }
                                s.request_rescan(&checkout)
                            })
                            .await;
                        match res {
                            Ok(()) | Err(SlaveError::UnknownCheckout(_)) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                }
            }
            _ = reload.next() => {
                if apply_live_slave_reload(
                    config_path,
                    slave,
                    work_tx,
                    watchers,
                    peer,
                    &outbound.urgent_tx,
                    &mut status_clock,
                )
                .await?
                {
                    active_stat_gen = None;
                }
            }
            _ = status_clock.tick() => {
                let link = LinkState {
                    connected: true,
                    parked: outbound.parked.len(),
                    sending: outbound.sending.len(),
                    work_depth,
                };
                let _ = emit_slave_status(slave, link).await;
            }
        }
    }
}

async fn connect_any(
    kind: TransportKind,
    addrs: &[SocketAddr],
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
) -> anyhow::Result<(ClientEndpoint, Connection)> {
    let mut last_err = None;
    for &addr in addrs {
        let endpoint = match client_endpoint_with(kind, addr, secret, pinned_masters) {
            Ok(endpoint) => endpoint,
            Err(err) => {
                last_err = Some(anyhow::Error::new(err).context(format!("bind for {addr}")));
                continue;
            }
        };
        match connect(&endpoint, addr).await {
            Ok(conn) => return Ok((endpoint, conn)),
            Err(err) => {
                last_err = Some(anyhow::Error::new(err).context(format!("connect {addr}")));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no address to connect")))
}

enum CrawlReady {
    Step,
    Stat,
    Idle,
}

fn crawl_readiness(slave: &Slave, serving: bool, stat_busy: bool) -> CrawlReady {
    if slave.crawl_has_pages() && slave.should_step_crawl(serving) {
        return CrawlReady::Step;
    }
    if stat_busy || (serving && slave.crawl_has_pages()) {
        return CrawlReady::Idle;
    }
    if slave.rescan_wants_stat() {
        CrawlReady::Stat
    } else if slave.should_step_crawl(serving) {
        CrawlReady::Step
    } else {
        CrawlReady::Idle
    }
}

enum CrawlAction {
    Idle,
    Send(Vec<ProtocolMessage>),
    Stat(Vec<RescanStat>),
}

async fn kick_crawl(
    slave: &SlaveHandle,
    outbound: &mut Outbound,
    hasher: &mut HashPump,
    stat_gen: &mut u64,
    active_stat_gen: &mut Option<u64>,
    stat_tx: &UnboundedSender<StatBatchDone>,
) -> anyhow::Result<()> {
    let serving = outbound.serving();
    let stat_busy = active_stat_gen.is_some();
    let action = slave
        .call(move |s| match crawl_readiness(s, serving, stat_busy) {
            CrawlReady::Idle => Ok(CrawlAction::Idle),
            CrawlReady::Step => match s.crawl_step() {
                Ok(outs) => Ok(CrawlAction::Send(outs)),
                Err(SlaveError::UnknownCheckout(_)) => Ok(CrawlAction::Idle),
                Err(err) => Err(err),
            },
            CrawlReady::Stat => match s.take_rescan_stats() {
                Ok(batch) => Ok(CrawlAction::Stat(batch)),
                Err(SlaveError::UnknownCheckout(_)) => Ok(CrawlAction::Idle),
                Err(err) => Err(err),
            },
        })
        .await?;
    match action {
        CrawlAction::Idle => Ok(()),
        CrawlAction::Send(outs) => {
            outbound.enqueue(outs)?;
            offer_pending_hashes(slave, hasher).await;
            Ok(())
        }
        CrawlAction::Stat(batch) => {
            let Some(checkout_id) = batch.first().map(|s| s.checkout_id().to_string()) else {
                return Ok(());
            };
            *stat_gen = stat_gen.wrapping_add(1);
            let generation = *stat_gen;
            *active_stat_gen = Some(generation);
            let tx = stat_tx.clone();
            tokio::spawn(async move {
                let stated = tokio::task::spawn_blocking(move || {
                    batch
                        .into_iter()
                        .map(RescanStat::inspect)
                        .collect::<Vec<_>>()
                })
                .await;
                let result = match stated {
                    Ok(stated) => Ok(stated),
                    Err(err) => Err(err.to_string()),
                };
                if tx
                    .send(StatBatchDone {
                        generation,
                        checkout_id,
                        result,
                    })
                    .is_err()
                {
                    log::warn!("rescan stat channel closed");
                }
            });
            Ok(())
        }
    }
}

async fn next_outbound(
    urgent: &mut tokio::sync::mpsc::UnboundedReceiver<ProtocolMessage>,
    walk: &mut tokio::sync::mpsc::UnboundedReceiver<ProtocolMessage>,
) -> Option<ProtocolMessage> {
    tokio::select! {
        biased;
        msg = urgent.recv() => match msg {
            Some(msg) => Some(msg),
            None => walk.recv().await,
        },
        msg = walk.recv() => match msg {
            Some(msg) => Some(msg),
            None => urgent.recv().await,
        },
    }
}

async fn emit_slave_status(slave: &SlaveHandle, link: LinkState) -> Option<SlaveStatus> {
    let outcome = slave
        .call(move |s| {
            let period = s.status_interval_seconds();
            if period == 0 {
                return None;
            }
            let status = s.take_status(link);
            Some((period, status))
        })
        .await;
    if let Some((period, status)) = outcome {
        log::info!("{}", status.line(period));
        Some(status)
    } else {
        None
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
        let (subscribe, report) = slave
            .call(|s| {
                let sub = s.subscribe();
                let rep = s.epoch_report();
                s.note_outbound(&rep);
                (sub, rep)
            })
            .await;
        urgent_tx
            .send(subscribe)
            .map_err(|_| anyhow::anyhow!("control writer closed"))?;
        urgent_tx
            .send(report)
            .map_err(|_| anyhow::anyhow!("control writer closed"))?;
    }
    Ok(plan.resubscribe)
}

type AskKey = (String, CanonicalPath, ContentHash);
type IsLarge = bool;

struct ParkedAsk {
    msg: ProtocolMessage,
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
        if let Some(old_seq) = self.by_key.remove(&key) {
            self.by_seq.remove(&old_seq);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_key.insert(key.clone(), seq);
        self.by_seq.insert(seq, (key, ask));
    }

    fn pop_first_where(&mut self, mut pred: impl FnMut(&ParkedAsk) -> bool) -> Option<ParkedAsk> {
        let seq = self
            .by_seq
            .iter()
            .find_map(|(&seq, (_, ask))| pred(ask).then_some(seq))?;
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
    sig_sem: Arc<Semaphore>,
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
            sig_sem: Arc::new(Semaphore::new(MAX_SIGNATURES)),
        }
    }

    fn serving(&self) -> bool {
        !self.sending.is_empty() || !self.parked.is_empty()
    }

    async fn ingest(
        &mut self,
        slave: &SlaveHandle,
        conn: &Connection,
        msg: ProtocolMessage,
    ) -> anyhow::Result<()> {
        if let Some(key) = signature_request_key(&msg) {
            let msg_for_log = msg.clone();
            let key_for_size = (key.0.clone(), key.1.clone());
            let (admission, size) = slave
                .call(move |s| {
                    s.note_inbound(&msg_for_log);
                    let size = s
                        .announced_size(&key_for_size.0, &key_for_size.1)
                        .ok()
                        .flatten();
                    let admission = s.tune().fulfill_admission().expect("slave role");
                    (admission, size)
                })
                .await;
            if self.suppress_ask(&key) {
                return Ok(());
            }
            if !self.admits(admission, size) {
                self.parked.insert(key, ParkedAsk { msg, size });
                return Ok(());
            }
            return self.start_ask(slave, conn, msg, size).await;
        }
        match slave.call(move |s| s.handle_plan(msg)).await? {
            HandlePlan::Reply(reply) => self.push_reply(conn, reply),
            HandlePlan::Signature { job, also_send } => {
                if !also_send.is_empty() {
                    self.enqueue(also_send)?;
                }
                let tx = self.urgent_tx.clone();
                let sem = self.sig_sem.clone();
                tokio::spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    match tokio::task::spawn_blocking(move || job.build()).await {
                        Ok(msg) => {
                            let _ = tx.send(msg);
                        }
                        Err(err) => log::warn!("slave signature join: {err}"),
                    }
                });
                Ok(())
            }
        }
    }

    fn enqueue(&mut self, msgs: Vec<ProtocolMessage>) -> anyhow::Result<()> {
        for msg in msgs {
            let tx = if matches!(
                msg,
                ProtocolMessage::SignatureRequest { .. }
                    | ProtocolMessage::EpochReport { .. }
                    | ProtocolMessage::RecoveryRootReport { .. }
                    | ProtocolMessage::RecoveryPreviewResult { .. }
            ) {
                &self.urgent_tx
            } else {
                &self.walk_tx
            };
            tx.send(msg)
                .map_err(|_| anyhow::anyhow!("control writer closed"))?;
        }
        Ok(())
    }

    fn push_reply(&mut self, _conn: &Connection, reply: Reply) -> anyhow::Result<()> {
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
        admission.admits(
            self.sending.len(),
            self.sending.values().any(|large| *large),
            size,
        )
    }

    async fn start_ask(
        &mut self,
        slave: &SlaveHandle,
        conn: &Connection,
        msg: ProtocolMessage,
        size: Option<u64>,
    ) -> anyhow::Result<()> {
        let ProtocolMessage::SignatureRequest {
            checkout_id,
            path,
            want_hash,
            signature,
        } = msg
        else {
            return Ok(());
        };
        let cid_lookup = checkout_id.clone();
        let path_lookup = path.clone();
        let host_opt = slave
            .call(move |s| {
                if !s.has_checkout(&cid_lookup) {
                    return Ok(None);
                }
                match s.bulk_host(&cid_lookup, &path_lookup) {
                    Ok(host) => Ok(Some(host)),
                    Err(SlaveError::UnknownCheckout(_)) => Ok(None),
                    Err(err) => Err(err),
                }
            })
            .await?;
        let Some(host) = host_opt else {
            return Ok(());
        };
        let large = size.is_some_and(FulfillAdmission::is_large);
        let key = (checkout_id.clone(), path.clone(), want_hash);
        self.sending.insert(key.clone(), large);
        let conn = conn.clone();
        let tx = self.bulk_tx.clone();
        let status = slave.clone();
        tokio::spawn(async move {
            let reply = tokio::task::spawn_blocking(move || {
                prepare_fulfill_from_host(checkout_id, path, want_hash, &signature, &host)
            })
            .await;
            let (result, control) = match reply {
                Ok(Ok(PreparedFulfill::Bulk(prepared))) => {
                    let bytes = prepared.header.size;
                    status.send(move |s| s.note_bulk_out(bytes));
                    (
                        transport::write_bulk_stream(&conn, prepared)
                            .await
                            .map_err(|err| anyhow::anyhow!("{err:#}")),
                        Vec::new(),
                    )
                }
                Ok(Ok(PreparedFulfill::Control(msg))) => (Ok(()), vec![msg]),
                Ok(Err(err)) => (Err(anyhow::anyhow!("{err}")), Vec::new()),
                Err(err) => (Err(anyhow::anyhow!("{err}")), Vec::new()),
            };
            let _ = tx.send(BulkDone {
                result,
                key,
                control,
            });
        });
        Ok(())
    }

    async fn on_bulk_done(
        &mut self,
        slave: &SlaveHandle,
        conn: &Connection,
        done: BulkDone,
    ) -> anyhow::Result<()> {
        self.sending.remove(&done.key);
        done.result?;
        let aborted = done.control.iter().any(|msg| {
            matches!(msg, ProtocolMessage::Error { code, .. } if code == "missing_hash")
        });
        let done_key = done.key;
        let control = slave
            .call(move |s| {
                let mut control = done.control;
                for msg in &control {
                    s.note_outbound(msg);
                }
                if aborted {
                    let (ref checkout_id, ref path, want_hash) = done_key;
                    control.extend(s.on_outbound_fulfill_aborted(checkout_id, path, want_hash)?);
                }
                Ok::<_, SlaveError>(control)
            })
            .await?;
        self.enqueue(control)?;
        self.kick(slave, conn).await
    }

    async fn kick(&mut self, slave: &SlaveHandle, conn: &Connection) -> anyhow::Result<()> {
        let admission = slave
            .call(|s| s.tune().fulfill_admission().expect("slave role"))
            .await;
        loop {
            let sending = self.sending.len();
            let any_large = self.sending.values().any(|large| *large);
            let Some(ask) = self
                .parked
                .pop_first_where(|ask| admission.admits(sending, any_large, ask.size))
            else {
                return Ok(());
            };
            self.start_ask(slave, conn, ask.msg, ask.size).await?;
        }
    }
}

fn signature_request_key(msg: &ProtocolMessage) -> Option<(String, CanonicalPath, ContentHash)> {
    match msg {
        ProtocolMessage::SignatureRequest {
            checkout_id,
            path,
            want_hash,
            ..
        } => Some((checkout_id.clone(), path.clone(), *want_hash)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn watch_checkout(
    checkout: &str,
    local: &Path,
    central: &CanonicalPath,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    tx: &WorkSender,
    control: &mut WatchControl,
) -> anyhow::Result<WatchCommand> {
    let label = format!("watch {checkout}");
    crate::watch::run_watch_loop(
        local,
        debounce,
        rescan_every,
        rescan_on_arm,
        &label,
        control,
        |host| local_to_canonical(local, central, host).ok(),
        |events| tx.send_batch(checkout, events).context("session dropped"),
        || {
            tx.send(Work::Rescan {
                checkout: checkout.into(),
            })
            .context("session dropped")
        },
    )
}

fn default_config_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".config/arborsync/slave.toml"),
        None => PathBuf::from("/nonexistent/slave.toml"),
    }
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
        let key = (
            "src".into(),
            CanonicalPath::parse("/src/a.txt").unwrap(),
            ContentHash::ZERO,
        );
        assert!(!outbound.suppress_ask(&key));
        outbound.sending.insert(key.clone(), false);
        assert!(outbound.suppress_ask(&key));
        outbound.sending.remove(&key);
        assert!(
            !outbound.suppress_ask(&key),
            "a send that finished must accept the master's re-ask"
        );
        outbound.parked.insert(
            key.clone(),
            ParkedAsk {
                msg: ProtocolMessage::SignatureRequest {
                    checkout_id: "src".into(),
                    path: key.1.clone(),
                    want_hash: key.2,
                    signature: Vec::new(),
                },
                size: None,
            },
        );
        assert!(outbound.suppress_ask(&key));
    }

    #[test]
    fn reconnect_backoff_grows_caps_and_resets_after_subscribe_ack() {
        let mut backoff = ReconnectBackoff::new();
        let expected = [1, 2, 4, 8, 16, 32, 60, 60];
        for secs in expected {
            assert_eq!(backoff.next_delay(), Duration::from_secs(secs));
        }
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
        assert_eq!(backoff.next_delay(), Duration::from_secs(2));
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
                LocalEvent::Renamed {
                    from: CanonicalPath::parse("/src/old").unwrap(),
                    to: CanonicalPath::parse("/src/new").unwrap(),
                },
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
}
