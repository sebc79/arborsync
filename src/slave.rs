use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use arborsync_core::LocalEvent;
use arborsync_core::control::{SlaveControlReq, SlaveControlResp};
use arborsync_core::hash::ContentHash;
use arborsync_core::path::local_to_canonical;
use arborsync_core::protocol::{
    ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};
use arborsync_core::slave::{
    ApplyMetaOutcome, FulfillJob, LinkState, Reply, RescanStat, RescanStated, Slave, SlaveError,
    SlaveStep,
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
use crate::daemon::{self, FulfillSent, HANDSHAKE_TIMEOUT, MAX_INBOUND_BULK, MAX_SIGNATURES};
use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

type SlaveHandle = Actor<Slave>;
type ControlOutboundSlot = Arc<Mutex<Option<UnboundedSender<Vec<ProtocolMessage>>>>>;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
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

enum SessionExit {
    Shutdown,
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
            let (handle, control) = watch_channel();
            let (local, central) = (local.clone(), central.clone());
            let (work_tx, work_tx_check, checkout_id) = (work_tx.clone(), work_tx.clone(), id.clone());
            let thread = daemon::spawn_watch_thread(
                slave.clone(),
                false,
                format!("watch {checkout_id} stopped"),
                false,
                control,
                |s| (Duration::from_millis(s.watcher_debounce_ms()), Duration::from_secs(s.rescan_interval_seconds())),
                move || work_tx_check.is_closed(),
                move |debounce, rescan_every, rescan_on_arm, ctrl| {
                    watch_checkout(&checkout_id, &local, &central, debounce, rescan_every, rescan_on_arm, &work_tx, ctrl)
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

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    daemon::run_tokio(run_async(config))
}

async fn run_async(config: Option<PathBuf>) -> anyhow::Result<()> {
    let config_path = config.unwrap_or_else(daemon::default_slave_config_path);
    let cfg = LoadedSlave::load(&config_path)
        .with_context(|| format!("load {}", config_path.display()))?;
    apply_file_log_level(cfg.log_level());
    let secret = daemon::load_static_key(cfg.slave_key_path(), "slave")?;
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

    let (ctrl_slave, ctrl_out) = (slave.clone(), Arc::clone(&control_out));
    let _control_socket = daemon::spawn_control_socket(socket, mode, move |req| {
        handle_slave_control(ctrl_slave.clone(), Arc::clone(&ctrl_out), req)
    });
    log::info!("tune hashing.workers={workers} from={workers_spec}");
    log::info!("slave transport {transport}");
    log::info!("slave {slave_id} ready");

    let (work_tx, mut work_rx) = work_channel(MAX_QUEUED_LOCAL_EVENTS);
    let mut watchers = CheckoutWatchers::default();
    watchers.spawn_many(watched.into_iter().map(|(id, _, _)| id), &slave, &work_tx).await;
    let mut reload = ReloadTrigger::new(config_path.clone())?;
    let mut backoff = ReconnectBackoff::new();

    'outer: loop {
        if shutdown.is_triggered() {
            break;
        }
        let err = match session(
            &secret, &slave, &control_out, &mut work_rx, &mut reload,
            &config_path, &work_tx, &mut watchers, &mut backoff, &mut shutdown,
        ).await {
            Ok(SessionExit::Shutdown) => break,
            Err(err) => err,
        };
        work_rx.set_offline(true);
        let err_text = format!("{err:#}");
        log::warn!("{err_text}");
        let status_every = slave
            .call(move |s| {
                s.reset_session_state();
                s.note_status_error(None, err_text);
                s.status_interval_seconds()
            })
            .await;
        let reconnect_sleep = tokio::time::sleep(backoff.next_delay());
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
                    if let Some(plan) = reload_slave_from_disk(&config_path, &slave, &work_tx, &mut watchers).await {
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
            SlaveControlReq::ArmPush { checkout_id, prefix, token } => {
                match s.arm_source_recovery(&checkout_id, prefix, token) {
                    Ok((sr, msgs)) => (SlaveControlResp::Armed(sr), msgs),
                    Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
                }
            }
            SlaveControlReq::CancelPush { checkout_id } => {
                match s.cancel_source_recovery(&checkout_id) {
                    Ok((had, msgs)) => (SlaveControlResp::Cancelled(had), msgs),
                    Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
                }
            }
            SlaveControlReq::AdoptCentral { checkout_id, prefix, sidecar } => {
                match s.adopt_central(&checkout_id, prefix, sidecar) {
                    Ok((count, msgs)) => (SlaveControlResp::Adopted(count), msgs),
                    Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
                }
            }
            SlaveControlReq::RecoveryStatus => (SlaveControlResp::Status(s.recovery_status()), Vec::new()),
            SlaveControlReq::PathDump { checkout_id, path } => {
                match s.path_snapshot(&checkout_id, &path) {
                    Ok(snap) => (SlaveControlResp::PathDump(snap), Vec::new()),
                    Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
                }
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
    let (addr_text, kind, pins, subscribe, epoch_report, status_every) = slave
        .call(|s| {
            let report = s.epoch_report();
            s.note_outbound(&report);
            (
                s.master_addr().to_string(),
                s.transport(),
                s.pins_master().to_vec(),
                s.subscribe(),
                report,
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
    for (label, frame) in [("Subscribe", &subscribe), ("EpochReport", &epoch_report)] {
        tokio::time::timeout_at(deadline, transport::write_frame(&mut send, frame))
            .await
            .map_err(|_| anyhow::anyhow!("write {label} timed out"))??;
    }
    Ok(Some(OpenedSession { addr_text, status_every, peer, conn_guard, send, recv, deadline }))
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
    let (meta_tx, mut meta_rx) = unbounded_channel();
    let meta_workers = slave.call(|s| s.tune().hashing_workers().get()).await;
    let (mut crawl, mut stat_rx) = CrawlDriver::new();
    let mut hasher = HashPump::new();
    let mut outbound = Outbound::new(urgent_tx, walk_tx, bulk_tx, meta_tx, meta_workers);

    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown.recv() => { conn_guard.reason = b"shutdown"; return Ok(SessionExit::Shutdown); }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            frame = tokio::time::timeout_at(deadline, transport::read_frame(&mut recv)) => {
                frame.map_err(|_| anyhow::anyhow!("initial SubscribeAck timed out"))??
            }
        };
        let is_ack = matches!(frame, ProtocolMessage::SubscribeAck { .. });
        let is_reject = matches!(frame, ProtocolMessage::SubscribeReject { .. });
        outbound.ingest(slave, &conn, frame).await?;
        if is_ack {
            backoff.reset();
            break;
        }
        if is_reject {
            let report = slave.call(|s| { let r = s.epoch_report(); s.note_outbound(&r); r }).await;
            outbound.enqueue(vec![report])?;
        }
    }

    let (ctrl_tx, mut ctrl_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    *control_out.lock().expect("control_out") = Some(ctrl_tx);
    let _control_slot_guard = ControlSlotGuard(Arc::clone(control_out));
    work.set_offline(false);
    crawl.kick(slave, &mut outbound).await?;
    log::info!("connected to {addr_text}");

    let mut status_clock = crate::status::Clock::new(status_every);
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    loop {
        let work_depth = work.len();
        let (stat_busy, serving) = (crawl.is_stat_busy(), outbound.serving());
        let (crawl_ready, hash_needs, hash_cap) = slave
            .call(move |s| {
                (
                    crawl_readiness(s, serving, stat_busy).is_some(),
                    s.take_hash_jobs(),
                    s.tune().hashing_workers().get(),
                )
            })
            .await;
        daemon::offer_hashes_with_cap(slave, &mut hasher, hash_needs, hash_cap);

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
                if matches!(msg, ProtocolMessage::SubscribeAck { .. }) {
                    backoff.reset();
                }
                outbound.ingest(slave, &conn, msg).await?;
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
            Some(completed) = meta_rx.recv() => {
                outbound.on_meta_done(slave, &conn, completed).await?;
                crawl.kick(slave, &mut outbound).await?;
            }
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
            _ = status_clock.tick() => {
                let link = LinkState {
                    connected: true,
                    parked: outbound.parked.len(),
                    sending: outbound.sending.len(),
                    work_depth,
                };
                if let Ok(wms) = slave.call(|s| s.flush_op_watermarks()).await {
                    if !wms.is_empty() {
                        outbound.enqueue(wms)?;
                    }
                }
                let _ = emit_slave_status(slave, link).await;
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

fn crawl_readiness(slave: &Slave, serving: bool, stat_busy: bool) -> Option<CrawlKind> {
    if slave.crawl_has_pages() && slave.should_step_crawl(serving) {
        Some(CrawlKind::Step)
    } else if stat_busy || (serving && slave.crawl_has_pages()) {
        None
    } else if slave.rescan_wants_stat() {
        Some(CrawlKind::Stat)
    } else if slave.should_step_crawl(serving) {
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
        let (serving, stat_busy) = (outbound.serving(), self.is_stat_busy());
        let action = slave
            .call(move |s| match crawl_readiness(s, serving, stat_busy) {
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

async fn emit_slave_status(slave: &SlaveHandle, link: LinkState) -> Option<SlaveStatus> {
    let (period, status) = slave
        .call(move |s| match s.status_interval_seconds() {
            0 => None,
            period => Some((period, s.take_status(link))),
        })
        .await?;
    log::info!("{}", status.line(period));
    Some(status)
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
                let rep = s.epoch_report();
                s.note_outbound(&rep);
                (s.subscribe(), rep)
            })
            .await;
        daemon::send_control(urgent_tx, subscribe)?;
        daemon::send_control(urgent_tx, report)?;
    }
    Ok(plan.resubscribe)
}

type AskKey = (TransferId, String, CanonicalPath, ContentHash);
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
        self.by_key.insert(key.clone(), seq);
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

struct CompletedMetaJob {
    outcome: ApplyMetaOutcome,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

fn enqueue_control(
    urgent_tx: &UnboundedSender<ProtocolMessage>,
    walk_tx: &UnboundedSender<ProtocolMessage>,
    msgs: Vec<ProtocolMessage>,
) -> anyhow::Result<()> {
    for msg in msgs {
        let tx = if matches!(
            msg,
            ProtocolMessage::SignatureRequest { .. }
                | ProtocolMessage::TransferResult(_)
                | ProtocolMessage::EpochReport { .. }
                | ProtocolMessage::RecoveryRootReport { .. }
        ) {
            urgent_tx
        } else {
            walk_tx
        };
        daemon::send_control(tx, msg)?;
    }
    Ok(())
}

struct Outbound {
    urgent_tx: UnboundedSender<ProtocolMessage>,
    walk_tx: UnboundedSender<ProtocolMessage>,
    parked: ParkedQueue,
    sending: HashMap<AskKey, IsLarge>,
    bulk_tx: UnboundedSender<BulkDone>,
    meta_tx: UnboundedSender<CompletedMetaJob>,
    meta_sem: Arc<Semaphore>,
    sig_sem: Arc<Semaphore>,
}

impl Outbound {
    fn new(
        urgent_tx: UnboundedSender<ProtocolMessage>,
        walk_tx: UnboundedSender<ProtocolMessage>,
        bulk_tx: UnboundedSender<BulkDone>,
        meta_tx: UnboundedSender<CompletedMetaJob>,
        meta_workers: usize,
    ) -> Self {
        Self {
            urgent_tx,
            walk_tx,
            parked: ParkedQueue::default(),
            sending: HashMap::new(),
            bulk_tx,
            meta_tx,
            meta_sem: Arc::new(Semaphore::new(meta_workers.max(1))),
            sig_sem: Arc::new(Semaphore::new(MAX_SIGNATURES)),
        }
    }

    fn serving(&self) -> bool {
        !self.sending.is_empty() || !self.parked.is_empty()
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
        self.handle_step(slave, conn, step, admission)
    }

    async fn on_meta_done(
        &mut self,
        slave: &SlaveHandle,
        conn: &Connection,
        completed: CompletedMetaJob,
    ) -> anyhow::Result<()> {
        let CompletedMetaJob { outcome, _permit } = completed;
        let (step, admission) = slave
            .call(move |s| {
                let step = s.finish_apply_meta(outcome)?;
                let admission = matches!(step, SlaveStep::FulfillBulk { .. })
                    .then(|| s.tune().fulfill_admission().expect("slave role"));
                Ok::<_, SlaveError>((step, admission))
            })
            .await?;
        drop(_permit);
        self.handle_step(slave, conn, step, admission)
    }

    fn handle_step(
        &mut self,
        slave: &SlaveHandle,
        conn: &Connection,
        step: SlaveStep,
        admission: Option<FulfillAdmission>,
    ) -> anyhow::Result<()> {
        match step {
            SlaveStep::Reply(reply) => self.push_reply(reply),
            SlaveStep::Signature { job, also_send } => {
                self.enqueue(also_send)?;
                let tx = self.urgent_tx.clone();
                daemon::spawn_signature_jobs(&self.sig_sem, vec![job], "slave signature join", move |msgs| {
                    for msg in msgs {
                        let _ = tx.send(msg);
                    }
                });
                Ok(())
            }
            SlaveStep::ApplyMeta { job, also_send } => {
                self.enqueue(also_send)?;
                let sem = Arc::clone(&self.meta_sem);
                let tx = self.meta_tx.clone();
                let slave = slave.clone();
                let urgent_tx = self.urgent_tx.clone();
                let walk_tx = self.walk_tx.clone();
                tokio::spawn(async move {
                    let Ok(permit) = sem.acquire_owned().await else {
                        return;
                    };
                    if tx.is_closed() {
                        return;
                    }
                    match tokio::task::spawn_blocking(move || job.run()).await {
                        Ok(outcome) => {
                            let _ = tx.send(CompletedMetaJob {
                                outcome,
                                _permit: permit,
                            });
                        }
                        Err(err) => {
                            log::warn!("slave apply-meta task join: {err}");
                            drop(permit);
                            if !tx.is_closed() {
                                match slave.call(|s| s.reap_dead_inbound_meta()).await {
                                    Ok(msgs) => {
                                        let _ = enqueue_control(&urgent_tx, &walk_tx, msgs);
                                    }
                                    Err(reap_err) => {
                                        log::warn!("slave reap dead apply-meta: {reap_err}");
                                    }
                                }
                            }
                        }
                    }
                });
                Ok(())
            }
            SlaveStep::FulfillBulk { job, size } => {
                let key = (
                    job.transfer_id,
                    job.checkout_id.clone(),
                    job.path.clone(),
                    job.want_hash,
                );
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
        enqueue_control(&self.urgent_tx, &self.walk_tx, msgs)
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
        let key = (
            job.transfer_id,
            job.checkout_id.clone(),
            job.path.clone(),
            job.want_hash,
        );
        self.sending.insert(key.clone(), size.is_some_and(FulfillAdmission::is_large));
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
        let aborted = done.control.iter().any(|m| {
            matches!(
                m,
                ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                    ..
                })
            )
        });
        let done_key = done.key;
        let control = slave
            .call(move |s| {
                let mut control = done.control;
                for msg in &control {
                    s.note_outbound(msg);
                }
                if aborted {
                    let (transfer_id, ref ck, ref path, want_hash) = done_key;
                    control.extend(s.on_outbound_fulfill_aborted(transfer_id, ck, path, want_hash)?);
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
            let Some(mut ask) = self.parked.pop_first_where(|a| admission.admits(sending, any_large, a.size)) else {
                return Ok(());
            };
            let (ck, p) = (ask.job.checkout_id.clone(), ask.job.path.clone());
            let Some(host) = slave
                .call(move |s| {
                    if !s.has_checkout(&ck) {
                        return Ok(None);
                    }
                    match s.bulk_host(&ck, &p) {
                        Ok(host) => Ok(Some(host)),
                        Err(SlaveError::UnknownCheckout(_)) => Ok(None),
                        Err(err) => Err(err),
                    }
                })
                .await?
            else {
                continue;
            };
            ask.job.host = host;
            self.start_ask(slave, conn, ask.job, ask.size);
        }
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
        local, debounce, rescan_every, rescan_on_arm, &label, control,
        |host| {
            let path = local_to_canonical(local, central, host).ok()?;
            let rel = arborsync_core::path::strip_central(central, &path).ok()?;
            (!rel.has_reserved_root_name()).then_some(path)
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
        let (meta_tx, _meta_rx) = unbounded_channel();
        let mut outbound = Outbound::new(urgent_tx, walk_tx, bulk_tx, meta_tx, 2);
        let key = (
            TransferId(1),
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
                job: FulfillJob {
                    transfer_id: key.0,
                    host: PathBuf::from("/tmp/a.txt"),
                    checkout_id: "src".into(),
                    path: key.2.clone(),
                    want_hash: key.3,
                    signature: Vec::new(),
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
        for i in 1..=20 {
            urgent_tx
                .send(ProtocolMessage::SignatureRequest {
                    transfer_id: TransferId(i),
                    checkout_id: "shared".into(),
                    path: CanonicalPath::parse("/shared/a.bin").unwrap(),
                    want_hash: ContentHash::ZERO,
                    signature: Vec::new(),
                })
                .unwrap();
        }
        walk_tx
            .send(ProtocolMessage::DirListRequest {
                checkout_id: "knowledge".into(),
                path: CanonicalPath::parse("/knowledge").unwrap(),
                after: None,
            })
            .unwrap();

        let mut streak = 0usize;
        let mut saw_walk_at = None;
        for step in 0..=MAX_URGENT_BURST {
            let msg = next_outbound(&mut urgent_rx, &mut walk_rx, &mut streak)
                .await
                .unwrap();
            if matches!(msg, ProtocolMessage::DirListRequest { .. }) {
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

    #[tokio::test]
    async fn completed_meta_job_holds_semaphore_permit_until_settled() {
        use arborsync_core::test_support::{
            MemoryContent, SyncSandbox, alice_slave, announce, file_meta_at, set_mtime_ns,
        };

        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let sem = Arc::new(Semaphore::new(2));
        let (meta_tx, mut meta_rx) = unbounded_channel::<CompletedMetaJob>();

        for (name, body) in [("a.txt", b"alpha-body"), ("b.txt", b"bravo-body")] {
            let host = a.local("src").join(name);
            std::fs::write(&host, body).unwrap();
            set_mtime_ns(&host, 1_700_000_000_000_000_000);
            let msg = announce(
                "src",
                &format!("/src/{name}"),
                file_meta_at(body, 1_700_000_200_000_000_000, 0o100644),
                None,
            );
            let SlaveStep::ApplyMeta { job, .. } = a.step(msg).unwrap() else {
                panic!("expected ApplyMeta for {name}");
            };
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let outcome = job.run();
            meta_tx
                .send(CompletedMetaJob {
                    outcome,
                    _permit: permit,
                })
                .unwrap();
        }

        // Both permits remain held while CompletedMetaJobs sit queued in meta_rx,
        // bounding open VerifiedMetaFile descriptors to `meta_workers`.
        assert_eq!(sem.available_permits(), 0);
        assert!(sem.clone().try_acquire_owned().is_err());

        // Settling the first job keeps its permit held through `finish_apply_meta`
        // and restores exactly one permit once settled and dropped.
        let CompletedMetaJob {
            outcome: outcome1,
            _permit: permit1,
        } = meta_rx.recv().await.unwrap();
        let step = a.finish_apply_meta(outcome1).unwrap();
        assert!(matches!(step, SlaveStep::Reply(Reply::Send(_))));
        assert_eq!(sem.available_permits(), 0);
        drop(permit1);
        assert_eq!(sem.available_permits(), 1);

        // Dropping the second queued CompletedMetaJob (e.g. on disconnect/error)
        // releases its permit immediately as well.
        let second = meta_rx.recv().await.unwrap();
        drop(second);
        assert_eq!(sem.available_permits(), 2);
        let third = sem.clone().try_acquire_owned().unwrap();
        drop(third);
        assert_eq!(sem.available_permits(), 2);
    }
}
