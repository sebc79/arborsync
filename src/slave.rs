use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::LocalEvent;
use arborsync_core::bottleneck::{Stage, Wait, Waiting};
use arborsync_core::control::{self, SlaveControlReq, SlaveControlResp};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::HashNeed;
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::path::local_to_canonical;
use arborsync_core::peers::{PeerView, report_period};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::slave::{
    ApplyBulkPlan, HandlePlan, LinkState, Reply, RescanStat, RescanStated, Slave, SlaveError,
    WholeFileLater, prepare_fulfill_from_host, serve_peers,
};
use arborsync_core::status::SlaveStatus;
use arborsync_core::transfer::PreparedFulfill;
use arborsync_core::transport::{
    self, ClientEndpoint, Connection, SessionFrame, TransportError, client_endpoint_with, connect,
    copy_bulk_body_async, read_bulk_header,
};
use arborsync_core::tune::FulfillAdmission;
use arborsync_core::{CanonicalPath, LoadedSlave, ReloadError, SlaveReload, TransportKind};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

type SharedSlave = Arc<Mutex<Slave<WholeFileLater>>>;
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

struct PeerSocketGuard {
    socket: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PeerSocketGuard {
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
    fn spawn_many(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        slave: &SharedSlave,
        work_tx: &WorkSender,
    ) {
        let watched = slave.lock().expect("slave").watched_checkouts();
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
                    let (debounce, rescan_every) = {
                        let guard = slave.lock().expect("slave");
                        (
                            Duration::from_millis(guard.watcher_debounce_ms()),
                            Duration::from_secs(guard.rescan_interval_seconds()),
                        )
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

fn offer_slave_hashes(slave: &SharedSlave, hasher: &mut HashPump, needs: Vec<HashNeed>) {
    if needs.is_empty() {
        return;
    }
    let mut guard = slave.lock().expect("slave");
    let cap = guard.tune().hashing_workers().get();
    hasher.offer(needs, cap, |key| guard.start_hashed(key));
}

fn kick_slave_hashes(slave: &SharedSlave, hasher: &mut HashPump) {
    let mut guard = slave.lock().expect("slave");
    let cap = guard.tune().hashing_workers().get();
    hasher.kick(cap, |key| guard.start_hashed(key));
}

fn offer_pending_hashes(slave: &SharedSlave, hasher: &mut HashPump) {
    let mut guard = slave.lock().expect("slave");
    let needs = guard.take_hash_jobs();
    if needs.is_empty() {
        return;
    }
    let cap = guard.tune().hashing_workers().get();
    hasher.offer(needs, cap, |key| guard.start_hashed(key));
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
    let slave = Arc::new(Mutex::new(Slave::open(cfg, store, WholeFileLater)?));
    let _peer_socket = {
        let guard = slave.lock().expect("slave");
        let socket = guard.peer_socket().to_path_buf();
        let mode = guard.peer_socket_mode();
        drop(guard);
        let (peer_tx, peer_rx) = tokio::sync::watch::channel(PeerView::Waiting);
        slave.lock().expect("slave").bind_served_peers(peer_tx);
        match serve_peers(socket.clone(), mode, peer_rx) {
            Ok(task) => Some(PeerSocketGuard { socket, task }),
            Err(err) => {
                log::warn!("peer socket {}: {err}", socket.display());
                None
            }
        }
    };
    let control_out: ControlOutboundSlot = Arc::new(Mutex::new(None));
    let _control_socket = {
        let guard = slave.lock().expect("slave");
        let socket = guard.control_socket().to_path_buf();
        let mode = guard.control_socket_mode();
        drop(guard);
        let ctrl_slave = Arc::clone(&slave);
        let ctrl_out = Arc::clone(&control_out);
        match control::serve_control(socket.clone(), mode, move |req| {
            let s = Arc::clone(&ctrl_slave);
            let o = Arc::clone(&ctrl_out);
            async move { handle_slave_control(&s, &o, req) }
        }) {
            Ok(task) => Some(PeerSocketGuard { socket, task }),
            Err(err) => {
                log::warn!("control socket {}: {err}", socket.display());
                None
            }
        }
    };
    let watched = {
        let guard = slave.lock().expect("slave");
        log::info!(
            "tune hashing.workers={} from={}",
            guard.tune().hashing_workers().get(),
            guard.tune().hashing_workers_spec()
        );
        log::info!("slave transport {}", guard.transport());
        log::info!("slave {} ready", guard.slave_id());
        guard.watched_checkouts()
    };

    let (work_tx, mut work_rx) = work_channel(MAX_QUEUED_LOCAL_EVENTS);
    let mut watchers = CheckoutWatchers::default();
    watchers.spawn_many(
        watched.into_iter().map(|(id, _, _)| id),
        &slave,
        &work_tx,
    );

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
        {
            let mut guard = slave.lock().expect("slave");
            guard.reset_session_state();
            guard.set_served_peers(PeerView::Waiting);
            guard.note_status_error(None, format!("{err:#}"));
        }
        let delay = backoff.next_delay();
        let reconnect_sleep = tokio::time::sleep(delay);
        tokio::pin!(reconnect_sleep);
        let status_every = slave.lock().expect("slave").status_interval_seconds();
        let mut status_clock = crate::status::Clock::new(status_every);
        loop {
            tokio::select! {
                _ = shutdown.recv() => break 'outer,
                _ = &mut reconnect_sleep => break,
                _ = status_clock.tick() => {
                    let _ = emit_slave_status(&slave, LinkState::offline(work_rx.len()));
                }
                _ = reload.next() => {
                    if let Some(plan) =
                        reload_slave_from_disk(&config_path, &slave, &work_tx, &mut watchers)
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
    drop(_peer_socket);
    Ok(())
}

fn handle_slave_control(
    slave: &SharedSlave,
    control_out: &ControlOutboundSlot,
    req: SlaveControlReq,
) -> SlaveControlResp {
    let mut guard = slave.lock().expect("slave");
    let (resp, msgs) = match req {
        SlaveControlReq::ArmPush {
            checkout_id,
            prefix,
            token,
        } => match guard.arm_source_recovery(&checkout_id, prefix, token) {
            Ok((sr, msgs)) => (SlaveControlResp::Armed(sr), msgs),
            Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
        },
        SlaveControlReq::CancelPush { checkout_id } => {
            match guard.cancel_source_recovery(&checkout_id) {
                Ok((had, msgs)) => (SlaveControlResp::Cancelled(had), msgs),
                Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
            }
        }
        SlaveControlReq::AdoptCentral {
            checkout_id,
            prefix,
            sidecar,
        } => match guard.adopt_central(&checkout_id, prefix, sidecar) {
            Ok((count, msgs)) => (SlaveControlResp::Adopted(count), msgs),
            Err(err) => (SlaveControlResp::Error(err.to_string()), Vec::new()),
        },
        SlaveControlReq::RecoveryStatus => {
            (SlaveControlResp::Status(guard.recovery_status()), Vec::new())
        }
    };
    drop(guard);
    if !msgs.is_empty() {
        if let Ok(slot) = control_out.lock() {
            if let Some(tx) = slot.as_ref() {
                let _ = tx.send(msgs);
            }
        }
    }
    resp
}

fn reload_slave_from_disk(
    path: &Path,
    slave: &SharedSlave,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
) -> Option<SlaveReload> {
    let next = match LoadedSlave::load(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            return None;
        }
    };
    let (old_debounce, old_rescan) = {
        let guard = slave.lock().expect("slave");
        (guard.watcher_debounce_ms(), guard.rescan_interval_seconds())
    };
    let mut guard = slave.lock().expect("slave");
    match guard.reload(next) {
        Ok(plan) => {
            apply_file_log_level(&plan.log_level);
            let watcher_timing_changed = plan.watcher_debounce_ms != old_debounce
                || plan.rescan_interval_seconds != old_rescan;
            drop(guard);
            watchers.stop_ids(plan.removed.iter().map(String::as_str));
            if watcher_timing_changed {
                watchers.restart_all();
            }
            watchers.spawn_many(plan.added.iter().cloned(), slave, work_tx);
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
    slave: &SharedSlave,
    control_out: &ControlOutboundSlot,
    work: &mut WorkReceiver,
    reload: &mut ReloadTrigger,
    config_path: &Path,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
    backoff: &mut ReconnectBackoff,
    shutdown: &mut crate::Shutdown,
) -> anyhow::Result<SessionExit> {
    let (addr_text, transport_kind, subscribe, epoch_report) = {
        let mut guard = slave.lock().expect("slave");
        let addr = guard.master_addr().to_string();
        let kind = guard.transport();
        let sub = guard.subscribe();
        let report = guard.epoch_report();
        guard.note_outbound(&report);
        (addr, kind, sub, report)
    };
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
        connected = connect_any(transport_kind, &addrs, secret) => connected?,
    };
    let mut conn_guard = SessionConnGuard {
        endpoint: endpoint.clone(),
        conn: conn.clone(),
        reason: b"session_end",
    };
    let peer = transport::peer_static_key(&conn)?;
    if let Err(Reply::Hangup { reason }) = slave.lock().expect("slave").pin_check(peer) {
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
        transport::write_frame(&mut send, &SessionFrame::File(subscribe)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("write Subscribe timed out"))??;
    tokio::time::timeout_at(
        handshake_deadline,
        transport::write_frame(&mut send, &SessionFrame::File(epoch_report)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("write EpochReport timed out"))??;
    let (urgent_tx, mut urgent_rx) = unbounded_channel::<ProtocolMessage>();
    let (walk_tx, mut walk_rx) = unbounded_channel::<ProtocolMessage>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    let (report_tx, mut report_rx) = tokio::sync::watch::channel(None::<DueReport>);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = report_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let due = report_rx.borrow_and_update().clone();
                    if let Some(due) = due {
                        if let Err(err) = transport::write_frame(
                            &mut send,
                            &SessionFrame::Report {
                                seq: due.seq,
                                pace: due.pace,
                                depth: due.depth,
                            },
                        )
                        .await
                        {
                            let _ = write_err_tx.send(err);
                            return;
                        }
                    }
                }
                msg = next_outbound(&mut urgent_rx, &mut walk_rx) => {
                    let Some(msg) = msg else {
                        return;
                    };
                    if let Err(err) =
                        transport::write_frame(&mut send, &SessionFrame::File(msg)).await
                    {
                        let _ = write_err_tx.send(err);
                        return;
                    }
                }
            }
        }
    });
    let (bulk_tx, mut bulk_rx) = unbounded_channel();
    let (stat_tx, mut stat_rx) = unbounded_channel::<StatBatchDone>();
    let mut hasher = HashPump::new();
    let mut outbound = Outbound::new(urgent_tx, walk_tx.clone(), bulk_tx);
    slave
        .lock()
        .expect("slave")
        .set_served_peers(PeerView::Waiting);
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
        if let Some(msg) = handle_session_frame(frame, slave)? {
            let is_ack = matches!(msg, ProtocolMessage::SubscribeAck { .. });
            let is_reject = matches!(msg, ProtocolMessage::SubscribeReject { .. });
            outbound.ingest(slave, &conn, msg)?;
            if is_ack {
                backoff.reset();
                break;
            }
            if is_reject {
                let report = {
                    let mut guard = slave.lock().expect("slave");
                    let r = guard.epoch_report();
                    guard.note_outbound(&r);
                    r
                };
                outbound.enqueue(vec![report])?;
            }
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
    offer_pending_hashes(slave, &mut hasher);
    let mut stat_gen = 0u64;
    let mut active_stat_gen: Option<u64> = None;
    kick_crawl(
        slave,
        &mut outbound,
        &mut hasher,
        &mut stat_gen,
        &mut active_stat_gen,
        &stat_tx,
    )?;
    log::info!("connected to {addr_text}");

    let status_every = slave.lock().expect("slave").status_interval_seconds();
    let mut status_clock = crate::status::Clock::new(status_every);
    let mut report_clock = tokio::time::interval(report_period());
    report_clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut report_seq = 0u64;
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    loop {
        let work_depth = work.len();
        let stat_busy = active_stat_gen.is_some();
        tokio::select! {
            _ = shutdown.recv() => {
                conn_guard.reason = b"shutdown";
                conn.close(b"shutdown");
                endpoint.close(b"shutdown");
                let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
                return Ok(SessionExit::Shutdown);
            }
            frame = transport::read_frame(&mut recv) => {
                if let Some(msg) = handle_session_frame(frame, slave)? {
                    let is_ack = matches!(msg, ProtocolMessage::SubscribeAck { .. });
                    outbound.ingest(slave, &conn, msg)?;
                    if is_ack {
                        backoff.reset();
                    }
                    offer_pending_hashes(slave, &mut hasher);
                }
            }
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (mut recv, permit) = incoming?;
                let slave_bg = slave.clone();
                bulk_in.spawn(async move {
                    let _permit = permit;
                    let header = read_bulk_header(&mut recv).await?;
                    let slave_prep = slave_bg.clone();
                    let header_for_prep = header.clone();
                    let plan = tokio::task::spawn_blocking(move || {
                        let mut guard = slave_prep.lock().expect("slave");
                        guard.begin_apply_bulk(header_for_prep.size);
                        guard.prepare_apply_bulk(header_for_prep)
                    })
                    .await
                    .map_err(|err| anyhow::anyhow!("slave prepare bulk join: {err}"))??;
                    let reply = match plan {
                        ApplyBulkPlan::Done(reply) => {
                            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink())
                                .await?;
                            let slave_end = slave_bg.clone();
                            tokio::task::spawn_blocking(move || {
                                slave_end.lock().expect("slave").end_apply_bulk(&reply);
                                reply
                            })
                            .await
                            .map_err(|err| anyhow::anyhow!("slave end bulk join: {err}"))?
                        }
                        ApplyBulkPlan::Reconstruct(job) => {
                            let outcome =
                                transport::receive_bulk_outcome(&mut recv, header.size, job)
                                    .await?;
                            let slave_fin = slave_bg.clone();
                            tokio::task::spawn_blocking(move || {
                                let mut guard = slave_fin.lock().expect("slave");
                                let reply = guard.finish_apply_bulk(outcome)?;
                                guard.end_apply_bulk(&reply);
                                Ok::<_, SlaveError>(reply)
                            })
                            .await
                            .map_err(|err| anyhow::anyhow!("slave finish bulk join: {err}"))??
                        }
                    };
                    Ok(reply)
                });
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined
                    .map_err(|err| anyhow::anyhow!("slave bulk task join: {err}"))??;
                outbound.push_reply(&conn, reply)?;
                offer_pending_hashes(slave, &mut hasher);
            }
            Some(result) = bulk_rx.recv() => {
                outbound.on_bulk_done(slave, &conn, result)?;
                offer_pending_hashes(slave, &mut hasher);
            }
            Some(ctrl_msgs) = ctrl_rx.recv() => {
                outbound.enqueue(ctrl_msgs)?;
                offer_pending_hashes(slave, &mut hasher);
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )?;
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            Some(first) = hasher.next_done(), if hasher.has_inflight() => {
                hasher.absorb_ready(first);
                kick_slave_hashes(slave, &mut hasher);
                offer_pending_hashes(slave, &mut hasher);
                if let Some(dones) = hasher.take_ready_batch() {
                    let outs = slave.lock().expect("slave").commit_hashed_batch(dones)?;
                    outbound.enqueue(outs)?;
                    offer_pending_hashes(slave, &mut hasher);
                    kick_crawl(
                        slave,
                        &mut outbound,
                        &mut hasher,
                        &mut stat_gen,
                        &mut active_stat_gen,
                        &stat_tx,
                    )?;
                }
            }
            Some(done) = stat_rx.recv() => {
                if active_stat_gen == Some(done.generation) {
                    active_stat_gen = None;
                }
                match done.result {
                    Ok(stated) => {
                        let outs = slave.lock().expect("slave").apply_rescan_stats(stated)?;
                        outbound.enqueue(outs)?;
                        offer_pending_hashes(slave, &mut hasher);
                    }
                    Err(err) => {
                        log::warn!("rescan stat worker failed for {}: {err}", done.checkout_id);
                        slave.lock().expect("slave").abort_rescan(&done.checkout_id);
                    }
                }
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )?;
            }
            _ = wait_if_should_crawl(slave, outbound.serving(), stat_busy) => {
                kick_crawl(
                    slave,
                    &mut outbound,
                    &mut hasher,
                    &mut stat_gen,
                    &mut active_stat_gen,
                    &stat_tx,
                )?;
            }
            work = work.recv() => {
                let Some(work) = work else {
                    anyhow::bail!("watch channel closed");
                };
                match work {
                    Work::LocalBatch { checkout, events } => {
                        let planned = {
                            let mut guard = slave.lock().expect("slave");
                            if !guard.has_checkout(&checkout) {
                                continue;
                            }
                            guard.plan_local_batch(&checkout, events)
                        };
                        match planned {
                            Ok(plan) => {
                                outbound.enqueue(plan.send)?;
                                offer_slave_hashes(slave, &mut hasher, plan.hash);
                            }
                            Err(SlaveError::UnknownCheckout(_)) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Work::Rescan { checkout } => {
                        let res = {
                            let mut guard = slave.lock().expect("slave");
                            if !guard.has_checkout(&checkout) {
                                continue;
                            }
                            guard.request_rescan(&checkout)
                        };
                        match res {
                            Ok(()) => {}
                            Err(SlaveError::UnknownCheckout(_)) => {}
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
                )? {
                    active_stat_gen = None;
                }
            }
            _ = status_clock.tick() => {
                let link = LinkState {
                    connected: true,
                    waits: outbound.waits(),
                    work_depth,
                };
                outbound.report_status(slave, &conn, link);
            }
            _ = report_clock.tick() => {
                report_seq = report_seq.wrapping_add(1);
                let link = LinkState {
                    connected: true,
                    waits: outbound.waits(),
                    work_depth,
                };
                let (pace, depth) = slave.lock().expect("slave").sample_report(link, report_seq);
                let _ = report_tx.send(Some(DueReport {
                    seq: report_seq,
                    pace,
                    depth,
                }));
            }
        }
    }
}

async fn connect_any(
    kind: TransportKind,
    addrs: &[SocketAddr],
    secret: &[u8; 32],
) -> anyhow::Result<(ClientEndpoint, Connection)> {
    let mut last_err = None;
    for &addr in addrs {
        let endpoint = match client_endpoint_with(kind, addr, secret) {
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

fn handle_session_frame(
    frame: Result<SessionFrame, TransportError>,
    slave: &SharedSlave,
) -> anyhow::Result<Option<ProtocolMessage>> {
    match frame {
        Ok(SessionFrame::File(msg)) => Ok(Some(msg)),
        Ok(SessionFrame::Directory(view)) => {
            slave.lock().expect("slave").set_served_peers(view);
            Ok(None)
        }
        Ok(SessionFrame::Report { .. }) => {
            log::warn!("slave ignored a peer report");
            Ok(None)
        }
        Err(err) if crate::is_bad_peer(&err) => {
            log::warn!("skipped peer frame: {err}");
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

enum CrawlReady {
    Step,
    Stat,
    Idle,
}

fn crawl_readiness(slave: &Slave<WholeFileLater>, serving: bool, stat_busy: bool) -> CrawlReady {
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

fn kick_crawl(
    slave: &SharedSlave,
    outbound: &mut Outbound,
    hasher: &mut HashPump,
    stat_gen: &mut u64,
    active_stat_gen: &mut Option<u64>,
    stat_tx: &UnboundedSender<StatBatchDone>,
) -> anyhow::Result<()> {
    let serving = outbound.serving();
    let stat_busy = active_stat_gen.is_some();
    let mut guard = slave.lock().expect("slave");
    match crawl_readiness(&guard, serving, stat_busy) {
        CrawlReady::Idle => Ok(()),
        CrawlReady::Step => {
            match guard.crawl_step() {
                Ok(outs) => {
                    drop(guard);
                    outbound.enqueue(outs)?;
                    offer_pending_hashes(slave, hasher);
                }
                Err(SlaveError::UnknownCheckout(_)) => {}
                Err(err) => return Err(err.into()),
            }
            Ok(())
        }
        CrawlReady::Stat => {
            let batch = match guard.take_rescan_stats() {
                Ok(batch) => batch,
                Err(SlaveError::UnknownCheckout(_)) => return Ok(()),
                Err(err) => return Err(err.into()),
            };
            let Some(checkout_id) = batch.first().map(|s| s.checkout_id().to_string()) else {
                return Ok(());
            };
            *stat_gen = stat_gen.wrapping_add(1);
            let generation = *stat_gen;
            *active_stat_gen = Some(generation);
            drop(guard);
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

async fn wait_if_should_crawl(slave: &SharedSlave, serving: bool, stat_busy: bool) {
    let ready = {
        let guard = slave.lock().expect("slave");
        !matches!(crawl_readiness(&guard, serving, stat_busy), CrawlReady::Idle)
    };
    if !ready {
        std::future::pending::<()>().await;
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

fn emit_slave_status(slave: &SharedSlave, link: LinkState) -> Option<SlaveStatus> {
    let mut guard = slave.lock().expect("slave");
    let period = guard.status_interval_seconds();
    if period == 0 {
        return None;
    }
    let status = guard.take_status(link);
    log::info!("{}", status.line(period));
    Some(status)
}

fn apply_live_slave_reload(
    config_path: &Path,
    slave: &SharedSlave,
    work_tx: &WorkSender,
    watchers: &mut CheckoutWatchers,
    peer: [u8; 32],
    urgent_tx: &UnboundedSender<ProtocolMessage>,
    status_clock: &mut crate::status::Clock,
) -> anyhow::Result<bool> {
    let Some(plan) = reload_slave_from_disk(config_path, slave, work_tx, watchers) else {
        return Ok(false);
    };
    status_clock.set_interval(plan.status_interval_seconds);
    if let Err(Reply::Hangup { reason }) = slave.lock().expect("slave").pin_check(peer) {
        anyhow::bail!("{reason}");
    }
    if plan.resubscribe {
        log::info!("resubscribe after reload");
        let (subscribe, report) = {
            let mut guard = slave.lock().expect("slave");
            let sub = guard.subscribe();
            let rep = guard.epoch_report();
            guard.note_outbound(&rep);
            (sub, rep)
        };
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

#[derive(Clone)]
struct DueReport {
    seq: u64,
    pace: arborsync_core::peers::Pace,
    depth: arborsync_core::peers::QueueDepth,
}

struct BulkDone {
    result: anyhow::Result<()>,
    key: AskKey,
    control: Vec<ProtocolMessage>,
}

struct Outbound {
    urgent_tx: UnboundedSender<ProtocolMessage>,
    walk_tx: UnboundedSender<ProtocolMessage>,
    parked: Waiting<AskKey, ParkedAsk>,
    sending: Waiting<AskKey, IsLarge>,
    bulk_tx: UnboundedSender<BulkDone>,
    sig_sem: Arc<Semaphore>,
    gauge_seq: u32,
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
            parked: Waiting::new(Stage::FulfillParked),
            sending: Waiting::new(Stage::FulfillRead),
            bulk_tx,
            sig_sem: Arc::new(Semaphore::new(MAX_SIGNATURES)),
            gauge_seq: 0,
        }
    }

    fn report_status(&mut self, slave: &SharedSlave, conn: &Connection, link: LinkState) {
        let Some(status) = emit_slave_status(slave, link) else {
            return;
        };
        transport::send_datagram(conn, &status.gauge(self.gauge_seq).encode());
        self.gauge_seq += 1;
    }

    fn serving(&self) -> bool {
        !self.sending.is_empty() || !self.parked.is_empty()
    }

    fn waits(&self) -> Vec<Wait> {
        [self.parked.oldest(), self.sending.oldest()]
            .into_iter()
            .flatten()
            .collect()
    }

    fn ingest(
        &mut self,
        slave: &SharedSlave,
        conn: &Connection,
        msg: ProtocolMessage,
    ) -> anyhow::Result<()> {
        if let Some(key) = signature_request_key(&msg) {
            let (admission, size) = {
                let mut guard = slave.lock().expect("slave");
                guard.note_inbound(&msg);
                let size = guard.announced_size(&key.0, &key.1).ok().flatten();
                let admission = guard.tune().fulfill_admission().expect("slave role");
                (admission, size)
            };
            if self.suppress_ask(&key) {
                return Ok(());
            }
            if !self.admits(admission, size) {
                self.parked
                    .insert(key, ParkedAsk { msg, size }, Instant::now());
                return Ok(());
            }
            return self.start_ask(slave, conn, msg, size);
        }
        match slave.lock().expect("slave").handle_plan(msg)? {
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

    /// A second ask for the same key is dropped only while that ask is parked
    /// or on the wire. After `on_bulk_done` removes it, a later ask fulfills
    /// again. Remembering every finished ask left the master holding
    /// `origin_bytes` after a send the slave would not repeat.
    fn suppress_ask(&self, key: &AskKey) -> bool {
        self.sending.get(key).is_some() || self.parked.get(key).is_some()
    }

    fn admits(&self, admission: FulfillAdmission, size: Option<u64>) -> bool {
        admission.admits(
            self.sending.len(),
            self.sending.values().any(|large| *large),
            size,
        )
    }

    fn start_ask(
        &mut self,
        slave: &SharedSlave,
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
        let (host, large) = {
            let guard = slave.lock().expect("slave");
            if !guard.has_checkout(&checkout_id) {
                return Ok(());
            }
            let host = match guard.bulk_host(&checkout_id, &path) {
                Ok(host) => host,
                Err(SlaveError::UnknownCheckout(_)) => return Ok(()),
                Err(err) => return Err(err.into()),
            };
            let large = size.is_some_and(FulfillAdmission::is_large);
            (host, large)
        };
        let key = (checkout_id.clone(), path.clone(), want_hash);
        self.sending.insert(key.clone(), large, Instant::now());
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
                    status.lock().expect("slave").note_bulk_out(bytes);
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

    fn on_bulk_done(
        &mut self,
        slave: &SharedSlave,
        conn: &Connection,
        done: BulkDone,
    ) -> anyhow::Result<()> {
        self.sending.remove(&done.key);
        done.result?;
        let aborted = done.control.iter().any(|msg| {
            matches!(msg, ProtocolMessage::Error { code, .. } if code == "missing_hash")
        });
        let mut control = done.control;
        {
            let mut guard = slave.lock().expect("slave");
            for msg in &control {
                guard.note_outbound(msg);
            }
            if aborted {
                let (ref checkout_id, ref path, want_hash) = done.key;
                control.extend(guard.on_outbound_fulfill_aborted(
                    checkout_id,
                    path,
                    want_hash,
                )?);
            }
        }
        self.enqueue(control)?;
        self.kick(slave, conn)
    }

    fn kick(&mut self, slave: &SharedSlave, conn: &Connection) -> anyhow::Result<()> {
        let admission = slave
            .lock()
            .expect("slave")
            .tune()
            .fulfill_admission()
            .expect("slave role");
        loop {
            let Some(key) = next_parked_key(
                &self.parked,
                self.sending.len(),
                self.sending.values().any(|large| *large),
                admission,
            ) else {
                return Ok(());
            };
            let ask = self.parked.remove(&key).expect("oldest parked ask");
            self.start_ask(slave, conn, ask.msg, ask.size)?;
        }
    }
}

fn next_parked_key(
    parked: &Waiting<AskKey, ParkedAsk>,
    sending: usize,
    any_large: bool,
    admission: FulfillAdmission,
) -> Option<AskKey> {
    parked
        .oldest_key_where(|_, ask| admission.admits(sending, any_large, ask.size))
        .cloned()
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
        outbound.sending.insert(key.clone(), false, Instant::now());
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
            Instant::now(),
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
        // Simulates SubscribeAck succeeding after an extended outage.
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
        assert_eq!(backoff.next_delay(), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn work_channel_coalesces_offline_events_and_bounds_online_queue() {
        let (tx, mut rx) = work_channel(4);

        // Channel starts offline: hundreds of events coalesce into one rescan per checkout.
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

        // Online overflow above max_locals (4) folds into Work::Rescan instead of growing unboundedly.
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

        // Going back offline folds queued online locals into rescans immediately.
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
