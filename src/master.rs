use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arborsync_core::control::{MasterControlReq, MasterControlResp};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::HashNeed;
use arborsync_core::master::{
    FulfillJob, Master, MasterError, MasterStep, Reply, RescanStat, reclaim_trash,
};
use arborsync_core::path::host_to_canonical;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::status::MasterStatus;
use arborsync_core::transfer::PreparedFulfill;
use arborsync_core::transport::{
    self, AttemptLimiter, Connection, Incoming, PeerAllowlist, TransportError,
    listen_with,
};
use arborsync_core::tune::FulfillAdmission;
use arborsync_core::{LoadedMaster, ReloadError};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

use crate::actor::Actor;
use crate::daemon::{
    self, CoreSlot, CoreState, DISK_POLL_INTERVAL, HANDSHAKE_TIMEOUT, MAX_INBOUND_BULK,
};
use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

const MAX_OUTBOUND_BULK: usize = 16;
const MAX_PREAUTH_ACCEPTS: usize = 64;

type MasterHandle = Actor<Master>;
type FulfillKey = ContentHash;

struct SessionEntry {
    slave_id: String,
    replaced: watch::Sender<bool>,
    conn: Option<Connection>,
}

impl SessionEntry {
    fn close(&self, reason: &[u8]) {
        if !*self.replaced.borrow() {
            if let Some(conn) = &self.conn {
                conn.close(reason);
            }
            let _ = self.replaced.send(true);
        }
    }
}

#[derive(Default)]
struct SessionTable {
    by_id: HashMap<u64, SessionEntry>,
    active_by_slave: HashMap<String, u64>,
}

impl SessionTable {
    fn can_admit(&self, slave_id: &str, max_connections: usize) -> bool {
        self.active_by_slave.contains_key(slave_id) || self.active_by_slave.len() < max_connections
    }

    fn register(
        &mut self,
        session_id: u64,
        slave_id: String,
        replaced: watch::Sender<bool>,
        conn: Option<Connection>,
    ) {
        let entry = SessionEntry { slave_id: slave_id.clone(), replaced, conn };
        self.by_id.insert(session_id, entry);
        if let Some(prev) = self.active_by_slave.insert(slave_id, session_id).filter(|&p| p != session_id) {
            if let Some(previous) = self.by_id.get(&prev) {
                previous.close(b"replaced");
            }
        }
    }

    fn remove(&mut self, session_id: u64) -> Option<SessionEntry> {
        let entry = self.by_id.remove(&session_id)?;
        if self.active_by_slave.get(&entry.slave_id) == Some(&session_id) {
            self.active_by_slave.remove(&entry.slave_id);
        }
        Some(entry)
    }

    fn close_slave(&mut self, slave_id: &str, reason: &[u8]) {
        if let Some(entry) = self.active_by_slave.remove(slave_id).and_then(|id| self.by_id.get(&id)) {
            entry.close(reason);
        }
    }

    fn close_all(&mut self, reason: &[u8]) {
        self.active_by_slave.clear();
        for entry in self.by_id.values() {
            entry.close(reason);
        }
    }
}

struct SessionGuard {
    sessions: Arc<Mutex<SessionTable>>,
    master: MasterHandle,
    session_id: u64,
    peer: [u8; 32],
}

impl SessionGuard {
    fn new(sessions: Arc<Mutex<SessionTable>>, master: MasterHandle, session_id: u64, peer: [u8; 32]) -> Self {
        Self { sessions, master, session_id, peer }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let entry = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut table| table.remove(self.session_id));
        if let Some(entry) = entry {
            entry.close(b"session_end");
        }
        let (session_id, peer) = (self.session_id, self.peer);
        self.master.send(move |st| st.detach_session(session_id, peer));
    }
}

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    daemon::run_tokio(run_async(config))
}

async fn run_async(config: Option<PathBuf>) -> anyhow::Result<()> {
    run_async_with(config, crate::Shutdown::install()).await
}

pub(crate) async fn run_async_with(
    config: Option<PathBuf>,
    mut shutdown: crate::Shutdown,
) -> anyhow::Result<()> {
    let (config_path, cfg) = crate::load_master_config(config)?;
    apply_file_log_level(cfg.log_level());
    let db_path = cfg.db_path().to_path_buf();
    let secret = daemon::load_static_key(cfg.master_key_path(), "master")?;
    let store = crate::open_db(&db_path, "index")?;
    let (listen_addr, transport_kind, max_attempts) = (
        cfg.listen_addr(),
        cfg.transport(),
        cfg.max_connection_attempts_per_minute(),
    );
    let allowlist = PeerAllowlist::new(cfg.slaves().iter().flat_map(|a| a.public_keys().iter().copied()));

    let (mut master, mut actor_thread) = Actor::spawn("master-actor", Master::open(cfg, store)?);
    let core: CoreSlot<Master> = Arc::new(Mutex::new(CoreState::Running(master.clone())));
    let (socket, mode, workers, workers_spec, central_root, mut status_every) = master
        .call(|st| {
            (
                st.control_socket().to_path_buf(),
                st.control_socket_mode(),
                st.tune().hashing_workers().get(),
                st.tune().hashing_workers_spec().to_string(),
                st.central_root().to_path_buf(),
                st.status_interval_seconds(),
            )
        })
        .await;

    let ctrl_core = Arc::clone(&core);
    let _control_socket = daemon::spawn_control_socket(socket, mode, move |req| {
        handle_master_control(Arc::clone(&ctrl_core), req)
    });
    log::info!("tune hashing.workers={workers} from={workers_spec}");
    let endpoint = listen_with(transport_kind, listen_addr, &secret, allowlist.clone())?;
    log::info!("master transport {transport_kind}");
    log::info!("master watching {} and listening on {}", central_root.display(), endpoint.local_addr()?);

    let limiter = Arc::new(Mutex::new(AttemptLimiter::new(max_attempts)));
    let sessions = Arc::new(Mutex::new(SessionTable::default()));
    let preauth_sem = Arc::new(Semaphore::new(MAX_PREAUTH_ACCEPTS));
    let mut reload = ReloadTrigger::new(config_path.clone())?;

    'run: loop {
        let (sf_tx, mut sf_rx) = unbounded_channel::<String>();
        let (watch_handle, watch_control) = watch_channel();
        let (hash_tx, hash_rx) = unbounded_channel::<Vec<HashNeed>>();
        let hash_pump = tokio::spawn(run_master_hash_pump(master.clone(), hash_rx, sf_tx.clone()));
        let (watched, watch_sf) = (master.clone(), sf_tx.clone());
        let watch_thread = daemon::spawn_watch_thread(
            master.clone(),
            true,
            "filesystem watcher stopped".into(),
            true,
            watch_control,
            |st| (Duration::from_millis(st.watcher_debounce_ms()), Duration::from_secs(st.rescan_interval_seconds())),
            || false,
            move |debounce, rescan_every, rescan_on_arm, ctrl| {
                let res = watch_central(&watched, debounce, rescan_every, rescan_on_arm, ctrl, &hash_tx);
                if let Err(ref err) = res { report_master_storage_fail(err, &watch_sf); }
                res
            },
        );
        let mut status_clock = crate::status::Clock::new(status_every);
        let mut disk_poll = delayed_interval(DISK_POLL_INTERVAL);
        let mut flush_tick = delayed_interval(Duration::from_secs(60));
        let mut gc_tick = delayed_interval(Duration::from_secs(3600));
        let mut failed_reason: Option<String> = None;

        loop {
            tokio::select! {
                _ = shutdown.recv() => break,
                Some(reason) = sf_rx.recv() => { failed_reason = Some(reason); break; }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let ip = incoming.remote_address().ip();
                    if limiter.lock().expect("limiter").limited(ip, Instant::now()) {
                        incoming.ignore();
                        continue;
                    }
                    let Ok(preauth_permit) = preauth_sem.clone().try_acquire_owned() else {
                        log::warn!("pre-auth accept limit reached; ignoring {ip}");
                        incoming.ignore();
                        continue;
                    };
                    let (m, lim, sess, sf) = (master.clone(), Arc::clone(&limiter), Arc::clone(&sessions), sf_tx.clone());
                    tokio::spawn(async move {
                        if let Err(err) = accept_session(incoming, preauth_permit, m.clone(), lim, sess).await {
                            report_master_storage_fail(&err, &sf);
                            let msg = format!("{err:#}");
                            log::warn!("{msg}");
                            m.send(move |st| st.note_status_error(None, msg));
                        }
                    });
                }
                _ = reload.next() => {
                    reload_master_from_disk(
                        &config_path, &master, &allowlist, &limiter, &sessions, &watch_handle, &mut status_clock,
                    ).await;
                }
                _ = disk_poll.tick() => master.send(Master::poll_disk_full),
                _ = status_clock.tick() => emit_master_status(&master).await,
                _ = flush_tick.tick() => if let Err(err) = master.call(Master::flush_synced_seqs).await {
                    if let Some(r) = err.storage_failed_reason() { let _ = sf_tx.send(r.to_owned()); }
                    log::warn!("periodic slave_synced_seq flush failed: {err}");
                },
                _ = gc_tick.tick() => if let Err(err) = master.call(Master::run_tombstone_gc).await {
                    if let Some(r) = err.storage_failed_reason() { let _ = sf_tx.send(r.to_owned()); }
                    log::warn!("periodic tombstone GC failed: {err}");
                },
            }
        }

        if let Some(reason) = failed_reason.as_ref() {
            log::error!("master database write failed: {reason}; dropping state and waiting for disk space");
            *core.lock().expect("core") = CoreState::StorageFailed(reason.clone());
        }
        watch_handle.stop();
        let close_reason: &[u8] = if failed_reason.is_some() { b"storage_failed" } else { b"shutdown" };
        sessions.lock().expect("sessions").close_all(close_reason);
        let _ = tokio::task::spawn_blocking(move || watch_thread.join()).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), hash_pump).await;

        if failed_reason.is_some() {
            drop(master);
            let _ = tokio::task::spawn_blocking(move || actor_thread.join()).await;
            let Some(new_master) = daemon::wait_storage_recovery("master", &db_path, &mut shutdown, || {
                let (_, cfg) = crate::load_master_config(Some(config_path.clone()))?;
                let store = crate::open_db(cfg.db_path(), "index")?;
                Ok(Master::open(cfg, store)?)
            }).await else {
                reload.stop();
                drop(_control_socket);
                endpoint.close(b"shutdown");
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
                return Ok(());
            };
            status_every = new_master.status_interval_seconds();
            let (h, t) = Actor::spawn("master-actor", new_master);
            (master, actor_thread) = (h, t);
            *core.lock().expect("core") = CoreState::Running(master.clone());
            continue 'run;
        }

        reload.stop();
        drop(_control_socket);
        endpoint.close(b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
        if let Err(err) = master.call(Master::flush_synced_seqs).await {
            log::warn!("shutdown slave_synced_seq flush failed: {err}");
        }
        *core.lock().expect("core") = CoreState::Stopped;
        drop(master);
        let _ = tokio::task::spawn_blocking(move || actor_thread.join()).await;
        break 'run;
    }
    Ok(())
}

fn report_master_storage_fail(err: &anyhow::Error, tx: &UnboundedSender<String>) {
    if let Some(reason) = err.chain().find_map(|e| e.downcast_ref::<MasterError>().and_then(MasterError::storage_failed_reason)) {
        let _ = tx.send(reason.to_owned());
    }
}

fn delayed_interval(period: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

async fn handle_master_control(core: CoreSlot<Master>, req: MasterControlReq) -> MasterControlResp {
    let master = match core.lock().expect("core").clone() {
        CoreState::Running(m) => m,
        CoreState::StorageFailed(reason) => return match req {
            MasterControlReq::Status => MasterControlResp::Status(Box::new(MasterStatus::storage_failed(reason))),
            MasterControlReq::PathDump { .. } => MasterControlResp::Error(format!("storage failed: {reason}")),
        },
        CoreState::Stopped => return MasterControlResp::Error("master stopping".into()),
    };
    match req {
        MasterControlReq::PathDump { path } => match master.try_call(move |m| m.path_snapshot(&path)).await {
            Some(Ok(snap)) => MasterControlResp::PathDump(snap),
            Some(Err(err)) => MasterControlResp::Error(err.to_string()),
            None => MasterControlResp::Error("master restarting".into()),
        },
        MasterControlReq::Status => match master.try_call(|m| m.status_snapshot()).await {
            Some(st) => MasterControlResp::Status(Box::new(st)),
            None => match core.lock().expect("core").clone() {
                CoreState::StorageFailed(r) => MasterControlResp::Status(Box::new(MasterStatus::storage_failed(r))),
                CoreState::Running(_) | CoreState::Stopped => MasterControlResp::Error("master restarting".into()),
            },
        },
    }
}

async fn reload_master_from_disk(
    path: &Path,
    master: &MasterHandle,
    allowlist: &PeerAllowlist,
    limiter: &Mutex<AttemptLimiter>,
    sessions: &Mutex<SessionTable>,
    watch_handle: &WatchHandle,
    status_clock: &mut crate::status::Clock,
) {
    let Some(next) = daemon::load_config_async(path, LoadedMaster::load).await else { return };
    let next_keys: Vec<[u8; 32]> = next.slaves().iter().flat_map(|a| a.public_keys().iter().copied()).collect();
    let result = master
        .call(move |st| {
            let old = (st.watcher_debounce_ms(), st.rescan_interval_seconds());
            st.reload(next).map(|plan| (plan, old))
        })
        .await;
    match result {
        Ok((plan, (old_debounce, old_rescan))) => {
            allowlist.replace(next_keys);
            limiter.lock().expect("limiter").set_max(plan.max_connection_attempts_per_minute);
            apply_file_log_level(&plan.log_level);
            status_clock.set_interval(plan.status_interval_seconds);
            if plan.watcher_debounce_ms != old_debounce || plan.rescan_interval_seconds != old_rescan {
                watch_handle.restart();
            }
            let mut live = sessions.lock().expect("sessions");
            for id in &plan.drop_slave_ids {
                log::info!("acl reload closed {id}");
                live.close_slave(id, b"acl reload");
            }
        }
        Err(ReloadError::RestartRequired { fields }) => {
            log::warn!("reload requires restart: {}", fields.join(", "));
        }
    }
}

async fn emit_master_status(master: &MasterHandle) {
    let lines = master
        .call(|st| match st.status_interval_seconds() {
            0 => Vec::new(),
            period => st.take_status().lines(period),
        })
        .await;
    for line in lines {
        log::info!("{line}");
    }
}

fn record_failed_attempt(limiter: &Mutex<AttemptLimiter>, ip: IpAddr, detail: &str) {
    let tag = if limiter.lock().expect("limiter").allow(ip, Instant::now()) { "" } else { "rate-limited " };
    log::warn!("{tag}{detail} from {ip}");
}

async fn authenticate_peer(
    incoming: Incoming,
    master: &MasterHandle,
    limiter: &Mutex<AttemptLimiter>,
) -> Option<(Connection, [u8; 32], String, usize)> {
    let ip = incoming.remote_address().ip();
    if limiter.lock().expect("limiter").limited(ip, Instant::now()) {
        incoming.ignore();
        return None;
    }
    let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(TransportError::UnauthorizedPeer)) => {
            record_failed_attempt(limiter, ip, "unknown static key");
            return None;
        }
        Ok(Err(err)) => {
            record_failed_attempt(limiter, ip, &format!("handshake failed: {err}"));
            return None;
        }
        Err(_) => {
            record_failed_attempt(limiter, ip, "handshake timed out");
            return None;
        }
    };
    let peer = match conn.peer_public_key() {
        Ok(peer) => peer,
        Err(err) => {
            record_failed_attempt(limiter, ip, &format!("missing static key: {err}"));
            conn.close(b"missing static key");
            return None;
        }
    };
    let (slave_id, max_connections) = master
        .call(move |st| (st.authorize_peer(&peer).map(str::to_owned), st.max_connections() as usize))
        .await;
    let Some(slave_id) = slave_id else {
        record_failed_attempt(limiter, ip, "unknown static key");
        conn.close(b"unknown static key");
        return None;
    };
    Some((conn, peer, slave_id, max_connections))
}

async fn race_handshake<T, E: Into<anyhow::Error>>(
    stop_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    conn: &Connection,
    close_reason: &[u8],
    timeout_msg: &str,
    mut write_err_rx: Option<&mut UnboundedReceiver<TransportError>>,
    fut: impl Future<Output = Result<T, E>>,
) -> anyhow::Result<Option<T>> {
    tokio::pin!(fut);
    loop {
        if *stop_rx.borrow() {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return Ok(None);
                }
            }
            Some(err) = async {
                match write_err_rx.as_deref_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => return Err(err.into()),
            res = tokio::time::timeout_at(deadline, &mut fut) => match res {
                Ok(Ok(val)) => return Ok(Some(val)),
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => {
                    conn.close(close_reason);
                    anyhow::bail!("{timeout_msg}");
                }
            },
        }
    }
}

async fn accept_session(
    incoming: Incoming,
    preauth_permit: tokio::sync::OwnedSemaphorePermit,
    master: MasterHandle,
    limiter: Arc<Mutex<AttemptLimiter>>,
    sessions: Arc<Mutex<SessionTable>>,
) -> anyhow::Result<()> {
    let ip = incoming.remote_address().ip();
    let Some((conn, peer, slave_id, max_connections)) = authenticate_peer(incoming, &master, &limiter).await else {
        return Ok(());
    };
    let session_id = conn.stable_id();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let _session_guard = {
        let mut live = sessions.lock().expect("sessions");
        if !live.can_admit(&slave_id, max_connections) {
            conn.close(b"max connections");
            return Ok(());
        }
        live.register(session_id, slave_id.clone(), stop_tx, Some(conn.clone()));
        SessionGuard::new(Arc::clone(&sessions), master.clone(), session_id, peer)
    };

    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let Some((mut send, mut recv)) = race_handshake(
        &mut stop_rx, deadline, &conn, b"handshake timeout",
        &format!("control stream accept timed out for {slave_id}"),
        None,
        transport::accept_control(&conn),
    ).await? else {
        return Ok(());
    };

    let (write_tx, mut write_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    let outbox_notify = Arc::new(Notify::new());
    let notify_actor = Arc::clone(&outbox_notify);
    master
        .call(move |st| st.arm_session_notifies(session_id, notify_actor))
        .await;
    tokio::spawn(async move {
        while let Some(batch) = write_rx.recv().await {
            for msg in batch {
                if let Err(err) = transport::write_frame(&mut send, &msg).await {
                    let _ = write_err_tx.send(err);
                    return;
                }
            }
        }
    });

    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let outbound_bulk_sem = Arc::new(Semaphore::new(MAX_OUTBOUND_BULK));
    let large_bulk_sem = Arc::new(Semaphore::new(1));
    let active_fulfills = Arc::new(Mutex::new(HashSet::new()));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    let drive = SessionDrive {
        master: &master, session_id, peer, slave_id: &slave_id, conn: &conn,
        write_tx: &write_tx, limiter: &limiter, ip,
        outbound_bulk_sem: &outbound_bulk_sem, large_bulk_sem: &large_bulk_sem,
        active_fulfills: &active_fulfills, stop_rx: stop_rx.clone(),
    };

    let Some(first_msg) = race_handshake(
        &mut stop_rx, deadline, &conn, b"subscribe timeout",
        &format!("initial Subscribe timed out for {slave_id}"),
        Some(&mut write_err_rx),
        transport::read_frame(&mut recv),
    ).await? else {
        return Ok(());
    };
    if !matches!(first_msg, ProtocolMessage::Subscribe { .. }) {
        conn.close(b"expected subscribe");
        anyhow::bail!("expected Subscribe from {slave_id}");
    }
    if drive.drive_control(first_msg).await? {
        return Ok(());
    }
    drop(preauth_permit);

    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => if *stop_rx.borrow() { break },
            frame = transport::read_frame(&mut recv) => if drive.drive_control(frame?).await? { break },
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (recv, permit) = incoming?;
                bulk_in.spawn(daemon::receive_bulk_stream(master.clone(), peer, recv, permit));
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined.map_err(|err| anyhow::anyhow!("master bulk task join: {err}"))??;
                if drive.dispatch(reply).await? { break }
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            _ = outbox_notify.notified() => flush_outbox(&master, peer, &write_tx).await?,
        }
    }
    Ok(())
}

struct SessionDrive<'a> {
    master: &'a MasterHandle,
    session_id: u64,
    peer: [u8; 32],
    slave_id: &'a str,
    conn: &'a Connection,
    write_tx: &'a UnboundedSender<Vec<ProtocolMessage>>,
    limiter: &'a Mutex<AttemptLimiter>,
    ip: IpAddr,
    outbound_bulk_sem: &'a Arc<Semaphore>,
    large_bulk_sem: &'a Arc<Semaphore>,
    active_fulfills: &'a Arc<Mutex<HashSet<FulfillKey>>>,
    stop_rx: watch::Receiver<bool>,
}

struct ActiveFulfillGuard {
    active: Arc<Mutex<HashSet<FulfillKey>>>,
    key: FulfillKey,
}

impl Drop for ActiveFulfillGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.active.lock() {
            set.remove(&self.key);
        }
    }
}

struct FulfillGuard {
    master: MasterHandle,
    id: u64,
}

impl Drop for FulfillGuard {
    fn drop(&mut self) {
        let id = self.id;
        self.master.send(move |st| st.end_fulfill(id));
    }
}

impl SessionDrive<'_> {
    async fn call_live<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Master) -> Result<T, MasterError> + Send + 'static,
    ) -> anyhow::Result<Option<T>> {
        let stop_rx = self.stop_rx.clone();
        Ok(self.master.call(move |m| if *stop_rx.borrow() { Ok(None) } else { f(m).map(Some) }).await?)
    }

    async fn drive_control(&self, msg: ProtocolMessage) -> anyhow::Result<bool> {
        if *self.stop_rx.borrow() {
            return Ok(true);
        }
        let (peer, session_id) = (self.peer, self.session_id);
        let Some((step, fulfill_id)) = self
            .call_live(move |m| {
                let step = m.step_session(Some(session_id), peer, msg)?;
                let fulfill_id = matches!(step, MasterStep::FulfillBulk { .. })
                    .then(|| m.begin_fulfill(peer));
                Ok((step, fulfill_id))
            })
            .await?
        else {
            return Ok(true);
        };
        match step {
            MasterStep::Reply(reply) => self.dispatch(reply).await,
            MasterStep::ReclaimTrash { reply, trash } => {
                let hangup = self.dispatch(Reply::Send(reply)).await?;
                tokio::spawn(async move {
                    let logged = trash.clone();
                    match tokio::task::spawn_blocking(move || reclaim_trash(&trash)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => log::warn!("reclaim {}: {err}", logged.display()),
                        Err(err) => log::warn!("reclaim {}: {err}", logged.display()),
                    }
                });
                Ok(hangup)
            }
            MasterStep::FulfillBulk { job, size } => {
                self.spawn_bulk_fulfill(job, size, fulfill_id.expect("fulfill id"));
                Ok(false)
            }
        }
    }

    fn spawn_bulk_fulfill(&self, job: FulfillJob, size: Option<u64>, fulfill_id: u64) {
        let guard = FulfillGuard {
            master: self.master.clone(),
            id: fulfill_id,
        };
        let key = job.content_hash;
        {
            let mut active = self.active_fulfills.lock().expect("active_fulfills");
            if !active.insert(key) {
                drop(guard);
                return;
            }
        }
        let active_guard = ActiveFulfillGuard {
            active: Arc::clone(self.active_fulfills),
            key,
        };
        let (conn, write_tx, master, sem, large_sem, peer, stop_rx) = (
            self.conn.clone(),
            self.write_tx.clone(),
            self.master.clone(),
            Arc::clone(self.outbound_bulk_sem),
            Arc::clone(self.large_bulk_sem),
            self.peer,
            self.stop_rx.clone(),
        );
        let is_large = size.is_some_and(FulfillAdmission::is_large);
        tokio::spawn(async move {
            let _guard = guard;
            let _active_guard = active_guard;
            run_master_fulfill(conn, write_tx, master, sem, large_sem, peer, stop_rx, job, is_large)
                .await;
        });
    }

    async fn dispatch(&self, reply: Reply) -> anyhow::Result<bool> {
        match reply {
            Reply::Hangup { reason, rate_limit } => {
                if rate_limit {
                    self.limiter.lock().expect("limiter").allow(self.ip, Instant::now());
                }
                log::info!("hangup {}: {reason}", self.slave_id);
                let (session_id, peer) = (self.session_id, self.peer);
                self.master.call(move |st| st.detach_session(session_id, peer)).await;
                return Ok(true);
            }
            Reply::Quiet => {}
            Reply::Send(out) => enqueue_control(self.write_tx, vec![out])?,
            Reply::Bulk(_) => anyhow::bail!("bulk reply must start via FulfillBulk"),
        }
        flush_outbox(self.master, self.peer, self.write_tx).await?;
        Ok(false)
    }
}

async fn flush_outbox(
    master: &MasterHandle,
    peer: [u8; 32],
    write_tx: &UnboundedSender<Vec<ProtocolMessage>>,
) -> anyhow::Result<()> {
    let pending = master.call(move |st| st.poll(peer)).await;
    enqueue_control(write_tx, pending)
}

fn enqueue_control(write_tx: &UnboundedSender<Vec<ProtocolMessage>>, msgs: Vec<ProtocolMessage>) -> anyhow::Result<()> {
    if msgs.is_empty() { Ok(()) } else { daemon::send_control(write_tx, msgs) }
}

async fn wait_stopped(stop_rx: &mut watch::Receiver<bool>) {
    if *stop_rx.borrow() {
        return;
    }
    while stop_rx.changed().await.is_ok() {
        if *stop_rx.borrow() {
            return;
        }
    }
}

async fn acquire_or_stop(
    sem: &Arc<Semaphore>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if *stop_rx.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = wait_stopped(stop_rx) => None,
        permit = Arc::clone(sem).acquire_owned() => {
            if *stop_rx.borrow() {
                None
            } else {
                permit.ok()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_master_fulfill(
    conn: Connection,
    write_tx: UnboundedSender<Vec<ProtocolMessage>>,
    master: MasterHandle,
    sem: Arc<Semaphore>,
    large_sem: Arc<Semaphore>,
    peer: [u8; 32],
    mut stop_rx: watch::Receiver<bool>,
    job: FulfillJob,
    is_large: bool,
) {
    let _large_permit = if is_large {
        match acquire_or_stop(&large_sem, &mut stop_rx).await {
            Some(permit) => Some(permit),
            None => return,
        }
    } else {
        None
    };
    let Some(_permit) = acquire_or_stop(&sem, &mut stop_rx).await else {
        return;
    };
    if *stop_rx.borrow() {
        return;
    }
    let content_hash = job.content_hash;
    let prepared = match tokio::task::spawn_blocking(move || job.prepare_stream()).await {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(err)) => {
            log::warn!("master fulfill {content_hash:?}: {err:#}");
            if !*stop_rx.borrow() {
                let out = ProtocolMessage::BlobMissing { content_hash };
                let out_log = out.clone();
                master.send(move |st| st.note_outbound(peer, &out_log));
                let _ = enqueue_control(&write_tx, vec![out]);
            }
            return;
        }
        Err(err) => {
            log::warn!("master fulfill join {content_hash:?}: {err}");
            return;
        }
    };
    if *stop_rx.borrow() {
        return;
    }
    match prepared {
        PreparedFulfill::Bulk(bulk) => {
            let bytes = bulk.header.size;
            master.send(move |st| st.note_bulk_out(peer, bytes));
            tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => {}
                res = transport::write_bulk_stream(&conn, bulk) => {
                    if let Err(err) = res {
                        log::warn!("master fulfill: {err:#}");
                    }
                }
            }
        }
        PreparedFulfill::Control(out) => {
            let out_log = out.clone();
            master.send(move |st| st.note_outbound(peer, &out_log));
            if let Err(err) = enqueue_control(&write_tx, vec![out]) {
                log::warn!("master fulfill: {err:#}");
            }
        }
    }
}

fn rescan_off_lock(master: &MasterHandle) -> anyhow::Result<Vec<HashNeed>> {
    master
        .call_blocking(Master::start_rescan)
        .ok_or_else(|| anyhow::anyhow!("master actor stopped"))??;
    let mut hash = Vec::new();
    loop {
        let batch = master
            .call_blocking(Master::take_rescan_stats)
            .ok_or_else(|| anyhow::anyhow!("master actor stopped"))??;
        if batch.is_empty() {
            break;
        }
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        let plan = master
            .call_blocking(move |st| st.apply_rescan_stats(stated))
            .ok_or_else(|| anyhow::anyhow!("master actor stopped"))??;
        hash.extend(plan.hash);
    }
    master
        .call_blocking(Master::finish_rescan)
        .ok_or_else(|| anyhow::anyhow!("master actor stopped"))??;
    Ok(hash)
}

fn watch_central(
    master: &MasterHandle,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    control: &mut WatchControl,
    hash_tx: &UnboundedSender<Vec<HashNeed>>,
) -> anyhow::Result<WatchCommand> {
    let Some((root, ignores)) = master.call_blocking(|st| (st.central_root().to_path_buf(), st.ignores_handle())) else {
        return Ok(WatchCommand::Stop);
    };
    crate::watch::run_watch_loop(
        &root, debounce, rescan_every, rescan_on_arm, "watch error, rescanning", control,
        |host| {
            let path = host_to_canonical(&root, host).ok()?;
            let is_dir = std::fs::symlink_metadata(host).is_ok_and(|m| m.file_type().is_dir());
            (!path.has_reserved_root_name() && !ignores.read().expect("ignores").is_ignored(&path, is_dir)).then_some(path)
        },
        |events| {
            let Some(res) = master.call_blocking(move |st| Ok::<_, MasterError>(st.plan_local_batch(events)?.hash)) else {
                return Ok(());
            };
            submit_master_hashes(hash_tx, res?);
            Ok(())
        },
        || { submit_master_hashes(hash_tx, rescan_off_lock(master)?); Ok(()) },
    )
}

fn submit_master_hashes(hash_tx: &UnboundedSender<Vec<HashNeed>>, needs: Vec<HashNeed>) {
    if !needs.is_empty() && hash_tx.send(needs).is_err() {
        log::warn!("master hash pump closed");
    }
}

async fn run_master_hash_pump(
    master: MasterHandle,
    mut needs_rx: UnboundedReceiver<Vec<HashNeed>>,
    sf_tx: UnboundedSender<String>,
) {
    let mut pump = HashPump::new();
    let mut rx_open = true;
    while rx_open || pump.has_inflight() || pump.queued_len() > 0 {
        tokio::select! {
            maybe_needs = needs_rx.recv(), if rx_open => match maybe_needs {
                Some(needs) => daemon::offer_hashes(&master, &mut pump, needs).await,
                None => rx_open = false,
            },
            Some(first) = pump.next_done(), if pump.has_inflight() => {
                if let Some(batch) = daemon::finish_hash_step(&master, &mut pump, first).await {
                    match master.try_call(move |st| st.commit_hashed_batch(batch)).await {
                        Some(Ok(plan)) => daemon::offer_hashes(&master, &mut pump, plan.hash).await,
                        Some(Err(err)) => {
                            if let Some(r) = err.storage_failed_reason() { let _ = sf_tx.send(r.to_owned()); }
                            log::warn!("commit hashed batch: {err}");
                        }
                        None => break,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{MasterHandle, SessionGuard, SessionTable, enqueue_control};
    use crate::actor::Actor;
    use arborsync_core::LocalEvent;
    use arborsync_core::cdc::{ChunkHash, FastCdc};
    use arborsync_core::master::{Master, MasterStep, Reply};
    use arborsync_core::meta::{FileMetadata, hash_bytes};
    use arborsync_core::protocol::{
        ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
    };
    use arborsync_core::test_support::{
        ALICE, MTIME, MemoryContent, SyncSandbox, alice_master, bulk_chunks_for_bytes, p, subscribe,
    };
    use tokio::sync::{Notify, Semaphore, watch};
    use tokio::sync::mpsc::unbounded_channel;

    #[test]
    fn a_failed_fulfill_is_written_on_the_control_stream() {
        let (tx, mut rx) = unbounded_channel();
        let msg = ProtocolMessage::transfer_failed(
            TransferId(1),
            "src",
            p("/src/gone"),
            TransferFailure::MissingHash,
        );
        enqueue_control(&tx, vec![msg.clone()]).unwrap();
        assert_eq!(
            rx.try_recv().ok(),
            Some(vec![msg]),
            "the asker was not told the fulfill failed"
        );
    }

    fn test_master() -> (SyncSandbox, MasterHandle) {
        let sandbox = SyncSandbox::new();
        let master = alice_master(&sandbox, MemoryContent::new()).into_inner();
        let (handle, _thread) = Actor::spawn("test-master-actor", master);
        (sandbox, handle)
    }

    fn register_test_session(
        sessions: &Arc<Mutex<SessionTable>>,
        master: &MasterHandle,
        session_id: u64,
        slave_id: &str,
        peer: [u8; 32],
    ) -> (SessionGuard, tokio::sync::watch::Receiver<bool>) {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        sessions
            .lock()
            .expect("sessions")
            .register(session_id, slave_id.to_owned(), stop_tx, None);
        let guard = SessionGuard::new(Arc::clone(sessions), master.clone(), session_id, peer);
        (guard, stop_rx)
    }

    #[tokio::test]
    async fn ending_a_session_drops_the_slave_from_the_roster() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard, _stop_rx) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .call(|st| {
                st
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        assert_eq!(master.call(|st| st.take_status().connected).await, 1);

        drop(guard);

        assert_eq!(
            master.call(|st| st.take_status().connected).await,
            0,
            "a finished session still counted as connected"
        );
        let table = sessions.lock().expect("sessions");
        assert!(table.by_id.is_empty());
        assert!(table.active_by_slave.is_empty());
    }

    #[tokio::test]
    async fn a_replaced_session_keeps_the_new_roster_entry() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard1, stop_rx1) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .call(|st| {
                st
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let (guard2, stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        assert!(*stop_rx1.borrow(), "old session must be signaled replaced");
        assert!(!*stop_rx2.borrow(), "new session must stay live");
        master
            .call(|st| {
                st
                    .handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        drop(guard1);

        assert_eq!(
            master.call(|st| st.take_status().connected).await,
            1,
            "the replacement was dropped with the old task"
        );
        {
            let table = sessions.lock().expect("sessions");
            assert!(!table.by_id.contains_key(&1));
            assert!(table.by_id.contains_key(&2));
            assert_eq!(table.active_by_slave.get("dev-alice"), Some(&2));
        }

        drop(guard2);
        assert_eq!(master.call(|st| st.take_status().connected).await, 0);
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
    }

    #[tokio::test]
    async fn a_replaced_session_drops_that_peers_pending() {
        let (sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .call(|st| {
                st
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let old_manifest = FastCdc::default().chunk_bytes(b"old-pending-bytes");
        master
            .call(move |st| {
                st.handle_session(
                    1,
                    ALICE,
                    ProtocolMessage::BlobOffer {
                        content_hash: old_manifest.content_hash,
                        size: old_manifest.size,
                        chunks: old_manifest.chunks,
                        hint_path: Some(p("/src/hello.txt")),
                    },
                )
            })
            .await
            .unwrap();

        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        master
            .call(|st| {
                st.handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let new_body = b"new-pending-bytes";
        let new_manifest = FastCdc::default().chunk_bytes(new_body);
        master
            .call(move |st| {
                st.handle_session(
                    2,
                    ALICE,
                    ProtocolMessage::BlobOffer {
                        content_hash: new_manifest.content_hash,
                        size: new_manifest.size,
                        chunks: new_manifest.chunks,
                        hint_path: Some(p("/src/newer.txt")),
                    },
                )
            })
            .await
            .unwrap();

        drop(guard1);

        assert_eq!(master.call(|st| st.take_status().connected).await, 1);

        let (new_hdr, new_wire) = bulk_chunks_for_bytes(new_body);
        match master
            .call(move |st| st.apply_bulk(ALICE, new_hdr, &new_wire))
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::BlobReady { content_hash }) => {
                assert_eq!(content_hash, hash_bytes(new_body));
            }
            other => panic!("expected BlobReady, got {other:?}"),
        }
        let new_meta = FileMetadata::file(
            new_body.len() as u64,
            MTIME,
            0o100644,
            hash_bytes(new_body),
        );
        match master
            .call(move |st| {
                st.handle_session(
                    2,
                    ALICE,
                    ProtocolMessage::commit_put(
                        TransferId(2),
                        "src",
                        p("/src/newer.txt"),
                        None,
                        None,
                        new_meta,
                    ),
                )
            })
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(_),
                ..
            })) => {
                assert_eq!(path, p("/src/newer.txt"));
            }
            other => panic!("expected Accepted for new session commit, got {other:?}"),
        }
        assert!(sandbox.central_root().join("src/newer.txt").exists());
        drop(guard2);
    }

    #[tokio::test]
    async fn early_session_drop_cleans_up_table_and_pending_notifies_without_stealing() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));

        {
            let (_guard, _stop_rx) =
                register_test_session(&sessions, &master, 10, "dev-alice", ALICE);
            master
                .call(|st| st.arm_session_notifies(10, Arc::new(Notify::new())))
                .await;
            assert_eq!(master.call(|st| st.pending_notify_count()).await, 1);
        }
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
        assert!(sessions.lock().expect("sessions").active_by_slave.is_empty());
        assert_eq!(master.call(|st| st.pending_notify_count()).await, 0);

        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 11, "dev-alice", ALICE);
        master
            .call(|st| st.arm_session_notifies(11, Arc::new(Notify::new())))
            .await;
        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 12, "dev-alice", ALICE);
        let outbox2 = Arc::new(Notify::new());
        let outbox2_clone = Arc::clone(&outbox2);
        master
            .call(move |st| st.arm_session_notifies(12, outbox2_clone))
            .await;
        assert_eq!(master.call(|st| st.pending_notify_count()).await, 2);

        drop(guard1);
        assert_eq!(
            master.call(|st| st.pending_notify_count()).await,
            1,
            "dropping old session must only drop its own pending notifies"
        );
        assert_eq!(
            sessions.lock().expect("sessions").active_by_slave.get("dev-alice"),
            Some(&12)
        );

        master
            .call(|st| {
                st
                    .handle_session(12, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        assert_eq!(master.call(|st| st.pending_notify_count()).await, 0);
        drop(guard2);
    }

    #[tokio::test]
    async fn outbox_notify_wakes_waiting_session_immediately_on_enqueue() {
        let (sandbox, master) = test_master();
        let outbox_notify = Arc::new(Notify::new());
        let outbox_clone = Arc::clone(&outbox_notify);
        master
            .call(move |st| {
                st.arm_session_notifies(1, outbox_clone);
                st
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let waiter_notify = Arc::clone(&outbox_notify);
        let waiter = tokio::spawn(async move {
            waiter_notify.notified().await;
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "waiter should sleep while outbox is empty");

        let seq0 = master.call(|st| st.master_seq().unwrap()).await;
        let central_root = sandbox.central_root();
        sandbox
            .tree(&central_root)
            .file("src/wake.txt", b"hello-notify");
        master
            .call(|st| st.note_local(LocalEvent::Changed(p("/src/wake.txt"))))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("outbox_notify should wake waiting session immediately")
            .expect("waiter task");

        let msgs = master.call(|st| st.poll(ALICE)).await;
        assert!(
            matches!(&msgs[..], [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq0),
            "expected ChangesAvailable after /src/wake.txt, got {msgs:?}"
        );
        let reply = master
            .call(move |st| {
                st.handle_session(
                    1,
                    ALICE,
                    ProtocolMessage::GetChanges {
                        checkout_id: "src".into(),
                        since_seq: seq0,
                        after_path: None,
                        max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                    },
                )
            })
            .await
            .unwrap();
        let Reply::Send(ProtocolMessage::ChangesResponse { entries, .. }) = reply else {
            panic!("expected ChangesResponse, got {reply:?}");
        };
        assert!(
            entries.iter().any(|entry| entry.path == p("/src/wake.txt")
                && matches!(entry.kind, arborsync_core::protocol::ChangeKind::Present(_))),
            "expected /src/wake.txt in change feed, got {entries:?}"
        );
    }

    #[tokio::test]
    async fn atomic_delete_isolates_trash_before_accept_and_prevents_resurrection_on_restart() {
        use arborsync_core::LoadedMaster;
        use arborsync_core::keys::format_hex_key;
        use arborsync_core::master::MasterStep;
        use arborsync_core::meta::FileMetadata;
        use arborsync_core::storage::RedbStorage;

        let sandbox = SyncSandbox::new();
        let db_path = sandbox.tmp.path().join("master.redb");
        let cfg_path = sandbox.write_master_config(vec![arborsync_core::config::SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        }]);
        let store = RedbStorage::open(&db_path).unwrap();
        let mut master = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        let dir = FileMetadata::directory(1, 0o040755);
        master
            .handle(
                ALICE,
                ProtocolMessage::commit_put(TransferId(1), "src", p("/src/big"), None, None, dir),
            )
            .unwrap();
        let dir_seq = master.storage_handle().entry_seq(&p("/src/big")).unwrap();
        std::fs::create_dir(sandbox.central_root().join("src/big/leaf")).unwrap();
        std::fs::write(sandbox.central_root().join("src/big/leaf/f.txt"), b"bye").unwrap();

        // Delete refuses to remove a directory containing unindexed children.
        let steady = master
            .step_session(
                None,
                ALICE,
                ProtocolMessage::commit_delete(TransferId(2), "src", p("/src/big"), dir_seq, None),
            )
            .unwrap();
        assert!(matches!(
            steady,
            MasterStep::Reply(arborsync_core::master::Reply::Send(
                ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Rejected(_),
                    ..
                })
            ))
        ));
        assert!(sandbox.central_root().join("src/big/leaf/f.txt").is_file());

        // File delete isolates the removed file into trash before accept.
        let body = b"bye-trash";
        let manifest = FastCdc::default().chunk_bytes(body);
        let _ = master
            .handle(
                ALICE,
                ProtocolMessage::BlobOffer {
                    content_hash: manifest.content_hash,
                    size: manifest.size,
                    chunks: manifest.chunks,
                    hint_path: Some(p("/src/trashme.txt")),
                },
            )
            .unwrap();
        let (hdr, wire) = bulk_chunks_for_bytes(body);
        let _ = master.apply_bulk(ALICE, hdr, &wire).unwrap();
        let file_meta = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body));
        master
            .handle(
                ALICE,
                ProtocolMessage::commit_put(
                    TransferId(3),
                    "src",
                    p("/src/trashme.txt"),
                    None,
                    None,
                    file_meta,
                ),
            )
            .unwrap();
        let file_seq = master
            .storage_handle()
            .entry_seq(&p("/src/trashme.txt"))
            .unwrap();
        let MasterStep::ReclaimTrash { reply, trash } = master
            .step_session(
                None,
                ALICE,
                ProtocolMessage::commit_delete(
                    TransferId(4),
                    "src",
                    p("/src/trashme.txt"),
                    file_seq,
                    None,
                ),
            )
            .unwrap()
        else {
            panic!("expected ReclaimTrash");
        };
        assert!(matches!(
            reply,
            ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(None),
                ..
            })
        ));
        assert!(!sandbox.central_root().join("src/trashme.txt").exists());
        assert_eq!(std::fs::read(&trash).unwrap(), body);

        drop(master);
        let store2 = RedbStorage::open(&db_path).unwrap();
        let master2 = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store2).unwrap();
        assert!(!sandbox.central_root().join("src/trashme.txt").exists());
        assert!(!trash.exists(), "startup wipe_tmp must clean leftover trash");
        assert!(master2.meta(&p("/src/trashme.txt")).unwrap().is_none());
    }

    #[tokio::test]
    async fn master_hash_pump_drains_multi_file_followup_plans_without_dropping_any() {
        let (sandbox, master) = test_master();
        master
            .call(|st| {
                st
                    .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        let root = sandbox.central_root().to_path_buf();
        sandbox.tree(&root).file("src/swap", b"initial");
        master
            .call(|st| st.note_local(LocalEvent::Changed(p("/src/swap"))))
            .await
            .unwrap();
        let _ = master.call(|st| st.poll(ALICE)).await;
        let seq0 = master.call(|st| st.master_seq().unwrap()).await;

        // Schedule real in-flight hashes for modified /src/swap and new /src/extra.txt,
        // then replace /src/swap with a directory containing 4 children while hashing.
        sandbox.tree(&root).file("src/swap", b"modified-before-dir-swap");
        sandbox.tree(&root).file("src/extra.txt", b"extra");
        let needs = master
            .call(|st| {
                st.plan_local_batch([
                    LocalEvent::Changed(p("/src/swap")),
                    LocalEvent::Changed(p("/src/extra.txt")),
                ])
            })
            .await
            .unwrap()
            .hash;
        assert_eq!(needs.len(), 2);

        std::fs::remove_file(root.join("src/swap")).unwrap();
        for i in 0..4 {
            sandbox
                .tree(&root)
                .file(&format!("src/swap/c{i}.txt"), format!("child-{i}").as_bytes());
        }

        let (tx, rx) = unbounded_channel();
        super::submit_master_hashes(&tx, needs);
        drop(tx);

        let (sf_tx, _sf_rx) = unbounded_channel();
        super::run_master_hash_pump(master.clone(), rx, sf_tx).await;

        let (extra_hash, child_hashes, outbox) = master
            .call(|st| {
                let extra_hash = st
                    .meta(&p("/src/extra.txt"))
                    .unwrap()
                    .unwrap()
                    .content_hash();
                let mut child_hashes = Vec::new();
                for i in 0..4 {
                    let path = p(&format!("/src/swap/c{i}.txt"));
                    child_hashes.push(
                        st
                            .meta(&path)
                            .unwrap()
                            .unwrap_or_else(|| panic!("missing committed child {}", path.as_str()))
                            .content_hash(),
                    );
                }
                let outbox = st.poll(ALICE);
                (extra_hash, child_hashes, outbox)
            })
            .await;

        assert_eq!(extra_hash, hash_bytes(b"extra"));
        for (i, h) in child_hashes.into_iter().enumerate() {
            assert_eq!(h, hash_bytes(format!("child-{i}").as_bytes()));
        }
        assert!(
            matches!(&outbox[..], [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq0),
            "expected ChangesAvailable after hash pump, got {outbox:?}"
        );
        let reply = master
            .call(move |st| {
                st.handle(
                    ALICE,
                    ProtocolMessage::GetChanges {
                        checkout_id: "src".into(),
                        since_seq: seq0,
                        after_path: None,
                        max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                    },
                )
            })
            .await
            .unwrap();
        let Reply::Send(ProtocolMessage::ChangesResponse { entries, .. }) = reply else {
            panic!("expected ChangesResponse, got {reply:?}");
        };
        let mut announced: Vec<String> = entries
            .into_iter()
            .filter_map(|entry| match entry.kind {
                arborsync_core::protocol::ChangeKind::Present(_) => {
                    Some(entry.path.as_str().to_string())
                }
                arborsync_core::protocol::ChangeKind::Deleted
                | arborsync_core::protocol::ChangeKind::Untracked => None,
            })
            .collect();
        announced.sort();
        for expected in [
            "/src/extra.txt",
            "/src/swap/c0.txt",
            "/src/swap/c1.txt",
            "/src/swap/c2.txt",
            "/src/swap/c3.txt",
        ] {
            assert!(
                announced.iter().any(|p| p == expected),
                "expected change feed entry for {expected}, got {announced:?}"
            );
        }
    }

    #[tokio::test]
    async fn session_guard_drop_signals_stop_for_its_own_session() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard, stop_rx) = register_test_session(&sessions, &master, 10, "dev-alice", ALICE);
        assert!(!*stop_rx.borrow(), "live session must start unstopped");

        drop(guard);

        assert!(
            *stop_rx.borrow(),
            "dropping SessionGuard must signal stop_rx so spawned fulfill tasks abort"
        );
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
    }

    #[tokio::test]
    async fn large_bulk_gate_cancels_on_stop_and_never_blocks_small_files() {
        let sem = Arc::new(Semaphore::new(super::MAX_OUTBOUND_BULK));
        let large_sem = Arc::new(Semaphore::new(1));
        let (stop_tx, stop_rx) = watch::channel(false);

        // First large transfer holds the single large-file permit and 1 outbound permit.
        let mut rx_hold = stop_rx.clone();
        let _large_hold = super::acquire_or_stop(&large_sem, &mut rx_hold)
            .await
            .expect("first large permit");
        let _bulk_hold = super::acquire_or_stop(&sem, &mut rx_hold)
            .await
            .expect("first outbound permit");

        // A second large transfer queues on large_sem without consuming outbound_bulk_sem.
        let large_sem_wait = Arc::clone(&large_sem);
        let mut rx_wait = stop_rx.clone();
        let waiting = tokio::spawn(async move {
            super::acquire_or_stop(&large_sem_wait, &mut rx_wait).await
        });
        tokio::task::yield_now().await;

        // Small files still acquire outbound_bulk_sem freely while large files queue.
        let mut rx_small = stop_rx.clone();
        let small_permit = super::acquire_or_stop(&sem, &mut rx_small).await;
        assert!(small_permit.is_some(), "small file must not wait on large_bulk_sem");
        drop(small_permit);

        // Stopping the session immediately cancels the queued large transfer.
        let _ = stop_tx.send(true);
        let waited = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("stop_tx must wake waiting acquire_or_stop")
            .unwrap();
        assert!(waited.is_none(), "cancelled fulfill must not acquire permit");
    }

    #[tokio::test]
    async fn master_need_chunks_reports_file_size_for_admission() {
        let (sandbox, master) = test_master();
        master
            .call(|st| st.handle(ALICE, subscribe("dev-alice", &[("src", "/src")])))
            .await
            .unwrap();
        let root = sandbox.central_root().to_path_buf();
        let body = vec![0x5a; 4096];
        sandbox.tree(&root).file("src/payload.bin", &body);
        master
            .call(|st| st.note_local(LocalEvent::Changed(p("/src/payload.bin"))))
            .await
            .unwrap();
        let want_hash = hash_bytes(&body);

        let step = master
            .call(move |st| {
                st.step_session(
                    None,
                    ALICE,
                    ProtocolMessage::NeedChunks {
                        content_hash: want_hash,
                        missing: vec![ChunkHash::from_content_hash(want_hash)],
                    },
                )
            })
            .await
            .unwrap();
        match step {
            MasterStep::FulfillBulk { job, size } => {
                assert_eq!(job.content_hash, want_hash);
                assert_eq!(size, Some(body.len() as u64));
            }
            other => panic!("expected FulfillBulk with size, got {other:?}"),
        }
    }
}
