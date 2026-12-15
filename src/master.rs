use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::control::{self, MasterControlReq, MasterControlResp};
use arborsync_core::hashing::{HashKey, HashNeed};
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::master::{
    AnnouncePlan, ApplyBulkPlan, FulfillPlan, Master, MasterError, PreparedDelete, Reply,
    StartRecoveryRequest, reclaim_trash, survey_central,
};
use arborsync_core::path::host_to_canonical;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::recovery::{EpochId, RecoveryPreview};
use arborsync_core::transfer::{PreparedFulfill, SignatureJob};
use arborsync_core::transport::{
    self, AttemptLimiter, Connection, Incoming, PeerAllowlist, SendStream, TransportError,
    copy_bulk_body_async, listen_with, read_bulk_header,
};
use arborsync_core::{LoadedMaster, ReloadError};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinSet;

use crate::actor::Actor;
use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};
use crate::watch::{WatchCommand, WatchControl, WatchHandle, watch_channel};

const OUTBOX_BACKPRESSURE: usize = 32;
const MAX_INBOUND_BULK: usize = 16;
const MAX_OUTBOUND_BULK: usize = 16;
const MAX_SIGNATURES: usize = 16;
const MAX_PREAUTH_ACCEPTS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const PREVIEW_TIMEOUT: Duration = Duration::from_secs(30);

struct MasterActorState {
    master: Master,
    preview_waiters: HashMap<EpochId, oneshot::Sender<RecoveryPreview>>,
}

impl MasterActorState {
    fn new(master: Master) -> Self {
        Self {
            master,
            preview_waiters: HashMap::new(),
        }
    }

    fn deliver_preview_if_ready(&mut self, preview_id: EpochId) {
        if let Some(waiter) = self.preview_waiters.remove(&preview_id) {
            if let Some(preview) = self.master.take_recovery_preview(preview_id) {
                let _ = waiter.send(preview);
            } else {
                self.preview_waiters.insert(preview_id, waiter);
            }
        }
    }
}

type MasterHandle = Actor<MasterActorState>;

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

struct SessionEntry {
    slave_id: String,
    replaced: tokio::sync::watch::Sender<bool>,
    conn: Option<Connection>,
}

impl SessionEntry {
    fn close(&self, reason: &[u8]) {
        if let Some(conn) = &self.conn {
            conn.close(reason);
        }
        let _ = self.replaced.send(true);
    }
}

#[derive(Default)]
struct SessionTable {
    by_id: HashMap<u64, SessionEntry>,
    active_by_slave: HashMap<String, u64>,
}

impl SessionTable {
    fn can_admit(&self, slave_id: &str, max_connections: usize) -> bool {
        self.active_by_slave.contains_key(slave_id)
            || self.active_by_slave.len() < max_connections
    }

    fn register(
        &mut self,
        session_id: u64,
        slave_id: String,
        replaced: tokio::sync::watch::Sender<bool>,
        conn: Option<Connection>,
    ) {
        self.by_id.insert(
            session_id,
            SessionEntry {
                slave_id: slave_id.clone(),
                replaced,
                conn,
            },
        );
        if let Some(prev_id) = self.active_by_slave.insert(slave_id, session_id) {
            if prev_id != session_id {
                if let Some(previous) = self.by_id.get(&prev_id) {
                    previous.close(b"replaced");
                }
            }
        }
    }

    fn remove(&mut self, session_id: u64) {
        if let Some(entry) = self.by_id.remove(&session_id) {
            if self.active_by_slave.get(&entry.slave_id) == Some(&session_id) {
                self.active_by_slave.remove(&entry.slave_id);
            }
        }
    }

    fn close_slave(&mut self, slave_id: &str, reason: &[u8]) {
        if let Some(session_id) = self.active_by_slave.remove(slave_id) {
            if let Some(entry) = self.by_id.get(&session_id) {
                entry.close(reason);
            }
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
    fn new(
        sessions: Arc<Mutex<SessionTable>>,
        master: MasterHandle,
        session_id: u64,
        peer: [u8; 32],
    ) -> Self {
        Self {
            sessions,
            master,
            session_id,
            peer,
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Ok(mut table) = self.sessions.lock() {
            table.remove(self.session_id);
        }
        let session_id = self.session_id;
        let peer = self.peer;
        self.master
            .send(move |st| st.master.detach_session(session_id, peer));
    }
}

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    tokio::runtime::Runtime::new()?.block_on(run_async(config))
}

async fn run_async(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (config_path, cfg) = crate::load_master_config(config)?;
    apply_file_log_level(cfg.log_level());

    let secret = read_static_key(cfg.master_key_path())
        .with_context(|| format!("read {}", cfg.master_key_path().display()))?;
    let pin = format_hex_key(&public_from_secret(&secret));
    log::info!("master public key {pin}");

    let store = crate::open_db(cfg.db_path(), "index")?;
    let listen_addr = cfg.listen_addr();
    let transport_kind = cfg.transport();
    let max_attempts = cfg.max_connection_attempts_per_minute();
    let allowlist = PeerAllowlist::new(
        cfg.slaves()
            .iter()
            .flat_map(|acl| acl.public_keys().iter().copied()),
    );

    let (master, _actor_thread) =
        Actor::spawn("master-actor", MasterActorState::new(Master::open(cfg, store)?));
    let (socket, mode, workers, workers_spec, central_root, status_every) = master
        .call(|st| {
            (
                st.master.control_socket().to_path_buf(),
                st.master.control_socket_mode(),
                st.master.tune().hashing_workers().get(),
                st.master.tune().hashing_workers_spec().to_string(),
                st.master.central_root().to_path_buf(),
                st.master.status_interval_seconds(),
            )
        })
        .await;

    let _control_socket = {
        let ctrl_master = master.clone();
        match control::serve_control(socket.clone(), mode, move |req| {
            handle_master_control(ctrl_master.clone(), req)
        }) {
            Ok(task) => Some(ControlSocketGuard { socket, task }),
            Err(err) => {
                log::warn!("control socket {}: {err}", socket.display());
                None
            }
        }
    };
    log::info!("tune hashing.workers={workers} from={workers_spec}");
    let endpoint = listen_with(transport_kind, listen_addr, &secret, allowlist.clone())?;
    log::info!("master transport {transport_kind}");
    log::info!(
        "master watching {} and listening on {}",
        central_root.display(),
        endpoint.local_addr()?
    );

    let mut shutdown = crate::Shutdown::install();
    let (watch_handle, mut watch_control) = watch_channel();
    let watched = master.clone();
    let (hash_tx, hash_rx) = unbounded_channel::<Vec<HashNeed>>();
    let hash_pump = tokio::spawn(run_master_hash_pump(master.clone(), hash_rx));
    let watch_thread = std::thread::spawn(move || {
        let mut rescan_on_arm = true;
        loop {
            let Some((debounce, rescan_every)) = watched.call_blocking(|st| {
                (
                    Duration::from_millis(st.master.watcher_debounce_ms()),
                    Duration::from_secs(st.master.rescan_interval_seconds()),
                )
            }) else {
                return;
            };
            match watch_central(
                &watched,
                debounce,
                rescan_every,
                rescan_on_arm,
                &mut watch_control,
                &hash_tx,
            ) {
                Ok(WatchCommand::Stop) => return,
                Ok(WatchCommand::Restart) => {
                    rescan_on_arm = true;
                }
                Err(err) => {
                    log::warn!("filesystem watcher stopped: {err}");
                    if watch_control.wait_backoff(Duration::from_secs(1))
                        == Some(WatchCommand::Stop)
                    {
                        return;
                    }
                    rescan_on_arm = true;
                    log::warn!("rescanning and re-arming");
                }
            }
        }
    });

    let limiter = Arc::new(Mutex::new(AttemptLimiter::new(max_attempts)));
    let sessions = Arc::new(Mutex::new(SessionTable::default()));
    let preauth_sem = Arc::new(Semaphore::new(MAX_PREAUTH_ACCEPTS));
    let mut reload = ReloadTrigger::new(config_path.clone())?;
    let mut status_clock = crate::status::Clock::new(status_every);

    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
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
                let master = master.clone();
                let limiter = limiter.clone();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    if let Err(err) =
                        accept_session(incoming, preauth_permit, master.clone(), limiter, sessions)
                            .await
                    {
                        log::warn!("{err:#}");
                        let msg = format!("{err:#}");
                        master.send(move |st| st.master.note_status_error(None, msg));
                    }
                });
            }
            _ = reload.next() => {
                reload_master_from_disk(
                    &config_path,
                    &master,
                    &allowlist,
                    &limiter,
                    &sessions,
                    &watch_handle,
                    &mut status_clock,
                )
                .await;
            }
            _ = status_clock.tick() => {
                emit_master_status(&master).await;
            }
        }
    }

    watch_handle.stop();
    reload.stop();
    drop(_control_socket);
    sessions.lock().expect("sessions").close_all(b"shutdown");
    endpoint.close(b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    if let Err(err) = watch_thread.join() {
        log::warn!("master watch thread panicked: {err:?}");
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), hash_pump).await;
    drop(master);
    Ok(())
}

async fn handle_master_control(
    master: MasterHandle,
    req: MasterControlReq,
) -> MasterControlResp {
    match req {
        MasterControlReq::StartRecovery {
            prefix,
            source_slave,
            source_checkout,
            token,
            hold,
            replace,
        } => {
            let res = master
                .call(move |st| {
                    st.master.start_recovery(StartRecoveryRequest {
                        prefix,
                        source_slave,
                        source_checkout,
                        token,
                        hold,
                        replace,
                    })
                })
                .await;
            match res {
                Ok(outcome) => MasterControlResp::Started {
                    view: outcome.view,
                    source_already_armed: outcome.source_already_armed,
                },
                Err(err) => MasterControlResp::Error(err.to_string()),
            }
        }
        MasterControlReq::PreviewRecovery {
            prefix,
            source_slave,
            source_checkout,
            token,
        } => {
            let registered = master
                .call(move |st| {
                    let preview_id = st.master.request_recovery_preview(
                        prefix,
                        source_slave,
                        source_checkout,
                        token,
                    )?;
                    let (tx, rx) = oneshot::channel();
                    if let Some(preview) = st.master.take_recovery_preview(preview_id) {
                        let _ = tx.send(preview);
                    } else {
                        st.preview_waiters.insert(preview_id, tx);
                    }
                    Ok::<_, arborsync_core::master::RecoveryControlError>((preview_id, rx))
                })
                .await;
            let (preview_id, rx) = match registered {
                Ok(pair) => pair,
                Err(err) => return MasterControlResp::Error(err.to_string()),
            };
            match tokio::time::timeout(PREVIEW_TIMEOUT, rx).await {
                Ok(Ok(preview)) => MasterControlResp::Preview(preview),
                Ok(Err(_)) | Err(_) => {
                    master.send(move |st| {
                        st.preview_waiters.remove(&preview_id);
                    });
                    MasterControlResp::Error(
                        "timed out waiting for preview from source slave".into(),
                    )
                }
            }
        }
        MasterControlReq::FinishRecovery { prefix } => {
            let res = master
                .call(move |st| st.master.finish_recovery(&prefix))
                .await;
            match res {
                Ok(view) => MasterControlResp::Finished(view),
                Err(err) => MasterControlResp::Error(err.to_string()),
            }
        }
        MasterControlReq::AbortRecovery { prefix, policy } => {
            let res = master
                .call(move |st| st.master.abort_recovery(&prefix, policy))
                .await;
            match res {
                Ok(msg) => MasterControlResp::Aborted(msg),
                Err(err) => MasterControlResp::Error(err.to_string()),
            }
        }
        MasterControlReq::RecoveryStatus => {
            let status = master.call(|st| st.master.recovery_status()).await;
            MasterControlResp::Status(status)
        }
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
    let path_buf = path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || LoadedMaster::load(&path_buf)).await;
    let next = match loaded {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(err)) => {
            log::warn!("reload {}: {err}", path.display());
            return;
        }
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            return;
        }
    };
    let next_keys: Vec<[u8; 32]> = next
        .slaves()
        .iter()
        .flat_map(|acl| acl.public_keys().iter().copied())
        .collect();
    let result = master
        .call(move |st| {
            let old_debounce = st.master.watcher_debounce_ms();
            let old_rescan = st.master.rescan_interval_seconds();
            st.master
                .reload(next)
                .map(|plan| (plan, old_debounce, old_rescan))
        })
        .await;
    match result {
        Ok((plan, old_debounce, old_rescan)) => {
            allowlist.replace(next_keys);
            limiter
                .lock()
                .expect("limiter")
                .set_max(plan.max_connection_attempts_per_minute);
            apply_file_log_level(&plan.log_level);
            status_clock.set_interval(plan.status_interval_seconds);
            if plan.watcher_debounce_ms != old_debounce
                || plan.rescan_interval_seconds != old_rescan
            {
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
        .call(|st| {
            let period = st.master.status_interval_seconds();
            if period == 0 {
                Vec::new()
            } else {
                st.master.take_status().lines(period)
            }
        })
        .await;
    for line in lines {
        log::info!("{line}");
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
    if limiter.lock().expect("limiter").limited(ip, Instant::now()) {
        incoming.ignore();
        return Ok(());
    }
    let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(TransportError::UnauthorizedPeer)) => {
            let allowed = limiter.lock().expect("limiter").allow(ip, Instant::now());
            if allowed {
                log::warn!("unknown static key from {ip}");
            } else {
                log::warn!("rate-limited unknown key from {ip}");
            }
            return Ok(());
        }
        Ok(Err(err)) => {
            let allowed = limiter.lock().expect("limiter").allow(ip, Instant::now());
            if allowed {
                log::warn!("handshake failed from {ip}: {err}");
            } else {
                log::warn!("rate-limited handshake failure from {ip}: {err}");
            }
            return Ok(());
        }
        Err(_) => {
            let allowed = limiter.lock().expect("limiter").allow(ip, Instant::now());
            if allowed {
                log::warn!("handshake timed out from {ip}");
            } else {
                log::warn!("rate-limited handshake timeout from {ip}");
            }
            return Ok(());
        }
    };
    let peer = match transport::peer_static_key(&conn) {
        Ok(peer) => peer,
        Err(err) => {
            let allowed = limiter.lock().expect("limiter").allow(ip, Instant::now());
            if allowed {
                log::warn!("missing static key from {ip}: {err}");
            } else {
                log::warn!("rate-limited missing static key from {ip}");
            }
            conn.close(b"missing static key");
            return Ok(());
        }
    };
    let (slave_id, max_connections) = master
        .call(move |st| {
            (
                st.master.authorize_peer(&peer).map(str::to_owned),
                st.master.max_connections() as usize,
            )
        })
        .await;
    let Some(slave_id) = slave_id else {
        let allowed = limiter.lock().expect("limiter").allow(ip, Instant::now());
        if allowed {
            log::warn!("unknown static key from {ip}");
        } else {
            log::warn!("rate-limited unknown key from {ip}");
        }
        conn.close(b"unknown static key");
        return Ok(());
    };

    let session_id = conn.stable_id();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let _session_guard = {
        let mut live = sessions.lock().expect("sessions");
        if !live.can_admit(&slave_id, max_connections) {
            conn.close(b"max connections");
            return Ok(());
        }
        live.register(session_id, slave_id.clone(), stop_tx, Some(conn.clone()));
        SessionGuard::new(Arc::clone(&sessions), master.clone(), session_id, peer)
    };

    let handshake_deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let (mut send, mut recv) = loop {
        if *stop_rx.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return Ok(());
                }
            }
            res = tokio::time::timeout_at(handshake_deadline, transport::accept_control(&conn)) => {
                match res {
                    Ok(Ok(streams)) => break streams,
                    Ok(Err(err)) => return Err(err.into()),
                    Err(_) => {
                        conn.close(b"handshake timeout");
                        anyhow::bail!("control stream accept timed out for {slave_id}");
                    }
                }
            }
        }
    };
    let (write_tx, mut write_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    let outbox_notify = Arc::new(Notify::new());
    let outbox_for_actor = Arc::clone(&outbox_notify);
    let reask_every = master
        .call(move |st| {
            st.master.arm_session_notifies(session_id, outbox_for_actor);
            st.master.reask_interval()
        })
        .await;
    let writer_master = master.clone();
    tokio::spawn(async move {
        while let Some(batch) = write_rx.recv().await {
            if let Err(err) = write_priority(&mut send, &writer_master, peer).await {
                let _ = write_err_tx.send(err);
                return;
            }
            let large = batch.len() > OUTBOX_BACKPRESSURE;
            for msg in batch {
                if let Err(err) = transport::write_frame(&mut send, &msg).await {
                    let _ = write_err_tx.send(err);
                    return;
                }
            }
            if large {
                writer_master.send(move |st| st.master.set_writable(peer, true));
            }
        }
    });
    let reask_sleep = tokio::time::sleep(reask_every);
    tokio::pin!(reask_sleep);
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let outbound_bulk_sem = Arc::new(Semaphore::new(MAX_OUTBOUND_BULK));
    let sig_sem = Arc::new(Semaphore::new(MAX_SIGNATURES));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    let drive = SessionDrive {
        master: &master,
        session_id,
        peer,
        slave_id: &slave_id,
        conn: &conn,
        write_tx: &write_tx,
        limiter: &limiter,
        ip,
        outbound_bulk_sem: &outbound_bulk_sem,
        sig_sem: &sig_sem,
        stop_rx: stop_rx.clone(),
    };
    loop {
        if *stop_rx.borrow() {
            return Ok(());
        }
        let frame = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            res = tokio::time::timeout_at(handshake_deadline, transport::read_frame(&mut recv)) => {
                match res {
                    Ok(frame) => frame,
                    Err(_) => {
                        conn.close(b"subscribe timeout");
                        anyhow::bail!("initial Subscribe timed out for {slave_id}");
                    }
                }
            }
        };
        let msg = frame?;
        if !matches!(msg, ProtocolMessage::Subscribe { .. }) {
            conn.close(b"expected subscribe");
            anyhow::bail!("expected Subscribe from {slave_id}");
        }
        if drive.drive_control(msg).await? {
            return Ok(());
        }
        break;
    }
    drop(preauth_permit);
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            frame = transport::read_frame(&mut recv) => {
                let msg = frame?;
                if drive.drive_control(msg).await? {
                    break;
                }
            }
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (mut recv, permit) = incoming?;
                let master_bg = master.clone();
                bulk_in.spawn(async move {
                    let _permit = permit;
                    let header = read_bulk_header(&mut recv).await?;
                    let header_for_prep = header.clone();
                    let plan = master_bg
                        .call(move |st| {
                            st.master.begin_apply_bulk(peer, header_for_prep.size);
                            st.master.prepare_apply_bulk(peer, header_for_prep)
                        })
                        .await?;
                    let reply = match plan {
                        ApplyBulkPlan::Done(reply) => {
                            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink())
                                .await?;
                            master_bg
                                .call(move |st| {
                                    st.master.end_apply_bulk(peer, &reply);
                                    reply
                                })
                                .await
                        }
                        ApplyBulkPlan::Reconstruct(job) => {
                            let cancel_key =
                                (peer, header.checkout_id.clone(), header.path.clone());
                            let outcome = match transport::receive_bulk_outcome(
                                &mut recv,
                                header.size,
                                job,
                            )
                            .await
                            {
                                Ok(outcome) => outcome,
                                Err(err) => {
                                    master_bg.send(move |st| {
                                        st.master.cancel_apply_bulk(&cancel_key);
                                    });
                                    return Err(err.into());
                                }
                            };
                            master_bg
                                .call(move |st| {
                                    let reply = st.master.finish_apply_bulk(peer, outcome)?;
                                    st.master.end_apply_bulk(peer, &reply);
                                    Ok::<_, MasterError>(reply)
                                })
                                .await?
                        }
                    };
                    Ok(reply)
                });
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined
                    .map_err(|err| anyhow::anyhow!("master bulk task join: {err}"))??;
                if drive.dispatch(reply).await? {
                    break;
                }
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            _ = outbox_notify.notified() => {
                flush_outbox(&master, peer, &write_tx).await?;
            }
            _ = &mut reask_sleep => {
                let (jobs, next_every) = master
                    .call(move |st| {
                        (
                            st.master.plan_reask_idle(peer, Instant::now()),
                            st.master.reask_interval(),
                        )
                    })
                    .await;
                reask_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + next_every);
                if !jobs.is_empty() {
                    let write_tx = write_tx.clone();
                    let sem = sig_sem.clone();
                    tokio::spawn(async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        match tokio::task::spawn_blocking(move || {
                            jobs.into_iter().map(SignatureJob::build).collect::<Vec<_>>()
                        })
                        .await
                        {
                            Ok(asks) => {
                                let _ = enqueue_control(&write_tx, asks);
                            }
                            Err(err) => log::warn!("master reask signature join: {err}"),
                        }
                    });
                }
            }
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
    ip: std::net::IpAddr,
    outbound_bulk_sem: &'a Arc<Semaphore>,
    sig_sem: &'a Arc<Semaphore>,
    stop_rx: tokio::sync::watch::Receiver<bool>,
}

struct FulfillGuard {
    master: MasterHandle,
    id: u64,
}

impl Drop for FulfillGuard {
    fn drop(&mut self) {
        let id = self.id;
        self.master.send(move |st| st.master.end_fulfill(id));
    }
}

impl SessionDrive<'_> {
    async fn drive_control(&self, msg: ProtocolMessage) -> anyhow::Result<bool> {
        if *self.stop_rx.borrow() {
            return Ok(true);
        }
        let peer = self.peer;
        let session_id = self.session_id;
        match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => {
                let stop_rx = self.stop_rx.clone();
                let plan = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok(None);
                        }
                        st.master
                            .plan_announce(peer, checkout_id, path, new, basis)
                            .map(Some)
                    })
                    .await?;
                let Some(plan) = plan else {
                    return Ok(true);
                };
                match plan {
                    AnnouncePlan::Reply(reply) => self.dispatch(reply).await,
                    AnnouncePlan::Signature(job) => {
                        let write_tx = self.write_tx.clone();
                        let sem = self.sig_sem.clone();
                        tokio::spawn(async move {
                            let Ok(_permit) = sem.acquire_owned().await else {
                                return;
                            };
                            match tokio::task::spawn_blocking(move || job.build()).await {
                                Ok(msg) => {
                                    let _ = enqueue_control(&write_tx, vec![msg]);
                                }
                                Err(err) => log::warn!("master signature join: {err}"),
                            }
                        });
                        flush_outbox(self.master, self.peer, self.write_tx).await?;
                        Ok(false)
                    }
                }
            }
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature,
            } => {
                let stop_rx = self.stop_rx.clone();
                let plan = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok::<_, MasterError>(None);
                        }
                        match st
                            .master
                            .plan_fulfill(peer, checkout_id, path, want_hash, signature)?
                        {
                            FulfillPlan::Send(out) => Ok(Some((FulfillPlan::Send(out), None))),
                            job @ FulfillPlan::BulkHost { .. } => {
                                let fulfill_id = st.master.begin_fulfill(peer);
                                Ok(Some((job, Some(fulfill_id))))
                            }
                        }
                    })
                    .await?;
                let Some((plan, fulfill_id)) = plan else {
                    return Ok(true);
                };
                match plan {
                    FulfillPlan::Send(out) => self.dispatch(Reply::Send(out)).await,
                    job @ FulfillPlan::BulkHost { .. } => {
                        let conn = self.conn.clone();
                        let write_tx = self.write_tx.clone();
                        let master = self.master.clone();
                        let sem = self.outbound_bulk_sem.clone();
                        let fulfill_id = fulfill_id.expect("fulfill id");
                        tokio::spawn(async move {
                            let _guard = FulfillGuard {
                                master: master.clone(),
                                id: fulfill_id,
                            };
                            let Ok(_permit) = sem.acquire_owned().await else {
                                return;
                            };
                            match tokio::task::spawn_blocking(move || job.prepare_stream()).await {
                                Ok(Ok(PreparedFulfill::Bulk(prepared))) => {
                                    let bytes = prepared.header.size;
                                    master.send(move |st| st.master.note_bulk_out(peer, bytes));
                                    if let Err(err) =
                                        transport::write_bulk_stream(&conn, prepared).await
                                    {
                                        log::warn!("master bulk send: {err:#}");
                                    }
                                }
                                Ok(Ok(PreparedFulfill::Control(out))) => {
                                    let out_log = out.clone();
                                    master.send(move |st| st.master.note_outbound(peer, &out_log));
                                    if let Err(err) = enqueue_control(&write_tx, vec![out]) {
                                        log::warn!("master fulfill: {err:#}");
                                    }
                                }
                                Ok(Err(err)) => log::warn!("master fulfill: {err}"),
                                Err(err) => log::warn!("master fulfill join: {err}"),
                            }
                        });
                        Ok(false)
                    }
                }
            }
            ProtocolMessage::Delete {
                checkout_id,
                path,
                basis,
            } => {
                let stop_rx = self.stop_rx.clone();
                let prepared = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok(None);
                        }
                        st.master
                            .prepare_delete(peer, checkout_id, path, basis)
                            .map(Some)
                    })
                    .await?;
                let Some(prepared) = prepared else {
                    return Ok(true);
                };
                self.finish_prepared_delete(prepared).await
            }
            ProtocolMessage::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
                new,
            } => {
                let stop_rx = self.stop_rx.clone();
                let plan = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok(None);
                        }
                        st.master
                            .plan_recovery_push(peer, checkout_id, epoch_id, path, new)
                            .map(Some)
                    })
                    .await?;
                let Some(plan) = plan else {
                    return Ok(true);
                };
                match plan {
                    AnnouncePlan::Reply(reply) => self.dispatch(reply).await,
                    AnnouncePlan::Signature(job) => {
                        let write_tx = self.write_tx.clone();
                        let sem = self.sig_sem.clone();
                        tokio::spawn(async move {
                            let Ok(_permit) = sem.acquire_owned().await else {
                                return;
                            };
                            match tokio::task::spawn_blocking(move || job.build()).await {
                                Ok(msg) => {
                                    let _ = enqueue_control(&write_tx, vec![msg]);
                                }
                                Err(err) => log::warn!("master recovery signature join: {err}"),
                            }
                        });
                        flush_outbox(self.master, self.peer, self.write_tx).await?;
                        Ok(false)
                    }
                }
            }
            ProtocolMessage::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
                recursive,
            } => {
                let stop_rx = self.stop_rx.clone();
                let prepared = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok(None);
                        }
                        st.master
                            .prepare_recovery_delete(peer, checkout_id, epoch_id, path, recursive)
                            .map(Some)
                    })
                    .await?;
                let Some(prepared) = prepared else {
                    return Ok(true);
                };
                self.finish_prepared_delete(prepared).await
            }
            other => {
                let preview_id = match &other {
                    ProtocolMessage::RecoveryPreviewResult { preview_id, .. } => Some(*preview_id),
                    _ => None,
                };
                let stop_rx = self.stop_rx.clone();
                let reply = self
                    .master
                    .call(move |st| {
                        if *stop_rx.borrow() {
                            return Ok(None);
                        }
                        let reply = st.master.handle_session(session_id, peer, other)?;
                        if let Some(pid) = preview_id {
                            st.deliver_preview_if_ready(pid);
                        }
                        Ok::<_, MasterError>(Some(reply))
                    })
                    .await?;
                let Some(reply) = reply else {
                    return Ok(true);
                };
                self.dispatch(reply).await
            }
        }
    }

    async fn finish_prepared_delete(&self, prepared: PreparedDelete) -> anyhow::Result<bool> {
        match prepared {
            PreparedDelete::Reply(out) => self.dispatch(Reply::Send(out)).await,
            PreparedDelete::Reclaim { reply, trash } => {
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
        }
    }

    async fn dispatch(&self, reply: Reply) -> anyhow::Result<bool> {
        match reply {
            Reply::Hangup { reason, rate_limit } => {
                if rate_limit {
                    self.limiter
                        .lock()
                        .expect("limiter")
                        .allow(self.ip, Instant::now());
                }
                log::info!("hangup {}: {reason}", self.slave_id);
                let session_id = self.session_id;
                let peer = self.peer;
                self.master
                    .call(move |st| st.master.detach_session(session_id, peer))
                    .await;
                Ok(true)
            }
            Reply::Quiet => {
                flush_outbox(self.master, self.peer, self.write_tx).await?;
                Ok(false)
            }
            Reply::Send(out) => {
                enqueue_control(self.write_tx, vec![out])?;
                flush_outbox(self.master, self.peer, self.write_tx).await?;
                Ok(false)
            }
            Reply::SendMany(msgs) => {
                enqueue_control(self.write_tx, msgs)?;
                flush_outbox(self.master, self.peer, self.write_tx).await?;
                Ok(false)
            }
            Reply::Bulk(xfer) => {
                let conn = self.conn.clone();
                let sem = self.outbound_bulk_sem.clone();
                tokio::spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    if let Err(err) = transport::write_bulk(&conn, &xfer).await {
                        log::warn!("master bulk send: {err:#}");
                    }
                });
                flush_outbox(self.master, self.peer, self.write_tx).await?;
                Ok(false)
            }
        }
    }
}

async fn write_priority(
    send: &mut SendStream,
    master: &MasterHandle,
    peer: [u8; 32],
) -> Result<(), TransportError> {
    let Some(priority) = master.try_call(move |st| st.master.poll_priority(peer)).await else {
        return Ok(());
    };
    for msg in priority {
        transport::write_frame(send, &msg).await?;
    }
    Ok(())
}

async fn flush_outbox(
    master: &MasterHandle,
    peer: [u8; 32],
    write_tx: &UnboundedSender<Vec<ProtocolMessage>>,
) -> anyhow::Result<()> {
    let pending = master
        .call(move |st| {
            let pending = st.master.poll(peer);
            if pending.len() > OUTBOX_BACKPRESSURE {
                st.master.set_writable(peer, false);
            }
            pending
        })
        .await;
    if pending.is_empty() {
        return Ok(());
    }
    enqueue_control(write_tx, pending)
}

fn enqueue_control(
    write_tx: &UnboundedSender<Vec<ProtocolMessage>>,
    msgs: Vec<ProtocolMessage>,
) -> anyhow::Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    write_tx
        .send(msgs)
        .map_err(|_| anyhow::anyhow!("control writer closed"))
}

fn rescan_off_lock(master: &MasterHandle) -> anyhow::Result<arborsync_core::HashPlan> {
    let Some((root, store)) = master.call_blocking(|st| {
        (
            st.master.central_root().to_path_buf(),
            st.master.storage_handle(),
        )
    }) else {
        anyhow::bail!("master actor stopped");
    };
    let walk = survey_central(&root, &store)?;
    let Some(res) = master.call_blocking(move |st| st.master.adopt_survey(walk)) else {
        anyhow::bail!("master actor stopped");
    };
    Ok(res?)
}

fn watch_central(
    master: &MasterHandle,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    control: &mut WatchControl,
    hash_tx: &UnboundedSender<Vec<HashNeed>>,
) -> anyhow::Result<WatchCommand> {
    let Some(root) = master.call_blocking(|st| st.master.central_root().to_path_buf()) else {
        return Ok(WatchCommand::Stop);
    };
    crate::watch::run_watch_loop(
        &root,
        debounce,
        rescan_every,
        rescan_on_arm,
        "watch error, rescanning",
        control,
        |host| host_to_canonical(&root, host).ok(),
        |events| {
            let Some(res) = master.call_blocking(move |st| {
                let mut hash = Vec::new();
                for event in events {
                    hash.extend(st.master.plan_local(event)?.hash);
                }
                Ok::<_, MasterError>(hash)
            }) else {
                return Ok(());
            };
            submit_master_hashes(hash_tx, res?);
            Ok(())
        },
        || {
            submit_master_hashes(hash_tx, rescan_off_lock(master)?.hash);
            Ok(())
        },
    )
}

fn submit_master_hashes(hash_tx: &UnboundedSender<Vec<HashNeed>>, needs: Vec<HashNeed>) {
    if needs.is_empty() {
        return;
    }
    if hash_tx.send(needs).is_err() {
        log::warn!("master hash pump closed");
    }
}

async fn run_master_hash_pump(
    master: MasterHandle,
    mut needs_rx: UnboundedReceiver<Vec<HashNeed>>,
) {
    let mut pump = HashPump::new();
    let mut rx_open = true;
    while rx_open || pump.has_inflight() || pump.queued_len() > 0 {
        tokio::select! {
            maybe_needs = needs_rx.recv(), if rx_open => {
                match maybe_needs {
                    Some(needs) => offer_master_hashes(&master, &mut pump, needs).await,
                    None => rx_open = false,
                }
            }
            Some(first) = pump.next_done(), if pump.has_inflight() => {
                pump.absorb_ready(first);
                kick_master_hashes(&master, &mut pump).await;
                if let Some(batch) = pump.take_ready_batch() {
                    let follow = master
                        .try_call(move |st| st.master.commit_hashed_batch(batch))
                        .await;
                    match follow {
                        Some(Ok(plan)) => offer_master_hashes(&master, &mut pump, plan.hash).await,
                        Some(Err(err)) => log::warn!("commit hashed batch: {err}"),
                        None => break,
                    }
                }
            }
        }
    }
}

async fn offer_master_hashes(master: &MasterHandle, pump: &mut HashPump, needs: Vec<HashNeed>) {
    if needs.is_empty() {
        return;
    }
    let Some(cap) = master
        .try_call(|st| st.master.tune().hashing_workers().get())
        .await
    else {
        return;
    };
    let mut started: Vec<HashKey> = Vec::new();
    pump.offer(needs, cap, |key| started.push(key.clone()));
    if !started.is_empty() {
        master.send(move |st| {
            for key in &started {
                st.master.start_hashed(key);
            }
        });
    }
}

async fn kick_master_hashes(master: &MasterHandle, pump: &mut HashPump) {
    let Some(cap) = master
        .try_call(|st| st.master.tune().hashing_workers().get())
        .await
    else {
        return;
    };
    let mut started: Vec<HashKey> = Vec::new();
    pump.kick(cap, |key| started.push(key.clone()));
    if !started.is_empty() {
        master.send(move |st| {
            for key in &started {
                st.master.start_hashed(key);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{MasterActorState, MasterHandle, SessionGuard, SessionTable, enqueue_control};
    use crate::actor::Actor;
    use arborsync_core::LocalEvent;
    use arborsync_core::master::{Master, Reply};
    use arborsync_core::meta::{FileMetadata, hash_bytes};
    use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage};
    use arborsync_core::test_support::{
        ALICE, MTIME, MemoryContent, SyncSandbox, alice_master, p, subscribe,
    };
    use tokio::sync::Notify;
    use tokio::sync::mpsc::unbounded_channel;

    #[test]
    fn a_failed_fulfill_is_written_on_the_control_stream() {
        let (tx, mut rx) = unbounded_channel();
        let msg = ProtocolMessage::error("missing_hash", "/src/gone");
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
        let (handle, _thread) = Actor::spawn("test-master-actor", MasterActorState::new(master));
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
                st.master
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        assert_eq!(master.call(|st| st.master.take_status().connected).await, 1);

        drop(guard);

        assert_eq!(
            master.call(|st| st.master.take_status().connected).await,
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
                st.master
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let (guard2, stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        assert!(*stop_rx1.borrow(), "old session must be signaled replaced");
        assert!(!*stop_rx2.borrow(), "new session must stay live");
        master
            .call(|st| {
                st.master
                    .handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        drop(guard1);

        assert_eq!(
            master.call(|st| st.master.take_status().connected).await,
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
        assert_eq!(master.call(|st| st.master.take_status().connected).await, 0);
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
    }

    #[tokio::test]
    async fn a_replaced_session_drops_that_peers_pending() {
        let (sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .call(|st| {
                st.master
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let old_body = b"old-pending-bytes";
        let old_meta = FileMetadata::file(
            old_body.len() as u64,
            MTIME,
            0o100644,
            hash_bytes(old_body),
        );
        match master
            .call(move |st| {
                st.master.handle_session(
                    1,
                    ALICE,
                    ProtocolMessage::FileAnnounce {
                        checkout_id: "src".into(),
                        path: p("/src/hello.txt"),
                        new: old_meta,
                        basis: None,
                    },
                )
            })
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }

        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        master
            .call(|st| {
                st.master
                    .handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();

        let new_body = b"new-pending-bytes";
        let new_meta = FileMetadata::file(
            new_body.len() as u64,
            MTIME,
            0o100644,
            hash_bytes(new_body),
        );
        match master
            .call(move |st| {
                st.master.handle_session(
                    2,
                    ALICE,
                    ProtocolMessage::FileAnnounce {
                        checkout_id: "src".into(),
                        path: p("/src/newer.txt"),
                        new: new_meta,
                        basis: None,
                    },
                )
            })
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }

        drop(guard1);

        assert_eq!(master.call(|st| st.master.take_status().connected).await, 1);
        match master
            .call(|st| {
                st.master.apply_bulk(
                    ALICE,
                    BulkHeader {
                        path: p("/src/hello.txt"),
                        checkout_id: "src".into(),
                        want_hash: hash_bytes(old_body),
                        encoding: BulkEncoding::Whole,
                        size: old_body.len() as u64,
                    },
                    old_body,
                )
            })
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "unknown_transfer")
            }
            other => panic!("expected unknown_transfer, got {other:?}"),
        }
        assert!(!sandbox.central_root().join("src/hello.txt").exists());

        match master
            .call(|st| {
                st.master.apply_bulk(
                    ALICE,
                    BulkHeader {
                        path: p("/src/newer.txt"),
                        checkout_id: "src".into(),
                        want_hash: hash_bytes(new_body),
                        encoding: BulkEncoding::Whole,
                        size: new_body.len() as u64,
                    },
                    new_body,
                )
            })
            .await
            .unwrap()
        {
            Reply::Send(ProtocolMessage::CasAccept { path, .. }) => {
                assert_eq!(path, p("/src/newer.txt"));
            }
            other => panic!("expected CasAccept for new session pending transfer, got {other:?}"),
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
                .call(|st| st.master.arm_session_notifies(10, Arc::new(Notify::new())))
                .await;
            assert_eq!(master.call(|st| st.master.pending_notify_count()).await, 1);
        }
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
        assert!(sessions.lock().expect("sessions").active_by_slave.is_empty());
        assert_eq!(master.call(|st| st.master.pending_notify_count()).await, 0);

        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 11, "dev-alice", ALICE);
        master
            .call(|st| st.master.arm_session_notifies(11, Arc::new(Notify::new())))
            .await;
        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 12, "dev-alice", ALICE);
        let outbox2 = Arc::new(Notify::new());
        let outbox2_clone = Arc::clone(&outbox2);
        master
            .call(move |st| st.master.arm_session_notifies(12, outbox2_clone))
            .await;
        assert_eq!(master.call(|st| st.master.pending_notify_count()).await, 2);

        drop(guard1);
        assert_eq!(
            master.call(|st| st.master.pending_notify_count()).await,
            1,
            "dropping old session must only drop its own pending notifies"
        );
        assert_eq!(
            sessions.lock().expect("sessions").active_by_slave.get("dev-alice"),
            Some(&12)
        );

        master
            .call(|st| {
                st.master
                    .handle_session(12, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        assert_eq!(master.call(|st| st.master.pending_notify_count()).await, 0);
        drop(guard2);
    }

    #[tokio::test]
    async fn outbox_notify_wakes_waiting_session_immediately_on_enqueue() {
        let (sandbox, master) = test_master();
        let outbox_notify = Arc::new(Notify::new());
        let outbox_clone = Arc::clone(&outbox_notify);
        master
            .call(move |st| {
                st.master.arm_session_notifies(1, outbox_clone);
                st.master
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

        let central_root = sandbox.central_root();
        sandbox
            .tree(&central_root)
            .file("src/wake.txt", b"hello-notify");
        master
            .call(|st| st.master.note_local(LocalEvent::Changed(p("/src/wake.txt"))))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("outbox_notify should wake waiting session immediately")
            .expect("waiter task");

        let msgs = master.call(|st| st.master.poll(ALICE)).await;
        assert!(
            msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/wake.txt")
            )),
            "expected FileAnnounce for /src/wake.txt, got {msgs:?}"
        );
    }

    #[tokio::test]
    async fn preview_waiter_wakes_immediately_via_oneshot_without_polling() {
        use arborsync_core::control::{MasterControlReq, MasterControlResp};
        use arborsync_core::recovery::{RecoveryClaim, WireRecoveryKind};

        let (_sandbox, master) = test_master();
        master
            .call(|st| {
                st.master
                    .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))?;
                st.master.handle_session(
                    1,
                    ALICE,
                    ProtocolMessage::EpochReport {
                        checkouts: Vec::new(),
                        claims: vec![RecoveryClaim {
                            checkout_id: "src".into(),
                            prefix: p("/src"),
                            token: "tok".into(),
                        }],
                    },
                )
            })
            .await
            .unwrap();
        let _ = master.call(|st| st.master.poll(ALICE)).await;

        let ctrl_master = master.clone();
        let preview_task = tokio::spawn(async move {
            super::handle_master_control(
                ctrl_master,
                MasterControlReq::PreviewRecovery {
                    prefix: p("/src"),
                    source_slave: "dev-alice".into(),
                    source_checkout: "src".into(),
                    token: Some("tok".into()),
                },
            )
            .await
        });

        let preview_id = loop {
            let outbox = master.call(|st| st.master.poll_priority(ALICE)).await;
            if let Some(id) = outbox.into_iter().find_map(|msg| match msg {
                ProtocolMessage::RecoveryState { entries } => {
                    entries.into_iter().find_map(|entry| match entry.kind {
                        WireRecoveryKind::Preview { preview_id, .. } => Some(preview_id),
                        _ => None,
                    })
                }
                _ => None,
            }) {
                break id;
            }
            tokio::task::yield_now().await;
        };

        master
            .call(move |st| {
                st.master
                    .handle_session(
                        1,
                        ALICE,
                        ProtocolMessage::RecoveryPreviewResult {
                            preview_id,
                            checkout_id: "src".into(),
                            prefix: p("/src"),
                            creates: 1,
                            replaces: 2,
                            deletes: 3,
                            sample: Vec::new(),
                        },
                    )
                    .unwrap();
                st.deliver_preview_if_ready(preview_id);
            })
            .await;

        let resp = tokio::time::timeout(Duration::from_millis(500), preview_task)
            .await
            .expect("preview waiter must wake immediately on oneshot")
            .expect("join");
        assert!(
            matches!(resp, MasterControlResp::Preview(_)),
            "expected Preview response, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn atomic_delete_isolates_trash_before_accept_and_prevents_resurrection_on_restart() {
        use arborsync_core::LoadedMaster;
        use arborsync_core::keys::format_hex_key;
        use arborsync_core::master::PreparedDelete;
        use arborsync_core::merkle::file_node;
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
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/big"),
                    new: dir.clone(),
                    basis: None,
                },
            )
            .unwrap();
        std::fs::create_dir(sandbox.central_root().join("src/big/leaf")).unwrap();
        std::fs::write(sandbox.central_root().join("src/big/leaf/f.txt"), b"bye").unwrap();

        let PreparedDelete::Reclaim { reply, trash } = master
            .prepare_delete(ALICE, "src".into(), p("/src/big"), file_node(&dir))
            .unwrap()
        else {
            panic!("expected Reclaim");
        };
        assert!(matches!(reply, ProtocolMessage::CasAccept { file_node: None, .. }));
        assert!(!sandbox.central_root().join("src/big").exists());
        assert!(trash.join("leaf/f.txt").is_file());

        drop(master);
        let store2 = RedbStorage::open(&db_path).unwrap();
        let master2 = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store2).unwrap();
        assert!(!sandbox.central_root().join("src/big").exists());
        assert!(!trash.exists(), "startup wipe_tmp must clean leftover trash");
        assert!(master2.meta(&p("/src/big")).unwrap().is_none());
    }

    #[tokio::test]
    async fn master_hash_pump_drains_multi_file_followup_plans_without_dropping_any() {
        use arborsync_core::hashing::{HashKey, HashNeed};

        let (sandbox, master) = test_master();
        master
            .call(|st| {
                st.master
                    .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            })
            .await
            .unwrap();
        let root = sandbox.central_root().to_path_buf();
        sandbox.tree(&root).file("src/swap", b"initial");
        master
            .call(|st| st.master.note_local(LocalEvent::Changed(p("/src/swap"))))
            .await
            .unwrap();
        let _ = master.call(|st| st.master.poll(ALICE)).await;

        std::fs::remove_file(root.join("src/swap")).unwrap();
        for i in 0..4 {
            sandbox
                .tree(&root)
                .file(&format!("src/swap/c{i}.txt"), format!("child-{i}").as_bytes());
        }
        sandbox.tree(&root).file("src/extra.txt", b"extra");

        let (tx, rx) = unbounded_channel();
        let stale_need = HashNeed {
            key: HashKey::Central(p("/src/swap")),
            host: root.join("src/swap"),
            previous: None,
        };
        let extra_need = HashNeed {
            key: HashKey::Central(p("/src/extra.txt")),
            host: root.join("src/extra.txt"),
            previous: None,
        };
        super::submit_master_hashes(&tx, vec![stale_need, extra_need]);
        drop(tx);

        super::run_master_hash_pump(master.clone(), rx).await;

        let (extra_hash, child_hashes, outbox) = master
            .call(|st| {
                let extra_hash = st
                    .master
                    .meta(&p("/src/extra.txt"))
                    .unwrap()
                    .unwrap()
                    .content_hash;
                let mut child_hashes = Vec::new();
                for i in 0..4 {
                    let path = p(&format!("/src/swap/c{i}.txt"));
                    child_hashes.push(
                        st.master
                            .meta(&path)
                            .unwrap()
                            .unwrap_or_else(|| panic!("missing committed child {}", path.as_str()))
                            .content_hash,
                    );
                }
                let outbox = st.master.poll(ALICE);
                (extra_hash, child_hashes, outbox)
            })
            .await;

        assert_eq!(extra_hash, hash_bytes(b"extra"));
        for (i, h) in child_hashes.into_iter().enumerate() {
            assert_eq!(h, hash_bytes(format!("child-{i}").as_bytes()));
        }
        let mut announced: Vec<String> = outbox
            .into_iter()
            .filter_map(|msg| match msg {
                ProtocolMessage::FileAnnounce { path, .. } => Some(path.as_str().to_string()),
                _ => None,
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
                "expected fanout for {expected}, got {announced:?}"
            );
        }
    }
}
