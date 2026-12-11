use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::ReloadError;
use arborsync_core::control::{self, MasterControlReq, MasterControlResp};
use arborsync_core::hashing::HashNeed;
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::master::{
    AnnouncePlan, ApplyBulkPlan, ContentHook, FulfillPlan, Master, MasterError, PreparedDelete,
    Reply, StartRecoveryRequest, WholeFileLater, reclaim_tree, survey_central,
};
use arborsync_core::path::host_to_canonical;
use arborsync_core::peers::report_period;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::transfer::{PreparedFulfill, SignatureJob};
use arborsync_core::transport::{
    self, AttemptLimiter, Connection, Incoming, SendStream, SessionFrame, TransportError,
    copy_bulk_body_async, listen_with, read_bulk_header,
};
use arborsync_core::LoadedMaster;
use tokio::sync::{Notify, Semaphore};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;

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

type SharedMaster = Arc<Mutex<Master<WholeFileLater>>>;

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

struct SessionGuard<C: ContentHook = WholeFileLater> {
    sessions: Arc<Mutex<SessionTable>>,
    master: Arc<Mutex<Master<C>>>,
    session_id: u64,
    peer: [u8; 32],
}

impl<C: ContentHook> SessionGuard<C> {
    fn new(
        sessions: Arc<Mutex<SessionTable>>,
        master: Arc<Mutex<Master<C>>>,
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

impl<C: ContentHook> Drop for SessionGuard<C> {
    fn drop(&mut self) {
        if let Ok(mut table) = self.sessions.lock() {
            table.remove(self.session_id);
        }
        if let Ok(mut master) = self.master.lock() {
            master.detach_session(self.session_id, self.peer);
        }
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

    let master = Arc::new(Mutex::new(Master::open(cfg, store, WholeFileLater)?));
    let _control_socket = {
        let guard = master.lock().expect("master");
        let socket = guard.control_socket().to_path_buf();
        let mode = guard.control_socket_mode();
        drop(guard);
        let ctrl_master = Arc::clone(&master);
        match control::serve_control(socket.clone(), mode, move |req| {
            handle_master_control(Arc::clone(&ctrl_master), req)
        }) {
            Ok(task) => Some(ControlSocketGuard { socket, task }),
            Err(err) => {
                log::warn!("control socket {}: {err}", socket.display());
                None
            }
        }
    };
    {
        let guard = master.lock().expect("master");
        log::info!(
            "tune hashing.workers={} from={}",
            guard.tune().hashing_workers().get(),
            guard.tune().hashing_workers_spec()
        );
    }
    let endpoint = listen_with(transport_kind, listen_addr, &secret)?;
    log::info!("master transport {transport_kind}");
    log::info!(
        "master watching {} and listening on {}",
        master.lock().expect("master").central_root().display(),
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
            let (debounce, rescan_every) = {
                let guard = watched.lock().expect("master");
                (
                    Duration::from_millis(guard.watcher_debounce_ms()),
                    Duration::from_secs(guard.rescan_interval_seconds()),
                )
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
    let status_every = master.lock().expect("master").status_interval_seconds();
    let mut status_clock = crate::status::Clock::new(status_every);
    let mut peer_clock = tokio::time::interval(report_period());
    peer_clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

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
                        master
                            .lock()
                            .expect("master")
                            .note_status_error(None, format!("{err:#}"));
                    }
                });
            }
            _ = reload.next() => {
                reload_master_from_disk(
                    &config_path,
                    &master,
                    &limiter,
                    &sessions,
                    &watch_handle,
                    &mut status_clock,
                );
            }
            _ = status_clock.tick() => {
                emit_master_status(&master);
            }
            _ = peer_clock.tick() => {
                master.lock().expect("master").publish_peers(Instant::now());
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
    Ok(())
}

async fn handle_master_control(
    master: SharedMaster,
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
            let res = master.lock().expect("master").start_recovery(StartRecoveryRequest {
                prefix,
                source_slave,
                source_checkout,
                token,
                hold,
                replace,
            });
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
            let preview_id = match master.lock().expect("master").request_recovery_preview(
                prefix,
                source_slave,
                source_checkout,
                token,
            ) {
                Ok(id) => id,
                Err(err) => return MasterControlResp::Error(err.to_string()),
            };
            let deadline = tokio::time::Instant::now() + PREVIEW_TIMEOUT;
            loop {
                if let Some(preview) = master
                    .lock()
                    .expect("master")
                    .take_recovery_preview(preview_id)
                {
                    return MasterControlResp::Preview(preview);
                }
                if tokio::time::Instant::now() >= deadline {
                    return MasterControlResp::Error(
                        "timed out waiting for preview from source slave".into(),
                    );
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        MasterControlReq::FinishRecovery { prefix } => {
            match master.lock().expect("master").finish_recovery(&prefix) {
                Ok(view) => MasterControlResp::Finished(view),
                Err(err) => MasterControlResp::Error(err.to_string()),
            }
        }
        MasterControlReq::AbortRecovery { prefix, policy } => {
            match master.lock().expect("master").abort_recovery(&prefix, policy) {
                Ok(msg) => MasterControlResp::Aborted(msg),
                Err(err) => MasterControlResp::Error(err.to_string()),
            }
        }
        MasterControlReq::RecoveryStatus => {
            MasterControlResp::Status(master.lock().expect("master").recovery_status())
        }
    }
}

fn reload_master_from_disk(
    path: &Path,
    master: &SharedMaster,
    limiter: &Mutex<AttemptLimiter>,
    sessions: &Mutex<SessionTable>,
    watch_handle: &WatchHandle,
    status_clock: &mut crate::status::Clock,
) {
    let next = match LoadedMaster::load(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            return;
        }
    };
    let mut guard = master.lock().expect("master");
    let old_debounce = guard.watcher_debounce_ms();
    let old_rescan = guard.rescan_interval_seconds();
    match guard.reload(next) {
        Ok(plan) => {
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
            drop(guard);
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

fn emit_master_status(master: &SharedMaster) {
    let mut guard = master.lock().expect("master");
    let period = guard.status_interval_seconds();
    if period == 0 {
        return;
    }
    for line in guard.take_status().lines(period) {
        log::info!("{line}");
    }
}

async fn accept_session(
    incoming: Incoming,
    preauth_permit: tokio::sync::OwnedSemaphorePermit,
    master: SharedMaster,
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
    let slave_id = master
        .lock()
        .expect("master")
        .authorize_peer(&peer)
        .map(str::to_owned);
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
        let max = master.lock().expect("master").max_connections() as usize;
        let mut live = sessions.lock().expect("sessions");
        if !live.can_admit(&slave_id, max) {
            conn.close(b"max connections");
            return Ok(());
        }
        live.register(session_id, slave_id.clone(), stop_tx, Some(conn.clone()));
        SessionGuard::new(
            Arc::clone(&sessions),
            Arc::clone(&master),
            session_id,
            peer,
        )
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
    let directory_notify = Arc::new(Notify::new());
    let outbox_notify = Arc::new(Notify::new());
    let (wipe_ready, reask_every) = {
        let mut guard = master.lock().expect("master");
        guard.arm_session_notifies(
            session_id,
            Arc::clone(&directory_notify),
            Arc::clone(&outbox_notify),
        );
        (guard.wipe_ready(), guard.reask_interval())
    };
    let writer_master = master.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = directory_notify.notified() => {
                    if let Err(err) = write_directory(&mut send, &writer_master, peer).await {
                        let _ = write_err_tx.send(err);
                        return;
                    }
                }
                batch = write_rx.recv() => {
                    let Some(batch) = batch else {
                        return;
                    };
                    if let Err(err) = write_directory(&mut send, &writer_master, peer).await {
                        let _ = write_err_tx.send(err);
                        return;
                    }
                    let large = batch.len() > OUTBOX_BACKPRESSURE;
                    for msg in batch {
                        if let Err(err) =
                            transport::write_frame(&mut send, &SessionFrame::File(msg)).await
                        {
                            let _ = write_err_tx.send(err);
                            return;
                        }
                    }
                    if large {
                        writer_master
                            .lock()
                            .expect("master")
                            .set_writable(peer, true);
                    }
                }
            }
        }
    });
    let reask_sleep = tokio::time::sleep(reask_every);
    tokio::pin!(reask_sleep);
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let outbound_bulk_sem = Arc::new(Semaphore::new(MAX_OUTBOUND_BULK));
    let sig_sem = Arc::new(Semaphore::new(MAX_SIGNATURES));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    let mut parked: VecDeque<ProtocolMessage> = VecDeque::new();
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
    let mut generation = loop {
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
        match frame {
            Ok(SessionFrame::File(msg)) => {
                if !matches!(msg, ProtocolMessage::Subscribe { .. }) {
                    conn.close(b"expected subscribe");
                    anyhow::bail!("expected Subscribe from {slave_id}");
                }
                if drive.drive_control(&mut parked, msg).await? {
                    return Ok(());
                }
                break master
                    .lock()
                    .expect("master")
                    .session_generation(&peer)
                    .unwrap_or(0);
            }
            Ok(SessionFrame::Report { .. }) | Ok(SessionFrame::Directory(_)) => {
                log::warn!("master ignored pre-subscribe peer frame from {slave_id}");
            }
            Err(err) if crate::is_bad_peer(&err) => {
                log::warn!("skipped peer frame: {err}");
            }
            Err(err) => return Err(err.into()),
        }
    };
    drop(preauth_permit);
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let wipe_notified = wipe_ready.notified();
        tokio::pin!(wipe_notified);
        wipe_notified.as_mut().enable();
        if drive.drain_parked(&mut parked).await? {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            frame = transport::read_frame(&mut recv) => {
                match frame {
                    Ok(SessionFrame::File(msg)) => {
                        let subscribed = matches!(msg, ProtocolMessage::Subscribe { .. });
                        if control_waits(&master, &msg) {
                            parked.push_back(msg);
                        } else if drive.drive_control(&mut parked, msg).await? {
                            break;
                        }
                        if subscribed {
                            generation = master
                                .lock()
                                .expect("master")
                                .session_generation(&peer)
                                .unwrap_or(0);
                        }
                    }
                    Ok(SessionFrame::Report { seq, pace, depth }) => {
                        master.lock().expect("master").observe_peer_report(
                            peer,
                            generation,
                            seq,
                            pace,
                            depth.get(),
                        );
                    }
                    Ok(SessionFrame::Directory(_)) => {
                        log::warn!("master ignored a peer directory");
                    }
                    Err(err) if crate::is_bad_peer(&err) => {
                        log::warn!("skipped peer frame: {err}");
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            incoming = transport::accept_bulk_with_permit(&conn, &inbound_bulk_sem) => {
                let (mut recv, permit) = incoming?;
                let master_bg = master.clone();
                bulk_in.spawn(async move {
                    let _permit = permit;
                    let header = read_bulk_header(&mut recv).await?;
                    let master_prep = master_bg.clone();
                    let header_for_prep = header.clone();
                    let plan = tokio::task::spawn_blocking(move || {
                        let mut guard = master_prep.lock().expect("master");
                        guard.begin_apply_bulk(peer, header_for_prep.size);
                        guard.prepare_apply_bulk(peer, header_for_prep)
                    })
                    .await
                    .map_err(|err| anyhow::anyhow!("master prepare bulk join: {err}"))??;
                    let reply = match plan {
                        ApplyBulkPlan::Done(reply) => {
                            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink())
                                .await?;
                            let master_end = master_bg.clone();
                            tokio::task::spawn_blocking(move || {
                                master_end
                                    .lock()
                                    .expect("master")
                                    .end_apply_bulk(peer, &reply);
                                reply
                            })
                            .await
                            .map_err(|err| anyhow::anyhow!("master end bulk join: {err}"))?
                        }
                        ApplyBulkPlan::Reconstruct(job) => {
                            let outcome =
                                transport::receive_bulk_outcome(&mut recv, header.size, job)
                                    .await?;
                            let master_fin = master_bg.clone();
                            tokio::task::spawn_blocking(move || {
                                let mut guard = master_fin.lock().expect("master");
                                let reply = guard.finish_apply_bulk(peer, outcome)?;
                                guard.end_apply_bulk(peer, &reply);
                                Ok::<_, MasterError>(reply)
                            })
                            .await
                            .map_err(|err| anyhow::anyhow!("master finish bulk join: {err}"))??
                        }
                    };
                    Ok(reply)
                });
            }
            Some(joined) = bulk_in.join_next(), if !bulk_in.is_empty() => {
                let reply = joined
                    .map_err(|err| anyhow::anyhow!("master bulk task join: {err}"))??;
                if drive.dispatch(reply)? {
                    break;
                }
            }
            frame = transport::recv_datagram(&conn) => {
                master.lock().expect("master").observe_gauge(peer, &frame);
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            _ = outbox_notify.notified() => {
                flush_outbox(&master, peer, &write_tx)?;
            }
            _ = &mut wipe_notified, if !parked.is_empty() => {}
            _ = &mut reask_sleep => {
                let (jobs, next_every) = {
                    let mut guard = master.lock().expect("master");
                    (guard.plan_reask_idle(peer, Instant::now()), guard.reask_interval())
                };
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
    master: &'a SharedMaster,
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
    master: SharedMaster,
    id: u64,
}

impl Drop for FulfillGuard {
    fn drop(&mut self) {
        self.master.lock().expect("master").end_fulfill(self.id);
    }
}

fn control_waits(master: &SharedMaster, msg: &ProtocolMessage) -> bool {
    let guard = master.lock().expect("master");
    match msg {
        ProtocolMessage::FileAnnounce { path, .. }
        | ProtocolMessage::Delete { path, .. }
        | ProtocolMessage::RecoveryPush { path, .. }
        | ProtocolMessage::RecoveryDelete { path, .. } => guard.overlaps_wipe(path),
        ProtocolMessage::Rename { from, to, .. } => {
            guard.overlaps_wipe(from) || guard.overlaps_wipe(to)
        }
        _ => false,
    }
}

impl SessionDrive<'_> {
    async fn drain_parked(&self, parked: &mut VecDeque<ProtocolMessage>) -> anyhow::Result<bool> {
        let mut index = 0;
        while index < parked.len() {
            if control_waits(self.master, &parked[index]) {
                index += 1;
                continue;
            }
            let msg = parked.remove(index).expect("parked index");
            if self.drive_control(parked, msg).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn drive_control(
        &self,
        parked: &mut VecDeque<ProtocolMessage>,
        msg: ProtocolMessage,
    ) -> anyhow::Result<bool> {
        if control_waits(self.master, &msg) {
            parked.push_back(msg);
            return Ok(false);
        }
        match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => {
                let plan = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.plan_announce(self.peer, checkout_id, path, new, basis)?
                };
                match plan {
                    AnnouncePlan::Reply(reply) => self.dispatch(reply),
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
                        flush_outbox(self.master, self.peer, self.write_tx)?;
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
                let plan = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.plan_fulfill(self.peer, checkout_id, path, want_hash, signature)?
                };
                match plan {
                    FulfillPlan::Send(out) => self.dispatch(Reply::Send(out)),
                    job @ FulfillPlan::BulkHost { .. } => {
                        let conn = self.conn.clone();
                        let write_tx = self.write_tx.clone();
                        let master = self.master.clone();
                        let peer = self.peer;
                        let sem = self.outbound_bulk_sem.clone();
                        let fulfill_id = master.lock().expect("master").begin_fulfill(peer);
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
                                    master.lock().expect("master").note_bulk_out(peer, bytes);
                                    if let Err(err) =
                                        transport::write_bulk_stream(&conn, prepared).await
                                    {
                                        log::warn!("master bulk send: {err:#}");
                                    }
                                }
                                Ok(Ok(PreparedFulfill::Control(out))) => {
                                    master.lock().expect("master").note_outbound(peer, &out);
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
                let prepared = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.prepare_delete(self.peer, checkout_id, path, basis)?
                };
                match prepared {
                    PreparedDelete::Later {
                        checkout_id,
                        path,
                        basis,
                    } => {
                        parked.push_back(ProtocolMessage::Delete {
                            checkout_id,
                            path,
                            basis,
                        });
                        Ok(false)
                    }
                    PreparedDelete::LaterRecovery {
                        checkout_id,
                        epoch_id,
                        path,
                        recursive,
                    } => {
                        parked.push_back(ProtocolMessage::RecoveryDelete {
                            checkout_id,
                            epoch_id,
                            path,
                            recursive,
                        });
                        Ok(false)
                    }
                    PreparedDelete::Reply(out) => self.dispatch(Reply::Send(out)),
                    PreparedDelete::Reclaim { reply, root, path } => {
                        let hangup = self.dispatch(Reply::Send(reply))?;
                        let master = self.master.clone();
                        let logged = path.clone();
                        tokio::spawn(async move {
                            match tokio::task::spawn_blocking(move || reclaim_tree(&root, &path))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => log::warn!("reclaim {}: {err}", logged.as_str()),
                                Err(err) => log::warn!("reclaim {}: {err}", logged.as_str()),
                            }
                            master.lock().expect("master").finish_wipe(&logged);
                        });
                        Ok(hangup)
                    }
                }
            }
            ProtocolMessage::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
                new,
            } => {
                let plan = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.plan_recovery_push(self.peer, checkout_id, epoch_id, path, new)?
                };
                match plan {
                    AnnouncePlan::Reply(reply) => self.dispatch(reply),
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
                        flush_outbox(self.master, self.peer, self.write_tx)?;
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
                let prepared = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.prepare_recovery_delete(
                        self.peer,
                        checkout_id,
                        epoch_id,
                        path,
                        recursive,
                    )?
                };
                match prepared {
                    PreparedDelete::Later {
                        checkout_id,
                        path,
                        basis,
                    } => {
                        parked.push_back(ProtocolMessage::Delete {
                            checkout_id,
                            path,
                            basis,
                        });
                        Ok(false)
                    }
                    PreparedDelete::LaterRecovery {
                        checkout_id,
                        epoch_id,
                        path,
                        recursive,
                    } => {
                        parked.push_back(ProtocolMessage::RecoveryDelete {
                            checkout_id,
                            epoch_id,
                            path,
                            recursive,
                        });
                        Ok(false)
                    }
                    PreparedDelete::Reply(out) => self.dispatch(Reply::Send(out)),
                    PreparedDelete::Reclaim { reply, root, path } => {
                        let hangup = self.dispatch(Reply::Send(reply))?;
                        let master = self.master.clone();
                        let logged = path.clone();
                        tokio::spawn(async move {
                            match tokio::task::spawn_blocking(move || reclaim_tree(&root, &path))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => log::warn!("reclaim {}: {err}", logged.as_str()),
                                Err(err) => log::warn!("reclaim {}: {err}", logged.as_str()),
                            }
                            master.lock().expect("master").finish_wipe(&logged);
                        });
                        Ok(hangup)
                    }
                }
            }
            other => {
                let reply = {
                    let mut guard = self.master.lock().expect("master");
                    if *self.stop_rx.borrow() {
                        return Ok(true);
                    }
                    guard.handle_session(self.session_id, self.peer, other)?
                };
                self.dispatch(reply)
            }
        }
    }

    fn dispatch(&self, reply: Reply) -> anyhow::Result<bool> {
        match reply {
            Reply::Hangup { reason, rate_limit } => {
                if rate_limit {
                    self.limiter
                        .lock()
                        .expect("limiter")
                        .allow(self.ip, Instant::now());
                }
                log::info!("hangup {}: {reason}", self.slave_id);
                self.master
                    .lock()
                    .expect("master")
                    .detach_session(self.session_id, self.peer);
                Ok(true)
            }
            Reply::Quiet => {
                flush_outbox(self.master, self.peer, self.write_tx)?;
                Ok(false)
            }
            Reply::Send(out) => {
                enqueue_control(self.write_tx, vec![out])?;
                flush_outbox(self.master, self.peer, self.write_tx)?;
                Ok(false)
            }
            Reply::SendMany(msgs) => {
                enqueue_control(self.write_tx, msgs)?;
                flush_outbox(self.master, self.peer, self.write_tx)?;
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
                flush_outbox(self.master, self.peer, self.write_tx)?;
                Ok(false)
            }
        }
    }
}

async fn write_directory(
    send: &mut SendStream,
    master: &SharedMaster,
    peer: [u8; 32],
) -> Result<(), TransportError> {
    let (view, priority) = {
        let mut guard = master.lock().expect("master");
        (guard.poll_peer_directory(peer), guard.poll_priority(peer))
    };
    if let Some(view) = view {
        transport::write_frame(send, &SessionFrame::Directory(view)).await?;
    }
    for msg in priority {
        transport::write_frame(send, &SessionFrame::File(msg)).await?;
    }
    Ok(())
}

fn flush_outbox(
    master: &SharedMaster,
    peer: [u8; 32],
    write_tx: &UnboundedSender<Vec<ProtocolMessage>>,
) -> anyhow::Result<()> {
    let pending = master.lock().expect("master").poll(peer);
    if pending.is_empty() {
        return Ok(());
    }
    if pending.len() > OUTBOX_BACKPRESSURE {
        master.lock().expect("master").set_writable(peer, false);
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

fn rescan_off_lock(master: &SharedMaster) -> anyhow::Result<arborsync_core::HashPlan> {
    let (root, store) = {
        let guard = master.lock().expect("master");
        (guard.central_root().to_path_buf(), guard.storage_handle())
    };
    let walk = survey_central(&root, &store)?;
    Ok(master.lock().expect("master").adopt_survey(walk)?)
}

fn watch_central(
    master: &SharedMaster,
    debounce: Duration,
    rescan_every: Duration,
    rescan_on_arm: bool,
    control: &mut WatchControl,
    hash_tx: &UnboundedSender<Vec<HashNeed>>,
) -> anyhow::Result<WatchCommand> {
    let root = master.lock().expect("master").central_root().to_path_buf();
    crate::watch::run_watch_loop(
        &root,
        debounce,
        rescan_every,
        rescan_on_arm,
        "watch error, rescanning",
        control,
        |host| host_to_canonical(&root, host).ok(),
        |events| {
            let mut hash = Vec::new();
            {
                let mut guard = master.lock().expect("master");
                for event in events {
                    hash.extend(guard.plan_local(event)?.hash);
                }
            }
            submit_master_hashes(hash_tx, hash);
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

async fn run_master_hash_pump<C: ContentHook>(
    master: Arc<Mutex<Master<C>>>,
    mut needs_rx: UnboundedReceiver<Vec<HashNeed>>,
) {
    let mut pump = HashPump::new();
    let mut rx_open = true;
    while rx_open || pump.has_inflight() || pump.queued_len() > 0 {
        tokio::select! {
            maybe_needs = needs_rx.recv(), if rx_open => {
                match maybe_needs {
                    Some(needs) => offer_master_hashes(&master, &mut pump, needs),
                    None => rx_open = false,
                }
            }
            Some(first) = pump.next_done(), if pump.has_inflight() => {
                pump.absorb_ready(first);
                kick_master_hashes(&master, &mut pump);
                if let Some(batch) = pump.take_ready_batch() {
                    let follow = master.lock().expect("master").commit_hashed_batch(batch);
                    match follow {
                        Ok(plan) => offer_master_hashes(&master, &mut pump, plan.hash),
                        Err(err) => log::warn!("commit hashed batch: {err}"),
                    }
                }
            }
        }
    }
}

fn offer_master_hashes<C: ContentHook>(
    master: &Mutex<Master<C>>,
    pump: &mut HashPump,
    needs: Vec<HashNeed>,
) {
    if needs.is_empty() {
        return;
    }
    let mut guard = master.lock().expect("master");
    let cap = guard.tune().hashing_workers().get();
    pump.offer(needs, cap, |key| guard.start_hashed(key));
}

fn kick_master_hashes<C: ContentHook>(master: &Mutex<Master<C>>, pump: &mut HashPump) {
    let mut guard = master.lock().expect("master");
    let cap = guard.tune().hashing_workers().get();
    pump.kick(cap, |key| guard.start_hashed(key));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{SessionGuard, SessionTable, enqueue_control};
    use arborsync_core::LocalEvent;
    use arborsync_core::master::{Master, MemoryContent, Reply};
    use arborsync_core::meta::{FileMetadata, hash_bytes};
    use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage};
    use arborsync_core::test_support::{ALICE, MTIME, SyncSandbox, alice_master, p, subscribe};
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

    fn test_master() -> (SyncSandbox, Arc<Mutex<Master<MemoryContent>>>) {
        let sandbox = SyncSandbox::new();
        let master = alice_master(&sandbox, MemoryContent::new());
        (sandbox, Arc::new(Mutex::new(master)))
    }

    fn register_test_session(
        sessions: &Arc<Mutex<SessionTable>>,
        master: &Arc<Mutex<Master<MemoryContent>>>,
        session_id: u64,
        slave_id: &str,
        peer: [u8; 32],
    ) -> (
        SessionGuard<MemoryContent>,
        tokio::sync::watch::Receiver<bool>,
    ) {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        sessions
            .lock()
            .expect("sessions")
            .register(session_id, slave_id.to_owned(), stop_tx, None);
        let guard = SessionGuard::new(
            Arc::clone(sessions),
            Arc::clone(master),
            session_id,
            peer,
        );
        (guard, stop_rx)
    }

    #[test]
    fn ending_a_session_drops_the_slave_from_the_roster() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard, _stop_rx) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .lock()
            .expect("master")
            .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        assert_eq!(master.lock().expect("master").take_status().connected, 1);

        drop(guard);

        assert_eq!(
            master.lock().expect("master").take_status().connected,
            0,
            "a finished session still counted as connected"
        );
        let table = sessions.lock().expect("sessions");
        assert!(table.by_id.is_empty());
        assert!(table.active_by_slave.is_empty());
    }

    #[test]
    fn a_replaced_session_keeps_the_new_roster_entry() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard1, stop_rx1) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .lock()
            .expect("master")
            .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        let (guard2, stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        assert!(*stop_rx1.borrow(), "old session must be signaled replaced");
        assert!(!*stop_rx2.borrow(), "new session must stay live");
        master
            .lock()
            .expect("master")
            .handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        // Dropping the old session after replacement must keep the new session everywhere.
        drop(guard1);

        assert_eq!(
            master.lock().expect("master").take_status().connected,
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
        assert_eq!(master.lock().expect("master").take_status().connected, 0);
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
    }

    #[test]
    fn a_replaced_session_drops_that_peers_pending() {
        let (sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));
        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 1, "dev-alice", ALICE);
        master
            .lock()
            .expect("master")
            .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        let old_body = b"old-pending-bytes";
        let old_meta = FileMetadata::file(
            old_body.len() as u64,
            MTIME,
            0o100644,
            hash_bytes(old_body),
        );
        match master
            .lock()
            .expect("master")
            .handle_session(
                1,
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: old_meta,
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }

        // Session 2 replaces session 1, subscribes (dropping session 1's pending),
        // and starts its own pending transfer for `/src/newer.txt`.
        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 2, "dev-alice", ALICE);
        master
            .lock()
            .expect("master")
            .handle_session(2, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();

        let new_body = b"new-pending-bytes";
        let new_meta = FileMetadata::file(
            new_body.len() as u64,
            MTIME,
            0o100644,
            hash_bytes(new_body),
        );
        match master
            .lock()
            .expect("master")
            .handle_session(
                2,
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/newer.txt"),
                    new: new_meta,
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }

        // Dropping session 1 now must NOT evict session 2 or clobber session 2's pending transfer.
        drop(guard1);

        assert_eq!(master.lock().expect("master").take_status().connected, 1);
        match master
            .lock()
            .expect("master")
            .apply_bulk(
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
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "unknown_transfer")
            }
            other => panic!("expected unknown_transfer, got {other:?}"),
        }
        assert!(!sandbox.central_root().join("src/hello.txt").exists());

        match master
            .lock()
            .expect("master")
            .apply_bulk(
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

    #[test]
    fn early_session_drop_cleans_up_table_and_pending_notifies_without_stealing() {
        let (_sandbox, master) = test_master();
        let sessions = Arc::new(Mutex::new(SessionTable::default()));

        // Early drop (e.g., accept_control error before subscribe) cleans up both table and pending_notifies.
        {
            let (_guard, _stop_rx) = register_test_session(&sessions, &master, 10, "dev-alice", ALICE);
            master.lock().expect("master").arm_session_notifies(
                10,
                Arc::new(Notify::new()),
                Arc::new(Notify::new()),
            );
            assert_eq!(master.lock().expect("master").pending_notify_count(), 1);
        }
        assert!(sessions.lock().expect("sessions").by_id.is_empty());
        assert!(sessions.lock().expect("sessions").active_by_slave.is_empty());
        assert_eq!(master.lock().expect("master").pending_notify_count(), 0);

        // Replacement arms notifies before old session drops: dropping old session must not steal new notifies.
        let (guard1, _stop_rx1) = register_test_session(&sessions, &master, 11, "dev-alice", ALICE);
        master.lock().expect("master").arm_session_notifies(
            11,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
        );
        let (guard2, _stop_rx2) = register_test_session(&sessions, &master, 12, "dev-alice", ALICE);
        let dir2 = Arc::new(Notify::new());
        let outbox2 = Arc::new(Notify::new());
        master.lock().expect("master").arm_session_notifies(
            12,
            Arc::clone(&dir2),
            Arc::clone(&outbox2),
        );
        assert_eq!(master.lock().expect("master").pending_notify_count(), 2);

        drop(guard1);
        assert_eq!(
            master.lock().expect("master").pending_notify_count(),
            1,
            "dropping old session must only drop its own pending notifies"
        );
        assert_eq!(
            sessions.lock().expect("sessions").active_by_slave.get("dev-alice"),
            Some(&12)
        );

        master
            .lock()
            .expect("master")
            .handle_session(12, ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        assert_eq!(master.lock().expect("master").pending_notify_count(), 0);
        drop(guard2);
    }

    #[tokio::test]
    async fn outbox_notify_wakes_waiting_session_immediately_on_enqueue() {
        let (sandbox, master) = test_master();
        let dir_notify = Arc::new(Notify::new());
        let outbox_notify = Arc::new(Notify::new());
        {
            let mut guard = master.lock().expect("master");
            guard.arm_session_notifies(1, Arc::clone(&dir_notify), Arc::clone(&outbox_notify));
            guard
                .handle_session(1, ALICE, subscribe("dev-alice", &[("src", "/src")]))
                .unwrap();
        }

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
            .lock()
            .expect("master")
            .note_local(LocalEvent::Changed(p("/src/wake.txt")))
            .unwrap();

        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("outbox_notify should wake waiting session immediately")
            .expect("waiter task");

        let msgs = master.lock().expect("master").poll(ALICE);
        assert!(
            msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/wake.txt")
            )),
            "expected FileAnnounce for /src/wake.txt, got {msgs:?}"
        );
    }

    #[tokio::test]
    async fn shared_wipe_ready_wakes_all_waiting_sessions() {
        let (_sandbox, master) = test_master();
        let ready_a = master.lock().expect("master").wipe_ready();
        let ready_b = master.lock().expect("master").wipe_ready();

        let fut_a = ready_a.notified();
        let fut_b = ready_b.notified();
        tokio::pin!(fut_a);
        tokio::pin!(fut_b);
        fut_a.as_mut().enable();
        fut_b.as_mut().enable();

        master.lock().expect("master").finish_wipe(&p("/src/wiped"));

        tokio::time::timeout(Duration::from_millis(200), fut_a)
            .await
            .expect("session A should wake on finish_wipe");
        tokio::time::timeout(Duration::from_millis(200), fut_b)
            .await
            .expect("session B should wake on finish_wipe");
    }

    #[tokio::test]
    async fn master_hash_pump_drains_multi_file_followup_plans_without_dropping_any() {
        use arborsync_core::hashing::{HashKey, HashNeed};

        let (sandbox, master) = test_master();
        master
            .lock()
            .expect("master")
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        let root = sandbox.central_root().to_path_buf();
        sandbox.tree(&root).file("src/swap", b"initial");
        master
            .lock()
            .expect("master")
            .note_local(LocalEvent::Changed(p("/src/swap")))
            .unwrap();
        let _ = master.lock().expect("master").poll(ALICE);

        // Replace `/src/swap` on disk with a directory containing 4 files, then
        // feed a stale HashNeed (previous = None) plus another file into the pump.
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

        super::run_master_hash_pump(Arc::clone(&master), rx).await;

        let mut guard = master.lock().expect("master");
        assert_eq!(
            guard.meta(&p("/src/extra.txt")).unwrap().unwrap().content_hash,
            hash_bytes(b"extra")
        );
        for i in 0..4 {
            let path = p(&format!("/src/swap/c{i}.txt"));
            assert_eq!(
                guard
                    .meta(&path)
                    .unwrap()
                    .unwrap_or_else(|| panic!("missing committed child {}", path.as_str()))
                    .content_hash,
                hash_bytes(format!("child-{i}").as_bytes())
            );
        }
        let outbox = guard.poll(ALICE);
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
