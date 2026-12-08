use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::ReloadError;
use arborsync_core::hashing::HashNeed;
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::master::{
    AnnouncePlan, ApplyBulkPlan, ContentHook, FulfillPlan, Master, MasterError, PreparedDelete,
    Reply, WholeFileLater, reclaim_tree, survey_central,
};
use arborsync_core::path::host_to_canonical;
use arborsync_core::peers::report_period;
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::transfer::{PreparedFulfill, SignatureJob};
use arborsync_core::transport::{
    self, AttemptLimiter, SessionFrame, TransportError, copy_bulk_body_async, listen,
    read_bulk_header,
};
use arborsync_core::LoadedMaster;
use quinn::Incoming;
use tokio::sync::{Notify, Semaphore};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;

use crate::hash_pump::HashPump;
use crate::reload::{ReloadTrigger, apply_file_log_level};

const OUTBOX_BACKPRESSURE: usize = 32;
const MAX_INBOUND_BULK: usize = 16;
const MAX_OUTBOUND_BULK: usize = 16;
const MAX_SIGNATURES: usize = 16;

type SharedMaster = Arc<Mutex<Master<WholeFileLater>>>;

struct SessionHandle {
    replaced: tokio::sync::watch::Sender<bool>,
    conn: quinn::Connection,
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
    let max_attempts = cfg.max_connection_attempts_per_minute();

    let master = Arc::new(Mutex::new(Master::open(cfg, store, WholeFileLater)?));
    {
        let guard = master.lock().expect("master");
        log::info!(
            "tune hashing.workers={} from={}",
            guard.tune().hashing_workers().get(),
            guard.tune().hashing_workers_spec()
        );
    }
    let endpoint = listen(listen_addr, &secret)?;
    log::info!(
        "master watching {} and listening on {}",
        master.lock().expect("master").central_root().display(),
        endpoint.local_addr()?
    );

    let watch_gen = Arc::new(AtomicU64::new(0));
    let watched = master.clone();
    let watched_gen = watch_gen.clone();
    let (hash_tx, hash_rx) = unbounded_channel::<Vec<HashNeed>>();
    tokio::spawn(run_master_hash_pump(master.clone(), hash_rx));
    std::thread::spawn(move || {
        loop {
            let (debounce, rescan_every, start_gen) = {
                let guard = watched.lock().expect("master");
                (
                    Duration::from_millis(guard.watcher_debounce_ms()),
                    Duration::from_secs(guard.rescan_interval_seconds()),
                    watched_gen.load(Ordering::Relaxed),
                )
            };
            if let Err(err) = watch_central(
                &watched,
                debounce,
                rescan_every,
                &watched_gen,
                start_gen,
                &hash_tx,
            ) {
                log::warn!("filesystem watcher stopped: {err}");
            }
            match rescan_off_lock(&watched) {
                Ok(plan) => submit_master_hashes(&hash_tx, plan.hash),
                Err(err) => log::warn!("rescan failed: {err}"),
            }
            log::warn!("rescanning and re-arming");
        }
    });

    let limiter = Arc::new(Mutex::new(AttemptLimiter::new(max_attempts)));
    let sessions = Arc::new(Mutex::new(HashMap::<String, SessionHandle>::new()));
    let mut reload = ReloadTrigger::new(config_path.clone())?;
    let mut status_clock = crate::status::Clock::new();
    let mut peer_clock = tokio::time::interval(report_period());
    peer_clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let status_every = master.lock().expect("master").status_interval_seconds();
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let master = master.clone();
                let limiter = limiter.clone();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    if let Err(err) = accept_session(incoming, master.clone(), limiter, sessions).await {
                        log::warn!("{err:#}");
                        master
                            .lock()
                            .expect("master")
                            .note_status_error(None, format!("{err:#}"));
                    }
                });
            }
            _ = reload.next() => {
                reload_master_from_disk(&config_path, &master, &limiter, &sessions, &watch_gen);
            }
            _ = status_clock.wait(status_every) => {
                emit_master_status(&master);
            }
            _ = peer_clock.tick() => {
                master.lock().expect("master").publish_peers(Instant::now());
            }
        }
    }
    Ok(())
}

fn reload_master_from_disk(
    path: &Path,
    master: &SharedMaster,
    limiter: &Mutex<AttemptLimiter>,
    sessions: &Mutex<HashMap<String, SessionHandle>>,
    watch_gen: &AtomicU64,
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
            if plan.watcher_debounce_ms != old_debounce
                || plan.rescan_interval_seconds != old_rescan
            {
                watch_gen.fetch_add(1, Ordering::Relaxed);
            }
            drop(guard);
            let mut live = sessions.lock().expect("sessions");
            for id in &plan.drop_slave_ids {
                log::info!("acl reload closed {id}");
                if let Some(handle) = live.remove(id) {
                    handle.conn.close(0u32.into(), b"acl reload");
                }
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
    master: SharedMaster,
    limiter: Arc<Mutex<AttemptLimiter>>,
    sessions: Arc<Mutex<HashMap<String, SessionHandle>>>,
) -> anyhow::Result<()> {
    let ip = incoming.remote_address().ip();
    if limiter.lock().expect("limiter").limited(ip, Instant::now()) {
        incoming.ignore();
        return Ok(());
    }
    let conn = incoming.await.context("handshake")?;
    let peer = transport::peer_static_key(&conn).context("peer static key")?;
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
        conn.close(0u32.into(), b"unknown static key");
        return Ok(());
    };

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    {
        let mut live = sessions.lock().expect("sessions");
        let max = master.lock().expect("master").max_connections() as usize;
        if live.len() >= max && !live.contains_key(&slave_id) {
            conn.close(0u32.into(), b"max connections");
            return Ok(());
        }
        if let Some(previous) = live.insert(
            slave_id.clone(),
            SessionHandle {
                replaced: stop_tx,
                conn: conn.clone(),
            },
        ) {
            previous.conn.close(0u32.into(), b"replaced");
            let _ = previous.replaced.send(true);
        }
    }

    let (mut send, mut recv) = transport::accept_control(&conn).await?;
    let (write_tx, mut write_rx) = unbounded_channel::<Vec<ProtocolMessage>>();
    let (write_err_tx, mut write_err_rx) = unbounded_channel();
    let directory_notify = Arc::new(Notify::new());
    master
        .lock()
        .expect("master")
        .arm_directory_notify(peer, Arc::clone(&directory_notify));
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
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let wipe_ready = Arc::new(Notify::new());
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let outbound_bulk_sem = Arc::new(Semaphore::new(MAX_OUTBOUND_BULK));
    let sig_sem = Arc::new(Semaphore::new(MAX_SIGNATURES));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    let mut parked: VecDeque<ProtocolMessage> = VecDeque::new();
    let drive = SessionDrive {
        master: &master,
        peer,
        slave_id: &slave_id,
        conn: &conn,
        write_tx: &write_tx,
        limiter: &limiter,
        ip,
        wipe_ready: &wipe_ready,
        outbound_bulk_sem: &outbound_bulk_sem,
        sig_sem: &sig_sem,
    };
    let session = async {
        let mut generation = 0u64;
        loop {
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
                _ = wipe_ready.notified() => {}
                _ = tick.tick() => {
                    let jobs = master.lock().expect("master").plan_reask_idle(peer, Instant::now());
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
                    flush_outbox(&master, peer, &write_tx)?;
                }
            }
        }
        Ok(())
    }
    .await;

    release_session(&sessions, &*master, &slave_id, peer, *stop_rx.borrow());
    session
}

fn release_session<C: ContentHook>(
    sessions: &Mutex<HashMap<String, SessionHandle>>,
    master: &Mutex<Master<C>>,
    slave_id: &str,
    peer: [u8; 32],
    replaced: bool,
) {
    if replaced {
        master.lock().expect("master").drop_pending(peer);
        return;
    }
    sessions.lock().expect("sessions").remove(slave_id);
    master.lock().expect("master").disconnect(peer);
}

struct SessionDrive<'a> {
    master: &'a SharedMaster,
    peer: [u8; 32],
    slave_id: &'a str,
    conn: &'a quinn::Connection,
    write_tx: &'a UnboundedSender<Vec<ProtocolMessage>>,
    limiter: &'a Mutex<AttemptLimiter>,
    ip: std::net::IpAddr,
    wipe_ready: &'a Arc<Notify>,
    outbound_bulk_sem: &'a Arc<Semaphore>,
    sig_sem: &'a Arc<Semaphore>,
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
        ProtocolMessage::FileAnnounce { path, .. } | ProtocolMessage::Delete { path, .. } => {
            guard.overlaps_wipe(path)
        }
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
                let plan = self.master.lock().expect("master").plan_announce(
                    self.peer,
                    checkout_id,
                    path,
                    new,
                    basis,
                )?;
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
                let plan = self.master.lock().expect("master").plan_fulfill(
                    self.peer,
                    checkout_id,
                    path,
                    want_hash,
                    signature,
                )?;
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
                let prepared = self.master.lock().expect("master").prepare_delete(
                    self.peer,
                    checkout_id,
                    path,
                    basis,
                )?;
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
                    PreparedDelete::Reply(out) => self.dispatch(Reply::Send(out)),
                    PreparedDelete::Reclaim { reply, root, path } => {
                        let hangup = self.dispatch(Reply::Send(reply))?;
                        let master = self.master.clone();
                        let ready = self.wipe_ready.clone();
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
                            ready.notify_waiters();
                        });
                        Ok(hangup)
                    }
                }
            }
            other => {
                let reply = self
                    .master
                    .lock()
                    .expect("master")
                    .handle(self.peer, other)?;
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
                self.master.lock().expect("master").disconnect(self.peer);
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
    send: &mut quinn::SendStream,
    master: &SharedMaster,
    peer: [u8; 32],
) -> Result<(), TransportError> {
    let view = master.lock().expect("master").poll_peer_directory(peer);
    if let Some(view) = view {
        transport::write_frame(send, &SessionFrame::Directory(view)).await?;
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
    watch_gen: &AtomicU64,
    start_gen: u64,
    hash_tx: &UnboundedSender<Vec<HashNeed>>,
) -> anyhow::Result<()> {
    let root = master.lock().expect("master").central_root().to_path_buf();
    crate::watch::run_watch_loop(
        &root,
        debounce,
        rescan_every,
        true,
        "watch error, rescanning",
        || (watch_gen.load(Ordering::Relaxed) != start_gen).then_some(()),
        |host| host_to_canonical(&root, host).ok(),
        |event| {
            let plan = master.lock().expect("master").plan_local(event)?;
            submit_master_hashes(hash_tx, plan.hash);
            Ok(())
        },
        || {
            submit_master_hashes(hash_tx, rescan_off_lock(master)?.hash);
            Ok(())
        },
    )?;
    Ok(())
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
    use std::sync::Mutex;

    use super::{enqueue_control, release_session};
    use arborsync_core::master::{Master, MemoryContent, Reply};
    use arborsync_core::meta::{FileMetadata, hash_bytes};
    use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage};
    use arborsync_core::test_support::{ALICE, MTIME, SyncSandbox, alice_master, p, subscribe};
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

    fn subscribed_master() -> (SyncSandbox, Mutex<Master<MemoryContent>>) {
        let sandbox = SyncSandbox::new();
        let mut master = alice_master(&sandbox, MemoryContent::new());
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap();
        (sandbox, Mutex::new(master))
    }

    #[test]
    fn ending_a_session_drops_the_slave_from_the_roster() {
        let (_sandbox, master) = subscribed_master();
        let sessions = Mutex::new(std::collections::HashMap::new());
        release_session(&sessions, &master, "dev-alice", ALICE, false);
        assert_eq!(
            master.lock().expect("master").take_status().connected,
            0,
            "a finished session still counted as connected"
        );
    }

    #[test]
    fn a_replaced_session_keeps_the_new_roster_entry() {
        let (_sandbox, master) = subscribed_master();
        let sessions = Mutex::new(std::collections::HashMap::new());
        release_session(&sessions, &master, "dev-alice", ALICE, true);
        assert_eq!(
            master.lock().expect("master").take_status().connected,
            1,
            "the replacement was dropped with the old task"
        );
    }

    #[test]
    fn a_replaced_session_drops_that_peers_pending() {
        let (sandbox, master) = subscribed_master();
        let body = b"pending-bytes";
        let new = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body));
        match master
            .lock()
            .expect("master")
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new,
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }
        let sessions = Mutex::new(std::collections::HashMap::new());
        release_session(&sessions, &master, "dev-alice", ALICE, true);
        assert_eq!(master.lock().expect("master").take_status().connected, 1);
        match master
            .lock()
            .expect("master")
            .apply_bulk(
                ALICE,
                BulkHeader {
                    path: p("/src/hello.txt"),
                    checkout_id: "src".into(),
                    want_hash: hash_bytes(body),
                    encoding: BulkEncoding::Whole,
                    size: body.len() as u64,
                },
                body,
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "unknown_transfer")
            }
            other => panic!("expected unknown_transfer, got {other:?}"),
        }
        assert!(!sandbox.central_root().join("src/hello.txt").exists());
    }

    #[tokio::test]
    async fn master_hash_pump_drains_multi_file_followup_plans_without_dropping_any() {
        use std::sync::Arc;

        use arborsync_core::LocalEvent;
        use arborsync_core::hashing::{HashKey, HashNeed};

        let (sandbox, master) = subscribed_master();
        let master = Arc::new(master);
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
