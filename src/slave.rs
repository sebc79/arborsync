use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::LocalEvent;
use arborsync_core::bottleneck::{Stage, Wait, Waiting};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::{HashDone, HashNeed};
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
    self, SessionFrame, TransportError, client_endpoint, connect, copy_bulk_body_async,
    read_bulk_header,
};
use arborsync_core::tune::FulfillAdmission;
use arborsync_core::{CanonicalPath, LoadedSlave, ReloadError, SlaveReload};
use quinn::{Connection, Endpoint};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;

use crate::reload::{ReloadTrigger, apply_file_log_level};

type SharedSlave = Arc<Mutex<Slave<WholeFileLater>>>;

const HASH_DONE_BATCH: usize = 64;
const MAX_INBOUND_BULK: usize = 16;
const MAX_SIGNATURES: usize = 16;

enum Work {
    Local { checkout: String, event: LocalEvent },
    Rescan { checkout: String },
}

enum WatchStop {
    Restart,
    Removed,
}

struct HashPump {
    inflight: usize,
    queued: VecDeque<HashNeed>,
    held: Vec<HashDone>,
    done_tx: UnboundedSender<HashDone>,
}

impl HashPump {
    fn offer(&mut self, slave: &SharedSlave, needs: Vec<HashNeed>) {
        self.queued.extend(needs);
        self.kick(slave);
    }

    fn kick(&mut self, slave: &SharedSlave) {
        let cap = slave.lock().expect("slave").tune().hashing_workers().get();
        while self.inflight < cap {
            let Some(need) = self.queued.pop_front() else {
                break;
            };
            slave.lock().expect("slave").start_hashed(&need.key);
            self.inflight += 1;
            let tx = self.done_tx.clone();
            tokio::task::spawn_blocking(move || {
                if tx.send(need.run()).is_err() {
                    log::warn!("hash done channel closed");
                }
            });
        }
    }

    fn absorb_ready(&mut self, first: HashDone, rx: &mut UnboundedReceiver<HashDone>) {
        self.held.push(first);
        self.inflight = self.inflight.saturating_sub(1);
        while self.held.len() < HASH_DONE_BATCH {
            match rx.try_recv() {
                Ok(more) => {
                    self.held.push(more);
                    self.inflight = self.inflight.saturating_sub(1);
                }
                Err(_) => break,
            }
        }
    }
}

fn offer_pending_hashes(slave: &SharedSlave, hasher: &mut HashPump) {
    let needs = slave.lock().expect("slave").take_hash_jobs();
    hasher.offer(slave, needs);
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

    let slave = Arc::new(Mutex::new(Slave::open(cfg, store, WholeFileLater)?));
    {
        let guard = slave.lock().expect("slave");
        let socket = guard.peer_socket().to_path_buf();
        let mode = guard.peer_socket_mode();
        drop(guard);
        let (peer_tx, peer_rx) = tokio::sync::watch::channel(PeerView::Waiting);
        slave.lock().expect("slave").bind_served_peers(peer_tx);
        if let Err(err) = serve_peers(socket.clone(), mode, peer_rx) {
            log::warn!("peer socket {}: {err}", socket.display());
        }
    }
    let watched = {
        let guard = slave.lock().expect("slave");
        log::info!(
            "tune hashing.workers={} from={}",
            guard.tune().hashing_workers().get(),
            guard.tune().hashing_workers_spec()
        );
        log::info!("slave {} ready", guard.slave_id());
        guard.watched_checkouts()
    };

    let watch_gen = Arc::new(AtomicU64::new(0));
    let (work_tx, mut work_rx) = tokio::sync::mpsc::unbounded_channel();
    spawn_checkout_watchers(
        watched.into_iter().map(|(id, _, _)| id),
        &slave,
        &work_tx,
        &watch_gen,
    );

    let mut reload = ReloadTrigger::new(config_path.clone())?;

    let mut backoff = Duration::from_secs(1);
    loop {
        match session(
            &secret,
            &slave,
            &mut work_rx,
            &mut reload,
            &config_path,
            &work_tx,
            &watch_gen,
        )
        .await
        {
            Ok(()) => {
                slave
                    .lock()
                    .expect("slave")
                    .set_served_peers(PeerView::Waiting);
                backoff = Duration::from_secs(1);
            }
            Err(err) => {
                log::warn!("{err:#}");
                {
                    let mut guard = slave.lock().expect("slave");
                    guard.set_served_peers(PeerView::Waiting);
                    guard.note_status_error(None, format!("{err:#}"));
                }
                let deadline = std::time::Instant::now() + backoff;
                let mut status_clock = crate::status::Clock::new();
                loop {
                    let remain = deadline.saturating_duration_since(std::time::Instant::now());
                    if remain.is_zero() {
                        break;
                    }
                    let status_every = slave.lock().expect("slave").status_interval_seconds();
                    tokio::select! {
                        _ = tokio::time::sleep(remain) => break,
                        _ = status_clock.wait(status_every) => {
                            let _ = emit_slave_status(&slave, LinkState::offline(work_rx.len()));
                        }
                        _ = reload.next() => {
                            reload_slave_from_disk(&config_path, &slave, &work_tx, &watch_gen);
                            break;
                        }
                    }
                }
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        }
    }
}

fn reload_slave_from_disk(
    path: &Path,
    slave: &SharedSlave,
    work_tx: &UnboundedSender<Work>,
    watch_gen: &Arc<AtomicU64>,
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
            if plan.watcher_debounce_ms != old_debounce
                || plan.rescan_interval_seconds != old_rescan
            {
                watch_gen.fetch_add(1, Ordering::Relaxed);
            }
            drop(guard);
            spawn_checkout_watchers(plan.added.iter().cloned(), slave, work_tx, watch_gen);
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

fn spawn_checkout_watchers(
    ids: impl IntoIterator<Item = String>,
    slave: &SharedSlave,
    work_tx: &UnboundedSender<Work>,
    watch_gen: &Arc<AtomicU64>,
) {
    let watched = slave.lock().expect("slave").watched_checkouts();
    for id in ids {
        let Some((_, local, central)) = watched.iter().find(|(cid, ..)| cid == &id) else {
            continue;
        };
        let local = local.clone();
        let central = central.clone();
        let slave = slave.clone();
        let work_tx = work_tx.clone();
        let watch_gen = watch_gen.clone();
        std::thread::spawn(move || {
            loop {
                let (debounce, rescan_every, start_gen) = {
                    let guard = slave.lock().expect("slave");
                    (
                        Duration::from_millis(guard.watcher_debounce_ms()),
                        Duration::from_secs(guard.rescan_interval_seconds()),
                        watch_gen.load(Ordering::Relaxed),
                    )
                };
                match watch_checkout(
                    &id,
                    &local,
                    &central,
                    debounce,
                    rescan_every,
                    &work_tx,
                    &slave,
                    &watch_gen,
                    start_gen,
                ) {
                    Ok(WatchStop::Removed) => return,
                    Ok(WatchStop::Restart) => {
                        let _ = work_tx.send(Work::Rescan {
                            checkout: id.clone(),
                        });
                    }
                    Err(err) => {
                        log::warn!("watch {id} stopped: {err}");
                        let _ = work_tx.send(Work::Rescan {
                            checkout: id.clone(),
                        });
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn session(
    secret: &[u8; 32],
    slave: &SharedSlave,
    work: &mut tokio::sync::mpsc::UnboundedReceiver<Work>,
    reload: &mut ReloadTrigger,
    config_path: &Path,
    work_tx: &UnboundedSender<Work>,
    watch_gen: &Arc<AtomicU64>,
) -> anyhow::Result<()> {
    let (addr_text, subscribe) = {
        let mut guard = slave.lock().expect("slave");
        (guard.master_addr().to_string(), guard.subscribe())
    };
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&addr_text)
        .await
        .with_context(|| format!("resolve {addr_text}"))?
        .collect();
    if addrs.is_empty() {
        anyhow::bail!("no address for {addr_text}");
    }

    let (_endpoint, conn) = connect_any(&addrs, secret).await?;
    let peer = transport::peer_static_key(&conn)?;
    if let Err(Reply::Hangup { reason }) = slave.lock().expect("slave").pin_check(peer) {
        anyhow::bail!("{reason}");
    }

    let (mut send, mut recv) = transport::open_control(&conn).await?;
    transport::write_frame(&mut send, &SessionFrame::File(subscribe)).await?;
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
    let (hash_tx, mut hash_rx) = unbounded_channel();
    let (stat_tx, mut stat_rx) = unbounded_channel::<Vec<RescanStated>>();
    let mut hasher = HashPump {
        inflight: 0,
        queued: VecDeque::new(),
        held: Vec::new(),
        done_tx: hash_tx,
    };
    let mut outbound = Outbound::new(urgent_tx, walk_tx.clone(), bulk_tx);
    slave
        .lock()
        .expect("slave")
        .set_served_peers(PeerView::Waiting);
    let ack = loop {
        if let Some(msg) = handle_session_frame(transport::read_frame(&mut recv).await, slave)? {
            break msg;
        }
    };
    outbound.ingest(slave, &conn, ack)?;
    offer_pending_hashes(slave, &mut hasher);
    let mut stat_busy = false;
    kick_crawl(slave, &mut outbound, &mut hasher, &mut stat_busy, &stat_tx)?;
    log::info!("connected to {addr_text}");

    let mut status_clock = crate::status::Clock::new();
    let mut report_clock = tokio::time::interval(report_period());
    report_clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut report_seq = 0u64;
    let inbound_bulk_sem = Arc::new(Semaphore::new(MAX_INBOUND_BULK));
    let mut bulk_in: JoinSet<anyhow::Result<Reply>> = JoinSet::new();
    loop {
        let status_every = slave.lock().expect("slave").status_interval_seconds();
        let work_depth = work.len();
        tokio::select! {
            frame = transport::read_frame(&mut recv) => {
                if let Some(msg) = handle_session_frame(frame, slave)? {
                    outbound.ingest(slave, &conn, msg)?;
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
            }
            Some(result) = bulk_rx.recv() => {
                outbound.on_bulk_done(slave, &conn, result)?;
            }
            Some(err) = write_err_rx.recv() => return Err(err.into()),
            Some(done) = hash_rx.recv() => {
                hasher.absorb_ready(done, &mut hash_rx);
                hasher.kick(slave);
                offer_pending_hashes(slave, &mut hasher);
                if !hasher.held.is_empty()
                    && (hasher.held.len() >= HASH_DONE_BATCH || hasher.inflight == 0)
                {
                    let dones = std::mem::take(&mut hasher.held);
                    let outs = slave.lock().expect("slave").commit_hashed_batch(dones)?;
                    outbound.enqueue(outs)?;
                    offer_pending_hashes(slave, &mut hasher);
                    kick_crawl(slave, &mut outbound, &mut hasher, &mut stat_busy, &stat_tx)?;
                }
            }
            Some(stated) = stat_rx.recv() => {
                stat_busy = false;
                let outs = slave.lock().expect("slave").apply_rescan_stats(stated)?;
                outbound.enqueue(outs)?;
                offer_pending_hashes(slave, &mut hasher);
                kick_crawl(slave, &mut outbound, &mut hasher, &mut stat_busy, &stat_tx)?;
            }
            _ = wait_if_should_crawl(slave, outbound.serving(), stat_busy) => {
                kick_crawl(slave, &mut outbound, &mut hasher, &mut stat_busy, &stat_tx)?;
            }
            work = work.recv() => {
                let Some(work) = work else {
                    anyhow::bail!("watch channel closed");
                };
                match work {
                    Work::Local { checkout, event } => {
                        let planned = slave.lock().expect("slave").plan_local(&checkout, event);
                        match planned {
                            Ok(plan) => {
                                outbound.enqueue(plan.send)?;
                                hasher.offer(slave, plan.hash);
                            }
                            Err(SlaveError::UnknownCheckout(_)) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Work::Rescan { checkout } => {
                        match slave.lock().expect("slave").request_rescan(&checkout) {
                            Ok(()) => {}
                            Err(SlaveError::UnknownCheckout(_)) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                }
            }
            _ = reload.next() => {
                apply_live_slave_reload(
                    config_path,
                    slave,
                    work_tx,
                    watch_gen,
                    peer,
                    &outbound.walk_tx,
                )?;
            }
            _ = status_clock.wait(status_every) => {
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
    addrs: &[SocketAddr],
    secret: &[u8; 32],
) -> anyhow::Result<(Endpoint, Connection)> {
    let mut last_err = None;
    for &addr in addrs {
        let endpoint = match client_endpoint(addr, secret) {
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
    stat_busy: &mut bool,
    stat_tx: &UnboundedSender<Vec<RescanStated>>,
) -> anyhow::Result<()> {
    let serving = outbound.serving();
    let mut guard = slave.lock().expect("slave");
    match crawl_readiness(&guard, serving, *stat_busy) {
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
            if batch.is_empty() {
                return Ok(());
            }
            *stat_busy = true;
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
                match stated {
                    Ok(stated) => {
                        if tx.send(stated).is_err() {
                            log::warn!("rescan stat channel closed");
                        }
                    }
                    Err(err) => log::warn!("rescan stat join: {err}"),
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
    work_tx: &UnboundedSender<Work>,
    watch_gen: &Arc<AtomicU64>,
    peer: [u8; 32],
    write_tx: &UnboundedSender<ProtocolMessage>,
) -> anyhow::Result<()> {
    let Some(plan) = reload_slave_from_disk(config_path, slave, work_tx, watch_gen) else {
        return Ok(());
    };
    if let Err(Reply::Hangup { reason }) = slave.lock().expect("slave").pin_check(peer) {
        anyhow::bail!("{reason}");
    }
    if plan.resubscribe {
        log::info!("resubscribe after reload");
        let subscribe = slave.lock().expect("slave").subscribe();
        write_tx
            .send(subscribe)
            .map_err(|_| anyhow::anyhow!("control writer closed"))?;
    }
    Ok(())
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
            HandlePlan::Signature(job) => {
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
            let tx = if matches!(msg, ProtocolMessage::SignatureRequest { .. }) {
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
        for msg in &done.control {
            slave.lock().expect("slave").note_outbound(msg);
        }
        self.enqueue(done.control)?;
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
    tx: &UnboundedSender<Work>,
    slave: &SharedSlave,
    watch_gen: &AtomicU64,
    start_gen: u64,
) -> anyhow::Result<WatchStop> {
    let label = format!("watch {checkout}");
    let stopped = crate::watch::run_watch_loop(
        local,
        debounce,
        rescan_every,
        false,
        &label,
        || {
            if !still_this_checkout(slave, checkout, local, central) {
                Some(WatchStop::Removed)
            } else if watch_gen.load(Ordering::Relaxed) != start_gen {
                Some(WatchStop::Restart)
            } else {
                None
            }
        },
        |host| local_to_canonical(local, central, host).ok(),
        |event| {
            tx.send(Work::Local {
                checkout: checkout.into(),
                event,
            })
            .context("session dropped")
        },
        || {
            tx.send(Work::Rescan {
                checkout: checkout.into(),
            })
            .context("session dropped")
        },
    )?;
    Ok(stopped.unwrap_or(WatchStop::Restart))
}

fn still_this_checkout(
    slave: &SharedSlave,
    checkout: &str,
    local: &Path,
    central: &CanonicalPath,
) -> bool {
    slave.lock().expect("slave").watched_checkouts().iter().any(
        |(id, watched_local, watched_central)| {
            id == checkout && watched_local == local && watched_central == central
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
}
