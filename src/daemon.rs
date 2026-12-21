use std::fmt::Display;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arborsync_core::control::serve_control;
use arborsync_core::hashing::{HashDone, HashNeed};
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::master::{Master, MasterError, Reply as MasterReply};
use arborsync_core::protocol::{BulkHeader, ProtocolMessage};
use arborsync_core::slave::{Reply as SlaveReply, Slave, SlaveError};
use arborsync_core::transfer::{
    FulfillJob, PreparedFulfill, ReceiveBulkOutcome, ReceiveBulkPlan,
};
use arborsync_core::transport::{
    self, Connection, RecvStream, copy_bulk_body_async, read_bulk_header,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::{JoinError, JoinHandle};

use crate::actor::Actor;
use crate::hash_pump::HashPump;
use crate::watch::{WatchCommand, WatchControl};

pub const MAX_INBOUND_BULK: usize = 16;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DISK_POLL_INTERVAL: Duration = Duration::from_secs(5);

pub enum CoreState<S> {
    Running(Actor<S>),
    StorageFailed(String),
    Stopped,
}

impl<S> Clone for CoreState<S> {
    fn clone(&self) -> Self {
        match self {
            Self::Running(a) => Self::Running(a.clone()),
            Self::StorageFailed(r) => Self::StorageFailed(r.clone()),
            Self::Stopped => Self::Stopped,
        }
    }
}

pub type CoreSlot<S> = Arc<Mutex<CoreState<S>>>;

pub async fn wait_storage_recovery<T>(
    label: &str,
    db_path: &Path,
    shutdown: &mut crate::Shutdown,
    mut try_reopen: impl FnMut() -> anyhow::Result<T>,
) -> Option<T> {
    let entered = Instant::now();
    let db_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + DISK_POLL_INTERVAL, DISK_POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.recv() => return None,
            _ = tick.tick() => {
                if arborsync_core::disk::available_bytes(db_dir).is_ok_and(|free| free >= arborsync_core::disk::DISK_RESERVE) {
                    match try_reopen() {
                        Ok(state) => {
                            log::info!("{label} database recovered after {}s; restarting", entered.elapsed().as_secs());
                            return Some(state);
                        }
                        Err(err) => log::warn!("{label} database reopen failed: {err:#}"),
                    }
                }
            }
        }
    }
}

/// RAII guard that aborts the Unix control-socket task and unlinks the socket on drop.
pub struct ControlSocketGuard {
    socket: PathBuf,
    task: JoinHandle<()>,
}

impl Drop for ControlSocketGuard {
    fn drop(&mut self) {
        self.task.abort();
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if std::fs::symlink_metadata(&self.socket)
                .is_ok_and(|meta| meta.file_type().is_socket())
            {
                let _ = std::fs::remove_file(&self.socket);
            }
        }
    }
}

/// Bind and serve the Unix control socket, returning a guard that cleans it up on drop.
pub fn spawn_control_socket<Req, Resp, F, Fut>(
    socket: PathBuf,
    mode: u32,
    handler: F,
) -> Option<ControlSocketGuard>
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    F: Fn(Req) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    match serve_control(socket.clone(), mode, handler) {
        Ok(task) => Some(ControlSocketGuard { socket, task }),
        Err(err) => {
            log::warn!("control socket {}: {err}", socket.display());
            None
        }
    }
}

pub fn run_tokio(fut: impl Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    tokio::runtime::Runtime::new()?.block_on(fut)
}

pub fn load_static_key(path: &Path, role: &str) -> anyhow::Result<[u8; 32]> {
    let secret = read_static_key(path).with_context(|| format!("read {}", path.display()))?;
    log::info!("{role} public key {}", format_hex_key(&public_from_secret(&secret)));
    Ok(secret)
}

pub fn default_slave_config_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".config/arborsync/slave.toml"),
        None => PathBuf::from("/nonexistent/slave.toml"),
    }
}

pub async fn load_config_async<T, E, F>(path: &Path, load: F) -> Option<T>
where
    T: Send + 'static,
    E: Display + Send + 'static,
    F: FnOnce(PathBuf) -> Result<T, E> + Send + 'static,
{
    let path_buf = path.to_path_buf();
    match tokio::task::spawn_blocking(move || load(path_buf)).await {
        Ok(Ok(cfg)) => Some(cfg),
        Ok(Err(err)) => {
            log::warn!("reload {}: {err}", path.display());
            None
        }
        Err(err) => {
            log::warn!("reload {}: {err}", path.display());
            None
        }
    }
}

pub fn send_control<T>(tx: &UnboundedSender<T>, value: T) -> anyhow::Result<()> {
    tx.send(value)
        .map_err(|_| anyhow::anyhow!("control writer closed"))
}

pub trait HashActor: Send + 'static {
    fn hash_worker_cap(&self) -> usize;
}

impl HashActor for Master {
    fn hash_worker_cap(&self) -> usize {
        self.tune().hashing_workers().get()
    }
}

impl HashActor for Slave {
    fn hash_worker_cap(&self) -> usize {
        self.tune().hashing_workers().get()
    }
}

pub async fn offer_hashes<S: HashActor>(actor: &Actor<S>, pump: &mut HashPump, needs: Vec<HashNeed>) {
    if !needs.is_empty() {
        if let Some(cap) = actor.try_call(|st| st.hash_worker_cap()).await {
            pump.offer(needs, cap);
        }
    }
}

pub async fn finish_hash_step<S: HashActor>(
    actor: &Actor<S>,
    pump: &mut HashPump,
    first: Result<HashDone, JoinError>,
) -> Option<Vec<HashDone>> {
    pump.absorb_ready(first);
    if let Some(cap) = actor.try_call(|st| st.hash_worker_cap()).await {
        pump.kick(cap);
    }
    pump.take_ready_batch()
}

pub trait BulkApplyActor: Send + 'static {
    type Ctx: Copy + Send + 'static;
    type Reply: Send + 'static;
    type Error: std::error::Error + Send + Sync + 'static;

    fn begin_and_prepare(
        &mut self,
        ctx: Self::Ctx,
        header: BulkHeader,
    ) -> Result<ReceiveBulkPlan<Self::Reply>, Self::Error>;
    fn finish_and_end(
        &mut self,
        ctx: Self::Ctx,
        outcome: ReceiveBulkOutcome,
    ) -> Result<Self::Reply, Self::Error>;
    fn end_done(&mut self, ctx: Self::Ctx, reply: &Self::Reply);
}

impl BulkApplyActor for Master {
    type Ctx = [u8; 32];
    type Reply = MasterReply;
    type Error = MasterError;

    fn begin_and_prepare(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
    ) -> Result<ReceiveBulkPlan<Self::Reply>, Self::Error> {
        self.begin_apply_bulk(peer, header.size);
        self.prepare_apply_bulk(peer, header)
    }
    fn finish_and_end(
        &mut self,
        peer: [u8; 32],
        outcome: ReceiveBulkOutcome,
    ) -> Result<Self::Reply, Self::Error> {
        let reply = self.finish_apply_bulk(peer, outcome)?;
        self.end_apply_bulk(peer, &reply);
        Ok(reply)
    }
    fn end_done(&mut self, peer: [u8; 32], reply: &Self::Reply) {
        self.end_apply_bulk(peer, reply);
    }
}

impl BulkApplyActor for Slave {
    type Ctx = ();
    type Reply = SlaveReply;
    type Error = SlaveError;

    fn begin_and_prepare(
        &mut self,
        (): (),
        header: BulkHeader,
    ) -> Result<ReceiveBulkPlan<Self::Reply>, Self::Error> {
        self.begin_apply_bulk(header.size);
        self.prepare_apply_bulk(header)
    }
    fn finish_and_end(
        &mut self,
        (): (),
        outcome: ReceiveBulkOutcome,
    ) -> Result<Self::Reply, Self::Error> {
        let reply = self.finish_apply_bulk(outcome)?;
        self.end_apply_bulk(&reply);
        Ok(reply)
    }
    fn end_done(&mut self, (): (), reply: &Self::Reply) {
        self.end_apply_bulk(reply);
    }
}

pub async fn receive_bulk_stream<S: BulkApplyActor>(
    actor: Actor<S>,
    ctx: S::Ctx,
    mut recv: RecvStream,
    _permit: OwnedSemaphorePermit,
) -> anyhow::Result<S::Reply> {
    let header = read_bulk_header(&mut recv).await?;
    let prep = header.clone();
    match actor.call(move |st| st.begin_and_prepare(ctx, prep)).await? {
        ReceiveBulkPlan::Done(reply) => {
            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink()).await?;
            Ok(actor.call(move |st| { st.end_done(ctx, &reply); reply }).await)
        }
        ReceiveBulkPlan::Receive(job) => {
            let outcome = transport::receive_bulk_outcome(&mut recv, header.size, job).await?;
            Ok(actor.call(move |st| st.finish_and_end(ctx, outcome)).await?)
        }
    }
}

pub enum FulfillSent {
    Bulk,
    Control(Box<ProtocolMessage>),
}

pub async fn send_prepared_fulfill(
    conn: &Connection,
    job: FulfillJob,
    on_bulk_bytes: impl FnOnce(u64),
) -> anyhow::Result<FulfillSent> {
    let prepared = tokio::task::spawn_blocking(move || job.prepare_stream())
        .await
        .map_err(|err| anyhow::anyhow!("fulfill join: {err}"))?
        .context("prepare chunk stream")?;
    match prepared {
        PreparedFulfill::Bulk(bulk) => {
            on_bulk_bytes(bulk.header.size);
            transport::write_bulk_stream(conn, bulk)
                .await
                .map_err(|err| anyhow::anyhow!("{err:#}"))?;
            Ok(FulfillSent::Bulk)
        }
        PreparedFulfill::Control(msg) => Ok(FulfillSent::Control(Box::new(msg))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_watch_thread<S: Send + 'static>(
    actor: Actor<S>,
    mut rescan_on_arm: bool,
    err_label: String,
    log_rearm: bool,
    mut control: WatchControl,
    timings: fn(&S) -> (Duration, Duration),
    mut should_stop_on_err: impl FnMut() -> bool + Send + 'static,
    mut run_once: impl FnMut(Duration, Duration, bool, &mut WatchControl) -> anyhow::Result<WatchCommand> + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        let Some((debounce, rescan_every)) = actor.call_blocking(move |st| timings(st)) else {
            return;
        };
        match run_once(debounce, rescan_every, rescan_on_arm, &mut control) {
            Ok(WatchCommand::Stop) => return,
            Ok(WatchCommand::Restart) => rescan_on_arm = true,
            Err(err) => {
                if should_stop_on_err() {
                    return;
                }
                log::warn!("{err_label}: {err}");
                if control.wait_backoff(Duration::from_secs(1)) == Some(WatchCommand::Stop) {
                    return;
                }
                rescan_on_arm = true;
                if log_rearm {
                    log::warn!("rescanning and re-arming");
                }
            }
        }
    })
}
