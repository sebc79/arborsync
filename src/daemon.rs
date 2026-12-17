use std::fmt::Display;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arborsync_core::control::serve_control;
use arborsync_core::hashing::{HashDone, HashKey, HashNeed};
use arborsync_core::keys::{format_hex_key, public_from_secret, read_static_key};
use arborsync_core::master::{Master, MasterError, Reply as MasterReply};
use arborsync_core::protocol::{BulkHeader, ProtocolMessage, TransferId};
use arborsync_core::slave::{Reply as SlaveReply, Slave, SlaveError};
use arborsync_core::transfer::{
    ApplyBulkOutcome, ApplyBulkPlan, BulkJobId, FulfillJob, PreparedFulfill, SignatureJob,
};
use arborsync_core::transport::{
    self, Connection, RecvStream, copy_bulk_body_async, read_bulk_header,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinHandle};

use crate::actor::Actor;
use crate::hash_pump::HashPump;
use crate::watch::{WatchCommand, WatchControl};

pub const MAX_INBOUND_BULK: usize = 16;
pub const MAX_SIGNATURES: usize = 16;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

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
    fn start_hashed(&mut self, key: &HashKey);
}

impl HashActor for Master {
    fn hash_worker_cap(&self) -> usize {
        self.tune().hashing_workers().get()
    }
    fn start_hashed(&mut self, key: &HashKey) {
        Master::start_hashed(self, key);
    }
}

impl HashActor for Slave {
    fn hash_worker_cap(&self) -> usize {
        self.tune().hashing_workers().get()
    }
    fn start_hashed(&mut self, key: &HashKey) {
        Slave::start_hashed(self, key);
    }
}

fn notify_started_hashes<S: HashActor>(actor: &Actor<S>, started: Vec<HashKey>) {
    if !started.is_empty() {
        actor.send(move |st| {
            for key in &started {
                st.start_hashed(key);
            }
        });
    }
}

pub fn offer_hashes_with_cap<S: HashActor>(
    actor: &Actor<S>,
    pump: &mut HashPump,
    needs: Vec<HashNeed>,
    cap: usize,
) {
    if needs.is_empty() {
        return;
    }
    let mut started = Vec::new();
    pump.offer(needs, cap, |key| started.push(key.clone()));
    notify_started_hashes(actor, started);
}

pub async fn offer_hashes<S: HashActor>(actor: &Actor<S>, pump: &mut HashPump, needs: Vec<HashNeed>) {
    if !needs.is_empty() {
        if let Some(cap) = actor.try_call(|st| st.hash_worker_cap()).await {
            offer_hashes_with_cap(actor, pump, needs, cap);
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
        let mut started = Vec::new();
        pump.kick(cap, |key| started.push(key.clone()));
        notify_started_hashes(actor, started);
    }
    pump.take_ready_batch()
}

pub trait BulkApplyActor: Send + 'static {
    type Ctx: Copy + Send + 'static;
    type Key: Send + 'static;
    type Reply: Send + 'static;
    type Error: std::error::Error + Send + Sync + 'static;

    fn begin_and_prepare(
        &mut self,
        ctx: Self::Ctx,
        header: BulkHeader,
    ) -> Result<ApplyBulkPlan<Self::Key, Self::Reply>, Self::Error>;
    fn cancel_on_error(&mut self, ctx: Self::Ctx, header: &BulkHeader, job_id: BulkJobId);
    fn finish_and_end(
        &mut self,
        ctx: Self::Ctx,
        outcome: ApplyBulkOutcome<Self::Key>,
    ) -> Result<Self::Reply, Self::Error>;
    fn end_done(&mut self, ctx: Self::Ctx, reply: &Self::Reply);
}

impl BulkApplyActor for Master {
    type Ctx = [u8; 32];
    type Key = ([u8; 32], TransferId);
    type Reply = MasterReply;
    type Error = MasterError;

    fn begin_and_prepare(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
    ) -> Result<ApplyBulkPlan<Self::Key, Self::Reply>, Self::Error> {
        self.begin_apply_bulk(peer, header.size);
        self.prepare_apply_bulk(peer, header)
    }
    fn cancel_on_error(&mut self, peer: [u8; 32], header: &BulkHeader, job_id: BulkJobId) {
        self.cancel_apply_job(&(peer, header.transfer_id), job_id);
    }
    fn finish_and_end(
        &mut self,
        peer: [u8; 32],
        outcome: ApplyBulkOutcome<Self::Key>,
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
    type Key = TransferId;
    type Reply = SlaveReply;
    type Error = SlaveError;

    fn begin_and_prepare(
        &mut self,
        (): (),
        header: BulkHeader,
    ) -> Result<ApplyBulkPlan<Self::Key, Self::Reply>, Self::Error> {
        self.begin_apply_bulk(header.size);
        self.prepare_apply_bulk(header)
    }
    fn cancel_on_error(&mut self, (): (), header: &BulkHeader, job_id: BulkJobId) {
        self.cancel_apply_job(header.transfer_id, job_id);
    }
    fn finish_and_end(
        &mut self,
        (): (),
        outcome: ApplyBulkOutcome<Self::Key>,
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
        ApplyBulkPlan::Done(reply) => {
            copy_bulk_body_async(&mut recv, header.size, &mut tokio::io::sink()).await?;
            Ok(actor.call(move |st| { st.end_done(ctx, &reply); reply }).await)
        }
        ApplyBulkPlan::Reconstruct(job) => {
            let job_id = job.job_id();
            let outcome = match transport::receive_bulk_outcome(&mut recv, header.size, job).await {
                Ok(outcome) => outcome,
                Err(err) => {
                    actor.send(move |st| st.cancel_on_error(ctx, &header, job_id));
                    return Err(err.into());
                }
            };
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
    let host = job.host.clone();
    let prepared = tokio::task::spawn_blocking(move || job.prepare_stream())
        .await
        .map_err(|err| anyhow::anyhow!("fulfill join: {err}"))?
        .with_context(|| host.display().to_string())?;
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

pub fn spawn_signature_jobs(
    sem: &Arc<Semaphore>,
    jobs: Vec<SignatureJob>,
    label: &'static str,
    send: impl FnOnce(Vec<ProtocolMessage>) + Send + 'static,
) {
    if jobs.is_empty() {
        return;
    }
    let sem = Arc::clone(sem);
    tokio::spawn(async move {
        let Ok(_permit) = sem.acquire_owned().await else {
            return;
        };
        match tokio::task::spawn_blocking(move || jobs.into_iter().map(SignatureJob::build).collect()).await {
            Ok(msgs) => send(msgs),
            Err(err) => log::warn!("{label}: {err}"),
        }
    });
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
