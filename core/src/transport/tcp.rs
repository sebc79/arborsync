use std::collections::VecDeque;
use std::future::IntoFuture;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::io::{AsyncRead as FutAsyncRead, AsyncReadExt, AsyncWriteExt};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use super::tls::{self, PeerAllowlist};
use super::{KEEP_ALIVE, MAX_IDLE_MS, TransportError, stream_err};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const GOAWAY_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);
const KEEPALIVE_TICK: Duration = Duration::from_secs(2);
/// Strictly below `yamux`'s internal `MAX_ACK_BACKLOG = 256` so saturating
/// outbound unidirectional bulk streams can never block `TAG_BI` control or
/// `TAG_PING` keepalive stream opens.
pub const TCP_MAX_OUTBOUND_UNI: usize = 240;
/// `2 * TCP_MAX_OUTBOUND_UNI` (480) + generous headroom for transient
/// drop-reap lag on both sides, control, and keepalive streams so `yamux`
/// never terminates the session with `TooManyStreams`.
const YAMUX_MAX_STREAMS: usize = 1024;
const YAMUX_SPLIT_SEND_SIZE: usize = 32 * 1024;
/// Bound yamux's connection receive window so per-stream auto-tuning cannot
/// inflate a single bulk stream to hundreds of MiB (starving WindowUpdates and
/// inflating OS TCP send buffers past MAX_IDLE_MS). Each stream begins with
/// yamux's 256 KiB default window; 16 MiB of headroom caps growth cleanly.
const YAMUX_MAX_CONN_RECV_WINDOW: usize = YAMUX_MAX_STREAMS * 256 * 1024 + 16 * 1024 * 1024;
const MAX_UNTAGGED_INBOUND: usize = 64;

const TAG_BI: u8 = 0x01;
const TAG_UNI: u8 = 0x02;
const TAG_PING: u8 = 0x03;

/// High-bit tagged so TCP `stable_id()` values never collide with Quinn's low sequential IDs.
static NEXT_TCP_CONN_ID: AtomicU64 = AtomicU64::new(1);

fn next_tcp_stable_id() -> u64 {
    (1u64 << 63) | NEXT_TCP_CONN_ID.fetch_add(1, Ordering::Relaxed)
}

fn yamux_config() -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(YAMUX_MAX_STREAMS);
    cfg.set_split_send_size(YAMUX_SPLIT_SEND_SIZE);
    cfg.set_max_connection_receive_window(Some(YAMUX_MAX_CONN_RECV_WINDOW));
    cfg
}

fn verified_peer_key(
    alpn: Option<&[u8]>,
    certs: Option<&[CertificateDer<'_>]>,
) -> Result<[u8; 32], TransportError> {
    if alpn != Some(tls::ALPN_TCP) {
        return Err(TransportError::Connect("ALPN protocol mismatch".into()));
    }
    certs
        .and_then(tls::extract_peer_pubkey)
        .ok_or(TransportError::MissingIdentity)
}

async fn wait_closed(closed: &mut watch::Receiver<bool>) {
    while !*closed.borrow() {
        if closed.changed().await.is_err() {
            return;
        }
    }
}

#[derive(Default)]
struct ActiveConns {
    count: AtomicUsize,
    zero: Notify,
}

impl ActiveConns {
    fn track(self: &Arc<Self>) -> ActiveConnGuard {
        self.count.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard(Arc::clone(self))
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.zero.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct ActiveConnGuard(Arc<ActiveConns>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.zero.notify_waiters();
        }
    }
}

struct ActivityTrack<S> {
    inner: S,
    started: Instant,
    last_read_ms: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrack<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            self.last_read_ms.store(ms, Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrack<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct TcpListenerEndpoint {
    listener: TcpListener,
    local_addr: SocketAddr,
    acceptor: TlsAcceptor,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    active_conns: Arc<ActiveConns>,
}

impl TcpListenerEndpoint {
    pub fn bind(
        addr: SocketAddr,
        secret: &[u8; 32],
        allowlist: PeerAllowlist,
    ) -> Result<Self, TransportError> {
        let tls_cfg = tls::server_config(secret, allowlist, tls::ALPN_TCP)?;
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let (closed_tx, closed_rx) = watch::channel(false);
        Ok(Self {
            listener: TcpListener::from_std(std_listener)?,
            local_addr,
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
            closed_tx,
            closed_rx,
            active_conns: Arc::new(ActiveConns::default()),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    pub async fn accept(&self) -> Option<TcpIncoming> {
        let mut closed = self.closed_rx.clone();
        loop {
            if *closed.borrow() {
                return None;
            }
            tokio::select! {
                biased;
                _ = wait_closed(&mut closed) => return None,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, peer_addr)) => return Some(TcpIncoming {
                        stream,
                        peer_addr,
                        acceptor: self.acceptor.clone(),
                        active_conns: Arc::clone(&self.active_conns),
                    }),
                    Err(err) => {
                        log::warn!("tcp accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                },
            }
        }
    }

    pub fn close(&self, _reason: &[u8]) {
        let _ = self.closed_tx.send(true);
    }

    pub async fn wait_idle(&self) {
        self.active_conns.wait_idle().await;
    }
}

pub struct TcpIncoming {
    stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    active_conns: Arc<ActiveConns>,
}

impl TcpIncoming {
    pub fn remote_address(&self) -> SocketAddr {
        self.peer_addr
    }
    pub fn ignore(self) {}

    pub async fn accept(self) -> Result<TcpConnection, TransportError> {
        let _ = self.stream.set_nodelay(true);
        let tls = self.acceptor.accept(self.stream).await.map_err(|err| {
            if err
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some_and(tls::is_unauthorized_rustls_err)
            {
                TransportError::UnauthorizedPeer
            } else {
                TransportError::Connect(err.to_string())
            }
        })?;
        let (_, conn) = tls.get_ref();
        let peer_key = verified_peer_key(conn.alpn_protocol(), conn.peer_certificates())?;
        Ok(TcpConnection::spawn(
            TlsStream::Server(tls),
            peer_key,
            yamux::Mode::Server,
            self.active_conns.track(),
        ))
    }
}

impl IntoFuture for TcpIncoming {
    type Output = Result<TcpConnection, TransportError>;
    type IntoFuture = Pin<Box<dyn std::future::Future<Output = Self::Output> + Send>>;
    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.accept())
    }
}

#[derive(Clone)]
pub struct TcpClientEndpoint {
    connector: TlsConnector,
    active_conns: Arc<ActiveConns>,
}

impl TcpClientEndpoint {
    pub fn new(secret: &[u8; 32], pinned_masters: &[[u8; 32]]) -> Result<Self, TransportError> {
        let tls_cfg = tls::client_config(secret, pinned_masters, tls::ALPN_TCP)?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(tls_cfg)),
            active_conns: Arc::new(ActiveConns::default()),
        })
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<TcpConnection, TransportError> {
        let connector = self.connector.clone();
        let active_conns = Arc::clone(&self.active_conns);
        tokio::time::timeout(TCP_CONNECT_TIMEOUT, async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            let _ = stream.set_nodelay(true);
            let sni = ServerName::try_from(tls::TLS_SERVER_NAME)
                .map_err(|err| TransportError::Tls(err.to_string()))?
                .to_owned();
            let tls = connector
                .connect(sni, stream)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            let (_, conn) = tls.get_ref();
            let peer_key = verified_peer_key(conn.alpn_protocol(), conn.peer_certificates())?;
            Ok::<_, TransportError>(TcpConnection::spawn(
                TlsStream::Client(tls),
                peer_key,
                yamux::Mode::Client,
                active_conns.track(),
            ))
        })
        .await
        .map_err(|_| TransportError::Connect("tcp handshake timed out".into()))?
    }

    pub fn close(&self, _reason: &[u8]) {}

    pub async fn wait_idle(&self) {
        self.active_conns.wait_idle().await;
    }
}

struct ConnAlive(watch::Sender<bool>);
impl Drop for ConnAlive {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct OutboundReq {
    tx: oneshot::Sender<Result<yamux::Stream, TransportError>>,
    priority: bool,
}

type YamuxConn = yamux::Connection<Compat<ActivityTrack<TlsStream<TcpStream>>>>;

struct TcpConnInner {
    peer_key: [u8; 32],
    outbound_tx: mpsc::UnboundedSender<OutboundReq>,
    inbound_bi_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<yamux::Stream>>,
    inbound_uni_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<yamux::Stream>>,
    uni_permits: Arc<Semaphore>,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    closed_err: Arc<Mutex<Option<String>>>,
    alive: Arc<ConnAlive>,
}

impl TcpConnInner {
    fn closed_err(&self) -> TransportError {
        match self.closed_err.lock().expect("closed_err").as_deref() {
            Some(msg) if !msg.is_empty() => TransportError::Stream(msg.to_owned()),
            _ => TransportError::Closed,
        }
    }

    async fn recv_inbound(
        &self,
        rx: &tokio::sync::Mutex<mpsc::UnboundedReceiver<yamux::Stream>>,
    ) -> Result<yamux::Stream, TransportError> {
        let mut closed = self.closed_rx.clone();
        if *closed.borrow() {
            return Err(self.closed_err());
        }
        let mut guard = rx.lock().await;
        tokio::select! {
            biased;
            _ = wait_closed(&mut closed) => Err(self.closed_err()),
            stream = guard.recv() => stream.ok_or_else(|| self.closed_err()),
        }
    }
}

#[derive(Clone)]
pub struct TcpConnection {
    stable_id: u64,
    inner: Arc<TcpConnInner>,
}

impl TcpConnection {
    fn spawn(
        tls: TlsStream<TcpStream>,
        peer_key: [u8; 32],
        mode: yamux::Mode,
        guard: ActiveConnGuard,
    ) -> Self {
        let started = Instant::now();
        let last_read_ms = Arc::new(AtomicU64::new(0));
        let tracked = ActivityTrack {
            inner: tls,
            started,
            last_read_ms: Arc::clone(&last_read_ms),
        };
        let yamux_conn = yamux::Connection::new(tracked.compat(), yamux_config(), mode);

        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (inbound_bi_tx, inbound_bi_rx) = mpsc::unbounded_channel();
        let (inbound_uni_tx, inbound_uni_rx) = mpsc::unbounded_channel();
        let (closed_tx, closed_rx) = watch::channel(false);
        let closed_err = Arc::new(Mutex::new(None));

        tokio::spawn(run_driver(DriverState {
            conn: yamux_conn,
            outbound_rx,
            outbound_tx: outbound_tx.clone(),
            inbound_bi_tx,
            inbound_uni_tx,
            closed_tx: closed_tx.clone(),
            closed_rx: closed_rx.clone(),
            closed_err: Arc::clone(&closed_err),
            started,
            last_read_ms,
            _guard: guard,
        }));

        let alive = Arc::new(ConnAlive(closed_tx.clone()));
        Self {
            stable_id: next_tcp_stable_id(),
            inner: Arc::new(TcpConnInner {
                peer_key,
                outbound_tx,
                inbound_bi_rx: tokio::sync::Mutex::new(inbound_bi_rx),
                inbound_uni_rx: tokio::sync::Mutex::new(inbound_uni_rx),
                uni_permits: Arc::new(Semaphore::new(TCP_MAX_OUTBOUND_UNI)),
                closed_tx,
                closed_rx,
                closed_err,
                alive,
            }),
        }
    }

    pub fn stable_id(&self) -> u64 {
        self.stable_id
    }

    pub fn peer_public_key(&self) -> [u8; 32] {
        self.inner.peer_key
    }

    pub fn close(&self, reason: &[u8]) {
        if !reason.is_empty() {
            let mut slot = self.inner.closed_err.lock().expect("closed_err");
            if slot.is_none() {
                *slot = Some(String::from_utf8_lossy(reason).into_owned());
            }
        }
        let _ = self.inner.closed_tx.send(true);
    }

    async fn open_tagged(&self, tag: u8) -> Result<yamux::Stream, TransportError> {
        let mut closed = self.inner.closed_rx.clone();
        if *closed.borrow() {
            return Err(self.inner.closed_err());
        }
        let (tx, rx) = oneshot::channel();
        let req = OutboundReq {
            tx,
            priority: tag != TAG_UNI,
        };
        if self.inner.outbound_tx.send(req).is_err() {
            return Err(self.inner.closed_err());
        }
        let mut stream = tokio::select! {
            biased;
            _ = wait_closed(&mut closed) => return Err(self.inner.closed_err()),
            res = rx => res.unwrap_or_else(|_| Err(self.inner.closed_err()))?,
        };
        AsyncWriteExt::write_all(&mut stream, &[tag])
            .await
            .map_err(stream_err)?;
        Ok(stream)
    }

    pub async fn open_bi(&self) -> Result<(TcpSendStream, TcpRecvStream), TransportError> {
        let stream = self.open_tagged(TAG_BI).await?;
        Ok(bridge_bi(
            stream,
            self.inner.closed_rx.clone(),
            Arc::clone(&self.inner.closed_err),
            Arc::clone(&self.inner.alive),
        ))
    }

    pub async fn accept_bi(&self) -> Result<(TcpSendStream, TcpRecvStream), TransportError> {
        let stream = self.inner.recv_inbound(&self.inner.inbound_bi_rx).await?;
        Ok(bridge_bi(
            stream,
            self.inner.closed_rx.clone(),
            Arc::clone(&self.inner.closed_err),
            Arc::clone(&self.inner.alive),
        ))
    }

    pub async fn open_uni(&self) -> Result<TcpSendStream, TransportError> {
        let mut closed = self.inner.closed_rx.clone();
        if *closed.borrow() {
            return Err(self.inner.closed_err());
        }
        let permit = tokio::select! {
            biased;
            _ = wait_closed(&mut closed) => return Err(self.inner.closed_err()),
            res = self.inner.uni_permits.clone().acquire_owned() => {
                res.map_err(|_| self.inner.closed_err())?
            }
        };
        let stream = self.open_tagged(TAG_UNI).await?;
        Ok(TcpSendStream {
            inner: Some(SendInner::Uni { stream: stream.compat(), permit }),
            closed_rx: self.inner.closed_rx.clone(),
            _alive: Arc::clone(&self.inner.alive),
        })
    }

    pub async fn accept_uni(&self) -> Result<TcpRecvStream, TransportError> {
        let stream = self.inner.recv_inbound(&self.inner.inbound_uni_rx).await?;
        Ok(TcpRecvStream {
            inner: Some(RecvInner::Uni(stream.compat())),
            closed_err: Arc::clone(&self.inner.closed_err),
            bi_err: None,
            _alive: Arc::clone(&self.inner.alive),
        })
    }
}

struct DriverState {
    conn: YamuxConn,
    outbound_rx: mpsc::UnboundedReceiver<OutboundReq>,
    outbound_tx: mpsc::UnboundedSender<OutboundReq>,
    inbound_bi_tx: mpsc::UnboundedSender<yamux::Stream>,
    inbound_uni_tx: mpsc::UnboundedSender<yamux::Stream>,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    closed_err: Arc<Mutex<Option<String>>>,
    started: Instant,
    last_read_ms: Arc<AtomicU64>,
    _guard: ActiveConnGuard,
}

async fn run_driver(mut st: DriverState) {
    let mut pending_outbound = VecDeque::new();
    let mut untagged = Vec::new();
    let ping_in_flight = Arc::new(AtomicBool::new(false));
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + KEEPALIVE_TICK,
        KEEPALIVE_TICK,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let close_reason = loop {
        let pump = std::future::poll_fn(|cx| {
            pump_yamux(
                cx,
                &mut st.conn,
                &mut st.outbound_rx,
                &mut pending_outbound,
                &mut untagged,
                &st.inbound_bi_tx,
                &st.inbound_uni_tx,
            )
        });
        tokio::select! {
            biased;
            _ = wait_closed(&mut st.closed_rx) => break None,
            reason = pump => break reason,
            _ = tick.tick() => {
                let now = st.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                let idle = now.saturating_sub(st.last_read_ms.load(Ordering::Relaxed));
                if idle >= u64::from(MAX_IDLE_MS) {
                    break Some("idle timeout".into());
                }
                if idle >= KEEP_ALIVE.as_millis() as u64
                    && ping_in_flight.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok()
                {
                    let (tx_out, mut closed, flag) = (
                        st.outbound_tx.clone(),
                        st.closed_rx.clone(),
                        Arc::clone(&ping_in_flight),
                    );
                    tokio::spawn(async move {
                        let (tx, rx) = oneshot::channel();
                        if tx_out.send(OutboundReq { tx, priority: true }).is_ok() {
                            let s = tokio::select! {
                                biased;
                                _ = wait_closed(&mut closed) => None,
                                res = rx => res.ok().and_then(Result::ok),
                            };
                            if let Some(mut s) = s {
                                if AsyncWriteExt::write_all(&mut s, &[TAG_PING]).await.is_ok() {
                                    let _ = AsyncWriteExt::flush(&mut s).await;
                                    let mut buf = [0u8; 1];
                                    tokio::select! {
                                        _ = AsyncReadExt::read(&mut s, &mut buf) => {}
                                        _ = wait_closed(&mut closed) => {}
                                    }
                                }
                            }
                        }
                        flag.store(false, Ordering::Release);
                    });
                }
            }
        }
    };

    if let Some(msg) = close_reason {
        let mut slot = st.closed_err.lock().expect("closed_err");
        if slot.is_none() {
            *slot = Some(msg);
        }
    }
    let _ = st.closed_tx.send(true);
    for req in pending_outbound.drain(..) {
        let _ = req.tx.send(Err(TransportError::Closed));
    }
    drop(untagged);
    drop(st.inbound_bi_tx);
    drop(st.inbound_uni_tx);
    let _ = tokio::time::timeout(
        GOAWAY_FLUSH_TIMEOUT,
        std::future::poll_fn(|cx| st.conn.poll_close(cx)),
    )
    .await;
    drop(st.conn);
}

enum TagPoll {
    Dispatched,
    Dropped,
    Pending(yamux::Stream),
    ProtocolErr(String),
}

fn poll_dispatch_tag(
    cx: &mut Context<'_>,
    mut stream: yamux::Stream,
    bi_tx: &mpsc::UnboundedSender<yamux::Stream>,
    uni_tx: &mpsc::UnboundedSender<yamux::Stream>,
) -> TagPoll {
    let mut tag = [0u8; 1];
    match Pin::new(&mut stream).poll_read(cx, &mut tag) {
        Poll::Ready(Ok(1)) => match tag[0] {
            TAG_BI => { let _ = bi_tx.send(stream); TagPoll::Dispatched }
            TAG_UNI => { let _ = uni_tx.send(stream); TagPoll::Dispatched }
            TAG_PING => TagPoll::Dropped,
            other => TagPoll::ProtocolErr(format!("unknown tcp stream tag {other}")),
        },
        Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) => TagPoll::Dropped,
        Poll::Pending => TagPoll::Pending(stream),
    }
}

fn drain_inbound_and_untagged(
    cx: &mut Context<'_>,
    conn: &mut YamuxConn,
    untagged: &mut Vec<yamux::Stream>,
    bi_tx: &mpsc::UnboundedSender<yamux::Stream>,
    uni_tx: &mpsc::UnboundedSender<yamux::Stream>,
) -> Poll<Option<String>> {
    let mut i = 0;
    while i < untagged.len() {
        let stream = untagged.remove(i);
        match poll_dispatch_tag(cx, stream, bi_tx, uni_tx) {
            TagPoll::Dispatched | TagPoll::Dropped => {}
            TagPoll::Pending(s) => { untagged.insert(i, s); i += 1; }
            TagPoll::ProtocolErr(err) => return Poll::Ready(Some(err)),
        }
    }

    loop {
        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(stream))) => match poll_dispatch_tag(cx, stream, bi_tx, uni_tx) {
                TagPoll::Dispatched | TagPoll::Dropped => {}
                TagPoll::Pending(s) => {
                    if untagged.len() >= MAX_UNTAGGED_INBOUND {
                        return Poll::Ready(Some("too many untagged inbound streams".into()));
                    }
                    untagged.push(s);
                }
                TagPoll::ProtocolErr(err) => return Poll::Ready(Some(err)),
            },
            Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(err.to_string())),
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => return Poll::Pending,
        }
    }
}

fn pump_yamux(
    cx: &mut Context<'_>,
    conn: &mut YamuxConn,
    outbound_rx: &mut mpsc::UnboundedReceiver<OutboundReq>,
    pending_outbound: &mut VecDeque<OutboundReq>,
    untagged: &mut Vec<yamux::Stream>,
    bi_tx: &mpsc::UnboundedSender<yamux::Stream>,
    uni_tx: &mpsc::UnboundedSender<yamux::Stream>,
) -> Poll<Option<String>> {
    // 1. Always reap dropped streams and drain inbound frames FIRST so
    //    `yamux::Connection::streams` reflects released permits before opening
    //    any new outbound streams.
    if let Poll::Ready(stop) = drain_inbound_and_untagged(cx, conn, untagged, bi_tx, uni_tx) {
        return Poll::Ready(stop);
    }

    while let Poll::Ready(Some(req)) = outbound_rx.poll_recv(cx) {
        if !req.tx.is_closed() {
            if req.priority {
                pending_outbound.push_front(req);
            } else {
                pending_outbound.push_back(req);
            }
        }
    }
    let mut opened_any = false;
    while let Some(front) = pending_outbound.front() {
        if front.tx.is_closed() {
            pending_outbound.pop_front();
            continue;
        }
        match conn.poll_new_outbound(cx) {
            Poll::Ready(Ok(stream)) => {
                opened_any = true;
                if let Some(req) = pending_outbound.pop_front() {
                    let _ = req.tx.send(Ok(stream));
                }
            }
            Poll::Pending => break,
            Poll::Ready(Err(err)) => {
                let msg = err.to_string();
                if let Some(req) = pending_outbound.pop_front() {
                    let _ = req.tx.send(Err(TransportError::Stream(msg.clone())));
                }
                return Poll::Ready(Some(msg));
            }
        }
    }

    // 2. If any outbound stream was opened, poll yamux again so newly attached
    //    stream receivers register with the connection waker and flush promptly.
    if opened_any {
        if let Poll::Ready(stop) = drain_inbound_and_untagged(cx, conn, untagged, bi_tx, uni_tx) {
            return Poll::Ready(stop);
        }
    }

    Poll::Pending
}

/// Bridges a bidirectional `yamux::Stream` to an independent `(ReadHalf, WriteHalf)` pair
/// via a single `copy_bidirectional` task so `yamux::Stream::poll_read` (which sends window
/// updates through `yamux::Stream`'s single-waker `mpsc::Sender`) can never clobber a
/// concurrent writer task's waker.
fn bridge_bi(
    stream: yamux::Stream,
    closed_rx: watch::Receiver<bool>,
    closed_err: Arc<Mutex<Option<String>>>,
    alive: Arc<ConnAlive>,
) -> (TcpSendStream, TcpRecvStream) {
    let (app, mut bridge) = tokio::io::duplex(256 * 1024);
    let mut task_closed = closed_rx.clone();
    let bi_err = Arc::new(Mutex::new(None));
    let task_bi_err = Arc::clone(&bi_err);
    tokio::spawn(async move {
        let mut ys = stream.compat();
        tokio::select! {
            res = tokio::io::copy_bidirectional(&mut ys, &mut bridge) => {
                if let Err(err) = res {
                    let mut slot = task_bi_err.lock().expect("bi_err");
                    if slot.is_none() {
                        *slot = Some(err.to_string());
                    }
                }
            }
            _ = wait_closed(&mut task_closed) => {}
        }
    });
    let (r, w) = tokio::io::split(app);
    (
        TcpSendStream {
            inner: Some(SendInner::Bi(w)),
            closed_rx,
            _alive: Arc::clone(&alive),
        },
        TcpRecvStream {
            inner: Some(RecvInner::Bi(r)),
            closed_err,
            bi_err: Some(bi_err),
            _alive: alive,
        },
    )
}

enum SendInner {
    Uni { stream: Compat<yamux::Stream>, permit: OwnedSemaphorePermit },
    Bi(WriteHalf<DuplexStream>),
}

pub struct TcpSendStream {
    inner: Option<SendInner>,
    closed_rx: watch::Receiver<bool>,
    _alive: Arc<ConnAlive>,
}

impl TcpSendStream {
    pub fn finish(&mut self) -> Result<(), TransportError> {
        if *self.closed_rx.borrow() {
            self.inner.take();
            return Err(TransportError::Closed);
        }
        match self.inner.take() {
            Some(SendInner::Uni { stream, permit }) => {
                let mut stream = stream.into_inner();
                let mut closed = self.closed_rx.clone();
                tokio::spawn(async move {
                    let _ = AsyncWriteExt::close(&mut stream).await;
                    let mut buf = [0u8; 1];
                    tokio::select! {
                        _ = AsyncReadExt::read(&mut stream, &mut buf) => {}
                        _ = wait_closed(&mut closed) => {}
                    }
                    drop((stream, permit));
                });
            }
            Some(SendInner::Bi(mut write)) => {
                tokio::spawn(async move {
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut write).await;
                });
            }
            None => {}
        }
        Ok(())
    }

    pub fn reset(&mut self) -> Result<(), TransportError> {
        self.inner.take();
        Ok(())
    }
}

impl AsyncWrite for TcpSendStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut().inner.as_mut() {
            Some(SendInner::Uni { stream, .. }) => Pin::new(stream).poll_write(cx, buf),
            Some(SendInner::Bi(w)) => Pin::new(w).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "stream finished"))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().inner.as_mut() {
            Some(SendInner::Uni { stream, .. }) => Pin::new(stream).poll_flush(cx),
            Some(SendInner::Bi(w)) => Pin::new(w).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().inner.as_mut() {
            Some(SendInner::Uni { stream, .. }) => Pin::new(stream).poll_shutdown(cx),
            Some(SendInner::Bi(w)) => Pin::new(w).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

enum RecvInner {
    Uni(Compat<yamux::Stream>),
    Bi(ReadHalf<DuplexStream>),
}

pub struct TcpRecvStream {
    inner: Option<RecvInner>,
    closed_err: Arc<Mutex<Option<String>>>,
    bi_err: Option<Arc<Mutex<Option<String>>>>,
    _alive: Arc<ConnAlive>,
}

impl TcpRecvStream {
    pub fn stop(&mut self) {
        self.inner.take();
    }

    fn close_reason(&self) -> Option<String> {
        if let Some(msg) = self.closed_err.lock().expect("closed_err").clone() {
            if !msg.is_empty() {
                return Some(msg);
            }
        }
        if let Some(bi_err) = &self.bi_err {
            if let Some(msg) = bi_err.lock().expect("bi_err").clone() {
                if !msg.is_empty() {
                    return Some(msg);
                }
            }
        }
        None
    }
}

impl AsyncRead for TcpRecvStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let had_space = buf.remaining() > 0;
        let before = buf.filled().len();
        let res = match this.inner.as_mut() {
            Some(RecvInner::Uni(s)) => Pin::new(s).poll_read(cx, buf),
            Some(RecvInner::Bi(r)) => Pin::new(r).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        };
        if matches!(res, Poll::Ready(Ok(()))) && had_space && buf.filled().len() == before {
            if let Some(msg) = this.close_reason() {
                return Poll::Ready(Err(io::Error::other(msg)));
            }
        }
        res
    }
}
