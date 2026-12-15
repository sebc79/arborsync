mod tcp;
mod tls;

use std::collections::HashMap;
use std::future::IntoFuture;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, EndpointConfig, TransportConfig, VarInt};
use rustls_pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub use tls::{PeerAllowlist, extract_peer_pubkey};

use crate::config::{MasterTransport, TransportKind};
use crate::protocol::{self, BulkHeader, FrameError, MAX_CONTROL_FRAME, ProtocolMessage};
use crate::transfer::{BulkSource, BulkTransfer, MAX_DELTA_BYTES, PreparedBulk};

/// Chunk size used when streaming a regular file over a bulk stream.
const STREAM_BULK_CHUNK: usize = 256 * 1024;
/// Buffer size used while copying incoming bulk chunks to a sink or stage file.
const COPY_BUF_SIZE: usize = 64 * 1024;
/// Read chunk size for control stream framing.
const CONTROL_READ_CHUNK: usize = 8192;
/// Capacity threshold above which an emptied control buffer shrinks back down.
const CONTROL_SHRINK_CAP: usize = 64 * 1024;

pub(crate) const MAX_IDLE_MS: u32 = 30_000;
pub(crate) const KEEP_ALIVE: Duration = Duration::from_secs(10);

fn session_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_idle_timeout(Some(VarInt::from_u32(MAX_IDLE_MS).into()));
    cfg.keep_alive_interval(Some(KEEP_ALIVE));
    Arc::new(cfg)
}

fn build_quic_server(
    addr: SocketAddr,
    secret: &[u8; 32],
    allowlist: PeerAllowlist,
) -> Result<Endpoint, TransportError> {
    let socket = UdpSocket::bind(addr)?;
    let tls_cfg = tls::server_config(secret, allowlist, tls::ALPN_QUIC)?;
    let crypto = QuicServerConfig::try_from(Arc::new(tls_cfg))
        .map_err(|err| TransportError::Tls(err.to_string()))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_cfg.transport_config(session_transport_config());
    let runtime = quinn::default_runtime()
        .ok_or_else(|| TransportError::Tls("no async runtime found".into()))?;
    Endpoint::new(EndpointConfig::default(), Some(server_cfg), socket, runtime)
        .map_err(TransportError::Bind)
}

fn build_quic_client(
    addr: SocketAddr,
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
) -> Result<Endpoint, TransportError> {
    let socket = UdpSocket::bind(addr)?;
    let tls_cfg = tls::client_config(secret, pinned_masters, tls::ALPN_QUIC)?;
    let crypto = QuicClientConfig::try_from(Arc::new(tls_cfg))
        .map_err(|err| TransportError::Tls(err.to_string()))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
    client_cfg.transport_config(session_transport_config());
    let runtime = quinn::default_runtime()
        .ok_or_else(|| TransportError::Tls("no async runtime found".into()))?;
    let mut ep = Endpoint::new(EndpointConfig::default(), None, socket, runtime)
        .map_err(TransportError::Bind)?;
    ep.set_default_client_config(client_cfg);
    Ok(ep)
}

fn map_quic_accept_err(err: quinn::ConnectionError) -> TransportError {
    if matches!(
        &err,
        quinn::ConnectionError::TransportError(te)
            if te.reason.contains("UnauthorizedPeerError")
                || te.reason.contains("unknown static key")
    ) {
        TransportError::UnauthorizedPeer
    } else {
        TransportError::Connect(err.to_string())
    }
}

fn verify_quic_alpn(conn: &quinn::Connection) -> Result<(), TransportError> {
    let proto = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|d| d.protocol);
    if proto.as_deref() == Some(tls::ALPN_QUIC) {
        Ok(())
    } else {
        conn.close(0u32.into(), b"alpn mismatch");
        Err(TransportError::Connect("ALPN protocol mismatch".into()))
    }
}

pub fn stream_err(err: impl std::error::Error) -> TransportError {
    let mut msg = err.to_string();
    let mut cur = err.source();
    while let Some(src) = cur {
        msg.push_str(": ");
        msg.push_str(&src.to_string());
        cur = src.source();
    }
    TransportError::Stream(msg)
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("bind: {0}")]
    Bind(#[from] io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("connect: {0}")]
    Connect(String),
    #[error("unknown static key")]
    UnauthorizedPeer,
    #[error("peer identity missing after TLS handshake")]
    MissingIdentity,
    #[error("peer static key is not 32 bytes")]
    BadPeerKey,
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("stream: {0}")]
    Stream(String),
    #[error("session closed")]
    Closed,
}

pub enum Listener {
    Quic(Endpoint),
    Tcp(tcp::TcpListenerEndpoint),
    Dual {
        quic: Endpoint,
        tcp: tcp::TcpListenerEndpoint,
    },
}

impl Listener {
    pub fn mode(&self) -> MasterTransport {
        match self {
            Self::Quic(_) => MasterTransport::Quic,
            Self::Tcp(_) => MasterTransport::Tcp,
            Self::Dual { .. } => MasterTransport::Both,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Quic(ep) => ep.local_addr(),
            Self::Tcp(ep) => ep.local_addr(),
            Self::Dual { tcp, .. } => tcp.local_addr(),
        }
    }

    pub async fn accept(&self) -> Option<Incoming> {
        match self {
            Self::Quic(ep) => ep.accept().await.map(|inc| Incoming::Quic(Box::new(inc))),
            Self::Tcp(ep) => ep.accept().await.map(Incoming::Tcp),
            Self::Dual { quic, tcp } => {
                tokio::select! {
                    inc = quic.accept() => inc.map(|i| Incoming::Quic(Box::new(i))),
                    inc = tcp.accept() => inc.map(Incoming::Tcp),
                }
            }
        }
    }

    pub fn close(&self, reason: &[u8]) {
        match self {
            Self::Quic(ep) => ep.close(0u32.into(), reason),
            Self::Tcp(ep) => ep.close(reason),
            Self::Dual { quic, tcp } => {
                quic.close(0u32.into(), reason);
                tcp.close(reason);
            }
        }
    }

    pub async fn wait_idle(&self) {
        match self {
            Self::Quic(ep) => ep.wait_idle().await,
            Self::Tcp(ep) => ep.wait_idle().await,
            Self::Dual { quic, tcp } => {
                tokio::join!(quic.wait_idle(), tcp.wait_idle());
            }
        }
    }
}

pub enum Incoming {
    Quic(Box<quinn::Incoming>),
    Tcp(tcp::TcpIncoming),
}

impl Incoming {
    pub fn remote_address(&self) -> SocketAddr {
        match self {
            Self::Quic(inc) => inc.remote_address(),
            Self::Tcp(inc) => inc.remote_address(),
        }
    }

    pub fn ignore(self) {
        match self {
            Self::Quic(inc) => inc.ignore(),
            Self::Tcp(inc) => inc.ignore(),
        }
    }

    pub async fn accept(self) -> Result<Connection, TransportError> {
        match self {
            Self::Quic(inc) => {
                let conn = (*inc).await.map_err(map_quic_accept_err)?;
                verify_quic_alpn(&conn)?;
                Ok(Connection::Quic(conn))
            }
            Self::Tcp(inc) => inc.accept().await.map(Connection::Tcp),
        }
    }
}

impl IntoFuture for Incoming {
    type Output = Result<Connection, TransportError>;
    type IntoFuture = Pin<Box<dyn std::future::Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.accept())
    }
}

#[derive(Clone)]
pub enum ClientEndpoint {
    Quic(Endpoint),
    Tcp(tcp::TcpClientEndpoint),
}

impl ClientEndpoint {
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Quic(_) => TransportKind::Quic,
            Self::Tcp(_) => TransportKind::Tcp,
        }
    }

    pub fn close(&self, reason: &[u8]) {
        match self {
            Self::Quic(ep) => ep.close(0u32.into(), reason),
            Self::Tcp(ep) => ep.close(reason),
        }
    }

    pub async fn wait_idle(&self) {
        match self {
            Self::Quic(ep) => ep.wait_idle().await,
            Self::Tcp(ep) => ep.wait_idle().await,
        }
    }
}

#[derive(Clone)]
pub enum Connection {
    Quic(quinn::Connection),
    Tcp(tcp::TcpConnection),
}

impl Connection {
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Quic(_) => TransportKind::Quic,
            Self::Tcp(_) => TransportKind::Tcp,
        }
    }

    pub fn stable_id(&self) -> u64 {
        match self {
            Self::Quic(conn) => conn.stable_id() as u64,
            Self::Tcp(conn) => conn.stable_id(),
        }
    }

    pub fn close(&self, reason: &[u8]) {
        match self {
            Self::Quic(conn) => conn.close(0u32.into(), reason),
            Self::Tcp(conn) => conn.close(reason),
        }
    }

    pub fn peer_public_key(&self) -> Result<[u8; 32], TransportError> {
        match self {
            Self::Quic(conn) => {
                let certs = conn
                    .peer_identity()
                    .ok_or(TransportError::MissingIdentity)?
                    .downcast::<Vec<CertificateDer<'static>>>()
                    .map_err(|_| TransportError::MissingIdentity)?;
                tls::extract_peer_pubkey(&certs).ok_or(TransportError::BadPeerKey)
            }
            Self::Tcp(conn) => Ok(conn.peer_public_key()),
        }
    }

    pub fn peer_static_key(&self) -> Result<[u8; 32], TransportError> {
        self.peer_public_key()
    }

    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        match self {
            Self::Quic(conn) => {
                let (send, recv) = conn.open_bi().await.map_err(stream_err)?;
                Ok((SendStream::Quic(send), RecvStream::Quic(recv)))
            }
            Self::Tcp(conn) => {
                let (send, recv) = conn.open_bi().await?;
                Ok((SendStream::Tcp(send), RecvStream::Tcp(recv)))
            }
        }
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), TransportError> {
        match self {
            Self::Quic(conn) => {
                let (send, recv) = conn.accept_bi().await.map_err(stream_err)?;
                Ok((SendStream::Quic(send), RecvStream::Quic(recv)))
            }
            Self::Tcp(conn) => {
                let (send, recv) = conn.accept_bi().await?;
                Ok((SendStream::Tcp(send), RecvStream::Tcp(recv)))
            }
        }
    }

    pub async fn open_uni(&self) -> Result<SendStream, TransportError> {
        match self {
            Self::Quic(conn) => conn
                .open_uni()
                .await
                .map(SendStream::Quic)
                .map_err(stream_err),
            Self::Tcp(conn) => conn.open_uni().await.map(SendStream::Tcp),
        }
    }

    pub async fn accept_uni(&self) -> Result<RecvStream, TransportError> {
        match self {
            Self::Quic(conn) => conn
                .accept_uni()
                .await
                .map(RecvStream::Quic)
                .map_err(stream_err),
            Self::Tcp(conn) => conn.accept_uni().await.map(RecvStream::Tcp),
        }
    }
}

pub enum SendStream {
    Quic(quinn::SendStream),
    Tcp(tcp::TcpSendStream),
}

impl SendStream {
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Quic(send) => send.write_all(buf).await.map_err(stream_err),
            Self::Tcp(send) => AsyncWriteExt::write_all(send, buf)
                .await
                .map_err(stream_err),
        }
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        match self {
            Self::Quic(send) => send.finish().map_err(stream_err),
            Self::Tcp(send) => send.finish(),
        }
    }

    pub fn reset(&mut self, code: u32) -> Result<(), TransportError> {
        match self {
            Self::Quic(send) => send.reset(code.into()).map_err(stream_err),
            Self::Tcp(send) => send.reset(),
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Quic(send) => AsyncWrite::poll_write(Pin::new(send), cx, buf),
            Self::Tcp(send) => AsyncWrite::poll_write(Pin::new(send), cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(send) => AsyncWrite::poll_flush(Pin::new(send), cx),
            Self::Tcp(send) => AsyncWrite::poll_flush(Pin::new(send), cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(send) => AsyncWrite::poll_shutdown(Pin::new(send), cx),
            Self::Tcp(send) => AsyncWrite::poll_shutdown(Pin::new(send), cx),
        }
    }
}

pub enum RecvStream {
    Quic(quinn::RecvStream),
    Tcp(tcp::TcpRecvStream),
}

impl RecvStream {
    pub fn stop(&mut self, code: u32) {
        match self {
            Self::Quic(recv) => {
                let _ = recv.stop(code.into());
            }
            Self::Tcp(recv) => recv.stop(),
        }
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Quic(recv) => Pin::new(recv).poll_read(cx, buf),
            Self::Tcp(recv) => Pin::new(recv).poll_read(cx, buf),
        }
    }
}

const DEFAULT_MAX_TRACKED_IPS: usize = 4096;
const ATTEMPT_PRUNE_EVERY: usize = 256;

pub struct AttemptLimiter {
    window: Duration,
    max: u32,
    max_tracked_ips: usize,
    hits: HashMap<IpAddr, Vec<Instant>>,
    last_prune: Option<Instant>,
    ops_since_prune: usize,
}

impl AttemptLimiter {
    pub fn new(max_per_window: u32) -> Self {
        Self::with_cap(max_per_window, DEFAULT_MAX_TRACKED_IPS)
    }

    pub fn with_cap(max_per_window: u32, max_tracked_ips: usize) -> Self {
        Self {
            window: Duration::from_secs(60),
            max: max_per_window,
            max_tracked_ips,
            hits: HashMap::new(),
            last_prune: None,
            ops_since_prune: 0,
        }
    }

    pub fn set_max(&mut self, max: u32) {
        self.max = max;
    }

    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.max == 0 {
            return false;
        }
        self.maybe_prune_all(now);
        self.prune_ip(ip, now);
        if let Some(hits) = self.hits.get_mut(&ip) {
            if hits.len() as u32 >= self.max {
                return false;
            }
            hits.push(now);
            return true;
        }
        if self.max_tracked_ips == 0 {
            return false;
        }
        if self.hits.len() >= self.max_tracked_ips {
            self.prune_all(now);
            if self.hits.len() >= self.max_tracked_ips {
                if let Some(evict) = self
                    .hits
                    .iter()
                    .min_by_key(|(_, times)| times.last().copied())
                    .map(|(&addr, _)| addr)
                {
                    self.hits.remove(&evict);
                }
            }
        }
        self.hits.insert(ip, vec![now]);
        true
    }

    fn prune_ip(&mut self, ip: IpAddr, now: Instant) {
        if let Some(hits) = self.hits.get_mut(&ip) {
            hits.retain(|t| now.saturating_duration_since(*t) < self.window);
            if hits.is_empty() {
                self.hits.remove(&ip);
            }
        }
    }

    fn maybe_prune_all(&mut self, now: Instant) {
        self.ops_since_prune += 1;
        let time_due = self
            .last_prune
            .is_none_or(|last| now.saturating_duration_since(last) >= self.window);
        if time_due || self.ops_since_prune >= ATTEMPT_PRUNE_EVERY {
            self.prune_all(now);
        }
    }

    fn prune_all(&mut self, now: Instant) {
        self.last_prune = Some(now);
        self.ops_since_prune = 0;
        self.hits.retain(|_, hits| {
            hits.retain(|t| now.saturating_duration_since(*t) < self.window);
            !hits.is_empty()
        });
    }

    pub fn limited(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.max == 0 {
            return true;
        }
        self.maybe_prune_all(now);
        self.prune_ip(ip, now);
        self.hits
            .get(&ip)
            .is_some_and(|hits| hits.len() as u32 >= self.max)
    }
}

fn bind_dual(
    addr: SocketAddr,
    secret: &[u8; 32],
    allowlist: PeerAllowlist,
) -> Result<Listener, TransportError> {
    if addr.port() != 0 {
        let tcp = tcp::TcpListenerEndpoint::bind(addr, secret, allowlist.clone())?;
        let quic = build_quic_server(addr, secret, allowlist)?;
        return Ok(Listener::Dual { quic, tcp });
    }
    const MAX_PORT_TRIES: usize = 16;
    let mut last_err = None;
    for _ in 0..MAX_PORT_TRIES {
        let tcp = tcp::TcpListenerEndpoint::bind(addr, secret, allowlist.clone())?;
        let bound = tcp.local_addr()?;
        match build_quic_server(bound, secret, allowlist.clone()) {
            Ok(quic) => return Ok(Listener::Dual { quic, tcp }),
            Err(TransportError::Bind(err)) if err.kind() == io::ErrorKind::AddrInUse => {
                last_err = Some(TransportError::Bind(err));
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        TransportError::Bind(io::Error::new(
            io::ErrorKind::AddrInUse,
            "could not bind matching TCP and UDP ephemeral port",
        ))
    }))
}

pub fn listen_with(
    mode: impl Into<MasterTransport>,
    addr: SocketAddr,
    secret: &[u8; 32],
    allowlist: PeerAllowlist,
) -> Result<Listener, TransportError> {
    match mode.into() {
        MasterTransport::Quic => Ok(Listener::Quic(build_quic_server(addr, secret, allowlist)?)),
        MasterTransport::Tcp => Ok(Listener::Tcp(tcp::TcpListenerEndpoint::bind(
            addr, secret, allowlist,
        )?)),
        MasterTransport::Both => bind_dual(addr, secret, allowlist),
    }
}

pub fn listen(
    addr: SocketAddr,
    secret: &[u8; 32],
    allowlist: PeerAllowlist,
) -> Result<Listener, TransportError> {
    listen_with(TransportKind::Quic, addr, secret, allowlist)
}

pub fn client_bind_addr(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

pub fn client_endpoint_with(
    kind: TransportKind,
    target: SocketAddr,
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
) -> Result<ClientEndpoint, TransportError> {
    match kind {
        TransportKind::Quic => Ok(ClientEndpoint::Quic(build_quic_client(
            client_bind_addr(target),
            secret,
            pinned_masters,
        )?)),
        TransportKind::Tcp => Ok(ClientEndpoint::Tcp(tcp::TcpClientEndpoint::new(
            secret,
            pinned_masters,
        )?)),
    }
}

pub fn client_endpoint(
    target: SocketAddr,
    secret: &[u8; 32],
    pinned_masters: &[[u8; 32]],
) -> Result<ClientEndpoint, TransportError> {
    client_endpoint_with(TransportKind::Quic, target, secret, pinned_masters)
}

pub async fn connect(
    endpoint: &ClientEndpoint,
    addr: SocketAddr,
) -> Result<Connection, TransportError> {
    match endpoint {
        ClientEndpoint::Quic(ep) => {
            let conn = ep
                .connect(addr, tls::TLS_SERVER_NAME)
                .map_err(|err| TransportError::Connect(err.to_string()))?
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            verify_quic_alpn(&conn)?;
            Ok(Connection::Quic(conn))
        }
        ClientEndpoint::Tcp(ep) => ep.connect(addr).await.map(Connection::Tcp),
    }
}

pub fn peer_static_key(conn: &Connection) -> Result<[u8; 32], TransportError> {
    conn.peer_public_key()
}

pub async fn open_control(conn: &Connection) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.open_bi().await?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn accept_control(
    conn: &Connection,
) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.accept_bi().await?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn write_frame(
    send: &mut SendStream,
    msg: &ProtocolMessage,
) -> Result<(), TransportError> {
    let bytes = match protocol::encode_control(msg) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::warn!("encode_control failed ({err}) for {}", control_summary(msg));
            return Err(TransportError::Frame(err));
        }
    };
    send.write_all(&bytes).await
}

pub async fn read_frame(recv: &mut ControlReader) -> Result<ProtocolMessage, TransportError> {
    recv.read_control().await
}

async fn write_bulk_bytes<W: AsyncWrite + Unpin>(
    send: &mut W,
    header: &BulkHeader,
    bytes: &[u8],
    chunk_size: usize,
) -> Result<(), TransportError> {
    if bytes.len() as u64 != header.size {
        return Err(TransportError::Frame(FrameError::BodySize {
            got: bytes.len() as u64,
            want: header.size,
        }));
    }
    let header_bytes = protocol::bulk_header_frame(header)?;
    send.write_all(&header_bytes).await.map_err(stream_err)?;
    for chunk in bytes.chunks(chunk_size) {
        send.write_all(&(chunk.len() as u32).to_be_bytes())
            .await
            .map_err(stream_err)?;
        send.write_all(chunk).await.map_err(stream_err)?;
    }
    Ok(())
}

pub async fn write_bulk(conn: &Connection, xfer: &BulkTransfer) -> Result<(), TransportError> {
    let mut send = conn.open_uni().await?;
    write_bulk_bytes(&mut send, &xfer.header, &xfer.body, protocol::MAX_BULK_CHUNK).await?;
    send.flush().await.map_err(stream_err)?;
    send.finish()
}

/// Stream a prepared bulk transfer (in-memory bytes or an open `File`) over a
/// new unidirectional bulk stream in bounded chunks.
pub async fn write_bulk_stream(
    conn: &Connection,
    prepared: PreparedBulk,
) -> Result<(), TransportError> {
    let mut send = conn.open_uni().await?;
    match write_bulk_stream_into(&mut send, prepared).await {
        Ok(()) => {
            send.flush().await.map_err(stream_err)?;
            send.finish()
        }
        Err(err) => {
            let _ = send.reset(0);
            Err(err)
        }
    }
}

async fn write_bulk_stream_into<W: AsyncWrite + Unpin>(
    send: &mut W,
    prepared: PreparedBulk,
) -> Result<(), TransportError> {
    let PreparedBulk { header, body } = prepared;
    match body {
        BulkSource::Bytes(bytes) => {
            write_bulk_bytes(send, &header, &bytes, STREAM_BULK_CHUNK).await
        }
        BulkSource::File(std_file) => {
            let header_bytes = protocol::bulk_header_frame(&header)?;
            send.write_all(&header_bytes).await.map_err(stream_err)?;
            let mut file = tokio::fs::File::from_std(std_file);
            let mut buf = vec![0u8; STREAM_BULK_CHUNK];
            let mut remaining = header.size;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                let n = file.read(&mut buf[..want]).await.map_err(stream_err)?;
                if n == 0 {
                    return Err(TransportError::Frame(FrameError::BodySize {
                        got: header.size - remaining,
                        want: header.size,
                    }));
                }
                send.write_all(&(n as u32).to_be_bytes())
                    .await
                    .map_err(stream_err)?;
                send.write_all(&buf[..n]).await.map_err(stream_err)?;
                remaining -= n as u64;
            }
            Ok(())
        }
    }
}

pub async fn accept_bulk(conn: &Connection) -> Result<(BulkHeader, Vec<u8>), TransportError> {
    let mut recv = conn.accept_uni().await?;
    read_bulk(&mut recv).await
}

/// Acquire a concurrency permit before accepting the next unidirectional bulk
/// stream. Cancel-safe: if dropped while waiting for `accept_uni`, the permit
/// is released immediately.
pub async fn accept_bulk_with_permit(
    conn: &Connection,
    sem: &Arc<tokio::sync::Semaphore>,
) -> Result<(RecvStream, tokio::sync::OwnedSemaphorePermit), TransportError> {
    let permit = sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| TransportError::Closed)?;
    let recv = conn.accept_uni().await?;
    Ok((recv, permit))
}

pub async fn read_bulk_header(recv: &mut RecvStream) -> Result<BulkHeader, TransportError> {
    read_bulk_header_from(recv).await
}

async fn read_bulk_header_from<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<BulkHeader, TransportError> {
    let mut len_bytes = [0u8; 4];
    recv.read_exact(&mut len_bytes).await.map_err(stream_err)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_CONTROL_FRAME {
        return Err(TransportError::Frame(FrameError::TooLarge));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(stream_err)?;
    protocol::decode_bulk_header_payload(&payload).map_err(TransportError::Frame)
}

struct SyncWriteAdapter<'a, W>(&'a mut W);

impl<W: std::io::Write> AsyncWrite for SyncWriteAdapter<'_, W> {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().0.write(buf))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().0.flush())
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().0.flush())
    }
}

/// Copy chunk frames into `dest`, using a fixed-size buffer and verifying clean
/// EOF on `recv` once `size` bytes have been read.
pub async fn copy_bulk_body(
    recv: &mut RecvStream,
    size: u64,
    dest: &mut impl std::io::Write,
) -> Result<(), TransportError> {
    copy_bulk_body_sync_from(recv, size, dest).await
}

async fn copy_bulk_body_sync_from<R: AsyncRead + Unpin>(
    recv: &mut R,
    size: u64,
    dest: &mut impl std::io::Write,
) -> Result<(), TransportError> {
    copy_bulk_body_async_from(recv, size, &mut SyncWriteAdapter(dest), None).await
}

/// Async variant of [`copy_bulk_body`] for `tokio::io::AsyncWrite` sinks such
/// as `tokio::fs::File` and `tokio::io::sink()`.
pub async fn copy_bulk_body_async(
    recv: &mut RecvStream,
    size: u64,
    dest: &mut (impl AsyncWrite + Unpin),
) -> Result<(), TransportError> {
    copy_bulk_body_async_from(recv, size, dest, None).await
}

async fn copy_bulk_body_async_from<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    recv: &mut R,
    size: u64,
    dest: &mut W,
    mut hash_stage: Option<&mut crate::apply::BulkStage>,
) -> Result<(), TransportError> {
    let mut got = 0u64;
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    while got < size {
        let mut chunk_len_bytes = [0u8; 4];
        recv.read_exact(&mut chunk_len_bytes)
            .await
            .map_err(stream_err)?;
        let n = protocol::chunk_len(u32::from_be_bytes(chunk_len_bytes))
            .map_err(TransportError::Frame)?;
        let end = got
            .checked_add(n as u64)
            .ok_or(TransportError::Frame(FrameError::BulkTooLarge))?;
        if end > size {
            return Err(TransportError::Frame(FrameError::BodySize {
                got: end,
                want: size,
            }));
        }
        let mut rem = n;
        while rem > 0 {
            let take = rem.min(buf.len());
            recv.read_exact(&mut buf[..take])
                .await
                .map_err(stream_err)?;
            dest.write_all(&buf[..take])
                .await
                .map_err(|err| TransportError::Stream(err.to_string()))?;
            if let Some(stage) = hash_stage.as_deref_mut() {
                stage.record_hashed_bytes(&buf[..take]);
            }
            rem -= take;
        }
        got = end;
    }
    expect_clean_eof_from(recv).await
}

async fn expect_clean_eof_from<R: AsyncRead + Unpin>(recv: &mut R) -> Result<(), TransportError> {
    let mut trailing = [0u8; 1];
    match recv.read(&mut trailing).await.map_err(stream_err)? {
        0 => Ok(()),
        _ => Err(TransportError::Frame(FrameError::TrailingBytes)),
    }
}

pub async fn read_bulk(recv: &mut RecvStream) -> Result<(BulkHeader, Vec<u8>), TransportError> {
    let header = read_bulk_header(recv).await?;
    let mut body = Vec::new();
    copy_bulk_body(recv, header.size, &mut body).await?;
    Ok((header, body))
}

pub async fn receive_bulk_outcome<K: Send + 'static>(
    recv: &mut RecvStream,
    size: u64,
    job: crate::apply::ApplyBulkJob<K>,
) -> Result<crate::apply::ApplyBulkOutcome<K>, TransportError> {
    receive_bulk_outcome_from(recv, size, job).await
}

async fn receive_bulk_outcome_from<K: Send + 'static, R: AsyncRead + Unpin>(
    recv: &mut R,
    size: u64,
    job: crate::apply::ApplyBulkJob<K>,
) -> Result<crate::apply::ApplyBulkOutcome<K>, TransportError> {
    let is_delta = job.is_delta();
    if is_delta && size > MAX_DELTA_BYTES {
        return Err(TransportError::Frame(FrameError::BulkTooLarge));
    }
    if job.is_symlink() && !is_delta && size <= crate::apply::MAX_INLINE_SYMLINK {
        let mut buf = Vec::with_capacity(size as usize);
        copy_bulk_body_sync_from(recv, size, &mut buf).await?;
        return Ok(job.complete_inline(buf));
    }
    let (job, stage_res) = tokio::task::spawn_blocking(move || {
        let stage = job.open_stage();
        (job, stage)
    })
    .await
    .map_err(|err| TransportError::Stream(format!("stage join: {err}")))?;
    let mut stage = stage_res.map_err(|err| TransportError::Stream(err.to_string()))?;
    let std_file = stage
        .take_file()
        .ok_or_else(|| TransportError::Stream("staged file missing".into()))?;
    let mut async_file = tokio::fs::File::from_std(std_file);
    let hash_sink = (!is_delta).then_some(&mut stage);
    copy_bulk_body_async_from(recv, size, &mut async_file, hash_sink).await?;
    async_file
        .flush()
        .await
        .map_err(|err| TransportError::Stream(err.to_string()))?;
    stage.put_file(async_file.into_std().await);
    tokio::task::spawn_blocking(move || {
        if is_delta {
            job.complete_delta_stage(stage)
        } else {
            job.complete_whole(stage)
        }
    })
    .await
    .map_err(|err| TransportError::Stream(format!("apply join: {err}")))
}

fn control_summary(msg: &ProtocolMessage) -> String {
    match msg {
        ProtocolMessage::DirListResponse {
            path,
            entries,
            more,
            after,
            ..
        } => format!(
            "DirListResponse path={} entries={} more={more} after={}",
            path.as_str(),
            entries.len(),
            after.as_ref().map(|name| name.as_str()).unwrap_or("-")
        ),
        ProtocolMessage::DirListRequest { path, after, .. } => format!(
            "DirListRequest path={} after={}",
            path.as_str(),
            after.as_ref().map(|name| name.as_str()).unwrap_or("-")
        ),
        ProtocolMessage::FileAnnounce { path, .. } => {
            format!("FileAnnounce path={}", path.as_str())
        }
        other => format!("{other:?}"),
    }
}

struct ControlBuffer {
    pending: Vec<u8>,
    pos: usize,
}

impl ControlBuffer {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            pos: 0,
        }
    }

    fn available(&self) -> usize {
        self.pending.len() - self.pos
    }

    fn compact_if_needed(&mut self) {
        if self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
            if self.pending.capacity() > CONTROL_SHRINK_CAP {
                self.pending.shrink_to(CONTROL_SHRINK_CAP);
            }
        } else if self.pos >= CONTROL_SHRINK_CAP && self.pos * 2 >= self.pending.len() {
            let rem = self.available();
            self.pending.copy_within(self.pos.., 0);
            self.pending.truncate(rem);
            self.pos = 0;
        }
    }

    async fn read_prefixed_with<R: AsyncRead + Unpin, T>(
        &mut self,
        stream: &mut R,
        decode: impl FnOnce(&[u8]) -> Result<T, FrameError>,
    ) -> Result<T, TransportError> {
        self.fill(stream, 4).await?;
        let header: [u8; 4] = self.pending[self.pos..self.pos + 4]
            .try_into()
            .expect("4 bytes");
        let len = u32::from_be_bytes(header) as usize;
        if len > MAX_CONTROL_FRAME {
            log::warn!(
                "incoming control length {len} exceeds 1 MiB (header {:02x} {:02x} {:02x} {:02x})",
                header[0],
                header[1],
                header[2],
                header[3]
            );
            return Err(TransportError::Frame(FrameError::TooLarge));
        }
        let total = 4 + len;
        self.fill(stream, total).await?;
        let res = decode(&self.pending[self.pos..self.pos + total]).map_err(TransportError::Frame);
        self.pos += total;
        self.compact_if_needed();
        res
    }

    #[cfg(test)]
    async fn read_prefixed<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
    ) -> Result<Vec<u8>, TransportError> {
        self.read_prefixed_with(stream, |frame| Ok(frame.to_vec()))
            .await
    }

    async fn fill<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        need: usize,
    ) -> Result<(), TransportError> {
        if self.available() >= need {
            return Ok(());
        }
        if self.pos > 0 {
            let rem = self.available();
            if rem == 0 {
                self.pending.clear();
            } else {
                self.pending.copy_within(self.pos.., 0);
                self.pending.truncate(rem);
            }
            self.pos = 0;
        }
        if need > self.pending.capacity() {
            self.pending.reserve(need - self.pending.len());
        }
        while self.available() < need {
            let mut buf = [0u8; CONTROL_READ_CHUNK];
            match stream.read(&mut buf).await.map_err(stream_err)? {
                0 => return Err(TransportError::Closed),
                n => self.pending.extend_from_slice(&buf[..n]),
            }
        }
        Ok(())
    }
}

pub struct ControlReader {
    stream: RecvStream,
    buf: ControlBuffer,
}

impl ControlReader {
    fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buf: ControlBuffer::new(),
        }
    }

    async fn read_control(&mut self) -> Result<ProtocolMessage, TransportError> {
        self.buf
            .read_prefixed_with(&mut self.stream, |frame| {
                protocol::decode_control(frame).map(|(msg, _)| msg)
            })
            .await
    }
}

#[cfg(test)]
mod attempt_limiter_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use super::{AttemptLimiter, client_bind_addr};

    #[test]
    fn drops_an_address_once_its_hits_leave_the_window() {
        let mut limiter = AttemptLimiter::new(2);
        let idle = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();
        assert!(limiter.allow(idle, t0));
        assert_eq!(limiter.hits.len(), 1);
        let later = t0 + Duration::from_secs(60);
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert!(limiter.allow(other, later));
        assert!(!limiter.hits.contains_key(&idle));
        assert_eq!(limiter.hits.len(), 1);
        assert!(!limiter.limited(idle, later));
    }

    #[test]
    fn zero_max_always_limits_and_denies() {
        let mut limiter = AttemptLimiter::new(0);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let t0 = Instant::now();
        assert!(limiter.limited(ip, t0));
        assert!(!limiter.allow(ip, t0));
        assert!(limiter.hits.is_empty());

        limiter.set_max(2);
        assert!(!limiter.limited(ip, t0));
        assert!(limiter.allow(ip, t0));
        limiter.set_max(0);
        assert!(limiter.limited(ip, t0));
    }

    #[test]
    fn ip_table_stays_bounded_at_cap_and_evicts_expired_first() {
        let cap = 4;
        let mut limiter = AttemptLimiter::with_cap(5, cap);
        let t0 = Instant::now();

        let expired_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let expired_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert!(limiter.allow(expired_a, t0));
        assert!(limiter.allow(expired_b, t0));

        let t_mid = t0 + Duration::from_secs(40);
        let active_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let active_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        assert!(limiter.allow(active_a, t_mid));
        assert!(limiter.allow(active_b, t_mid));
        assert_eq!(limiter.hits.len(), cap);

        // At t0 + 61s, expired_a and expired_b have left the window while active_a/b remain.
        let t_later = t0 + Duration::from_secs(61);
        let newcomer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert!(limiter.allow(newcomer, t_later));
        assert!(!limiter.hits.contains_key(&expired_a));
        assert!(!limiter.hits.contains_key(&expired_b));
        assert!(limiter.hits.contains_key(&active_a));
        assert!(limiter.hits.contains_key(&active_b));
        assert!(limiter.hits.contains_key(&newcomer));

        // Flooding many distinct active IPs within the same window never exceeds cap.
        for octet in 10u8..60u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, octet));
            assert!(limiter.allow(ip, t_later + Duration::from_millis(u64::from(octet))));
            assert!(
                limiter.hits.len() <= cap,
                "tracked IPs {} exceeded cap {cap}",
                limiter.hits.len()
            );
        }
    }

    #[test]
    fn client_bind_addr_matches_target_address_family() {
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
        assert_eq!(
            client_bind_addr(v4),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        );

        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 4433));
        assert_eq!(
            client_bind_addr(v6),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        );
    }

    #[tokio::test]
    async fn bulk_reader_rejects_trailing_bytes_in_header_and_after_body() {
        use super::{TransportError, copy_bulk_body_sync_from, read_bulk_header_from};
        use crate::meta::hash_bytes;
        use crate::path::CanonicalPath;
        use crate::protocol::{BulkEncoding, BulkHeader, FrameError};

        let header = BulkHeader {
            path: CanonicalPath::parse("/src/trail.txt").unwrap(),
            checkout_id: "src".into(),
            want_hash: hash_bytes(b"hello"),
            encoding: BulkEncoding::Whole,
            size: 5,
        };

        // Trailing byte inside the bulk header length prefix.
        let mut bad_payload =
            bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        bad_payload.push(0x99);
        let mut bad_hdr = (bad_payload.len() as u32).to_be_bytes().to_vec();
        bad_hdr.extend_from_slice(&bad_payload);
        let mut cursor = std::io::Cursor::new(bad_hdr);
        assert!(matches!(
            read_bulk_header_from(&mut cursor).await,
            Err(TransportError::Frame(FrameError::TrailingBytes))
        ));

        // Clean body with exact EOF succeeds; trailing byte after body fails.
        let mut good_body = 5u32.to_be_bytes().to_vec();
        good_body.extend_from_slice(b"hello");
        let mut out = Vec::new();
        copy_bulk_body_sync_from(&mut std::io::Cursor::new(good_body.clone()), 5, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"hello");

        let mut trailing_body = good_body;
        trailing_body.push(0xFF);
        let mut out2 = Vec::new();
        assert!(matches!(
            copy_bulk_body_sync_from(&mut std::io::Cursor::new(trailing_body), 5, &mut out2).await,
            Err(TransportError::Frame(FrameError::TrailingBytes))
        ));
    }

    #[tokio::test]
    async fn streaming_whole_send_and_delta_staging_roundtrip_without_sockets() {
        use super::{
            TransportError, copy_bulk_body_sync_from, read_bulk_header_from,
            receive_bulk_outcome_from, write_bulk_stream_into,
        };
        use crate::apply::{ApplyBulkJob, ApplyBulkOutcome};
        use crate::meta::hash_bytes;
        use crate::path::CanonicalPath;
        use crate::protocol::{BulkEncoding, BulkHeader, FrameError, encode_bulk};
        use crate::transfer::{
            BulkSource, MAX_DELTA_BYTES, MIN_DELTA_BASIS, PreparedFulfill, fulfill,
            prepare_fulfill_host, signature_bytes,
        };

        let dir = tempfile::tempdir().unwrap();
        // 1. Streaming Whole from a multi-chunk regular file produces identical bytes & hash.
        let body: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        let want_hash = hash_bytes(&body);
        let file_path = dir.path().join("big.bin");
        std::fs::write(&file_path, &body).unwrap();

        let prepared = match prepare_fulfill_host(
            "src".into(),
            CanonicalPath::parse("/src/big.bin").unwrap(),
            want_hash,
            &[],
            &file_path,
        )
        .unwrap()
        {
            PreparedFulfill::Bulk(p) => p,
            PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
        };
        assert_eq!(prepared.header.encoding, BulkEncoding::Whole);
        assert!(matches!(prepared.body, BulkSource::File(_)));

        let mut wire = Vec::new();
        write_bulk_stream_into(&mut wire, prepared).await.unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        let hdr = read_bulk_header_from(&mut cursor).await.unwrap();
        let mut got = Vec::new();
        copy_bulk_body_sync_from(&mut cursor, hdr.size, &mut got)
            .await
            .unwrap();
        assert_eq!(got, body);
        assert_eq!(hash_bytes(&got), want_hash);

        // 2. Delta staging via temp file reconstructs exact bytes and rejects oversized delta.
        let basis = vec![b'a'; (MIN_DELTA_BASIS as usize) * 2];
        let basis_path = dir.path().join("delta.bin");
        std::fs::write(&basis_path, &basis).unwrap();
        let mut next = basis.clone();
        next[42] = b'Z';
        let next_hash = hash_bytes(&next);
        let sig = signature_bytes(&basis).unwrap();
        let delta_xfer = fulfill(
            "src",
            CanonicalPath::parse("/src/delta.bin").unwrap(),
            next_hash,
            &next,
            &sig,
        )
        .unwrap();
        assert_eq!(delta_xfer.header.encoding, BulkEncoding::Delta);

        // Oversized delta rejected before allocating or reading.
        let huge_hdr = BulkHeader {
            size: MAX_DELTA_BYTES + 1,
            ..delta_xfer.header.clone()
        };
        let huge_job = ApplyBulkJob::prepare(
            "huge",
            &huge_hdr,
            crate::meta::EntryKind::File,
            dir.path().to_path_buf(),
            &basis_path,
            false,
        )
        .unwrap();
        assert!(matches!(
            receive_bulk_outcome_from(
                &mut std::io::Cursor::new(Vec::<u8>::new()),
                huge_hdr.size,
                huge_job,
            )
            .await,
            Err(TransportError::Frame(FrameError::BulkTooLarge))
        ));

        // Valid delta staged through .arborsync-tmp reconstructs cleanly.
        let valid_job = ApplyBulkJob::prepare(
            "ok",
            &delta_xfer.header,
            crate::meta::EntryKind::File,
            dir.path().to_path_buf(),
            &basis_path,
            false,
        )
        .unwrap();
        let frame = encode_bulk(&delta_xfer.header, &delta_xfer.body).unwrap();
        let mut frame_cursor = std::io::Cursor::new(frame);
        let read_hdr = read_bulk_header_from(&mut frame_cursor).await.unwrap();
        match receive_bulk_outcome_from(&mut frame_cursor, read_hdr.size, valid_job)
            .await
            .unwrap()
        {
            ApplyBulkOutcome::Ready { verified, .. } => {
                assert_eq!(verified.read_bytes().unwrap(), next);
            }
            ApplyBulkOutcome::Failed { .. } => panic!("expected Ready delta outcome"),
        }

        // Whole-file async receive stream-hashes incrementally without post-fsync re-read.
        let whole_hdr = BulkHeader {
            path: CanonicalPath::parse("/src/stream.bin").unwrap(),
            checkout_id: "src".into(),
            want_hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        let whole_job = ApplyBulkJob::prepare(
            "whole",
            &whole_hdr,
            crate::meta::EntryKind::File,
            dir.path().to_path_buf(),
            &dir.path().join("stream.bin"),
            false,
        )
        .unwrap();
        let whole_frame = encode_bulk(&whole_hdr, &body).unwrap();
        let mut whole_cursor = std::io::Cursor::new(whole_frame);
        let whole_read_hdr = read_bulk_header_from(&mut whole_cursor).await.unwrap();
        match receive_bulk_outcome_from(&mut whole_cursor, whole_read_hdr.size, whole_job)
            .await
            .unwrap()
        {
            ApplyBulkOutcome::Ready { verified, .. } => {
                assert_eq!(verified.len(), body.len() as u64);
                assert_eq!(verified.read_bytes().unwrap(), body);
            }
            ApplyBulkOutcome::Failed { .. } => panic!("expected Ready whole outcome"),
        }
    }

    #[tokio::test]
    async fn control_buffer_reads_multiple_frames_with_cursor_and_shrinks_after_large_frame() {
        use super::{CONTROL_SHRINK_CAP, ControlBuffer};
        use crate::protocol::{ProtocolMessage, decode_control, encode_control};

        // 1. Multiple small frames coalesced in a single buffer advance `pos` without shifting.
        let mut stream_bytes = Vec::new();
        let msgs: Vec<ProtocolMessage> = (0..12)
            .map(|i| ProtocolMessage::Disconnect {
                reason: format!("msg-{i}"),
            })
            .collect();
        for msg in &msgs {
            stream_bytes.extend_from_slice(&encode_control(msg).unwrap());
        }
        let mut reader = ControlBuffer::new();
        let mut cursor = std::io::Cursor::new(stream_bytes);
        for (i, expected) in msgs.iter().enumerate() {
            let raw = reader.read_prefixed(&mut cursor).await.unwrap();
            assert_eq!(decode_control(&raw).unwrap().0, *expected);
            if i + 1 < msgs.len() {
                assert!(
                    reader.pos > 0,
                    "cursor should advance without draining on frame {i}"
                );
            }
        }
        assert_eq!(reader.pos, 0, "consumed buffer must reset cursor");
        assert!(reader.pending.is_empty());

        // 2. Large frame expands buffer, then shrinks back to CONTROL_SHRINK_CAP once consumed.
        let big = ProtocolMessage::Disconnect {
            reason: "L".repeat(256 * 1024),
        };
        let small = ProtocolMessage::Disconnect {
            reason: "after-big".into(),
        };
        let mut wire = encode_control(&big).unwrap();
        wire.extend_from_slice(&encode_control(&small).unwrap());
        let mut cursor = std::io::Cursor::new(wire);

        let got_big = reader
            .read_prefixed_with(&mut cursor, |buf| decode_control(buf).map(|(m, _)| m))
            .await
            .unwrap();
        assert_eq!(got_big, big);
        let got_small = reader
            .read_prefixed_with(&mut cursor, |buf| decode_control(buf).map(|(m, _)| m))
            .await
            .unwrap();
        assert_eq!(got_small, small);
        assert_eq!(reader.pos, 0);
        assert!(reader.pending.is_empty());
        assert!(
            reader.pending.capacity() <= CONTROL_SHRINK_CAP,
            "capacity {} should shrink to <= {}",
            reader.pending.capacity(),
            CONTROL_SHRINK_CAP
        );
    }
}
