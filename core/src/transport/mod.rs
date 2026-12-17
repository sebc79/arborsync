mod framing;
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
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub use framing::{
    ControlReader, accept_bulk_with_permit, accept_control, copy_bulk_body_async, open_control,
    read_bulk_header, read_frame, receive_bulk_outcome, write_bulk_stream, write_frame,
};
#[cfg(any(test, feature = "test-support"))]
pub use framing::{accept_bulk, read_bulk, write_bulk};
pub use tcp::TCP_MAX_OUTBOUND_UNI;
pub use tls::{PeerAllowlist, extract_peer_pubkey};

use crate::config::{MasterTransport, TransportKind};
use crate::protocol::FrameError;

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
}
