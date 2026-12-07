use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use quinn_hyphae::helper::{hyphae_client_endpoint, hyphae_server_endpoint};
use quinn_hyphae::{HandshakeBuilder, HyphaePeerIdentity, RustCryptoBackend};

use crate::peers;
use crate::protocol::{
    self, BulkHeader, FrameError, MAX_CONTROL_FRAME, PROTOCOL_PREAMBLE, ProtocolMessage,
};
use crate::transfer::BulkTransfer;

pub use crate::peers::SessionFrame;

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

const MAX_IDLE_MS: u32 = 30_000;
const KEEP_ALIVE: Duration = Duration::from_secs(10);

fn session_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_idle_timeout(Some(VarInt::from_u32(MAX_IDLE_MS).into()));
    cfg.keep_alive_interval(Some(KEEP_ALIVE));
    Arc::new(cfg)
}

fn build_endpoint(
    addr: SocketAddr,
    secret: &[u8; 32],
    server: bool,
) -> Result<Endpoint, TransportError> {
    let socket = UdpSocket::bind(addr)?;
    let config = HandshakeBuilder::new(NOISE_PATTERN)
        .with_static_key(secret)
        .with_prologue(PROTOCOL_PREAMBLE)
        .build(RustCryptoBackend)
        .map_err(|err| TransportError::Hyphae(err.to_string()))?;
    let res = if server {
        hyphae_server_endpoint(config, Some(session_transport_config()), socket)
    } else {
        hyphae_client_endpoint(config, Some(session_transport_config()), socket)
    };
    res.map_err(|err| TransportError::Hyphae(err.to_string()))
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
    #[error("udp bind: {0}")]
    Bind(#[from] io::Error),
    #[error("hyphae: {0}")]
    Hyphae(String),
    #[error("connect: {0}")]
    Connect(String),
    #[error("peer identity missing after XX")]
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

pub struct AttemptLimiter {
    window: Duration,
    max: u32,
    hits: HashMap<IpAddr, Vec<Instant>>,
}

impl AttemptLimiter {
    pub fn new(max_per_window: u32) -> Self {
        Self {
            window: Duration::from_secs(60),
            max: max_per_window,
            hits: HashMap::new(),
        }
    }

    pub fn set_max(&mut self, max: u32) {
        self.max = max;
    }

    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.prune(now);
        if self.max == 0 {
            return false;
        }
        let hits = self.hits.entry(ip).or_default();
        if hits.len() as u32 >= self.max {
            return false;
        }
        hits.push(now);
        true
    }

    fn prune(&mut self, now: Instant) {
        self.hits.retain(|_, hits| {
            hits.retain(|t| now.duration_since(*t) < self.window);
            !hits.is_empty()
        });
    }

    pub fn limited(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.prune(now);
        self.hits
            .get(&ip)
            .is_some_and(|hits| hits.len() as u32 >= self.max)
    }
}

pub fn listen(addr: SocketAddr, secret: &[u8; 32]) -> Result<Endpoint, TransportError> {
    build_endpoint(addr, secret, true)
}

pub fn client_endpoint(secret: &[u8; 32]) -> Result<Endpoint, TransportError> {
    build_endpoint(SocketAddr::from(([0, 0, 0, 0], 0)), secret, false)
}

pub async fn connect(endpoint: &Endpoint, addr: SocketAddr) -> Result<Connection, TransportError> {
    endpoint
        .connect(addr, "")
        .map_err(|err| TransportError::Connect(err.to_string()))?
        .await
        .map_err(|err| TransportError::Connect(err.to_string()))
}

pub fn peer_static_key(conn: &Connection) -> Result<[u8; 32], TransportError> {
    let identity = conn
        .peer_identity()
        .ok_or(TransportError::MissingIdentity)?
        .downcast::<HyphaePeerIdentity>()
        .map_err(|_| TransportError::MissingIdentity)?;
    let raw = identity
        .remote_public
        .ok_or(TransportError::MissingIdentity)?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| TransportError::BadPeerKey)
}

pub async fn open_control(conn: &Connection) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.open_bi().await.map_err(stream_err)?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn accept_control(
    conn: &Connection,
) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.accept_bi().await.map_err(stream_err)?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn write_frame(send: &mut SendStream, frame: &SessionFrame) -> Result<(), TransportError> {
    let bytes = match peers::encode_session(frame) {
        Ok(bytes) => bytes,
        Err(err) => {
            if let SessionFrame::File(msg) = frame {
                log::warn!("encode_control failed ({err}) for {}", control_summary(msg));
            }
            return Err(TransportError::Frame(err));
        }
    };
    send.write_all(&bytes).await.map_err(stream_err)
}

pub async fn read_frame(recv: &mut ControlReader) -> Result<SessionFrame, TransportError> {
    let frame = recv.read_prefixed().await?;
    peers::decode_session(&frame).map_err(TransportError::Frame)
}

pub async fn write_bulk(conn: &Connection, xfer: &BulkTransfer) -> Result<(), TransportError> {
    if xfer.body.len() as u64 != xfer.header.size {
        return Err(TransportError::Frame(FrameError::BodySize {
            got: xfer.body.len() as u64,
            want: xfer.header.size,
        }));
    }
    let header = protocol::bulk_header_frame(&xfer.header)?;
    let mut send = conn.open_uni().await.map_err(stream_err)?;
    send.write_all(&header).await.map_err(stream_err)?;
    for chunk in xfer.body.chunks(protocol::MAX_BULK_CHUNK) {
        send.write_all(&(chunk.len() as u32).to_be_bytes())
            .await
            .map_err(stream_err)?;
        send.write_all(chunk).await.map_err(stream_err)?;
    }
    send.finish().map_err(stream_err)?;
    Ok(())
}

pub async fn accept_bulk(conn: &Connection) -> Result<(BulkHeader, Vec<u8>), TransportError> {
    let mut recv = conn.accept_uni().await.map_err(stream_err)?;
    read_bulk(&mut recv).await
}

/// Diagnostics beside the session, never inside it. `false` means the peer
/// cannot take this frame, which is a missing measurement and not an error.
pub fn send_datagram(conn: &Connection, bytes: &[u8]) -> bool {
    if conn.max_datagram_size().is_none_or(|max| max < bytes.len()) {
        return false;
    }
    conn.send_datagram(bytes.to_vec().into()).is_ok()
}

/// Pends forever when datagrams fail or close, so a `select!` arm stays inert.
pub async fn recv_datagram(conn: &Connection) -> Vec<u8> {
    match conn.read_datagram().await {
        Ok(frame) => frame.to_vec(),
        Err(_) => std::future::pending().await,
    }
}

pub async fn read_bulk_header(recv: &mut RecvStream) -> Result<BulkHeader, TransportError> {
    let mut len_bytes = [0u8; 4];
    recv.read_exact(&mut len_bytes).await.map_err(stream_err)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_CONTROL_FRAME {
        return Err(TransportError::Frame(FrameError::TooLarge));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(stream_err)?;
    let (header, _): (BulkHeader, usize) =
        bincode::serde::decode_from_slice(&payload, bincode::config::standard())
            .map_err(|err| TransportError::Frame(FrameError::Bincode(err.to_string())))?;
    Ok(header)
}

/// Copy chunk frames into `dest`, reusing one buffer capped at the chunk size.
pub async fn copy_bulk_body(
    recv: &mut RecvStream,
    size: u64,
    dest: &mut impl std::io::Write,
) -> Result<(), TransportError> {
    let mut got = 0u64;
    let mut chunk = Vec::new();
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
        chunk.resize(n, 0);
        recv.read_exact(&mut chunk[..n]).await.map_err(stream_err)?;
        dest.write_all(&chunk[..n])
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        got = end;
    }
    Ok(())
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
    if job.is_delta() {
        let mut body = Vec::new();
        copy_bulk_body(recv, size, &mut body).await?;
        tokio::task::spawn_blocking(move || job.complete_delta(body))
            .await
            .map_err(|err| TransportError::Stream(format!("apply join: {err}")))
    } else {
        let mut stage = job
            .open_stage()
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        copy_bulk_body(recv, size, &mut stage).await?;
        tokio::task::spawn_blocking(move || job.complete_whole(stage))
            .await
            .map_err(|err| TransportError::Stream(format!("apply join: {err}")))
    }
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

pub struct ControlReader {
    stream: RecvStream,
    pending: Vec<u8>,
}

impl ControlReader {
    fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    async fn read_prefixed(&mut self) -> Result<Vec<u8>, TransportError> {
        self.fill(4).await?;
        let header: [u8; 4] = self.pending[..4].try_into().expect("4 bytes");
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
        self.fill(4 + len).await?;
        Ok(self.pending.drain(..4 + len).collect())
    }

    async fn fill(&mut self, need: usize) -> Result<(), TransportError> {
        while self.pending.len() < need {
            let mut buf = [0u8; 8192];
            match self.stream.read(&mut buf).await.map_err(stream_err)? {
                None | Some(0) => return Err(TransportError::Closed),
                Some(n) => self.pending.extend_from_slice(&buf[..n]),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod attempt_limiter_tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::AttemptLimiter;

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
}
