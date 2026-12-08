use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use quinn_hyphae::helper::{hyphae_client_endpoint, hyphae_server_endpoint};
use quinn_hyphae::{HandshakeBuilder, HyphaePeerIdentity, RustCryptoBackend};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::peers;
use crate::protocol::{
    self, BulkHeader, FrameError, MAX_CONTROL_FRAME, PROTOCOL_PREAMBLE, ProtocolMessage,
};
use crate::transfer::{BulkSource, BulkTransfer, MAX_DELTA_BYTES, PreparedBulk};

/// Chunk size used when streaming a regular file over a QUIC bulk stream.
const STREAM_BULK_CHUNK: usize = 256 * 1024;
/// Buffer size used while copying incoming bulk chunks to a sink or stage file.
const COPY_BUF_SIZE: usize = 64 * 1024;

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

pub fn client_bind_addr(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

pub fn client_endpoint(target: SocketAddr, secret: &[u8; 32]) -> Result<Endpoint, TransportError> {
    build_endpoint(client_bind_addr(target), secret, false)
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

/// Stream a prepared bulk transfer (in-memory bytes or an open `File`) over a
/// new unidirectional QUIC stream in bounded chunks.
pub async fn write_bulk_stream(
    conn: &Connection,
    prepared: PreparedBulk,
) -> Result<(), TransportError> {
    let mut send = conn.open_uni().await.map_err(stream_err)?;
    match write_bulk_stream_into(&mut send, prepared).await {
        Ok(()) => {
            send.finish().map_err(stream_err)?;
            Ok(())
        }
        Err(err) => {
            let _ = send.reset(0u32.into());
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
            if bytes.len() as u64 != header.size {
                return Err(TransportError::Frame(FrameError::BodySize {
                    got: bytes.len() as u64,
                    want: header.size,
                }));
            }
            let header_bytes = protocol::bulk_header_frame(&header)?;
            send.write_all(&header_bytes).await.map_err(stream_err)?;
            for chunk in bytes.chunks(STREAM_BULK_CHUNK) {
                send.write_all(&(chunk.len() as u32).to_be_bytes())
                    .await
                    .map_err(stream_err)?;
                send.write_all(chunk).await.map_err(stream_err)?;
            }
            Ok(())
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
    let mut recv = conn.accept_uni().await.map_err(stream_err)?;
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
    let recv = conn.accept_uni().await.map_err(stream_err)?;
    Ok((recv, permit))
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
                .map_err(|err| TransportError::Stream(err.to_string()))?;
            rem -= take;
        }
        got = end;
    }
    expect_clean_eof_from(recv).await
}

/// Async variant of [`copy_bulk_body`] for `tokio::io::AsyncWrite` sinks such
/// as `tokio::fs::File` and `tokio::io::sink()`.
pub async fn copy_bulk_body_async(
    recv: &mut RecvStream,
    size: u64,
    dest: &mut (impl AsyncWrite + Unpin),
) -> Result<(), TransportError> {
    copy_bulk_body_async_from(recv, size, dest).await
}

async fn copy_bulk_body_async_from<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    recv: &mut R,
    size: u64,
    dest: &mut W,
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
    copy_bulk_body_async_from(recv, size, &mut async_file).await?;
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
        use crate::meta::hash_bytes;
        use crate::path::CanonicalPath;
        use crate::protocol::{BulkEncoding, BulkHeader, FrameError};
        use super::{
            TransportError, copy_bulk_body_sync_from, read_bulk_header_from,
        };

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
        use crate::apply::{ApplyBulkJob, ApplyBulkOutcome};
        use crate::meta::hash_bytes;
        use crate::path::CanonicalPath;
        use crate::protocol::{BulkEncoding, BulkHeader, FrameError, encode_bulk};
        use crate::transfer::{
            BulkSource, MAX_DELTA_BYTES, MIN_DELTA_BASIS, PreparedFulfill, fulfill,
            prepare_fulfill_host, signature_bytes,
        };
        use super::{
            TransportError, copy_bulk_body_sync_from, read_bulk_header_from,
            receive_bulk_outcome_from, write_bulk_stream_into,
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
    }
}
