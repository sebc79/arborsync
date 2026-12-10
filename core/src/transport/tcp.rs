use std::collections::{HashMap, VecDeque};
use std::future::IntoFuture;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use hyphae_handshake::crypto::backends::rustcrypto::RustCryptoBackend;
use hyphae_handshake::crypto::{
    CryptoBackend, HYPHAE_AEAD_TAG_LEN, NoiseHandshake, SecretKeySetup, SymmetricKey,
    TransportCrypto,
};
use hyphae_handshake::handshake::HYPHAE_KEY_ASK_LABEL;
use rand_core::OsRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};

use super::{KEEP_ALIVE, MAX_IDLE_MS, NOISE_PATTERN, TransportError};
use crate::protocol::PROTOCOL_PREAMBLE;

/// Domain separation label hashed into the Noise XX prologue alongside
/// `PROTOCOL_PREAMBLE` so TCP handshakes cannot be cross-replayed with QUIC.
const TCP_PROLOGUE: &[u8] = b"arborsync-tcp-v1";
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const GOAWAY_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);

const MAX_TCP_DATAGRAM: usize = 1200;
const MAX_DATA_CHUNK: usize = 32 * 1024;
const CONTROL_STREAM_WINDOW: usize = 2 * 1024 * 1024;
const BULK_STREAM_WINDOW: usize = 1024 * 1024;
const CONTROL_SEND_BUF_CAP: usize = 2 * 1024 * 1024;
const BULK_SEND_BUF_CAP: usize = 256 * 1024;
const MAX_INBOUND_UNI_STREAMS: usize = 256;
const MAX_DATAGRAM_QUEUE: usize = 16;
const MAX_GOAWAY_REASON: usize = 256;

/// 1-byte frame type + 4-byte stream id + payload.
const MUX_HEADER_LEN: usize = 5;
const MAX_MUX_FRAME: usize = MUX_HEADER_LEN + MAX_DATA_CHUNK;

const FRAME_OPEN_CONTROL: u8 = 1;
const FRAME_OPEN_UNI: u8 = 2;
const FRAME_DATA: u8 = 3;
const FRAME_FIN: u8 = 4;
const FRAME_RESET: u8 = 5;
const FRAME_WINDOW_UPDATE: u8 = 6;
const FRAME_DATAGRAM: u8 = 7;
const FRAME_PING: u8 = 8;
const FRAME_PONG: u8 = 9;
const FRAME_GOAWAY: u8 = 10;
const FRAME_STOP_SENDING: u8 = 11;
const FRAME_STREAM_CREDITS: u8 = 12;

/// High-bit tagged so TCP `stable_id()` values never collide with Quinn's low
/// sequential connection IDs.
static NEXT_TCP_CONN_ID: AtomicU64 = AtomicU64::new(1);

fn next_tcp_stable_id() -> u64 {
    (1u64 << 63) | NEXT_TCP_CONN_ID.fetch_add(1, Ordering::Relaxed)
}

fn hyphae_err(err: impl std::fmt::Display) -> TransportError {
    TransportError::Hyphae(err.to_string())
}

#[derive(Default)]
struct ActiveConns {
    count: AtomicUsize,
    zero: Notify,
}

impl ActiveConns {
    fn track(self: &Arc<Self>) -> ActiveConnGuard {
        self.count.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard {
            tracker: Arc::clone(self),
        }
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

struct ActiveConnGuard {
    tracker: Arc<ActiveConns>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.tracker.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.zero.notify_waiters();
        }
    }
}

#[derive(Clone)]
struct SecretBox(Arc<SymmetricKey>);

impl SecretBox {
    fn new(secret: &[u8; 32]) -> Self {
        let mut key = SymmetricKey::default();
        key.as_mut().copy_from_slice(secret);
        Self(Arc::new(key))
    }

    fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_ref().as_ref()
    }
}

pub struct TcpListenerEndpoint {
    listener: TcpListener,
    local_addr: SocketAddr,
    secret: SecretBox,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    active_conns: Arc<ActiveConns>,
}

impl TcpListenerEndpoint {
    pub fn bind(addr: SocketAddr, secret: &[u8; 32]) -> Result<Self, TransportError> {
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;
        let (closed_tx, closed_rx) = watch::channel(false);
        Ok(Self {
            listener,
            local_addr,
            secret: SecretBox::new(secret),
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
                res = closed.changed() => {
                    if res.is_err() || *closed.borrow() {
                        return None;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            return Some(TcpIncoming {
                                stream,
                                peer_addr,
                                secret: self.secret.clone(),
                                active_conns: Arc::clone(&self.active_conns),
                            });
                        }
                        Err(err) => {
                            log::warn!("tcp accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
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
    secret: SecretBox,
    active_conns: Arc<ActiveConns>,
}

impl TcpIncoming {
    pub fn remote_address(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn ignore(self) {
        drop(self);
    }

    pub async fn accept(mut self) -> Result<TcpConnection, TransportError> {
        let _ = self.stream.set_nodelay(true);
        let hs = run_noise_xx(&mut self.stream, self.secret.as_bytes(), false).await?;
        let guard = Arc::new(self.active_conns.track());
        Ok(TcpConnection::spawn(self.stream, hs, false, Some(guard)))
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
    secret: SecretBox,
    active_conns: Arc<ActiveConns>,
}

impl TcpClientEndpoint {
    pub fn new(secret: &[u8; 32]) -> Self {
        Self {
            secret: SecretBox::new(secret),
            active_conns: Arc::new(ActiveConns::default()),
        }
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<TcpConnection, TransportError> {
        let secret = self.secret.clone();
        let active_conns = Arc::clone(&self.active_conns);
        let connect_fut = async move {
            let mut stream = TcpStream::connect(addr)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            let _ = stream.set_nodelay(true);
            let hs = run_noise_xx(&mut stream, secret.as_bytes(), true).await?;
            let guard = Arc::new(active_conns.track());
            Ok::<_, TransportError>(TcpConnection::spawn(stream, hs, true, Some(guard)))
        };
        tokio::time::timeout(TCP_CONNECT_TIMEOUT, connect_fut)
            .await
            .map_err(|_| TransportError::Connect("tcp handshake timed out".into()))?
    }

    pub fn close(&self, _reason: &[u8]) {}

    pub async fn wait_idle(&self) {
        self.active_conns.wait_idle().await;
    }
}

type BuiltinCrypto = <RustCryptoBackend as CryptoBackend>::TransportCrypto;

struct HandshakeOutput {
    peer_key: [u8; 32],
    crypto: BuiltinCrypto,
    send_key: SymmetricKey,
    recv_key: SymmetricKey,
}

async fn run_noise_xx(
    stream: &mut TcpStream,
    secret: &[u8; 32],
    initiator: bool,
) -> Result<HandshakeOutput, TransportError> {
    let mut hs = RustCryptoBackend.new_handshake().map_err(hyphae_err)?;
    NoiseHandshake::initialize(
        &mut hs,
        &mut OsRng,
        NOISE_PATTERN,
        initiator,
        [TCP_PROLOGUE, PROTOCOL_PREAMBLE].into_iter(),
        Some(SecretKeySetup::Local(secret)),
        None,
    )
    .map_err(hyphae_err)?;

    while !hs.is_finished() {
        let (tokens, tag) = NoiseHandshake::next_message_layout(&hs).map_err(hyphae_err)?;
        let expected = tokens + tag;
        if hs.is_my_turn() {
            let mut msg = vec![0u8; 2 + expected];
            msg[0..2].copy_from_slice(&(expected as u16).to_be_bytes());
            hs.write_message_in_place(&mut msg[2..])
                .map_err(hyphae_err)?;
            stream
                .write_all(&msg)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
        } else {
            let mut len_be = [0u8; 2];
            stream
                .read_exact(&mut len_be)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            let len = u16::from_be_bytes(len_be) as usize;
            if len != expected {
                return Err(TransportError::Hyphae(format!(
                    "handshake message length {len} != expected {expected}"
                )));
            }
            let mut buf = vec![0u8; len];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|err| TransportError::Connect(err.to_string()))?;
            let payload = hs.read_message_in_place(&mut buf).map_err(hyphae_err)?;
            if !payload.is_empty() {
                return Err(TransportError::Hyphae(
                    "unexpected non-empty handshake payload".into(),
                ));
            }
        }
    }

    let remote = hs.remote_public().ok_or(TransportError::MissingIdentity)?;
    let peer_key: [u8; 32] = remote.try_into().map_err(|_| TransportError::BadPeerKey)?;

    let crypto = RustCryptoBackend
        .transport_crypto(&hs)
        .map_err(hyphae_err)?;
    let mut level_secret = SymmetricKey::default();
    hs.get_ask(HYPHAE_KEY_ASK_LABEL, &mut level_secret)
        .map_err(hyphae_err)?;

    let mut init_key = SymmetricKey::default();
    let mut resp_key = SymmetricKey::default();
    crypto.derive_subkey(&level_secret, b"init data", &mut init_key);
    crypto.derive_subkey(&level_secret, b"resp data", &mut resp_key);
    hs.reset();

    let (send_key, recv_key) = if initiator {
        (init_key, resp_key)
    } else {
        (resp_key, init_key)
    };

    Ok(HandshakeOutput {
        peer_key,
        crypto,
        send_key,
        recv_key,
    })
}

struct RecordCipher {
    crypto: BuiltinCrypto,
    key: SymmetricKey,
    nonce: u64,
    scratch: Vec<u8>,
}

impl RecordCipher {
    fn new(crypto: BuiltinCrypto, key: SymmetricKey) -> Self {
        Self {
            crypto,
            key,
            nonce: 0,
            scratch: Vec::with_capacity(4096),
        }
    }

    async fn write_frame(
        &mut self,
        writer: &mut OwnedWriteHalf,
        frame_type: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), String> {
        if self.nonce == u64::MAX {
            return Err("cipher nonce exhausted".into());
        }
        if payload.len() > MAX_DATA_CHUNK {
            return Err("mux payload exceeds max chunk".into());
        }
        let plain_len = MUX_HEADER_LEN + payload.len();
        let cipher_len = plain_len + HYPHAE_AEAD_TAG_LEN;
        let total = 4 + cipher_len;
        self.scratch.resize(total, 0);
        let len_be = (cipher_len as u32).to_be_bytes();
        self.scratch[0..4].copy_from_slice(&len_be);
        self.scratch[4] = frame_type;
        self.scratch[5..9].copy_from_slice(&stream_id.to_be_bytes());
        self.scratch[9..9 + payload.len()].copy_from_slice(payload);
        self.scratch[9 + payload.len()..total].fill(0);

        self.crypto
            .encrypt_in_place(&self.key, self.nonce, &len_be, &mut self.scratch[4..total])
            .map_err(|err| format!("encrypt failed: {err}"))?;
        self.nonce += 1;
        writer
            .write_all(&self.scratch[..total])
            .await
            .map_err(|err| err.to_string())
    }

    async fn read_frame(
        &mut self,
        reader: &mut OwnedReadHalf,
    ) -> Result<(u8, u32, Vec<u8>), String> {
        if self.nonce == u64::MAX {
            return Err("cipher nonce exhausted".into());
        }
        let mut len_be = [0u8; 4];
        reader
            .read_exact(&mut len_be)
            .await
            .map_err(|err| err.to_string())?;
        let cipher_len = u32::from_be_bytes(len_be) as usize;
        let min_len = MUX_HEADER_LEN + HYPHAE_AEAD_TAG_LEN;
        let max_len = MAX_MUX_FRAME + HYPHAE_AEAD_TAG_LEN;
        if !(min_len..=max_len).contains(&cipher_len) {
            return Err(format!("invalid encrypted record length {cipher_len}"));
        }
        self.scratch.resize(cipher_len, 0);
        reader
            .read_exact(&mut self.scratch[..cipher_len])
            .await
            .map_err(|err| err.to_string())?;
        let plain = self
            .crypto
            .decrypt_in_place(&self.key, self.nonce, &len_be, &mut self.scratch[..cipher_len])
            .map_err(|err| format!("decrypt failed: {err}"))?;
        self.nonce += 1;
        let frame_type = plain[0];
        let stream_id = u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]);
        let payload = plain[5..].to_vec();
        Ok((frame_type, stream_id, payload))
    }
}

struct InboundStream {
    chunks: VecDeque<(Vec<u8>, usize)>,
    recv_credit: usize,
    consumed_since_update: usize,
    window_size: usize,
    fin: bool,
    reset: bool,
    read_waker: Option<Waker>,
}

impl InboundStream {
    fn new(window_size: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            recv_credit: window_size,
            consumed_since_update: 0,
            window_size,
            fin: false,
            reset: false,
            read_waker: None,
        }
    }

    fn wake(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }
}

struct OutboundStream {
    chunks: VecDeque<(Vec<u8>, usize)>,
    pending_bytes: usize,
    send_buf_cap: usize,
    send_credit: usize,
    open_frame: Option<u8>,
    fin_requested: bool,
    fin_sent: bool,
    reset_requested: bool,
    peer_reset: bool,
    in_ready_queue: bool,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
}

impl OutboundStream {
    fn new(open_frame: Option<u8>, send_credit: usize, send_buf_cap: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            pending_bytes: 0,
            send_buf_cap,
            send_credit,
            open_frame,
            fin_requested: false,
            fin_sent: false,
            reset_requested: false,
            peer_reset: false,
            in_ready_queue: false,
            write_waker: None,
            flush_waker: None,
        }
    }

    fn is_ready(&self) -> bool {
        if self.peer_reset {
            return false;
        }
        self.reset_requested
            || self.open_frame.is_some()
            || (!self.chunks.is_empty() && self.send_credit > 0)
            || (self.chunks.is_empty() && self.fin_requested && !self.fin_sent)
    }

    fn wake_all(&mut self) {
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.flush_waker.take() {
            waker.wake();
        }
    }
}

struct MuxState {
    closed: bool,
    closed_err: Option<String>,
    goaway_to_send: Option<Vec<u8>>,

    control_opened_locally: bool,
    control_opened_remotely: bool,
    pending_accept_control: bool,

    next_local_uni_id: u32,
    last_peer_uni_id: u32,
    outbound_uni_credits: usize,
    pending_uni_credits_out: u32,
    pending_accept_uni: VecDeque<u32>,

    inbound: HashMap<u32, InboundStream>,
    outbound: HashMap<u32, OutboundStream>,

    urgent_frames: VecDeque<(u8, u32, Vec<u8>)>,
    pending_pong: Option<u64>,
    pending_datagrams_out: VecDeque<Vec<u8>>,
    ready_bulk_streams: VecDeque<u32>,

    inbound_datagrams: VecDeque<Vec<u8>>,
}

impl MuxState {
    fn new(initiator: bool) -> Self {
        Self {
            closed: false,
            closed_err: None,
            goaway_to_send: None,
            control_opened_locally: false,
            control_opened_remotely: false,
            pending_accept_control: false,
            next_local_uni_id: if initiator { 1 } else { 2 },
            last_peer_uni_id: 0,
            outbound_uni_credits: MAX_INBOUND_UNI_STREAMS,
            pending_uni_credits_out: 0,
            pending_accept_uni: VecDeque::new(),
            inbound: HashMap::new(),
            outbound: HashMap::new(),
            urgent_frames: VecDeque::new(),
            pending_pong: None,
            pending_datagrams_out: VecDeque::new(),
            ready_bulk_streams: VecDeque::new(),
            inbound_datagrams: VecDeque::new(),
        }
    }

    fn schedule_outbound(&mut self, id: u32) -> bool {
        let Some(stream) = self.outbound.get_mut(&id) else {
            return false;
        };
        if !stream.is_ready() {
            return false;
        }
        if id != 0 && !stream.in_ready_queue {
            stream.in_ready_queue = true;
            self.ready_bulk_streams.push_back(id);
        }
        true
    }

    fn pop_outbound_frame(&mut self, id: u32) -> Option<(u8, u32, Vec<u8>)> {
        enum Action {
            DropSilent,
            SendReset,
            SendOpen(u8),
            SendData(Vec<u8>),
            SendFin,
            None,
        }

        let action = {
            let stream = self.outbound.get_mut(&id)?;
            if stream.peer_reset {
                Action::DropSilent
            } else if stream.reset_requested {
                if stream.open_frame.is_some() {
                    // Never announced to peer.
                    Action::DropSilent
                } else {
                    Action::SendReset
                }
            } else if let Some(open) = stream.open_frame.take() {
                Action::SendOpen(open)
            } else if !stream.chunks.is_empty() && stream.send_credit > 0 {
                let mut take = stream.send_credit.min(MAX_DATA_CHUNK);
                let mut out = Vec::new();
                while take > 0 {
                    let Some((front, pos)) = stream.chunks.front_mut() else {
                        break;
                    };
                    let avail = front.len() - *pos;
                    let n = avail.min(take);
                    out.extend_from_slice(&front[*pos..*pos + n]);
                    *pos += n;
                    take -= n;
                    stream.send_credit -= n;
                    stream.pending_bytes -= n;
                    if *pos == front.len() {
                        stream.chunks.pop_front();
                    }
                }
                if let Some(waker) = stream.write_waker.take() {
                    waker.wake();
                }
                if stream.chunks.is_empty() {
                    if let Some(waker) = stream.flush_waker.take() {
                        waker.wake();
                    }
                }
                Action::SendData(out)
            } else if stream.chunks.is_empty() && stream.fin_requested && !stream.fin_sent {
                stream.fin_sent = true;
                stream.wake_all();
                Action::SendFin
            } else {
                Action::None
            }
        };

        match action {
            Action::DropSilent => {
                if let Some(mut s) = self.outbound.remove(&id) {
                    s.wake_all();
                }
                None
            }
            Action::SendReset => {
                if let Some(mut s) = self.outbound.remove(&id) {
                    s.wake_all();
                }
                Some((FRAME_RESET, id, Vec::new()))
            }
            Action::SendOpen(open) => Some((open, id, Vec::new())),
            Action::SendData(data) => Some((FRAME_DATA, id, data)),
            Action::SendFin => {
                self.outbound.remove(&id);
                Some((FRAME_FIN, id, Vec::new()))
            }
            Action::None => None,
        }
    }

    fn wake_all(&mut self) {
        for stream in self.inbound.values_mut() {
            stream.wake();
        }
        for stream in self.outbound.values_mut() {
            stream.wake_all();
        }
    }
}

struct MuxInner {
    initiator: bool,
    peer_key: [u8; 32],
    started: Instant,
    last_recv_ms: AtomicU64,
    handles: AtomicUsize,
    state: Mutex<MuxState>,
    writer_notify: Notify,
    control_notify: Notify,
    incoming_uni_notify: Notify,
    uni_credit_notify: Notify,
    datagram_notify: Notify,
    close_notify: Notify,
}

impl MuxInner {
    fn is_peer_uni(&self, id: u32) -> bool {
        if id == 0 {
            return false;
        }
        if self.initiator {
            id % 2 == 0
        } else {
            id % 2 == 1
        }
    }

    fn touch_recv(&self) {
        let elapsed = self.started.elapsed().as_millis() as u64;
        self.last_recv_ms.store(elapsed, Ordering::Relaxed);
    }

    fn ms_since_last_recv(&self) -> u64 {
        let now = self.started.elapsed().as_millis() as u64;
        now.saturating_sub(self.last_recv_ms.load(Ordering::Relaxed))
    }

    fn fail(&self, err: impl Into<String>) {
        let msg = err.into();
        {
            let mut state = self.state.lock().expect("mux state");
            if state.closed {
                return;
            }
            state.closed = true;
            state.closed_err = Some(msg);
            state.pending_accept_control = false;
            state.pending_accept_uni.clear();
            state.wake_all();
        }
        self.notify_closed();
    }

    fn close_with_reason(&self, reason: &[u8]) {
        {
            let mut state = self.state.lock().expect("mux state");
            if state.closed {
                return;
            }
            state.closed = true;
            let truncated = &reason[..reason.len().min(MAX_GOAWAY_REASON)];
            state.closed_err = Some(String::from_utf8_lossy(truncated).into_owned());
            state.goaway_to_send = Some(truncated.to_vec());
            state.pending_accept_control = false;
            state.pending_accept_uni.clear();
            state.wake_all();
        }
        self.notify_closed();
    }

    fn notify_closed(&self) {
        self.writer_notify.notify_waiters();
        self.control_notify.notify_waiters();
        self.incoming_uni_notify.notify_waiters();
        self.uni_credit_notify.notify_waiters();
        self.datagram_notify.notify_waiters();
        self.close_notify.notify_waiters();
    }

    fn release_handle(&self) {
        if self.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.close_with_reason(b"dropped");
        }
    }

    fn next_writer_action(&self) -> WriterAction {
        let mut state = self.state.lock().expect("mux state");
        if let Some(reason) = state.goaway_to_send.take() {
            return WriterAction::GoAwayAndExit(reason);
        }
        if state.closed {
            return WriterAction::Exit;
        }
        if let Some(token) = state.pending_pong.take() {
            return WriterAction::Frame(FRAME_PONG, 0, token.to_be_bytes().to_vec());
        }
        if state.pending_uni_credits_out > 0 {
            let inc = state.pending_uni_credits_out;
            state.pending_uni_credits_out = 0;
            return WriterAction::Frame(FRAME_STREAM_CREDITS, 0, inc.to_be_bytes().to_vec());
        }
        if let Some((ft, sid, payload)) = state.urgent_frames.pop_front() {
            return WriterAction::Frame(ft, sid, payload);
        }
        if let Some(dgram) = state.pending_datagrams_out.pop_front() {
            return WriterAction::Frame(FRAME_DATAGRAM, 0, dgram);
        }
        if let Some(frame) = state.pop_outbound_frame(0) {
            return WriterAction::Frame(frame.0, frame.1, frame.2);
        }
        while let Some(id) = state.ready_bulk_streams.pop_front() {
            if let Some(stream) = state.outbound.get_mut(&id) {
                stream.in_ready_queue = false;
            }
            let frame = state.pop_outbound_frame(id);
            if let Some(stream) = state.outbound.get_mut(&id) {
                if stream.is_ready() && !stream.in_ready_queue {
                    stream.in_ready_queue = true;
                    state.ready_bulk_streams.push_back(id);
                }
            }
            if let Some((ft, sid, payload)) = frame {
                return WriterAction::Frame(ft, sid, payload);
            }
        }
        WriterAction::Wait
    }

    fn handle_incoming_frame(&self, frame_type: u8, stream_id: u32, payload: Vec<u8>) -> bool {
        self.touch_recv();
        let mut wake_writer = false;
        let mut wake_control = false;
        let mut wake_uni = false;
        let mut wake_uni_credit = false;
        let mut wake_dgram = false;
        let mut fail_msg: Option<String> = None;

        {
            let mut state = self.state.lock().expect("mux state");
            if state.closed {
                return false;
            }
            match frame_type {
                FRAME_OPEN_CONTROL => {
                    if stream_id != 0
                        || !payload.is_empty()
                        || self.initiator
                        || state.control_opened_remotely
                    {
                        fail_msg = Some("invalid OpenControl frame".into());
                    } else {
                        state.control_opened_remotely = true;
                        state
                            .inbound
                            .insert(0, InboundStream::new(CONTROL_STREAM_WINDOW));
                        state.outbound.insert(
                            0,
                            OutboundStream::new(None, CONTROL_STREAM_WINDOW, CONTROL_SEND_BUF_CAP),
                        );
                        state.pending_accept_control = true;
                        wake_control = true;
                    }
                }
                FRAME_OPEN_UNI => {
                    if !payload.is_empty()
                        || !self.is_peer_uni(stream_id)
                        || stream_id <= state.last_peer_uni_id
                    {
                        fail_msg = Some(format!("invalid OpenUni stream id {stream_id}"));
                    } else {
                        let open_uni_count = state.inbound.keys().filter(|&&k| k != 0).count();
                        if open_uni_count >= MAX_INBOUND_UNI_STREAMS {
                            fail_msg = Some("too many concurrent inbound streams".into());
                        } else {
                            state.last_peer_uni_id = stream_id;
                            state
                                .inbound
                                .insert(stream_id, InboundStream::new(BULK_STREAM_WINDOW));
                            state.pending_accept_uni.push_back(stream_id);
                            wake_uni = true;
                        }
                    }
                }
                FRAME_DATA => {
                    if payload.is_empty() || payload.len() > MAX_DATA_CHUNK {
                        fail_msg = Some("invalid Data frame size".into());
                    } else if let Some(stream) = state.inbound.get_mut(&stream_id) {
                        if stream.fin || stream.reset {
                            fail_msg = Some(format!("data after fin/reset on stream {stream_id}"));
                        } else if payload.len() > stream.recv_credit {
                            fail_msg =
                                Some(format!("flow control window exceeded on stream {stream_id}"));
                        } else {
                            stream.recv_credit -= payload.len();
                            stream.chunks.push_back((payload, 0));
                            stream.wake();
                        }
                    } else {
                        let was_known = (stream_id == 0
                            && (state.control_opened_locally || state.control_opened_remotely))
                            || (self.is_peer_uni(stream_id) && stream_id <= state.last_peer_uni_id);
                        if !was_known {
                            fail_msg = Some(format!("data for unknown stream {stream_id}"));
                        }
                    }
                }
                FRAME_FIN => {
                    if !payload.is_empty() {
                        fail_msg = Some("non-empty Fin frame".into());
                    } else if let Some(stream) = state.inbound.get_mut(&stream_id) {
                        stream.fin = true;
                        stream.wake();
                    } else {
                        let was_known = (stream_id == 0
                            && (state.control_opened_locally || state.control_opened_remotely))
                            || (self.is_peer_uni(stream_id) && stream_id <= state.last_peer_uni_id);
                        if !was_known {
                            fail_msg = Some(format!("fin for unknown stream {stream_id}"));
                        }
                    }
                }
                FRAME_RESET => {
                    if !payload.is_empty() {
                        fail_msg = Some("non-empty Reset frame".into());
                    } else if let Some(stream) = state.inbound.get_mut(&stream_id) {
                        stream.reset = true;
                        stream.wake();
                    }
                }
                FRAME_STOP_SENDING => {
                    if !payload.is_empty() {
                        fail_msg = Some("non-empty StopSending frame".into());
                    } else if let Some(stream) = state.outbound.get_mut(&stream_id) {
                        if stream.open_frame.is_none() {
                            stream.peer_reset = true;
                            stream.chunks.clear();
                            stream.pending_bytes = 0;
                            stream.wake_all();
                        }
                    }
                }
                FRAME_STREAM_CREDITS => {
                    if stream_id != 0 || payload.len() != 4 {
                        fail_msg = Some("malformed StreamCredits frame".into());
                    } else {
                        let inc =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as usize;
                        if inc == 0 {
                            fail_msg = Some("zero StreamCredits increment".into());
                        } else {
                            match state.outbound_uni_credits.checked_add(inc) {
                                Some(next) if next <= MAX_INBOUND_UNI_STREAMS => {
                                    state.outbound_uni_credits = next;
                                    wake_uni_credit = true;
                                }
                                _ => {
                                    fail_msg = Some("StreamCredits overflow".into());
                                }
                            }
                        }
                    }
                }
                FRAME_WINDOW_UPDATE => {
                    if payload.len() != 4 {
                        fail_msg = Some("malformed WindowUpdate frame".into());
                    } else {
                        let inc =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as usize;
                        if inc == 0 {
                            fail_msg = Some("zero WindowUpdate increment".into());
                        } else if let Some(stream) = state.outbound.get_mut(&stream_id) {
                            match stream.send_credit.checked_add(inc) {
                                Some(next) => {
                                    stream.send_credit = next;
                                    wake_writer = state.schedule_outbound(stream_id);
                                }
                                None => {
                                    fail_msg = Some("WindowUpdate overflow".into());
                                }
                            }
                        }
                    }
                }
                FRAME_DATAGRAM => {
                    if stream_id != 0 || payload.len() > MAX_TCP_DATAGRAM {
                        fail_msg = Some("invalid Datagram frame".into());
                    } else {
                        if state.inbound_datagrams.len() >= MAX_DATAGRAM_QUEUE {
                            state.inbound_datagrams.pop_front();
                        }
                        state.inbound_datagrams.push_back(payload);
                        wake_dgram = true;
                    }
                }
                FRAME_PING => {
                    if stream_id != 0 || payload.len() != 8 {
                        fail_msg = Some("malformed Ping frame".into());
                    } else {
                        let token = u64::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                            payload[6], payload[7],
                        ]);
                        state.pending_pong = Some(token);
                        wake_writer = true;
                    }
                }
                FRAME_PONG => {
                    if stream_id != 0 || payload.len() != 8 {
                        fail_msg = Some("malformed Pong frame".into());
                    }
                }
                FRAME_GOAWAY => {
                    let reason = String::from_utf8_lossy(&payload).into_owned();
                    fail_msg = Some(if reason.is_empty() {
                        "peer closed".into()
                    } else {
                        format!("peer closed: {reason}")
                    });
                }
                other => {
                    fail_msg = Some(format!("unknown mux frame type {other}"));
                }
            }
        }

        if let Some(msg) = fail_msg {
            self.fail(msg);
            return false;
        }
        if wake_writer {
            self.writer_notify.notify_one();
        }
        if wake_control {
            self.control_notify.notify_waiters();
        }
        if wake_uni {
            self.incoming_uni_notify.notify_one();
        }
        if wake_uni_credit {
            self.uni_credit_notify.notify_waiters();
        }
        if wake_dgram {
            self.datagram_notify.notify_one();
        }
        true
    }
}

enum WriterAction {
    Frame(u8, u32, Vec<u8>),
    GoAwayAndExit(Vec<u8>),
    Wait,
    Exit,
}

async fn run_reader(
    inner: Arc<MuxInner>,
    mut reader: OwnedReadHalf,
    crypto: BuiltinCrypto,
    recv_key: SymmetricKey,
    _guard: Option<Arc<ActiveConnGuard>>,
) {
    let mut cipher = RecordCipher::new(crypto, recv_key);
    loop {
        let close_notified = inner.close_notify.notified();
        tokio::pin!(close_notified);
        close_notified.as_mut().enable();
        if inner.state.lock().expect("mux state").closed {
            return;
        }
        let rec = tokio::select! {
            biased;
            _ = close_notified => return,
            res = cipher.read_frame(&mut reader) => res,
        };
        match rec {
            Ok((ft, sid, payload)) => {
                if !inner.handle_incoming_frame(ft, sid, payload) {
                    return;
                }
            }
            Err(err) => {
                inner.fail(err);
                return;
            }
        }
    }
}

async fn run_writer(
    inner: Arc<MuxInner>,
    mut writer: OwnedWriteHalf,
    crypto: BuiltinCrypto,
    send_key: SymmetricKey,
    _guard: Option<Arc<ActiveConnGuard>>,
) {
    let mut cipher = RecordCipher::new(crypto, send_key);
    let mut ping_seq = 0u64;
    let mut next_keepalive = tokio::time::Instant::now() + KEEP_ALIVE;

    loop {
        if tokio::time::Instant::now() >= next_keepalive {
            next_keepalive = tokio::time::Instant::now() + KEEP_ALIVE;
            let idle_ms = inner.ms_since_last_recv();
            if idle_ms >= u64::from(MAX_IDLE_MS) {
                inner.fail("connection timed out");
                return;
            }
            if idle_ms >= KEEP_ALIVE.as_millis() as u64 {
                ping_seq = ping_seq.wrapping_add(1);
                if let Err(err) = cipher
                    .write_frame(&mut writer, FRAME_PING, 0, &ping_seq.to_be_bytes())
                    .await
                {
                    inner.fail(err);
                    return;
                }
            }
        }

        let notified = inner.writer_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        match inner.next_writer_action() {
            WriterAction::Frame(ft, sid, payload) => {
                if let Err(err) = cipher.write_frame(&mut writer, ft, sid, &payload).await {
                    inner.fail(err);
                    return;
                }
            }
            WriterAction::GoAwayAndExit(reason) => {
                let _ = tokio::time::timeout(
                    GOAWAY_FLUSH_TIMEOUT,
                    cipher.write_frame(&mut writer, FRAME_GOAWAY, 0, &reason),
                )
                .await;
                let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, writer.shutdown()).await;
                return;
            }
            WriterAction::Exit => {
                let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, writer.shutdown()).await;
                return;
            }
            WriterAction::Wait => {
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep_until(next_keepalive) => {}
                }
            }
        }
    }
}

pub struct TcpConnection {
    stable_id: u64,
    inner: Arc<MuxInner>,
}

impl Clone for TcpConnection {
    fn clone(&self) -> Self {
        self.inner.handles.fetch_add(1, Ordering::Relaxed);
        Self {
            stable_id: self.stable_id,
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for TcpConnection {
    fn drop(&mut self) {
        self.inner.release_handle();
    }
}

impl TcpConnection {
    fn spawn(
        stream: TcpStream,
        hs: HandshakeOutput,
        initiator: bool,
        guard: Option<Arc<ActiveConnGuard>>,
    ) -> Self {
        let (read_half, write_half) = stream.into_split();
        let inner = Arc::new(MuxInner {
            initiator,
            peer_key: hs.peer_key,
            started: Instant::now(),
            last_recv_ms: AtomicU64::new(0),
            handles: AtomicUsize::new(1),
            state: Mutex::new(MuxState::new(initiator)),
            writer_notify: Notify::new(),
            control_notify: Notify::new(),
            incoming_uni_notify: Notify::new(),
            uni_credit_notify: Notify::new(),
            datagram_notify: Notify::new(),
            close_notify: Notify::new(),
        });

        let r_inner = Arc::clone(&inner);
        let r_crypto = hs.crypto.clone();
        let r_guard = guard.clone();
        tokio::spawn(run_reader(
            r_inner,
            read_half,
            r_crypto,
            hs.recv_key,
            r_guard,
        ));

        let w_inner = Arc::clone(&inner);
        tokio::spawn(run_writer(
            w_inner,
            write_half,
            hs.crypto,
            hs.send_key,
            guard,
        ));

        Self {
            stable_id: next_tcp_stable_id(),
            inner,
        }
    }

    pub fn stable_id(&self) -> u64 {
        self.stable_id
    }

    pub fn peer_static_key(&self) -> [u8; 32] {
        self.inner.peer_key
    }

    pub fn close(&self, reason: &[u8]) {
        self.inner.close_with_reason(reason);
    }

    pub async fn open_bi(&self) -> Result<(TcpSendStream, TcpRecvStream), TransportError> {
        {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed {
                return Err(closed_transport_err(&state));
            }
            if !self.inner.initiator || state.control_opened_locally {
                return Err(TransportError::Stream(
                    "control stream already opened or not initiator".into(),
                ));
            }
            state.control_opened_locally = true;
            state
                .inbound
                .insert(0, InboundStream::new(CONTROL_STREAM_WINDOW));
            state.outbound.insert(
                0,
                OutboundStream::new(
                    Some(FRAME_OPEN_CONTROL),
                    CONTROL_STREAM_WINDOW,
                    CONTROL_SEND_BUF_CAP,
                ),
            );
            state.schedule_outbound(0);
        }
        self.inner.writer_notify.notify_one();
        Ok((
            TcpSendStream::new(0, Arc::clone(&self.inner)),
            TcpRecvStream::new(0, Arc::clone(&self.inner)),
        ))
    }

    pub async fn accept_bi(&self) -> Result<(TcpSendStream, TcpRecvStream), TransportError> {
        loop {
            let notified = self.inner.control_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().expect("mux state");
                if state.pending_accept_control {
                    state.pending_accept_control = false;
                    return Ok((
                        TcpSendStream::new(0, Arc::clone(&self.inner)),
                        TcpRecvStream::new(0, Arc::clone(&self.inner)),
                    ));
                }
                if state.closed {
                    return Err(closed_transport_err(&state));
                }
            }
            notified.await;
        }
    }

    pub async fn open_uni(&self) -> Result<TcpSendStream, TransportError> {
        let id = loop {
            let notified = self.inner.uni_credit_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().expect("mux state");
                if state.closed {
                    return Err(closed_transport_err(&state));
                }
                if state.outbound_uni_credits > 0 {
                    let id = state.next_local_uni_id;
                    state.next_local_uni_id = id.checked_add(2).ok_or_else(|| {
                        TransportError::Stream("stream id space exhausted".into())
                    })?;
                    state.outbound_uni_credits -= 1;
                    state.outbound.insert(
                        id,
                        OutboundStream::new(
                            Some(FRAME_OPEN_UNI),
                            BULK_STREAM_WINDOW,
                            BULK_SEND_BUF_CAP,
                        ),
                    );
                    state.schedule_outbound(id);
                    break id;
                }
            }
            notified.await;
        };
        self.inner.writer_notify.notify_one();
        Ok(TcpSendStream::new(id, Arc::clone(&self.inner)))
    }

    pub async fn accept_uni(&self) -> Result<TcpRecvStream, TransportError> {
        loop {
            let notified = self.inner.incoming_uni_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().expect("mux state");
                if let Some(id) = state.pending_accept_uni.pop_front() {
                    return Ok(TcpRecvStream::new(id, Arc::clone(&self.inner)));
                }
                if state.closed {
                    return Err(closed_transport_err(&state));
                }
            }
            notified.await;
        }
    }

    pub fn send_datagram(&self, bytes: &[u8]) -> bool {
        if bytes.len() > MAX_TCP_DATAGRAM {
            return false;
        }
        let queued = {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed || state.pending_datagrams_out.len() >= MAX_DATAGRAM_QUEUE {
                return false;
            }
            state.pending_datagrams_out.push_back(bytes.to_vec());
            true
        };
        if queued {
            self.inner.writer_notify.notify_one();
        }
        queued
    }

    pub async fn recv_datagram(&self) -> Vec<u8> {
        loop {
            let notified = self.inner.datagram_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().expect("mux state");
                if let Some(frame) = state.inbound_datagrams.pop_front() {
                    return frame;
                }
                if state.closed {
                    break;
                }
            }
            notified.await;
        }
        std::future::pending().await
    }
}

fn closed_transport_err(state: &MuxState) -> TransportError {
    match &state.closed_err {
        Some(msg) if !msg.is_empty() => TransportError::Stream(msg.clone()),
        _ => TransportError::Closed,
    }
}

fn closed_io_err(state: &MuxState) -> io::Error {
    match &state.closed_err {
        Some(msg) if !msg.is_empty() => io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()),
        _ => io::Error::new(io::ErrorKind::BrokenPipe, "session closed"),
    }
}

pub struct TcpSendStream {
    id: u32,
    inner: Arc<MuxInner>,
}

impl TcpSendStream {
    fn new(id: u32, inner: Arc<MuxInner>) -> Self {
        inner.handles.fetch_add(1, Ordering::Relaxed);
        Self { id, inner }
    }

    pub fn finish(&mut self) -> Result<(), TransportError> {
        let notify = {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed {
                return Err(closed_transport_err(&state));
            }
            let Some(stream) = state.outbound.get_mut(&self.id) else {
                return Ok(());
            };
            if stream.peer_reset {
                return Err(TransportError::Stream("stream reset by peer".into()));
            }
            stream.fin_requested = true;
            state.schedule_outbound(self.id)
        };
        if notify {
            self.inner.writer_notify.notify_one();
        }
        Ok(())
    }

    pub fn reset(&mut self) -> Result<(), TransportError> {
        let mut notify_writer = false;
        let mut wake_uni_credit = false;
        {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed {
                return Ok(());
            }
            let unsent_uni = self.id != 0
                && state
                    .outbound
                    .get(&self.id)
                    .is_some_and(|s| s.open_frame.is_some());
            if unsent_uni {
                if let Some(mut s) = state.outbound.remove(&self.id) {
                    s.wake_all();
                }
                state.outbound_uni_credits += 1;
                wake_uni_credit = true;
            } else if let Some(stream) = state.outbound.get_mut(&self.id) {
                stream.reset_requested = true;
                stream.chunks.clear();
                stream.pending_bytes = 0;
                stream.wake_all();
                notify_writer = state.schedule_outbound(self.id);
            } else {
                return Ok(());
            }
        }
        if notify_writer {
            self.inner.writer_notify.notify_one();
        }
        if wake_uni_credit {
            self.inner.uni_credit_notify.notify_waiters();
        }
        Ok(())
    }
}

impl Drop for TcpSendStream {
    fn drop(&mut self) {
        let mut notify_writer = false;
        let mut wake_uni_credit = false;
        {
            let mut state = self.inner.state.lock().expect("mux state");
            if !state.closed {
                let unsent_uni = self.id != 0
                    && state.outbound.get(&self.id).is_some_and(|s| {
                        !s.peer_reset
                            && !s.fin_requested
                            && !s.reset_requested
                            && s.open_frame.is_some()
                    });
                if unsent_uni {
                    if let Some(mut s) = state.outbound.remove(&self.id) {
                        s.wake_all();
                    }
                    state.outbound_uni_credits += 1;
                    wake_uni_credit = true;
                } else if let Some(stream) = state.outbound.get_mut(&self.id) {
                    if stream.peer_reset {
                        state.outbound.remove(&self.id);
                    } else if !stream.fin_requested && !stream.reset_requested {
                        if self.id == 0 {
                            stream.fin_requested = true;
                        } else {
                            stream.reset_requested = true;
                            stream.chunks.clear();
                            stream.pending_bytes = 0;
                        }
                        notify_writer = state.schedule_outbound(self.id);
                    }
                }
            }
        }
        if notify_writer {
            self.inner.writer_notify.notify_one();
        }
        if wake_uni_credit {
            self.inner.uni_credit_notify.notify_waiters();
        }
        self.inner.release_handle();
    }
}

impl AsyncWrite for TcpSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let (result, notify) = {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed {
                return Poll::Ready(Err(closed_io_err(&state)));
            }
            let Some(stream) = state.outbound.get_mut(&self.id) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream already finished",
                )));
            };
            if stream.peer_reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream reset by peer",
                )));
            }
            if stream.fin_requested || stream.reset_requested {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream closed locally",
                )));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let avail = stream.send_buf_cap.saturating_sub(stream.pending_bytes);
            if avail == 0 {
                stream.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let take = buf.len().min(avail).min(MAX_DATA_CHUNK);
            stream.chunks.push_back((buf[..take].to_vec(), 0));
            stream.pending_bytes += take;
            let notify = state.schedule_outbound(self.id);
            (Ok(take), notify)
        };
        if notify {
            self.inner.writer_notify.notify_one();
        }
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.inner.state.lock().expect("mux state");
        if state.closed {
            return Poll::Ready(Err(closed_io_err(&state)));
        }
        let Some(stream) = state.outbound.get_mut(&self.id) else {
            return Poll::Ready(Ok(()));
        };
        if stream.peer_reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream reset by peer",
            )));
        }
        if stream.chunks.is_empty() {
            return Poll::Ready(Ok(()));
        }
        stream.flush_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut notify = false;
        {
            let mut state = self.inner.state.lock().expect("mux state");
            if state.closed {
                return Poll::Ready(Err(closed_io_err(&state)));
            }
            let Some(stream) = state.outbound.get_mut(&self.id) else {
                return Poll::Ready(Ok(()));
            };
            if stream.peer_reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream reset by peer",
                )));
            }
            if !stream.fin_requested {
                stream.fin_requested = true;
                notify = state.schedule_outbound(self.id);
            }
            if let Some(stream) = state.outbound.get_mut(&self.id) {
                stream.flush_waker = Some(cx.waker().clone());
            }
        }
        if notify {
            self.inner.writer_notify.notify_one();
        }
        Poll::Pending
    }
}

pub struct TcpRecvStream {
    id: u32,
    inner: Arc<MuxInner>,
}

impl TcpRecvStream {
    fn new(id: u32, inner: Arc<MuxInner>) -> Self {
        inner.handles.fetch_add(1, Ordering::Relaxed);
        Self { id, inner }
    }
}

impl Drop for TcpRecvStream {
    fn drop(&mut self) {
        let notify = {
            let mut state = self.inner.state.lock().expect("mux state");
            if let Some(stream) = state.inbound.remove(&self.id) {
                if !state.closed {
                    let mut wake = false;
                    if self.id != 0 {
                        state.pending_uni_credits_out =
                            state.pending_uni_credits_out.saturating_add(1);
                        wake = true;
                    }
                    if !stream.fin && !stream.reset {
                        state
                            .urgent_frames
                            .push_back((FRAME_STOP_SENDING, self.id, Vec::new()));
                        wake = true;
                    }
                    wake
                } else {
                    false
                }
            } else {
                false
            }
        };
        if notify {
            self.inner.writer_notify.notify_one();
        }
        self.inner.release_handle();
    }
}

impl AsyncRead for TcpRecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut notify_writer = false;
        let res = {
            let mut state = self.inner.state.lock().expect("mux state");
            let closed = state.closed;
            let closed_io = closed.then(|| closed_io_err(&state));
            let Some(stream) = state.inbound.get_mut(&self.id) else {
                return Poll::Ready(Err(closed_io.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "stream missing")
                })));
            };
            if !stream.chunks.is_empty() {
                let mut copied = 0usize;
                while buf.remaining() > 0 {
                    let Some((front, pos)) = stream.chunks.front_mut() else {
                        break;
                    };
                    let avail = front.len() - *pos;
                    let n = avail.min(buf.remaining());
                    buf.put_slice(&front[*pos..*pos + n]);
                    *pos += n;
                    copied += n;
                    if *pos == front.len() {
                        stream.chunks.pop_front();
                    }
                }
                let mut window_update: Option<u32> = None;
                if !stream.fin && !stream.reset && !closed {
                    stream.consumed_since_update += copied;
                    if stream.consumed_since_update >= stream.window_size / 2 {
                        let inc = stream.consumed_since_update;
                        stream.consumed_since_update = 0;
                        stream.recv_credit += inc;
                        window_update = Some(inc as u32);
                    }
                }
                if let Some(inc) = window_update {
                    state.urgent_frames.push_back((
                        FRAME_WINDOW_UPDATE,
                        self.id,
                        inc.to_be_bytes().to_vec(),
                    ));
                    notify_writer = true;
                }
                Ok(())
            } else if stream.reset {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream reset by peer",
                ))
            } else if stream.fin {
                Ok(())
            } else if let Some(err) = closed_io {
                Err(err)
            } else {
                stream.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if notify_writer {
            self.inner.writer_notify.notify_one();
        }
        Poll::Ready(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_prologue_mismatch_fails_noise_xx_handshake() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let server_secret = [0x11u8; 32];
        let client_secret = [0x22u8; 32];

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            run_noise_xx(&mut stream, &server_secret, false).await
        });

        // Client runs Noise XX with a WRONG prologue (`arborsync-v2` instead of `arborsync-v1`).
        let mut client_stream = TcpStream::connect(addr).await.unwrap();
        let mut hs = RustCryptoBackend.new_handshake().unwrap();
        NoiseHandshake::initialize(
            &mut hs,
            &mut OsRng,
            NOISE_PATTERN,
            true,
            [TCP_PROLOGUE, b"arborsync-v2".as_slice()].into_iter(),
            Some(SecretKeySetup::Local(&client_secret)),
            None,
        )
        .unwrap();

        // Send msg 1 (`-> e`)
        let (t1, tag1) = NoiseHandshake::next_message_layout(&hs).unwrap();
        let mut msg1 = vec![0u8; 2 + t1 + tag1];
        msg1[0..2].copy_from_slice(&((t1 + tag1) as u16).to_be_bytes());
        hs.write_message_in_place(&mut msg1[2..]).unwrap();
        client_stream.write_all(&msg1).await.unwrap();

        // Read msg 2 (`<- e, ee, s, es`) — decrypting with wrong prologue must fail!
        let mut len_be = [0u8; 2];
        client_stream.read_exact(&mut len_be).await.unwrap();
        let mut msg2 = vec![0u8; u16::from_be_bytes(len_be) as usize];
        client_stream.read_exact(&mut msg2).await.unwrap();
        assert!(
            hs.read_message_in_place(&mut msg2).is_err(),
            "wrong prologue must fail Noise XX decryption"
        );
        drop(client_stream);

        let server_res = server_task.await.unwrap();
        assert!(server_res.is_err(), "server handshake must fail");
    }

    #[tokio::test]
    async fn tcp_tampered_ciphertext_closes_connection() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let server_secret = [0x33u8; 32];
        let client_secret = [0x44u8; 32];

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hs = run_noise_xx(&mut stream, &server_secret, false)
                .await
                .unwrap();
            let (mut r, _) = stream.into_split();
            let mut cipher = RecordCipher::new(hs.crypto, hs.recv_key);
            cipher.read_frame(&mut r).await
        });

        let mut client_stream = TcpStream::connect(addr).await.unwrap();
        let hs = run_noise_xx(&mut client_stream, &client_secret, true)
            .await
            .unwrap();
        let (_, mut w) = client_stream.into_split();
        let mut scratch = Vec::new();
        // Encrypt a valid record, then flip a bit in the ciphertext before sending.
        let mut nonce = 0u64;
        let plain_len = MUX_HEADER_LEN + 4;
        let cipher_len = plain_len + HYPHAE_AEAD_TAG_LEN;
        scratch.resize(4 + cipher_len, 0);
        let len_be = (cipher_len as u32).to_be_bytes();
        scratch[0..4].copy_from_slice(&len_be);
        scratch[4] = FRAME_DATA;
        hs.crypto
            .encrypt_in_place(&hs.send_key, nonce, &len_be, &mut scratch[4..])
            .unwrap();
        nonce += 1;
        let _ = nonce;
        scratch[10] ^= 0x01; // tamper!
        w.write_all(&scratch).await.unwrap();

        let server_res = server_task.await.unwrap();
        assert!(
            server_res.is_err(),
            "tampered AEAD ciphertext must fail decryption"
        );
    }

    #[tokio::test]
    async fn tcp_reset_before_open_sent_does_not_leak_uni_stream_credits() {
        // Construct a MuxInner without spawning a writer task so `open_frame`
        // deterministically stays `Some(FRAME_OPEN_UNI)` until reset/drop.
        let inner = Arc::new(MuxInner {
            initiator: true,
            peer_key: [0x55u8; 32],
            started: Instant::now(),
            last_recv_ms: AtomicU64::new(0),
            handles: AtomicUsize::new(1),
            state: Mutex::new(MuxState::new(true)),
            writer_notify: Notify::new(),
            control_notify: Notify::new(),
            incoming_uni_notify: Notify::new(),
            uni_credit_notify: Notify::new(),
            datagram_notify: Notify::new(),
            close_notify: Notify::new(),
        });
        let conn = TcpConnection {
            stable_id: next_tcp_stable_id(),
            inner: Arc::clone(&inner),
        };

        for i in 0..(MAX_INBOUND_UNI_STREAMS + 64) {
            let mut send = tokio::time::timeout(Duration::from_secs(1), conn.open_uni())
                .await
                .expect("open_uni must not stall when unsent streams are cancelled")
                .expect("open_uni");
            if i % 2 == 0 {
                // Second reset + drop must not double-credit.
                send.reset().expect("first reset");
                send.reset().expect("second reset");
                drop(send);
            } else {
                // Dropping without finish before OpenUni is sent must also restore credit.
                drop(send);
            }
        }

        {
            let state = inner.state.lock().expect("mux state");
            assert_eq!(state.outbound_uni_credits, MAX_INBOUND_UNI_STREAMS);
            assert!(state.outbound.is_empty());
        }

        // Premature StopSending from a peer for an unsent uni stream must be ignored
        // so dropping the stream still restores its credit.
        let send = conn.open_uni().await.expect("open_uni");
        let stream_id = send.id;
        assert!(inner.handle_incoming_frame(FRAME_STOP_SENDING, stream_id, Vec::new()));
        drop(send);
        {
            let state = inner.state.lock().expect("mux state");
            assert_eq!(state.outbound_uni_credits, MAX_INBOUND_UNI_STREAMS);
        }

        // Malformed StreamCredits (zero or exceeding MAX_INBOUND_UNI_STREAMS) closes the mux.
        assert!(!inner.handle_incoming_frame(FRAME_STREAM_CREDITS, 0, 1u32.to_be_bytes().to_vec()));
        {
            let state = inner.state.lock().expect("mux state");
            assert!(state.closed);
            assert_eq!(state.closed_err.as_deref(), Some("StreamCredits overflow"));
        }
    }

    #[tokio::test]
    async fn tcp_raw_peer_exceeding_max_inbound_uni_streams_is_still_disconnected() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let server_secret = [0x66u8; 32];
        let client_secret = [0x77u8; 32];

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hs = run_noise_xx(&mut stream, &server_secret, false)
                .await
                .unwrap();
            let conn = TcpConnection::spawn(stream, hs, false, None);
            // Never accept or drop inbound uni streams; wait for the connection
            // to be torn down when the raw peer violates MAX_INBOUND_UNI_STREAMS.
            conn.accept_bi().await
        });

        let mut client_stream = TcpStream::connect(addr).await.unwrap();
        let hs = run_noise_xx(&mut client_stream, &client_secret, true)
            .await
            .unwrap();
        let (_, mut w) = client_stream.into_split();
        let mut cipher = RecordCipher::new(hs.crypto, hs.send_key);
        for i in 0..=MAX_INBOUND_UNI_STREAMS {
            let stream_id = (i as u32) * 2 + 1;
            let _ = cipher
                .write_frame(&mut w, FRAME_OPEN_UNI, stream_id, &[])
                .await;
        }

        let server_res = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server should reject excess inbound streams promptly")
            .unwrap();
        match server_res {
            Err(TransportError::Stream(msg)) => {
                assert!(
                    msg.contains("too many concurrent inbound streams"),
                    "unexpected close reason: {msg}"
                );
            }
            Err(other) => panic!("expected Stream error, got: {other:?}"),
            Ok(_) => panic!("server unexpectedly accepted control stream"),
        }
    }
}
