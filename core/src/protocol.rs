use std::num::{NonZeroU64, NonZeroU128};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::merkle::DirChild;
use crate::meta::FileMetadata;
use crate::path::{CanonicalPath, EntryName};
use crate::recovery::{
    CheckoutEpochReport, ClearedEpoch, EpochId, RecoveryClaim, RecoveryEntry,
};

pub const PROTOCOL_VERSION: u16 = 4;
/// Protocol identifier label (transport sessions negotiate per-transport TLS ALPN).
pub const PROTOCOL_PREAMBLE: &[u8] = b"arborsync-v4";
/// Maximum control frame (header + bincode body). Larger → disconnect.
pub const MAX_CONTROL_FRAME: usize = 1024 * 1024;
pub const MAX_DIR_LIST_PAYLOAD: usize = MAX_CONTROL_FRAME / 4;
/// One bulk chunk. A larger chunk is refused before the receiver allocates it.
/// The logical body is the concatenation and may exceed this.
pub const MAX_BULK_CHUNK: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("control frame exceeds 1 MiB")]
    TooLarge,
    #[error("bulk chunk exceeds 16 MiB")]
    BulkTooLarge,
    #[error("truncated frame")]
    Truncated,
    #[error("unsupported envelope version {0}")]
    UnsupportedVersion(u16),
    #[error("trailing bytes inside frame")]
    TrailingBytes,
    #[error("bincode error: {0}")]
    Bincode(String),
    #[error("bulk body length {got} does not match header size {want}")]
    BodySize { got: u64, want: u64 },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub version: u16,
    pub msg: ProtocolMessage,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CheckoutRef {
    pub id: String,
    pub central: CanonicalPath,
    pub op_generation: u64,
    pub settled_op_seq: u64,
    pub legacy_ops_settled: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CheckoutAck {
    pub id: String,
    pub central: CanonicalPath,
    pub master_root: SubtreeRoot,
}

/// One entry of a `DirListResponse`. The wire form is
/// `{ name, kind, node_hash }`; the in-memory form is the variant that fixes
/// which brand of node hash the entry carries.
pub type DirEntry = DirChild;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BulkEncoding {
    Whole = 1,
    Delta = 2,
}

impl Serialize for BulkEncoding {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for BulkEncoding {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            1 => Ok(Self::Whole),
            2 => Ok(Self::Delta),
            other => Err(serde::de::Error::custom(format!(
                "unknown bulk encoding {other}"
            ))),
        }
    }
}

#[derive(
    Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default,
)]
pub struct TransferId(pub u64);

impl TransferId {
    pub const NONE: Self = Self(0);

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Strictly monotonic durable journal position `(generation, seq)` for one
/// checkout, used for contiguous watermark calculation and ledger reclamation.
/// Both components are guaranteed non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JournalPosition {
    generation: NonZeroU64,
    seq: NonZeroU64,
}

impl JournalPosition {
    pub const fn new(generation: u64, seq: u64) -> Option<Self> {
        let Some(generation) = NonZeroU64::new(generation) else {
            return None;
        };
        let Some(seq) = NonZeroU64::new(seq) else {
            return None;
        };
        Some(Self { generation, seq })
    }

    pub const fn from_non_zero(generation: NonZeroU64, seq: NonZeroU64) -> Self {
        Self { generation, seq }
    }

    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }

    pub const fn seq(self) -> NonZeroU64 {
        self.seq
    }

    pub const fn generation_u64(self) -> u64 {
        self.generation.get()
    }

    pub const fn seq_u64(self) -> u64 {
        self.seq.get()
    }

    pub fn random_generation() -> NonZeroU64 {
        let rng = SystemRandom::new();
        let mut out = [0u8; 8];
        loop {
            rng.fill(&mut out).expect("system CSPRNG failed");
            if let Some(generation) = NonZeroU64::new(u64::from_le_bytes(out)) {
                return generation;
            }
        }
    }

    pub const fn to_be_bytes(self) -> [u8; 16] {
        let g = self.generation.get().to_be_bytes();
        let s = self.seq.get().to_be_bytes();
        [
            g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    pub const fn from_be_bytes(bytes: [u8; 16]) -> Option<Self> {
        let generation = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let seq = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self::new(generation, seq)
    }
}

impl Serialize for JournalPosition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (self.generation.get(), self.seq.get()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JournalPosition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (generation, seq) = <(u64, u64)>::deserialize(deserializer)?;
        Self::new(generation, seq).ok_or_else(|| {
            serde::de::Error::custom("JournalPosition generation and seq must both be non-zero")
        })
    }
}

/// Validated non-zero historical 128-bit operation identity preserved across
/// `ASPO` v2 / `ASCO` v1 migrations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LegacyOperationId(NonZeroU128);

impl LegacyOperationId {
    pub const fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        match NonZeroU128::new(u128::from_be_bytes(bytes)) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.get().to_be_bytes()
    }
}

impl Serialize for LegacyOperationId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_bytes().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LegacyOperationId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 16]>::deserialize(deserializer)?;
        Self::from_bytes(bytes)
            .ok_or_else(|| serde::de::Error::custom("LegacyOperationId must be non-zero"))
    }
}

/// Stable cross-session identity of an immutable durable outbound operation,
/// decoupled from its local journal reclamation position.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperationId {
    /// Fresh identity matching the operation's monotonic [`JournalPosition`].
    Positioned(JournalPosition),
    /// Historical 128-bit random identity preserved verbatim across `ASPO` v2 /
    /// `ASCO` v1 migration (guaranteed non-zero).
    Legacy(LegacyOperationId),
}

impl OperationId {
    pub const fn from_position(pos: JournalPosition) -> Self {
        Self::Positioned(pos)
    }

    pub const fn legacy(bytes: [u8; 16]) -> Option<Self> {
        match LegacyOperationId::from_bytes(bytes) {
            Some(id) => Some(Self::Legacy(id)),
            None => None,
        }
    }

    pub const fn position(self) -> Option<JournalPosition> {
        match self {
            Self::Positioned(pos) => Some(pos),
            Self::Legacy(_) => None,
        }
    }

    pub const fn legacy_bytes(self) -> Option<[u8; 16]> {
        match self {
            Self::Positioned(_) => None,
            Self::Legacy(id) => Some(id.to_bytes()),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TransferFailure {
    MissingHash,
    KeepLive,
    SizeMismatch { got: u64, want: u64 },
    UnknownTransfer,
    Wiping,
    DirNotEmpty,
    RecoveryInProgress,
    EpochUnapplied,
    InvalidRename,
    InvalidRoot,
    OutsideCentral,
    ReservedName,
    NoSession,
    UnknownCheckout,
    Other { code: String, message: String },
}

impl TransferFailure {
    pub fn code(&self) -> &str {
        match self {
            Self::MissingHash => "missing_hash",
            Self::KeepLive => "keep_live",
            Self::SizeMismatch { .. } => "size_mismatch",
            Self::UnknownTransfer => "unknown_transfer",
            Self::Wiping => "wiping",
            Self::DirNotEmpty => "dir_not_empty",
            Self::RecoveryInProgress => "recovery_in_progress",
            Self::EpochUnapplied => "epoch_unapplied",
            Self::InvalidRename => "invalid_rename",
            Self::InvalidRoot => "invalid_root",
            Self::OutsideCentral => "outside_central",
            Self::ReservedName => "reserved_name",
            Self::NoSession | Self::UnknownCheckout => "not_subscribed",
            Self::Other { code, .. } => code.as_str(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::MissingHash => "missing_hash".into(),
            Self::KeepLive => "keep_live".into(),
            Self::SizeMismatch { got, want } => {
                format!("verified {got} bytes, announced {want}")
            }
            Self::UnknownTransfer => "unknown_transfer".into(),
            Self::Wiping => "wiping".into(),
            Self::DirNotEmpty => "dir_not_empty".into(),
            Self::RecoveryInProgress => "recovery_in_progress".into(),
            Self::EpochUnapplied => "epoch_unapplied".into(),
            Self::InvalidRename => "invalid_rename".into(),
            Self::InvalidRoot => "cannot delete or replace root /".into(),
            Self::OutsideCentral => "path is not under the subscribed central".into(),
            Self::ReservedName => "reserved_name".into(),
            Self::NoSession => "no live session for this key".into(),
            Self::UnknownCheckout => "checkout is not in the live set".into(),
            Self::Other { message, .. } => message.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TransferOutcome {
    Accepted(Option<FileNode>),
    Rejected(Option<FileMetadata>),
    Failed(TransferFailure),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TransferResult {
    pub id: TransferId,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub outcome: TransferOutcome,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BulkHeader {
    pub transfer_id: TransferId,
    pub path: CanonicalPath,
    pub checkout_id: String,
    pub want_hash: ContentHash,
    pub encoding: BulkEncoding,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ProtocolMessage {
    Subscribe {
        slave_id: String,
        checkouts: Vec<CheckoutRef>,
    },
    SubscribeAck {
        checkouts: Vec<CheckoutAck>,
    },
    SubscribeReject {
        reason: String,
        denied_centrals: Vec<CanonicalPath>,
    },
    RootReport {
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
    },
    RootAck {
        checkout_id: String,
        path: CanonicalPath,
        matched: bool,
        master_root: SubtreeRoot,
    },
    DirListRequest {
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
    },
    DirListResponse {
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        entries: Vec<DirEntry>,
        more: bool,
    },
    FileAnnounce {
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
    },
    Delete {
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    },
    Rename {
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    },
    TransferResult(TransferResult),
    SignatureRequest {
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    },
    Error {
        code: String,
        message: String,
    },
    Disconnect {
        reason: String,
    },
    /// Master -> Slave: active recoveries, sealed epochs, or aborts.
    RecoveryState {
        entries: Vec<RecoveryEntry>,
    },
    /// Slave -> Master: applied epoch inventory and any armed recovery-source claims.
    EpochReport {
        checkouts: Vec<CheckoutEpochReport>,
        claims: Vec<RecoveryClaim>,
    },
    /// Authoritative slave -> Master: create or force-replace a path under an active recovery.
    RecoveryPush {
        transfer_id: TransferId,
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
    },
    /// Authoritative slave -> Master: force-delete a path (optionally recursively) under recovery.
    RecoveryDelete {
        transfer_id: TransferId,
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    },
    /// Slave -> Master: exact subtree root + existence + rescan completion for recovery/epoch checks.
    RecoveryRootReport {
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        root: Option<SubtreeRoot>,
        rescan_complete: bool,
    },
    /// Master -> Slave: explicit server confirmation that listed sealed epochs are cleared.
    EpochCleared {
        checkout_id: String,
        epochs: Vec<ClearedEpoch>,
    },
    /// Slave -> Master: contiguous durably settled operation watermark for
    /// reclaiming acknowledged entries in `COMMITTED_OPERATIONS`.
    OpWatermark {
        checkout_id: String,
        generation: u64,
        settled_seq: u64,
        legacy_ops_settled: bool,
    },
}

impl ProtocolMessage {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn transfer_accepted(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        file_node: Option<FileNode>,
    ) -> Self {
        Self::TransferResult(TransferResult {
            id,
            checkout_id: checkout_id.into(),
            path,
            outcome: TransferOutcome::Accepted(file_node),
        })
    }

    pub fn transfer_rejected(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        current: Option<FileMetadata>,
    ) -> Self {
        Self::TransferResult(TransferResult {
            id,
            checkout_id: checkout_id.into(),
            path,
            outcome: TransferOutcome::Rejected(current),
        })
    }

    pub fn transfer_failed(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        failure: TransferFailure,
    ) -> Self {
        Self::TransferResult(TransferResult {
            id,
            checkout_id: checkout_id.into(),
            path,
            outcome: TransferOutcome::Failed(failure),
        })
    }
}

fn wire_bincode_config() -> impl bincode::config::Config {
    bincode::config::standard()
}

fn decode_wire<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), String> {
    bincode::serde::decode_from_slice(bytes, wire_bincode_config()).map_err(|e| e.to_string())
}

fn dir_entry_name_bytes(entry: &DirEntry) -> &[u8] {
    entry.name().as_str().as_bytes()
}

/// Encoded byte length of a `usize` under `bincode::config::standard()` varint encoding.
pub(crate) fn bincode_varint_len(n: usize) -> usize {
    if n < 251 {
        1
    } else if n <= u16::MAX as usize {
        3
    } else if n <= u32::MAX as usize {
        5
    } else {
        9
    }
}

/// Exact encoded byte length of one `DirEntry` (`WireDirChild`) on the wire.
pub(crate) fn dir_entry_wire_len(entry: &DirEntry) -> usize {
    let name_len = entry.name().as_str().len();
    bincode_varint_len(name_len) + name_len + 1 + 32
}

/// Exact wire payload length of a `DirListResponse` envelope excluding the
/// `entries` vec length prefix and entry bytes.
pub(crate) fn dir_list_fixed_payload_len(
    checkout_id: &str,
    path: &CanonicalPath,
    after: Option<&EntryName>,
) -> usize {
    let version_len = bincode_varint_len(PROTOCOL_VERSION as usize);
    let variant_len = 1; // ProtocolMessage::DirListResponse is discriminant 6 (< 251)
    let checkout_len = bincode_varint_len(checkout_id.len()) + checkout_id.len();
    let path_bytes = path.as_str().len();
    let path_len = bincode_varint_len(path_bytes) + path_bytes;
    let after_len = match after {
        None => 1,
        Some(name) => {
            let n = name.as_str().len();
            1 + bincode_varint_len(n) + n
        }
    };
    let more_len = 1;
    version_len + variant_len + checkout_len + path_len + after_len + more_len
}

/// One `DirListResponse` that `encode_control` can send.
pub fn page_dir_list(
    checkout_id: String,
    path: CanonicalPath,
    after: Option<EntryName>,
    mut entries: Vec<DirEntry>,
) -> ProtocolMessage {
    entries.sort_by(|a, b| dir_entry_name_bytes(a).cmp(dir_entry_name_bytes(b)));
    if let Some(cursor) = &after {
        let cursor = cursor.as_str().as_bytes();
        entries.retain(|entry| dir_entry_name_bytes(entry) > cursor);
    }

    let base = dir_list_fixed_payload_len(&checkout_id, &path, after.as_ref());
    let mut entries_bytes = 0usize;
    let mut n = 0usize;
    for entry in &entries {
        let next_bytes = entries_bytes + dir_entry_wire_len(entry);
        let next_n = n + 1;
        let total = base + bincode_varint_len(next_n) + next_bytes;
        if total > MAX_DIR_LIST_PAYLOAD {
            break;
        }
        entries_bytes = next_bytes;
        n = next_n;
    }
    if n == 0 && !entries.is_empty() {
        n = 1;
    }
    let more = n < entries.len();
    entries.truncate(n);
    ProtocolMessage::DirListResponse {
        checkout_id,
        path,
        after,
        entries,
        more,
    }
}

pub(crate) fn split_frame(buf: &[u8]) -> Result<(&[u8], usize), FrameError> {
    if buf.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let len = u32::from_be_bytes(buf[0..4].try_into().expect("4 bytes")) as usize;
    if len > MAX_CONTROL_FRAME {
        return Err(FrameError::TooLarge);
    }
    let total = 4 + len;
    if buf.len() < total {
        return Err(FrameError::Truncated);
    }
    Ok((&buf[4..total], total))
}

/// `u32be length || bincode(version) || bincode(msg)`, the byte layout of
/// `bincode(Envelope)`.
pub fn encode_control(msg: &ProtocolMessage) -> Result<Vec<u8>, FrameError> {
    let mut frame = Vec::with_capacity(64);
    frame.extend_from_slice(&[0u8; 4]);
    let cfg = wire_bincode_config();
    bincode::serde::encode_into_std_write(PROTOCOL_VERSION, &mut frame, cfg)
        .map_err(|e| FrameError::Bincode(e.to_string()))?;
    bincode::serde::encode_into_std_write(msg, &mut frame, cfg)
        .map_err(|e| FrameError::Bincode(e.to_string()))?;
    let payload_len = frame.len() - 4;
    if payload_len > MAX_CONTROL_FRAME {
        return Err(FrameError::TooLarge);
    }
    frame[0..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(frame)
}

pub(crate) fn decode_control_payload(payload: &[u8]) -> Result<ProtocolMessage, FrameError> {
    let (version, ver_len): (u16, usize) = decode_wire(payload).map_err(FrameError::Bincode)?;
    if version != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(version));
    }
    let (msg, msg_len) = decode_wire(&payload[ver_len..]).map_err(FrameError::Bincode)?;
    if ver_len + msg_len != payload.len() {
        return Err(FrameError::TrailingBytes);
    }
    Ok(msg)
}

/// Decode one control frame. Returns the message and the number of bytes
/// consumed from `buf` (4 + length). The length prefix must cover exactly
/// `bincode(version) || bincode(msg)` with no trailing bytes inside it.
pub fn decode_control(buf: &[u8]) -> Result<(ProtocolMessage, usize), FrameError> {
    let (payload, total) = split_frame(buf)?;
    Ok((decode_control_payload(payload)?, total))
}

/// `u32be header_len || bincode(BulkHeader) || chunks`.
/// Each chunk is `u32be len || bytes`, `len` at most [`MAX_BULK_CHUNK`].
/// The concatenation of the chunks is `header.size` bytes.
pub fn encode_bulk(header: &BulkHeader, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    encode_bulk_chunks(header, body, MAX_BULK_CHUNK)
}

/// Like [`encode_bulk`], but takes ownership of `body` and drops it as soon as
/// the wire frame is built.
pub fn encode_bulk_owned(header: &BulkHeader, body: Vec<u8>) -> Result<Vec<u8>, FrameError> {
    encode_bulk_chunks(header, &body, MAX_BULK_CHUNK)
}

pub fn encode_bulk_chunks(
    header: &BulkHeader,
    body: &[u8],
    chunk_max: usize,
) -> Result<Vec<u8>, FrameError> {
    if chunk_max == 0 || chunk_max > MAX_BULK_CHUNK {
        return Err(FrameError::BulkTooLarge);
    }
    if body.len() as u64 != header.size {
        return Err(FrameError::BodySize {
            got: body.len() as u64,
            want: header.size,
        });
    }
    let header_bytes = bulk_header_frame(header)?;
    let num_chunks = body.len().div_ceil(chunk_max);
    let total_cap = header_bytes
        .len()
        .saturating_add(body.len())
        .saturating_add(num_chunks.saturating_mul(4));
    let mut frame = Vec::with_capacity(total_cap);
    frame.extend_from_slice(&header_bytes);
    for chunk in body.chunks(chunk_max) {
        frame.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        frame.extend_from_slice(chunk);
    }
    Ok(frame)
}

pub(crate) fn bulk_header_frame(header: &BulkHeader) -> Result<Vec<u8>, FrameError> {
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(&[0u8; 4]);
    bincode::serde::encode_into_std_write(header, &mut frame, wire_bincode_config())
        .map_err(|e| FrameError::Bincode(e.to_string()))?;
    let payload_len = frame.len() - 4;
    if payload_len > MAX_CONTROL_FRAME {
        return Err(FrameError::TooLarge);
    }
    frame[0..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(frame)
}

pub fn decode_bulk(buf: &[u8]) -> Result<(BulkHeader, Vec<u8>, usize), FrameError> {
    let (header, header_end) = decode_bulk_header(buf)?;
    let (body, consumed) = take_chunks(&buf[header_end..], header.size)?;
    Ok((header, body, header_end + consumed))
}

pub fn decode_bulk_header(buf: &[u8]) -> Result<(BulkHeader, usize), FrameError> {
    let (payload, header_end) = split_frame(buf)?;
    let header = decode_bulk_header_payload(payload)?;
    Ok((header, header_end))
}

pub(crate) fn decode_bulk_header_payload(payload: &[u8]) -> Result<BulkHeader, FrameError> {
    let (header, consumed): (BulkHeader, usize) =
        decode_wire(payload).map_err(FrameError::Bincode)?;
    if consumed != payload.len() {
        return Err(FrameError::TrailingBytes);
    }
    Ok(header)
}

pub(crate) fn chunk_len(raw: u32) -> Result<usize, FrameError> {
    let len = raw as usize;
    if len == 0 || len > MAX_BULK_CHUNK {
        return Err(FrameError::BulkTooLarge);
    }
    Ok(len)
}

fn take_chunks(buf: &[u8], size: u64) -> Result<(Vec<u8>, usize), FrameError> {
    let mut body = Vec::new();
    let mut pos = 0;
    while (body.len() as u64) < size {
        if buf.len().saturating_sub(pos) < 4 {
            return Err(FrameError::Truncated);
        }
        let raw = u32::from_be_bytes(buf[pos..pos + 4].try_into().expect("4 bytes"));
        let n = chunk_len(raw)?;
        let next = pos + 4 + n;
        if buf.len() < next {
            return Err(FrameError::Truncated);
        }
        let end = (body.len() as u64)
            .checked_add(n as u64)
            .ok_or(FrameError::BulkTooLarge)?;
        if end > size {
            return Err(FrameError::BodySize {
                got: end,
                want: size,
            });
        }
        body.extend_from_slice(&buf[pos + 4..next]);
        pos = next;
    }
    Ok((body, pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::DirNode;

    #[test]
    fn dir_list_sizing_matches_encoded_wire_length_across_varint_boundaries() {
        let path = CanonicalPath::parse("/src/sub").unwrap();
        for (after, count) in [
            (None, 0usize),
            (None, 1),
            (None, 250),
            (None, 251),
            (Some(EntryName::parse("cursor.txt").unwrap()), 300),
            (Some(EntryName::parse(&"k".repeat(251)).unwrap()), 10),
        ] {
            let entries: Vec<DirEntry> = (0..count)
                .map(|i| match i % 3 {
                    0 => DirEntry::File {
                        name: EntryName::parse(&format!("f{i:04}")).unwrap(),
                        node: FileNode::from_bytes([1; 32]),
                    },
                    1 => DirEntry::Directory {
                        name: EntryName::parse(&format!("d{i:04}")).unwrap(),
                        node: DirNode::from_bytes([2; 32]),
                    },
                    _ => DirEntry::Symlink {
                        name: EntryName::parse(&format!("s{i:04}")).unwrap(),
                        node: FileNode::from_bytes([3; 32]),
                    },
                })
                .collect();
            let computed = dir_list_fixed_payload_len("src", &path, after.as_ref())
                + bincode_varint_len(entries.len())
                + entries.iter().map(dir_entry_wire_len).sum::<usize>();
            let msg = ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: path.clone(),
                after: after.clone(),
                entries,
                more: true,
            };
            let encoded = encode_control(&msg).unwrap();
            assert_eq!(computed, encoded.len() - 4, "count={count}");
        }
    }

    #[test]
    fn page_dir_list_sets_more_accurately_at_exact_boundary_and_single_oversized_entry() {
        let path = CanonicalPath::parse("/src").unwrap();
        // Single entry larger than MAX_DIR_LIST_PAYLOAD still makes progress and sets more=false.
        let huge_name = EntryName::parse(&"z".repeat(MAX_DIR_LIST_PAYLOAD + 100)).unwrap();
        let single = vec![DirEntry::File {
            name: huge_name,
            node: FileNode::from_bytes([7; 32]),
        }];
        let page = page_dir_list("src".into(), path.clone(), None, single);
        match page {
            ProtocolMessage::DirListResponse { entries, more, .. } => {
                assert_eq!(entries.len(), 1);
                assert!(!more, "single remaining entry must set more=false");
            }
            other => panic!("expected DirListResponse, got {other:?}"),
        }

        // Exact fit vs +1 entry triggers more=true cleanly, and payload stays <= MAX_DIR_LIST_PAYLOAD.
        let entries: Vec<DirEntry> = (0..10_000)
            .map(|i| DirEntry::File {
                name: EntryName::parse(&format!("file_{i:05}.txt")).unwrap(),
                node: FileNode::from_bytes([3; 32]),
            })
            .collect();
        let first = page_dir_list("src".into(), path.clone(), None, entries.clone());
        let ProtocolMessage::DirListResponse {
            entries: first_entries,
            more,
            ..
        } = &first
        else {
            panic!("expected DirListResponse");
        };
        assert!(*more);
        let first_len = encode_control(&first).unwrap().len() - 4;
        assert!(first_len <= MAX_DIR_LIST_PAYLOAD);
        // Adding one more entry would exceed MAX_DIR_LIST_PAYLOAD.
        let mut plus_one = first_entries.clone();
        plus_one.push(entries[first_entries.len()].clone());
        let overflow_msg = ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path,
            after: None,
            entries: plus_one,
            more: true,
        };
        assert!(encode_control(&overflow_msg).unwrap().len() - 4 > MAX_DIR_LIST_PAYLOAD);
    }
}
