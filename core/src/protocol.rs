use serde::{Deserialize, Serialize};

use crate::cdc::{ChunkHash, ChunkRef};
use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;

pub const PROTOCOL_VERSION: u16 = 16;
/// Protocol identifier label (transport sessions negotiate per-transport TLS ALPN).
pub const PROTOCOL_PREAMBLE: &[u8] = b"arborsync-v16";
/// Maximum control frame (header + bincode body). Larger → disconnect.
pub const MAX_CONTROL_FRAME: usize = 2 * 1024 * 1024;
/// Target encoded-byte budget for one `ChangesResponse` page (~1 MiB, comfortably
/// inside `MAX_CONTROL_FRAME`).
pub const CHANGES_PAGE_MAX_BYTES: u32 = 1024 * 1024;
/// One bulk chunk. A larger chunk is refused before the receiver allocates it.
/// The logical body is the concatenation and may exceed this.
pub const MAX_BULK_CHUNK: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("control frame exceeds 2 MiB")]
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
    pub case_insensitive: bool,
    pub conflicts: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CheckoutAck {
    pub id: String,
    pub central: CanonicalPath,
    pub master_root: SubtreeRoot,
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

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TransferFailure {
    MissingHash,
    MissingBlob,
    KeepLive,
    SizeMismatch { got: u64, want: u64 },
    UnknownTransfer,
    Wiping,
    InvalidCommit,
    InvalidRoot,
    OutsideCentral,
    ReservedName,
    Ignored,
    NoSession,
    UnknownCheckout,
    CaseCollision { existing: String },
    NoSpace,
    Other { code: String, message: String },
}

impl TransferFailure {
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::NoSpace | Self::MissingBlob | Self::MissingHash | Self::SizeMismatch { .. }
                | Self::UnknownTransfer | Self::Wiping | Self::Other { .. }
        )
    }

    pub fn code(&self) -> &str {
        match self {
            Self::MissingHash => "missing_hash",
            Self::MissingBlob => "missing_blob",
            Self::KeepLive => "keep_live",
            Self::SizeMismatch { .. } => "size_mismatch",
            Self::UnknownTransfer => "unknown_transfer",
            Self::Wiping => "wiping",
            Self::InvalidCommit => "invalid_commit",
            Self::InvalidRoot => "invalid_root",
            Self::OutsideCentral => "outside_central",
            Self::ReservedName => "reserved_name",
            Self::Ignored => "ignored",
            Self::NoSession | Self::UnknownCheckout => "not_subscribed",
            Self::CaseCollision { .. } => "case_collision",
            Self::NoSpace => "no_space",
            Self::Other { code, .. } => code.as_str(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::MissingHash => "missing_hash".into(),
            Self::MissingBlob => "missing_blob".into(),
            Self::KeepLive => "keep_live".into(),
            Self::SizeMismatch { got, want } => {
                format!("verified {got} bytes, announced {want}")
            }
            Self::UnknownTransfer => "unknown_transfer".into(),
            Self::Wiping => "wiping".into(),
            Self::InvalidCommit => "invalid_commit".into(),
            Self::InvalidRoot => "cannot delete or replace root /".into(),
            Self::OutsideCentral => "path is not under the subscribed central".into(),
            Self::ReservedName => "reserved_name".into(),
            Self::Ignored => "path is ignored".into(),
            Self::NoSession => "no live session for this key".into(),
            Self::UnknownCheckout => "checkout is not in the live set".into(),
            Self::CaseCollision { existing } => {
                format!("case-insensitive collision with existing entry {existing}")
            }
            Self::NoSpace => "no space left on device".into(),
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
    #[serde(default)]
    pub master_seq: u64,
    #[serde(default)]
    pub op_seqs: Vec<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Present(FileMetadata),
    Deleted,
    Untracked,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeEntry {
    pub path: CanonicalPath,
    pub seq: u64,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOp {
    pub path: CanonicalPath,
    pub base_seq: Option<u64>,
    pub base: Option<FileMetadata>,
    pub new: Option<FileMetadata>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BulkHeader {
    pub content_hash: ContentHash,
    pub chunk_count: u32,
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
        #[serde(default)]
        master_seq: u64,
        master_epoch: u64,
        ignore: Vec<String>,
    },
    SubscribeReject {
        reason: String,
        denied_centrals: Vec<CanonicalPath>,
    },
    RootReport {
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
        seq: u64,
        conflicts: u64,
    },
    RootAck {
        checkout_id: String,
        path: CanonicalPath,
        matched: bool,
        seq: u64,
    },
    Commit {
        transfer_id: TransferId,
        checkout_id: String,
        ops: Vec<CommitOp>,
    },
    TransferResult(TransferResult),
    /// Slave -> Master (upload-then-commit): offer a content-addressed blob and its
    /// FastCDC chunk manifest before sending `Commit`.
    BlobOffer {
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
        #[serde(default)]
        hint_path: Option<CanonicalPath>,
    },
    /// Slave -> Master (download): request the FastCDC chunk manifest for `content_hash`.
    NeedBlob {
        content_hash: ContentHash,
    },
    /// Master -> Slave: chunk manifest for a requested blob.
    BlobManifest {
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
    },
    /// Master -> Slave (for upload) or Slave -> Master (for download):
    /// request only the missing FastCDC chunks over a bulk stream.
    NeedChunks {
        content_hash: ContentHash,
        missing: Vec<ChunkHash>,
    },
    /// Master -> Slave: blob `content_hash` is staged/present on master; slave may commit.
    BlobReady {
        content_hash: ContentHash,
    },
    /// Peer -> Peer: requested blob or chunk source is no longer available locally.
    BlobMissing {
        content_hash: ContentHash,
    },
    Error {
        code: String,
        message: String,
    },
    Disconnect {
        reason: String,
    },
    /// Master -> Slave: lightweight coalesced wake-up indicating master `seq`
    /// advanced under at least one of the slave's subscribed prefixes.
    ChangesAvailable {
        master_seq: u64,
    },
    /// Slave -> Master: pull next byte-capped page of changes under
    /// `checkout_id`'s prefix (`since_seq == 0` scans live `META` in path order
    /// starting strictly after `after_path`; `since_seq > 0` scans `CHANGE_LOG`
    /// with `since_seq < seq <= master_seq`).
    GetChanges {
        checkout_id: String,
        since_seq: u64,
        after_path: Option<CanonicalPath>,
        max_bytes: u32,
    },
    /// Master -> Slave: byte-capped page of changes since `since_seq` (or
    /// `truncated: true` if `since_seq` is older than master's tombstone
    /// retention horizon). `next_after_path` is `Some(last_path)` when more
    /// snapshot pages remain and `None` on incremental pages or the final
    /// snapshot page.
    ChangesResponse {
        checkout_id: String,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
        next_after_path: Option<CanonicalPath>,
        master_seq: u64,
        truncated: bool,
    },
}

impl ProtocolMessage {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn commit_put(
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        base_seq: Option<u64>,
        base: Option<FileMetadata>,
        new: FileMetadata,
    ) -> Self {
        Self::Commit {
            transfer_id,
            checkout_id: checkout_id.into(),
            ops: vec![CommitOp {
                path,
                base_seq,
                base,
                new: Some(new),
            }],
        }
    }

    pub fn commit_delete(
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        base_seq: Option<u64>,
        base: Option<FileMetadata>,
    ) -> Self {
        Self::Commit {
            transfer_id,
            checkout_id: checkout_id.into(),
            ops: vec![CommitOp {
                path,
                base_seq,
                base,
                new: None,
            }],
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn transfer_accepted(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        file_node: Option<FileNode>,
    ) -> Self {
        Self::transfer_accepted_seq(id, checkout_id, path, file_node, 0)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn transfer_accepted_seq(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        file_node: Option<FileNode>,
        master_seq: u64,
    ) -> Self {
        let op_seqs = if master_seq > 0 { vec![master_seq] } else { Vec::new() };
        Self::transfer_accepted_ops(id, checkout_id, path, file_node, master_seq, op_seqs)
    }

    pub fn transfer_accepted_ops(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        file_node: Option<FileNode>,
        master_seq: u64,
        op_seqs: Vec<u64>,
    ) -> Self {
        Self::TransferResult(TransferResult {
            id,
            checkout_id: checkout_id.into(),
            path,
            outcome: TransferOutcome::Accepted(file_node),
            master_seq,
            op_seqs,
        })
    }

    pub fn transfer_rejected(
        id: TransferId,
        checkout_id: impl Into<String>,
        path: CanonicalPath,
        current: Option<FileMetadata>,
        master_seq: u64,
    ) -> Self {
        Self::TransferResult(TransferResult {
            id,
            checkout_id: checkout_id.into(),
            path,
            outcome: TransferOutcome::Rejected(current),
            master_seq,
            op_seqs: Vec::new(),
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
            master_seq: 0,
            op_seqs: Vec::new(),
        })
    }
}

fn wire_bincode_config() -> impl bincode::config::Config {
    bincode::config::standard()
}

fn decode_wire<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), String> {
    bincode::serde::decode_from_slice(bytes, wire_bincode_config()).map_err(|e| e.to_string())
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
