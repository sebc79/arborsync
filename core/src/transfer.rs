use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use copia::{BlockSignature, Signature, Sync, SyncBuilder};

use crate::apply;
use crate::hash::ContentHash;
use crate::meta::{self, EntryKind, hash_bytes};
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkEncoding, BulkHeader, MAX_CONTROL_FRAME, ProtocolMessage, TransferFailure, TransferId,
    TransferOutcome, TransferResult, encode_control,
};

pub use crate::apply::{ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan};

pub const MIN_DELTA_BASIS: u64 = 4096;

/// Copia's default block size (`SyncConfig::default().block_size`).
const COPIA_BLOCK_SIZE: usize = 2048;

/// Minimum bincode standard-encoding size of one `copia::BlockSignature`:
/// 1-byte varint `index` + 1-byte varint `weak_hash` + 32-byte `StrongHash`.
const MIN_BLOCK_SIG_BYTES: usize = 34;

/// Maximum basis file size whose Copia signature can possibly fit inside
/// [`MAX_CONTROL_FRAME`]. Files larger than this always request `Whole`
/// without reading the basis or building a signature.
pub const MAX_DELTA_BASIS: u64 =
    ((MAX_CONTROL_FRAME / MIN_BLOCK_SIG_BYTES) as u64) * (COPIA_BLOCK_SIZE as u64);

/// Maximum wire size accepted or emitted for a `BulkEncoding::Delta` body.
/// Larger deltas fall back to streaming `BulkEncoding::Whole` on the sender
/// and are rejected before allocation on the receiver.
pub const MAX_DELTA_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum source file size for which the sender will attempt in-memory Copia
/// delta generation (Copia's `delta` reads the full source into RAM).
const MAX_DELTA_SOURCE_BYTES: u64 = MAX_DELTA_BASIS + MAX_DELTA_BYTES;

/// Maximum heap bytes bincode may allocate while deserializing a `copia::Delta`.
const MAX_DELTA_DECODE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskKind {
    Whole,
    Delta,
}

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("source bytes do not hash to want_hash")]
    HashMismatch,
    #[error("copia: {0}")]
    Copia(String),
    #[error("bincode: {0}")]
    Bincode(String),
    #[error("delta size {got} exceeds limit {max}")]
    DeltaTooLarge { got: u64, max: u64 },
    #[error("signature exceeds control frame limit")]
    SignatureTooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkTransfer {
    pub header: BulkHeader,
    pub body: Vec<u8>,
}

/// Streaming bulk payload: either an in-memory buffer (deltas, symlink targets)
/// or an open regular file descriptor streamed directly in chunks.
pub enum BulkSource {
    Bytes(Vec<u8>),
    File(File),
}

pub struct PreparedBulk {
    pub header: BulkHeader,
    pub body: BulkSource,
}

impl PreparedBulk {
    fn new(
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        encoding: BulkEncoding,
        size: u64,
        body: BulkSource,
    ) -> Self {
        Self {
            header: BulkHeader {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                encoding,
                size,
            },
            body,
        }
    }

    pub(crate) fn into_transfer(self) -> io::Result<BulkTransfer> {
        let body = match self.body {
            BulkSource::Bytes(bytes) => bytes,
            BulkSource::File(file) => {
                let mut buf = Vec::with_capacity(self.header.size.min(64 * 1024 * 1024) as usize);
                file.take(self.header.size).read_to_end(&mut buf)?;
                buf
            }
        };
        Ok(BulkTransfer {
            header: self.header,
            body,
        })
    }
}

pub enum PreparedFulfill {
    Bulk(PreparedBulk),
    Control(ProtocolMessage),
}

/// Off-mutex bulk fulfill job produced by `Master` or `Slave`.
#[derive(Clone, Debug)]
pub struct FulfillJob {
    pub transfer_id: TransferId,
    pub host: PathBuf,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub want_hash: ContentHash,
    pub signature: Vec<u8>,
}

impl FulfillJob {
    /// Prepare a streaming bulk send without loading a whole regular file into
    /// RAM. Intended to run on a blocking thread off the engine mutex.
    pub fn prepare_stream(self) -> io::Result<PreparedFulfill> {
        prepare_fulfill_host(
            self.transfer_id,
            self.checkout_id,
            self.path,
            self.want_hash,
            &self.signature,
            &self.host,
        )
    }

    /// Execute synchronously into either an in-memory [`BulkTransfer`] or a
    /// control fallback message (for example `missing_hash`).
    pub fn into_bulk_or_control(self) -> io::Result<Result<BulkTransfer, ProtocolMessage>> {
        match self.prepare_stream()? {
            PreparedFulfill::Bulk(bulk) => Ok(Ok(bulk.into_transfer()?)),
            PreparedFulfill::Control(msg) => Ok(Err(msg)),
        }
    }
}

/// Off-mutex signature generation job produced by `Master` or `Slave`.
#[derive(Clone, Debug)]
pub struct SignatureJob {
    pub transfer_id: TransferId,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub want_hash: ContentHash,
    pub kind: EntryKind,
    pub host: PathBuf,
    pub skip_live: bool,
}

impl SignatureJob {
    pub fn try_build(self) -> io::Result<ProtocolMessage> {
        signature_request_for_host(
            self.transfer_id,
            self.checkout_id,
            self.path,
            self.want_hash,
            self.kind,
            &self.host,
            self.skip_live,
        )
    }

    pub fn build(self) -> ProtocolMessage {
        let (transfer_id, checkout_id, path, want_hash) = (
            self.transfer_id,
            self.checkout_id.clone(),
            self.path.clone(),
            self.want_hash,
        );
        self.try_build().unwrap_or_else(|err| {
            log::warn!(
                "signature generation failed for {}, asking for whole file: {err}",
                path.as_str()
            );
            ProtocolMessage::SignatureRequest {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                signature: Vec::new(),
            }
        })
    }
}

pub fn ask_kind(kind: EntryKind, basis_size: Option<u64>) -> AskKind {
    match (kind, basis_size) {
        (EntryKind::File, Some(n)) if (MIN_DELTA_BASIS..=MAX_DELTA_BASIS).contains(&n) => {
            AskKind::Delta
        }
        _ => AskKind::Whole,
    }
}

pub fn signature_bytes(basis: &[u8]) -> Result<Vec<u8>, TransferError> {
    signature_from_reader(Cursor::new(basis))
}

/// Stream Copia block signatures from `reader` in `COPIA_BLOCK_SIZE` chunks
/// without loading the entire basis file into RAM.
pub fn signature_from_reader<R: Read>(mut reader: R) -> Result<Vec<u8>, TransferError> {
    let block_size = engine().block_size();
    debug_assert_eq!(block_size, COPIA_BLOCK_SIZE);
    let mut buf = vec![0u8; block_size];
    let mut blocks = Vec::new();
    let mut file_size = 0u64;
    let mut index = 0u32;
    loop {
        let mut filled = 0usize;
        while filled < block_size {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(TransferError::Copia(err.to_string())),
            }
        }
        if filled == 0 {
            break;
        }
        file_size += filled as u64;
        if file_size > MAX_DELTA_BASIS {
            return Err(TransferError::SignatureTooLarge);
        }
        blocks.push(BlockSignature::compute(index, &buf[..filled]));
        index = index
            .checked_add(1)
            .ok_or_else(|| TransferError::Copia("block index overflow".into()))?;
        if filled < block_size {
            break;
        }
    }
    encode_copia(&Signature {
        block_size,
        file_size,
        blocks,
    })
}

pub fn delta_bytes(source: &[u8], signature: &[u8]) -> Result<Vec<u8>, TransferError> {
    delta_from_reader(Cursor::new(source), signature)
}

fn delta_from_reader<R: Read>(source: R, signature: &[u8]) -> Result<Vec<u8>, TransferError> {
    let config = bincode::config::standard().with_limit::<MAX_CONTROL_FRAME>();
    let (sig, _): (Signature, _) = bincode::serde::decode_from_slice(signature, config)
        .map_err(|err| TransferError::Bincode(err.to_string()))?;
    let delta = engine()
        .delta(source, &sig)
        .map_err(|err| TransferError::Copia(err.to_string()))?;
    encode_copia(&delta)
}

fn try_delta_reader<R: Read>(source: R, len: u64, signature: &[u8]) -> Option<Vec<u8>> {
    if signature.is_empty() || len == 0 || len > MAX_DELTA_SOURCE_BYTES {
        return None;
    }
    delta_from_reader(source, signature)
        .ok()
        .filter(|delta| (delta.len() as u64) < len && (delta.len() as u64) <= MAX_DELTA_BYTES)
}

pub fn patch_bytes(basis: &[u8], delta: &[u8]) -> Result<Vec<u8>, TransferError> {
    let mut out = Vec::new();
    patch_into(Some(Cursor::new(basis)), delta, &mut out)?;
    Ok(out)
}

pub fn patch_into<R: io::Read + io::Seek, W: io::Write>(
    basis: Option<R>,
    delta: &[u8],
    out: &mut W,
) -> Result<(), TransferError> {
    if delta.len() as u64 > MAX_DELTA_BYTES {
        return Err(TransferError::DeltaTooLarge {
            got: delta.len() as u64,
            max: MAX_DELTA_BYTES,
        });
    }
    patch_into_reader(basis, Cursor::new(delta), out)
}

pub fn patch_into_reader<R: io::Read + io::Seek, D: io::Read, W: io::Write>(
    basis: Option<R>,
    mut delta_reader: D,
    out: &mut W,
) -> Result<(), TransferError> {
    let config = bincode::config::standard().with_limit::<MAX_DELTA_DECODE_BYTES>();
    let delta: copia::Delta = bincode::serde::decode_from_std_read(&mut delta_reader, config)
        .map_err(|err| TransferError::Bincode(err.to_string()))?;
    let res = match basis {
        Some(basis) => engine().patch(basis, &delta, out),
        None => engine().patch(Cursor::new(&[][..]), &delta, out),
    };
    res.map_err(|err| TransferError::Copia(err.to_string()))
}

pub fn fulfill(
    transfer_id: TransferId,
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    source: &[u8],
    signature: &[u8],
) -> Result<BulkTransfer, TransferError> {
    if hash_bytes(source) != want_hash {
        return Err(TransferError::HashMismatch);
    }
    let (encoding, body) = match try_delta_reader(Cursor::new(source), source.len() as u64, signature)
    {
        Some(delta) => (BulkEncoding::Delta, delta),
        None => (BulkEncoding::Whole, source.to_vec()),
    };
    Ok(BulkTransfer {
        header: BulkHeader {
            transfer_id,
            checkout_id: checkout_id.into(),
            path,
            want_hash,
            encoding,
            size: body.len() as u64,
        },
        body,
    })
}

/// Prepare a host file or symlink for bulk sending without buffering a whole
/// regular file into RAM.
///
/// Regular files are opened with `O_NOFOLLOW | O_NONBLOCK`, verified with
/// `fstat`, and stream-hashed with BLAKE3. When sending `BulkEncoding::Whole`,
/// the open `File` is rewound and returned in [`BulkSource::File`] so the
/// transport can stream it directly in bounded chunks.
pub fn prepare_fulfill_host(
    transfer_id: TransferId,
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> io::Result<PreparedFulfill> {
    let missing = |checkout_id: String, path: CanonicalPath| {
        Ok(PreparedFulfill::Control(ProtocolMessage::TransferResult(
            TransferResult {
                id: transfer_id,
                checkout_id,
                path,
                outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                master_seq: 0,
            },
        )))
    };
    let md = match fs::symlink_metadata(host) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return missing(checkout_id, path),
        Err(err) => return Err(err),
    };
    if md.file_type().is_symlink() {
        let target = match fs::read_link(host) {
            Ok(target) => target,
            Err(err) if meta::is_absent_err(&err) => return missing(checkout_id, path),
            Err(err) => return Err(err),
        };
        let bytes = target.as_os_str().as_bytes().to_vec();
        if hash_bytes(&bytes) != want_hash {
            return missing(checkout_id, path);
        }
        let size = bytes.len() as u64;
        return Ok(PreparedFulfill::Bulk(PreparedBulk::new(
            transfer_id,
            checkout_id,
            path,
            want_hash,
            BulkEncoding::Whole,
            size,
            BulkSource::Bytes(bytes),
        )));
    }
    if !md.file_type().is_file() {
        return missing(checkout_id, path);
    }
    let mut file = match apply::open_nofollow_nonblock(host) {
        Ok(file) => file,
        Err(err) if meta::is_missing_or_non_regular(&err) => return missing(checkout_id, path),
        Err(err) => return Err(err),
    };
    let mut hasher = blake3::Hasher::new();
    let len = io::copy(&mut file, &mut hasher)?;
    if ContentHash::from_bytes(*hasher.finalize().as_bytes()) != want_hash {
        return missing(checkout_id, path);
    }
    file.seek(SeekFrom::Start(0))?;
    if !signature.is_empty() {
        if let Some(delta) = try_delta_reader((&mut file).take(len), len, signature) {
            let size = delta.len() as u64;
            return Ok(PreparedFulfill::Bulk(PreparedBulk::new(
                transfer_id,
                checkout_id,
                path,
                want_hash,
                BulkEncoding::Delta,
                size,
                BulkSource::Bytes(delta),
            )));
        }
        file.seek(SeekFrom::Start(0))?;
    }
    Ok(PreparedFulfill::Bulk(PreparedBulk::new(
        transfer_id,
        checkout_id,
        path,
        want_hash,
        BulkEncoding::Whole,
        len,
        BulkSource::File(file),
    )))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn signature_request_for_host(
    transfer_id: TransferId,
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    host: &Path,
    skip_live: bool,
) -> io::Result<ProtocolMessage> {
    let basis = if skip_live || kind != EntryKind::File {
        None
    } else {
        match apply::open_nofollow_nonblock(host) {
            Ok(file) => Some((file.metadata()?.len(), file)),
            Err(err) if meta::is_missing_or_non_regular(&err) => None,
            Err(err) => return Err(err),
        }
    };
    Ok(build_signature_request(
        transfer_id,
        checkout_id.into(),
        path,
        want_hash,
        kind,
        basis,
    ))
}

pub fn signature_request(
    transfer_id: TransferId,
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    live: Option<&[u8]>,
) -> ProtocolMessage {
    build_signature_request(
        transfer_id,
        checkout_id.into(),
        path,
        want_hash,
        kind,
        live.map(|b| (b.len() as u64, Cursor::new(b))),
    )
}

fn build_signature_request<R: Read>(
    transfer_id: TransferId,
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    basis: Option<(u64, R)>,
) -> ProtocolMessage {
    let signature = match basis {
        Some((len, reader)) if ask_kind(kind, Some(len)) == AskKind::Delta => {
            signature_from_reader(reader).unwrap_or_else(|err| {
                log::warn!("copia signature failed, asking for a whole file: {err}");
                Vec::new()
            })
        }
        _ => Vec::new(),
    };
    let mut msg = ProtocolMessage::SignatureRequest {
        transfer_id,
        checkout_id,
        path,
        want_hash,
        signature,
    };
    if encode_control(&msg).is_err() {
        if let ProtocolMessage::SignatureRequest { signature, .. } = &mut msg {
            signature.clear();
        }
    }
    msg
}

fn engine() -> copia::CopiaSync {
    SyncBuilder::new().build()
}

fn encode_copia<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, TransferError> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|err| TransferError::Bincode(err.to_string()))
}
