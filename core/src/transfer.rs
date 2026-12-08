use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use copia::{BlockSignature, Signature, Sync, SyncBuilder};

use crate::apply;
use crate::hash::ContentHash;
use crate::meta::{EntryKind, hash_bytes};
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkEncoding, BulkHeader, MAX_CONTROL_FRAME, ProtocolMessage, encode_control,
};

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

pub enum PreparedFulfill {
    Bulk(PreparedBulk),
    Control(ProtocolMessage),
}

/// Off-mutex signature generation job produced by `Master` or `Slave`.
#[derive(Clone, Debug)]
pub struct SignatureJob {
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
            self.checkout_id,
            self.path,
            self.want_hash,
            self.kind,
            &self.host,
            self.skip_live,
        )
    }

    pub fn build(self) -> ProtocolMessage {
        let checkout_id = self.checkout_id.clone();
        let path = self.path.clone();
        let want_hash = self.want_hash;
        self.try_build().unwrap_or_else(|err| {
            log::warn!(
                "signature generation failed for {}, asking for whole file: {err}",
                path.as_str()
            );
            ProtocolMessage::SignatureRequest {
                checkout_id,
                path,
                want_hash,
                signature: Vec::new(),
            }
        })
    }
}

pub(crate) enum FulfillOutcome {
    Bulk(BulkTransfer),
    Control(ProtocolMessage),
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
    let signature = Signature {
        block_size,
        file_size,
        blocks,
    };
    encode_copia(&signature)
}

pub fn delta_bytes(source: &[u8], signature: &[u8]) -> Result<Vec<u8>, TransferError> {
    delta_from_reader(Cursor::new(source), signature)
}

fn delta_from_reader<R: Read>(source: R, signature: &[u8]) -> Result<Vec<u8>, TransferError> {
    let signature: Signature = decode_copia_signature(signature)?;
    let delta = engine()
        .delta(source, &signature)
        .map_err(|err| TransferError::Copia(err.to_string()))?;
    encode_copia(&delta)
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
    let delta: copia::Delta = decode_copia_delta(delta)?;
    apply_copia_patch(basis, &delta, out)
}

pub fn patch_into_reader<R: io::Read + io::Seek, D: io::Read, W: io::Write>(
    basis: Option<R>,
    delta_reader: D,
    out: &mut W,
) -> Result<(), TransferError> {
    let delta: copia::Delta = decode_copia_delta_reader(delta_reader)?;
    apply_copia_patch(basis, &delta, out)
}

fn apply_copia_patch<R: io::Read + io::Seek, W: io::Write>(
    basis: Option<R>,
    delta: &copia::Delta,
    out: &mut W,
) -> Result<(), TransferError> {
    let res = match basis {
        Some(basis) => engine().patch(basis, delta, out),
        None => engine().patch(Cursor::new(&[][..]), delta, out),
    };
    res.map_err(|err| TransferError::Copia(err.to_string()))
}

pub fn fulfill(
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    source: &[u8],
    signature: &[u8],
) -> Result<BulkTransfer, TransferError> {
    if hash_bytes(source) != want_hash {
        return Err(TransferError::HashMismatch);
    }
    let (encoding, body) = match (!signature.is_empty() && !source.is_empty())
        .then(|| delta_bytes(source, signature).ok())
        .flatten()
        .filter(|delta| delta.len() < source.len() && delta.len() as u64 <= MAX_DELTA_BYTES)
    {
        Some(delta) => (BulkEncoding::Delta, delta),
        None => (BulkEncoding::Whole, source.to_vec()),
    };
    Ok(BulkTransfer {
        header: BulkHeader {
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
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> io::Result<PreparedFulfill> {
    let md = match fs::symlink_metadata(host) {
        Ok(md) => md,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(PreparedFulfill::Control(ProtocolMessage::error(
                "missing_hash",
                path.as_str(),
            )));
        }
        Err(err) => return Err(err),
    };
    if md.file_type().is_symlink() {
        let target = match fs::read_link(host) {
            Ok(target) => target,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(PreparedFulfill::Control(ProtocolMessage::error(
                    "missing_hash",
                    path.as_str(),
                )));
            }
            Err(err) => return Err(err),
        };
        let bytes = target.as_os_str().as_bytes().to_vec();
        if hash_bytes(&bytes) != want_hash {
            return Ok(PreparedFulfill::Control(ProtocolMessage::error(
                "missing_hash",
                path.as_str(),
            )));
        }
        let size = bytes.len() as u64;
        return Ok(PreparedFulfill::Bulk(PreparedBulk {
            header: BulkHeader {
                checkout_id,
                path,
                want_hash,
                encoding: BulkEncoding::Whole,
                size,
            },
            body: BulkSource::Bytes(bytes),
        }));
    }
    if !md.file_type().is_file() {
        return Ok(PreparedFulfill::Control(ProtocolMessage::error(
            "missing_hash",
            path.as_str(),
        )));
    }
    let mut file = match apply::open_nofollow_nonblock(host) {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::InvalidInput
                || matches!(
                    err.raw_os_error(),
                    Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                ) =>
        {
            return Ok(PreparedFulfill::Control(ProtocolMessage::error(
                "missing_hash",
                path.as_str(),
            )));
        }
        Err(err) => return Err(err),
    };
    let mut hasher = blake3::Hasher::new();
    let len = io::copy(&mut file, &mut hasher)?;
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    if actual_hash != want_hash {
        return Ok(PreparedFulfill::Control(ProtocolMessage::error(
            "missing_hash",
            path.as_str(),
        )));
    }
    if !signature.is_empty() && len > 0 && len <= MAX_DELTA_SOURCE_BYTES {
        file.seek(SeekFrom::Start(0))?;
        if let Ok(delta) = delta_from_reader((&mut file).take(len), signature) {
            let delta_len = delta.len() as u64;
            if delta_len < len && delta_len <= MAX_DELTA_BYTES {
                return Ok(PreparedFulfill::Bulk(PreparedBulk {
                    header: BulkHeader {
                        checkout_id,
                        path,
                        want_hash,
                        encoding: BulkEncoding::Delta,
                        size: delta_len,
                    },
                    body: BulkSource::Bytes(delta),
                }));
            }
        }
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(PreparedFulfill::Bulk(PreparedBulk {
        header: BulkHeader {
            checkout_id,
            path,
            want_hash,
            encoding: BulkEncoding::Whole,
            size: len,
        },
        body: BulkSource::File(file),
    }))
}

pub(crate) fn fulfill_host(
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> io::Result<FulfillOutcome> {
    match prepare_fulfill_host(checkout_id, path, want_hash, signature, host)? {
        PreparedFulfill::Control(msg) => Ok(FulfillOutcome::Control(msg)),
        PreparedFulfill::Bulk(PreparedBulk { header, body }) => {
            let body = match body {
                BulkSource::Bytes(bytes) => bytes,
                BulkSource::File(file) => {
                    let mut buf = Vec::with_capacity(header.size.min(64 * 1024 * 1024) as usize);
                    file.take(header.size).read_to_end(&mut buf)?;
                    buf
                }
            };
            Ok(FulfillOutcome::Bulk(BulkTransfer { header, body }))
        }
    }
}

pub(crate) fn signature_request_for_host(
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    host: &Path,
    skip_live: bool,
) -> io::Result<ProtocolMessage> {
    let signature = if skip_live || kind != EntryKind::File {
        Vec::new()
    } else {
        match apply::open_nofollow_nonblock(host) {
            Ok(file) => {
                let len = file.metadata()?.len();
                if ask_kind(kind, Some(len)) == AskKind::Delta {
                    signature_from_reader(file).unwrap_or_else(|err| {
                        log::warn!("copia signature failed, asking for a whole file: {err}");
                        Vec::new()
                    })
                } else {
                    Vec::new()
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.kind() == io::ErrorKind::InvalidInput
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                    ) =>
            {
                Vec::new()
            }
            Err(err) => return Err(err),
        }
    };
    Ok(fit_signature_request(
        checkout_id.into(),
        path,
        want_hash,
        signature,
    ))
}

pub fn signature_request(
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    live: Option<&[u8]>,
) -> ProtocolMessage {
    let signature = match (ask_kind(kind, live.map(|b| b.len() as u64)), live) {
        (AskKind::Delta, Some(bytes)) => signature_bytes(bytes).unwrap_or_else(|err| {
            log::warn!("copia signature failed, asking for a whole file: {err}");
            Vec::new()
        }),
        _ => Vec::new(),
    };
    fit_signature_request(checkout_id.into(), path, want_hash, signature)
}

fn fit_signature_request(
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: Vec<u8>,
) -> ProtocolMessage {
    let mut msg = ProtocolMessage::SignatureRequest {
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

fn decode_copia_signature(bytes: &[u8]) -> Result<Signature, TransferError> {
    let config = bincode::config::standard().with_limit::<MAX_CONTROL_FRAME>();
    let (value, _) = bincode::serde::decode_from_slice(bytes, config)
        .map_err(|err| TransferError::Bincode(err.to_string()))?;
    Ok(value)
}

fn decode_copia_delta(bytes: &[u8]) -> Result<copia::Delta, TransferError> {
    let config = bincode::config::standard().with_limit::<MAX_DELTA_DECODE_BYTES>();
    let (value, _) = bincode::serde::decode_from_slice(bytes, config)
        .map_err(|err| TransferError::Bincode(err.to_string()))?;
    Ok(value)
}

fn decode_copia_delta_reader<R: Read>(mut reader: R) -> Result<copia::Delta, TransferError> {
    let config = bincode::config::standard().with_limit::<MAX_DELTA_DECODE_BYTES>();
    bincode::serde::decode_from_std_read(&mut reader, config)
        .map_err(|err| TransferError::Bincode(err.to_string()))
}
