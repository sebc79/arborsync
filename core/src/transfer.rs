use std::io::{self, Cursor};
use std::path::Path;

use copia::{Sync, SyncBuilder};

use crate::apply;
use crate::hash::ContentHash;
use crate::meta::{EntryKind, hash_bytes};
use crate::path::CanonicalPath;
use crate::protocol::{BulkEncoding, BulkHeader, ProtocolMessage, encode_control};

pub const MIN_DELTA_BASIS: u64 = 4096;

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkTransfer {
    pub header: BulkHeader,
    pub body: Vec<u8>,
}

pub(crate) enum FulfillOutcome {
    Bulk(BulkTransfer),
    Control(ProtocolMessage),
}

pub fn ask_kind(kind: EntryKind, basis_size: Option<u64>) -> AskKind {
    match (kind, basis_size) {
        (EntryKind::File, Some(n)) if n >= MIN_DELTA_BASIS => AskKind::Delta,
        _ => AskKind::Whole,
    }
}

pub fn signature_bytes(basis: &[u8]) -> Result<Vec<u8>, TransferError> {
    let signature = engine()
        .signature(Cursor::new(basis))
        .map_err(|err| TransferError::Copia(err.to_string()))?;
    encode_copia(&signature)
}

pub fn delta_bytes(source: &[u8], signature: &[u8]) -> Result<Vec<u8>, TransferError> {
    let signature: copia::Signature = decode_copia(signature)?;
    let delta = engine()
        .delta(Cursor::new(source), &signature)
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
    let delta: copia::Delta = decode_copia(delta)?;
    let res = match basis {
        Some(basis) => engine().patch(basis, &delta, out),
        None => engine().patch(Cursor::new(&[][..]), &delta, out),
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
    let (encoding, body) = match (!signature.is_empty())
        .then(|| delta_bytes(source, signature).ok())
        .flatten()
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

pub(crate) fn fulfill_host(
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> io::Result<FulfillOutcome> {
    let Some(source) = apply::try_read_file_or_link(host)? else {
        return Ok(FulfillOutcome::Control(ProtocolMessage::error(
            "missing_hash",
            path.as_str(),
        )));
    };
    Ok(match fulfill(checkout_id, path.clone(), want_hash, &source, signature) {
        Ok(xfer) => FulfillOutcome::Bulk(xfer),
        Err(TransferError::HashMismatch) => {
            FulfillOutcome::Control(ProtocolMessage::error("missing_hash", path.as_str()))
        }
        Err(err) => FulfillOutcome::Control(ProtocolMessage::error("transfer", err.to_string())),
    })
}

pub(crate) fn signature_request_for_host(
    checkout_id: impl Into<String>,
    path: CanonicalPath,
    want_hash: ContentHash,
    kind: EntryKind,
    host: &Path,
    skip_live: bool,
) -> io::Result<ProtocolMessage> {
    let live = if skip_live {
        None
    } else {
        apply::try_read_file_or_link(host)?
    };
    Ok(signature_request(
        checkout_id,
        path,
        want_hash,
        kind,
        live.as_deref(),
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
    let mut msg = ProtocolMessage::SignatureRequest {
        checkout_id: checkout_id.into(),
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

fn decode_copia<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, TransferError> {
    let (value, _) = bincode::serde::decode_from_slice(bytes, bincode::config::standard())
        .map_err(|err| TransferError::Bincode(err.to_string()))?;
    Ok(value)
}
