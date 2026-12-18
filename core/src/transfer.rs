//! Content-addressed bulk chunk transfer jobs and streaming helpers.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::cdc::{
    self, AssembleOutcome, BlobManifest, CHUNK_RECORD_HEADER_LEN, ChunkHash, FastCdc,
};
use crate::hash::ContentHash;
use crate::meta::{self, hash_bytes};
use crate::protocol::{BulkHeader, ProtocolMessage};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkTransfer {
    pub header: BulkHeader,
    pub body: Vec<u8>,
}

/// Streaming bulk payload: either pre-framed chunk records in memory (symlinks / small payloads)
/// or an open regular file with `(ChunkHash, offset, len)` ranges streamed one chunk at a time.
pub enum BulkSource {
    Bytes(Vec<u8>),
    FileChunks {
        file: File,
        ranges: Vec<(ChunkHash, u64, u32)>,
    },
}

pub struct PreparedBulk {
    pub header: BulkHeader,
    pub body: BulkSource,
}

impl PreparedBulk {
    pub fn into_transfer(self) -> io::Result<BulkTransfer> {
        let body = match self.body {
            BulkSource::Bytes(bytes) => bytes,
            BulkSource::FileChunks { mut file, ranges } => {
                let mut out = Vec::with_capacity(self.header.size.min(64 * 1024 * 1024) as usize);
                let mut chunk_buf = Vec::new();
                for (hash, offset, len) in ranges {
                    file.seek(SeekFrom::Start(offset))?;
                    chunk_buf.resize(len as usize, 0);
                    file.read_exact(&mut chunk_buf)?;
                    cdc::encode_chunk_record(&mut out, hash, &chunk_buf);
                }
                out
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

/// Off-actor job to stream requested missing FastCDC chunks for `content_hash`.
#[derive(Clone, Debug)]
pub struct FulfillJob {
    pub content_hash: ContentHash,
    pub missing: Vec<ChunkHash>,
    /// Candidate local files (e.g. `.arborsync-tmp/blobs/<H>` and live paths from `CONTENT_INDEX`).
    pub sources: Vec<PathBuf>,
}

impl FulfillJob {
    /// Prepare a streaming bulk send without loading the whole source file into RAM.
    pub fn prepare_stream(self) -> io::Result<PreparedFulfill> {
        let cdc = FastCdc::default();
        for src in &self.sources {
            if let Some(bulk) = prepare_chunks_from_source(
                src,
                self.content_hash,
                &self.missing,
                cdc,
            )? {
                return Ok(PreparedFulfill::Bulk(bulk));
            }
        }
        Ok(PreparedFulfill::Control(ProtocolMessage::BlobMissing {
            content_hash: self.content_hash,
        }))
    }

    /// Execute synchronously into either an in-memory [`BulkTransfer`] or a
    /// control fallback message (`BlobMissing`).
    pub fn into_bulk_or_control(self) -> io::Result<Result<BulkTransfer, ProtocolMessage>> {
        match self.prepare_stream()? {
            PreparedFulfill::Bulk(bulk) => Ok(Ok(bulk.into_transfer()?)),
            PreparedFulfill::Control(msg) => Ok(Err(msg)),
        }
    }
}

/// Plan returned under the actor mutex when a bulk stream header arrives.
pub enum ReceiveBulkPlan<R> {
    Done(R),
    Receive(ReceiveBulkJob),
}

/// Off-actor job that ingests incoming chunk records into `.arborsync-tmp/chunks/`
/// and assembles `.arborsync-tmp/blobs/<H>` once all manifest chunks are present.
#[derive(Clone, Debug)]
pub struct ReceiveBulkJob {
    pub content_hash: ContentHash,
    pub stage_root: PathBuf,
    pub manifest: Option<BlobManifest>,
}

#[derive(Debug)]
pub enum ReceiveBulkOutcome {
    Assembled {
        content_hash: ContentHash,
        blob_path: PathBuf,
    },
    Partial {
        content_hash: ContentHash,
        chunks_stored: u32,
    },
    Failed {
        content_hash: ContentHash,
    },
}

impl ReceiveBulkJob {
    pub fn run_slice(self, body: &[u8]) -> io::Result<ReceiveBulkOutcome> {
        let stored = match cdc::ingest_chunk_records(&self.stage_root, body) {
            Ok(n) => n,
            Err(_) => {
                return Ok(ReceiveBulkOutcome::Failed {
                    content_hash: self.content_hash,
                });
            }
        };
        self.finish_after_ingest(stored)
    }

    pub fn finish_after_ingest(self, chunks_stored: u32) -> io::Result<ReceiveBulkOutcome> {
        let Some(manifest) = self.manifest else {
            return Ok(ReceiveBulkOutcome::Partial {
                content_hash: self.content_hash,
                chunks_stored,
            });
        };
        match cdc::assemble_blob(&self.stage_root, &manifest)? {
            AssembleOutcome::Assembled(blob_path) => Ok(ReceiveBulkOutcome::Assembled {
                content_hash: self.content_hash,
                blob_path,
            }),
            AssembleOutcome::MissingChunks(_) => Ok(ReceiveBulkOutcome::Partial {
                content_hash: self.content_hash,
                chunks_stored,
            }),
            AssembleOutcome::Corrupt => Ok(ReceiveBulkOutcome::Failed {
                content_hash: self.content_hash,
            }),
        }
    }
}

fn prepare_chunks_from_source(
    source: &Path,
    want_hash: ContentHash,
    missing: &[ChunkHash],
    cdc: FastCdc,
) -> io::Result<Option<PreparedBulk>> {
    let md = match fs::symlink_metadata(source) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    if md.file_type().is_symlink() {
        let target = match fs::read_link(source) {
            Ok(t) => t,
            Err(err) if meta::is_absent_err(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let bytes = target.as_os_str().as_bytes();
        if hash_bytes(bytes) != want_hash {
            return Ok(None);
        }
        return Ok(encode_chunks_from_bytes(want_hash, bytes, missing, cdc));
    }
    if !md.file_type().is_file() {
        return Ok(None);
    }
    let Some((file, ranges)) = cdc.locate_chunks_in_file(source, want_hash, missing)? else {
        return Ok(None);
    };
    let size: u64 = ranges
        .iter()
        .map(|(_, _, len)| CHUNK_RECORD_HEADER_LEN as u64 + *len as u64)
        .sum();
    let chunk_count = ranges.len() as u32;
    Ok(Some(PreparedBulk {
        header: BulkHeader {
            content_hash: want_hash,
            chunk_count,
            size,
        },
        body: BulkSource::FileChunks { file, ranges },
    }))
}

/// Build an in-memory [`BulkTransfer`] containing only the requested `missing` chunks
/// from `bytes` (useful for symlinks and unit tests).
pub fn fulfill_bytes(
    want_hash: ContentHash,
    bytes: &[u8],
    missing: &[ChunkHash],
) -> Option<BulkTransfer> {
    if hash_bytes(bytes) != want_hash {
        return None;
    }
    let prepared = encode_chunks_from_bytes(want_hash, bytes, missing, FastCdc::default())?;
    prepared.into_transfer().ok()
}

fn encode_chunks_from_bytes(
    want_hash: ContentHash,
    bytes: &[u8],
    missing: &[ChunkHash],
    cdc: FastCdc,
) -> Option<PreparedBulk> {
    let need: HashSet<ChunkHash> = missing.iter().copied().collect();
    let mut found: HashMap<ChunkHash, (usize, usize)> = HashMap::with_capacity(need.len());
    let manifest = cdc
        .stream_chunks(io::Cursor::new(bytes), |offset, cref, _| {
            if need.contains(&cref.hash) {
                found
                    .entry(cref.hash)
                    .or_insert((offset as usize, cref.len as usize));
            }
            Ok(())
        })
        .ok()?;
    if manifest.content_hash != want_hash {
        return None;
    }
    let mut wire = Vec::new();
    let mut emitted = HashSet::with_capacity(missing.len());
    let mut chunk_count = 0u32;
    for &hash in missing {
        if !emitted.insert(hash) {
            continue;
        }
        let &(off, len) = found.get(&hash)?;
        cdc::encode_chunk_record(&mut wire, hash, &bytes[off..off + len]);
        chunk_count += 1;
    }
    let size = wire.len() as u64;
    Some(PreparedBulk {
        header: BulkHeader {
            content_hash: want_hash,
            chunk_count,
            size,
        },
        body: BulkSource::Bytes(wire),
    })
}
