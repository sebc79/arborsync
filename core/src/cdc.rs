//! Streaming FastCDC content-defined chunking and content-addressed blob/chunk staging.
//!
//! Zero external dependencies: uses a 256-entry Gear rolling hash table with normalized
//! two-level chunking (`mask_s` below average, `mask_l` above average) and BLAKE3 hashes
//! for both individual chunks (`ChunkHash`) and whole blobs (`ContentHash`).
//!
//! Staged chunks live at `<root>/.arborsync-tmp/chunks/<hex(chunk_hash)>`.
//! Assembled verified blobs live at `<root>/.arborsync-tmp/blobs/<hex(content_hash)>`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::hash::ContentHash;
use crate::path::RESERVED_TMP;

/// Default minimum chunk size (16 KiB).
pub const MIN_CHUNK: usize = 16 * 1024;
/// Default target average chunk size (64 KiB).
pub const AVG_CHUNK: usize = 64 * 1024;
/// Default maximum chunk size (256 KiB).
pub const MAX_CHUNK: usize = 256 * 1024;

/// Header length per chunk record in a bulk chunk stream:
/// 32-byte `ChunkHash` + 4-byte big-endian `u32` chunk byte length.
pub const CHUNK_RECORD_HEADER_LEN: usize = 36;

/// BLAKE3 hash of a single content-defined chunk.
#[derive(
    Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default,
)]
pub struct ChunkHash(pub [u8; 32]);

impl ChunkHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_content_hash(h: ContentHash) -> Self {
        Self(*h.as_bytes())
    }
}

impl fmt::Debug for ChunkHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChunkHash({})", &self.to_hex()[..12])
    }
}

/// Open file paired with located `(ChunkHash, byte_offset, byte_len)` chunk ranges.
pub type LocatedFileChunks = (File, Vec<(ChunkHash, u64, u32)>);

/// Reference to one chunk in a [`BlobManifest`].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub hash: ChunkHash,
    pub len: u32,
}

/// Complete chunk list and whole-blob BLAKE3 identity of a file or symlink payload.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlobManifest {
    pub content_hash: ContentHash,
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
}

/// Configuration for [`FastCdc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastCdcConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
}

impl Default for FastCdcConfig {
    fn default() -> Self {
        Self {
            min_size: MIN_CHUNK,
            avg_size: AVG_CHUNK,
            max_size: MAX_CHUNK,
        }
    }
}

impl FastCdcConfig {
    pub fn new(min_size: usize, avg_size: usize, max_size: usize) -> Self {
        assert!(min_size >= 64, "min_size must be at least 64 bytes");
        assert!(avg_size >= min_size, "avg_size must be >= min_size");
        assert!(max_size >= avg_size, "max_size must be >= avg_size");
        Self {
            min_size,
            avg_size,
            max_size,
        }
    }
}

/// Deterministic 256-entry 64-bit Gear rolling hash table (SplitMix64-derived).
const GEAR_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    let mut state: u64 = 0x243F_6A88_85A3_08D3;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Build a top-bit Gear mask with `bits` ones in the most significant positions.
const fn gear_mask(bits: u32) -> u64 {
    if bits == 0 {
        0
    } else if bits >= 64 {
        u64::MAX
    } else {
        (!0u64) << (64 - bits)
    }
}

/// Streaming FastCDC content-defined chunker.
#[derive(Clone, Copy, Debug)]
pub struct FastCdc {
    cfg: FastCdcConfig,
    mask_s: u64,
    mask_l: u64,
}

impl Default for FastCdc {
    fn default() -> Self {
        Self::new(FastCdcConfig::default())
    }
}

impl FastCdc {
    pub fn new(cfg: FastCdcConfig) -> Self {
        // Number of bits corresponding to avg_size (e.g. 16 for 64 KiB).
        let bits = (usize::BITS - cfg.avg_size.leading_zeros()).saturating_sub(1);
        // Normalized chunking (NC=1): stricter mask below avg, looser mask above avg.
        let mask_s = gear_mask(bits.saturating_add(1));
        let mask_l = gear_mask(bits.saturating_sub(1));
        Self {
            cfg,
            mask_s,
            mask_l,
        }
    }

    pub const fn config(&self) -> FastCdcConfig {
        self.cfg
    }

    /// Find the next cut point in `buf` (1..=buf.len()).
    pub fn next_cut(&self, buf: &[u8]) -> usize {
        let len = buf.len();
        if len <= self.cfg.min_size {
            return len;
        }
        let max_end = len.min(self.cfg.max_size);
        let normal_end = max_end.min(self.cfg.avg_size);
        let mut fp: u64 = 0;
        let mut i = self.cfg.min_size;
        while i < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & self.mask_s) == 0 {
                return i + 1;
            }
            i += 1;
        }
        while i < max_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & self.mask_l) == 0 {
                return i + 1;
            }
            i += 1;
        }
        max_end
    }

    /// Stream chunks from `reader` using a bounded buffer of `max_size` bytes (never loads
    /// the whole stream into RAM), invoking `on_chunk(offset, chunk_ref, bytes)` for each chunk.
    pub fn stream_chunks<R: Read>(
        &self,
        mut reader: R,
        mut on_chunk: impl FnMut(u64, ChunkRef, &[u8]) -> io::Result<()>,
    ) -> io::Result<BlobManifest> {
        let mut buf = vec![0u8; self.cfg.max_size];
        let mut valid = 0usize;
        let mut eof = false;
        let mut offset = 0u64;
        let mut whole_hasher = blake3::Hasher::new();
        let mut chunks = Vec::new();

        loop {
            while !eof && valid < self.cfg.max_size {
                match reader.read(&mut buf[valid..]) {
                    Ok(0) => eof = true,
                    Ok(n) => valid += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
            if valid == 0 {
                break;
            }
            let cut = self.next_cut(&buf[..valid]);
            let slice = &buf[..cut];
            whole_hasher.update(slice);
            let chunk_hash = ChunkHash::from_bytes(*blake3::hash(slice).as_bytes());
            let cref = ChunkRef {
                hash: chunk_hash,
                len: cut as u32,
            };
            on_chunk(offset, cref, slice)?;
            chunks.push(cref);
            offset += cut as u64;

            if cut < valid {
                buf.copy_within(cut..valid, 0);
                valid -= cut;
            } else {
                valid = 0;
            }
        }

        let content_hash = ContentHash::from_bytes(*whole_hasher.finalize().as_bytes());
        Ok(BlobManifest {
            content_hash,
            size: offset,
            chunks,
        })
    }

    /// Stream-chunk `reader` and return its [`BlobManifest`].
    pub fn chunk_reader<R: Read>(&self, reader: R) -> io::Result<BlobManifest> {
        self.stream_chunks(reader, |_, _, _| Ok(()))
    }

    /// Stream-chunk a regular file on disk and return its [`BlobManifest`].
    pub fn chunk_file(&self, path: &Path) -> io::Result<BlobManifest> {
        let file = crate::apply::open_nofollow_nonblock(path)?;
        self.chunk_reader(file)
    }

    /// Chunk an in-memory byte slice and return its [`BlobManifest`].
    pub fn chunk_bytes(&self, data: &[u8]) -> BlobManifest {
        self.chunk_reader(io::Cursor::new(data))
            .expect("in-memory chunking never fails")
    }

    /// Stream-chunk a local basis file and save any chunk whose hash is in `want`
    /// into `<root>/.arborsync-tmp/chunks/<hex>`. Returns the number of chunks extracted.
    pub fn extract_matching_chunks(
        &self,
        basis_path: &Path,
        stage_root: &Path,
        want: &HashSet<ChunkHash>,
    ) -> io::Result<usize> {
        if want.is_empty() {
            return Ok(0);
        }
        let file = match crate::apply::open_nofollow_nonblock(basis_path) {
            Ok(f) => f,
            Err(err) if crate::meta::is_missing_or_non_regular(&err) => return Ok(0),
            Err(err) => return Err(err),
        };
        let mut extracted = 0usize;
        let mut seen = HashSet::new();
        self.stream_chunks(file, |_, cref, bytes| {
            if want.contains(&cref.hash)
                && seen.insert(cref.hash)
                && !has_chunk(stage_root, cref.hash)
            {
                put_chunk_verified(stage_root, cref.hash, bytes)?;
                extracted += 1;
            }
            Ok(())
        })?;
        Ok(extracted)
    }

    /// Locate byte ranges `(ChunkHash, offset, len)` in `source_path` for all requested
    /// `missing` chunks without buffering file contents into RAM. Also verifies that the
    /// file's whole-file BLAKE3 matches `want_content_hash`.
    pub fn locate_chunks_in_file(
        &self,
        source_path: &Path,
        want_content_hash: ContentHash,
        missing: &[ChunkHash],
    ) -> io::Result<Option<LocatedFileChunks>> {
        let mut file = match crate::apply::open_nofollow_nonblock(source_path) {
            Ok(f) => f,
            Err(err) if crate::meta::is_missing_or_non_regular(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let need: HashSet<ChunkHash> = missing.iter().copied().collect();
        let mut found: HashMap<ChunkHash, (u64, u32)> = HashMap::with_capacity(need.len());
        let manifest = self.stream_chunks(&mut file, |offset, cref, _| {
            if need.contains(&cref.hash) {
                found.entry(cref.hash).or_insert((offset, cref.len));
            }
            Ok(())
        })?;
        if manifest.content_hash != want_content_hash {
            return Ok(None);
        }
        let mut ranges = Vec::with_capacity(missing.len());
        let mut emitted = HashSet::with_capacity(missing.len());
        for &hash in missing {
            if !emitted.insert(hash) {
                continue;
            }
            let Some(&(offset, len)) = found.get(&hash) else {
                return Ok(None);
            };
            ranges.push((hash, offset, len));
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(Some((file, ranges)))
    }
}

/// Build a [`BlobManifest`] for a symlink target or regular file on disk.
/// Returns `Ok(None)` if the entry is absent or its content hash no longer matches `want_hash`.
pub fn manifest_for_host(
    host: &Path,
    want_hash: ContentHash,
    cdc: FastCdc,
) -> io::Result<Option<BlobManifest>> {
    let md = match fs::symlink_metadata(host) {
        Ok(md) => md,
        Err(err) if crate::meta::is_absent_err(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    if md.file_type().is_symlink() {
        use std::os::unix::ffi::OsStrExt;
        let target = match fs::read_link(host) {
            Ok(t) => t,
            Err(err) if crate::meta::is_absent_err(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let bytes = target.as_os_str().as_bytes();
        let manifest = cdc.chunk_bytes(bytes);
        if manifest.content_hash != want_hash {
            return Ok(None);
        }
        return Ok(Some(manifest));
    }
    if !md.file_type().is_file() {
        return Ok(None);
    }
    let file = match crate::apply::open_nofollow_nonblock(host) {
        Ok(f) => f,
        Err(err) if crate::meta::is_missing_or_non_regular(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    let manifest = cdc.chunk_reader(file)?;
    if manifest.content_hash != want_hash {
        return Ok(None);
    }
    Ok(Some(manifest))
}

// ---------------------------------------------------------------------------
// Content-addressed blob & chunk staging under `.arborsync-tmp/{blobs,chunks}`
// ---------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn blobs_dir(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join("blobs")
}

pub fn chunks_dir(root: &Path) -> PathBuf {
    root.join(RESERVED_TMP).join("chunks")
}

pub fn blob_path(root: &Path, content_hash: ContentHash) -> PathBuf {
    blobs_dir(root).join(hex_encode(content_hash.as_bytes()))
}

pub fn chunk_path(root: &Path, chunk_hash: ChunkHash) -> PathBuf {
    chunks_dir(root).join(chunk_hash.to_hex())
}

pub fn has_blob(root: &Path, content_hash: ContentHash) -> bool {
    let path = blob_path(root, content_hash);
    fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_file())
}

pub fn has_chunk(root: &Path, chunk_hash: ChunkHash) -> bool {
    let path = chunk_path(root, chunk_hash);
    fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_file())
}

/// Verify `bytes` against `chunk_hash` and atomically persist into `.arborsync-tmp/chunks/<hex>`.
/// Returns `Ok(true)` if hash matched and stored, `Ok(false)` on hash mismatch.
pub fn put_chunk(root: &Path, chunk_hash: ChunkHash, bytes: &[u8]) -> io::Result<bool> {
    let actual = ChunkHash::from_bytes(*blake3::hash(bytes).as_bytes());
    if actual != chunk_hash {
        return Ok(false);
    }
    put_chunk_verified(root, chunk_hash, bytes)?;
    Ok(true)
}

fn put_chunk_verified(root: &Path, chunk_hash: ChunkHash, bytes: &[u8]) -> io::Result<()> {
    let dir = chunks_dir(root);
    fs::create_dir_all(&dir)?;
    let final_path = chunk_path(root, chunk_hash);
    if fs::symlink_metadata(&final_path).is_ok_and(|md| md.file_type().is_file()) {
        return Ok(());
    }
    atomic_write_in(&dir, &final_path, bytes)
}

/// Verify `bytes` against `content_hash` and atomically persist into `.arborsync-tmp/blobs/<hex>`.
pub fn put_blob_bytes(root: &Path, content_hash: ContentHash, bytes: &[u8]) -> io::Result<bool> {
    if crate::meta::hash_bytes(bytes) != content_hash {
        return Ok(false);
    }
    let dir = blobs_dir(root);
    fs::create_dir_all(&dir)?;
    let final_path = blob_path(root, content_hash);
    if fs::symlink_metadata(&final_path).is_ok_and(|md| md.file_type().is_file()) {
        return Ok(true);
    }
    atomic_write_in(&dir, &final_path, bytes)?;
    Ok(true)
}

fn atomic_write_in(dir: &Path, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".part-{}-{seq}", std::process::id()));
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, final_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Compute the deduplicated list of chunk hashes from `manifest` that are not yet
/// stored in `<root>/.arborsync-tmp/chunks/`.
pub fn missing_chunks(root: &Path, manifest: &BlobManifest) -> Vec<ChunkHash> {
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    for cref in &manifest.chunks {
        if seen.insert(cref.hash) && !has_chunk(root, cref.hash) {
            missing.push(cref.hash);
        }
    }
    missing
}

/// Outcome of assembling a blob from staged chunks.
#[derive(Debug, PartialEq, Eq)]
pub enum AssembleOutcome {
    /// All chunks were present, verified, and assembled into `.arborsync-tmp/blobs/<hex>`.
    Assembled(PathBuf),
    /// Some chunks are still missing locally.
    MissingChunks(Vec<ChunkHash>),
    /// Chunks were present but failed per-chunk or whole-blob BLAKE3 / size verification.
    Corrupt,
}

/// Stream-assemble `.arborsync-tmp/blobs/<hex(manifest.content_hash)>` from
/// `.arborsync-tmp/chunks/<hex>` without buffering the whole blob into RAM.
/// Verifies every chunk's BLAKE3 hash and length, plus the final whole-blob BLAKE3 and size.
pub fn assemble_blob(root: &Path, manifest: &BlobManifest) -> io::Result<AssembleOutcome> {
    let final_path = blob_path(root, manifest.content_hash);
    if fs::symlink_metadata(&final_path).is_ok_and(|md| md.file_type().is_file()) {
        if verify_blob_file(&final_path, manifest.content_hash, manifest.size)? {
            return Ok(AssembleOutcome::Assembled(final_path));
        }
        let _ = fs::remove_file(&final_path);
    }

    let missing = missing_chunks(root, manifest);
    if !missing.is_empty() {
        return Ok(AssembleOutcome::MissingChunks(missing));
    }

    let dir = blobs_dir(root);
    fs::create_dir_all(&dir)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".asm-{}-{seq}", std::process::id()));

    let res = (|| -> io::Result<AssembleOutcome> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let mut whole_hasher = blake3::Hasher::new();
        let mut total_len = 0u64;
        let mut chunk_buf = Vec::new();

        for cref in &manifest.chunks {
            let cpath = chunk_path(root, cref.hash);
            let mut cf = match File::open(&cpath) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Ok(AssembleOutcome::MissingChunks(vec![cref.hash]));
                }
                Err(err) => return Err(err),
            };
            chunk_buf.clear();
            cf.read_to_end(&mut chunk_buf)?;
            if chunk_buf.len() != cref.len as usize {
                let _ = fs::remove_file(&cpath);
                return Ok(AssembleOutcome::Corrupt);
            }
            let actual = ChunkHash::from_bytes(*blake3::hash(&chunk_buf).as_bytes());
            if actual != cref.hash {
                let _ = fs::remove_file(&cpath);
                return Ok(AssembleOutcome::Corrupt);
            }
            whole_hasher.update(&chunk_buf);
            out.write_all(&chunk_buf)?;
            total_len += chunk_buf.len() as u64;
        }

        if total_len != manifest.size {
            return Ok(AssembleOutcome::Corrupt);
        }
        let actual_blob = ContentHash::from_bytes(*whole_hasher.finalize().as_bytes());
        if actual_blob != manifest.content_hash {
            return Ok(AssembleOutcome::Corrupt);
        }
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp, &final_path)?;
        Ok(AssembleOutcome::Assembled(final_path))
    })();

    match res {
        Ok(AssembleOutcome::Assembled(p)) => Ok(AssembleOutcome::Assembled(p)),
        Ok(other) => {
            let _ = fs::remove_file(&tmp);
            Ok(other)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
    }
}

/// Stream-verify that `path` is a regular file with exact size `expected_size` and BLAKE3 `want_hash`.
pub fn verify_blob_file(
    path: &Path,
    want_hash: ContentHash,
    expected_size: u64,
) -> io::Result<bool> {
    let mut file = match crate::apply::open_nofollow_nonblock(path) {
        Ok(f) => f,
        Err(err) if crate::meta::is_missing_or_non_regular(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    let mut hasher = blake3::Hasher::new();
    let len = io::copy(&mut file, &mut hasher)?;
    Ok(len == expected_size && ContentHash::from_bytes(*hasher.finalize().as_bytes()) == want_hash)
}

/// Ingest a slice of framed chunk records (`[chunk_hash: 32][len: u32be][bytes]`)
/// into `<root>/.arborsync-tmp/chunks/`, verifying each chunk's BLAKE3 hash.
/// Returns the number of chunks successfully verified and stored, or `Err` on framing error.
pub fn ingest_chunk_records(root: &Path, mut data: &[u8]) -> io::Result<u32> {
    let mut count = 0u32;
    while !data.is_empty() {
        if data.len() < CHUNK_RECORD_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunk record header",
            ));
        }
        let hash = ChunkHash::from_bytes(data[..32].try_into().expect("32 bytes"));
        let len = u32::from_be_bytes(data[32..36].try_into().expect("4 bytes")) as usize;
        data = &data[36..];
        if data.len() < len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunk record body",
            ));
        }
        let chunk_bytes = &data[..len];
        data = &data[len..];
        if !put_chunk(root, hash, chunk_bytes)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk BLAKE3 hash mismatch",
            ));
        }
        count += 1;
    }
    Ok(count)
}

/// Encode a chunk record `[chunk_hash: 32][len: u32be][bytes]` into `out`.
pub fn encode_chunk_record(out: &mut Vec<u8>, hash: ChunkHash, bytes: &[u8]) {
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed;
        for _ in 0..len {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            out.push((state >> 33) as u8);
        }
        out
    }

    #[test]
    fn fastcdc_empty_and_small_files() {
        let cdc = FastCdc::default();
        let empty = cdc.chunk_bytes(&[]);
        assert_eq!(empty.size, 0);
        assert!(empty.chunks.is_empty());
        assert_eq!(empty.content_hash, crate::meta::hash_bytes(&[]));

        let small = cdc.chunk_bytes(b"hello world");
        assert_eq!(small.size, 11);
        assert_eq!(small.chunks.len(), 1);
        assert_eq!(small.chunks[0].len, 11);
        assert_eq!(
            small.chunks[0].hash,
            ChunkHash::from_content_hash(small.content_hash)
        );
    }

    #[test]
    fn fastcdc_respects_min_max_and_detects_local_edits() {
        let cdc = FastCdc::default();
        let data = pseudo_random_bytes(2 * 1024 * 1024, 0xCAFE_BABE);
        let m1 = cdc.chunk_bytes(&data);
        assert_eq!(m1.size, data.len() as u64);
        assert_eq!(m1.content_hash, crate::meta::hash_bytes(&data));
        let sum: u64 = m1.chunks.iter().map(|c| c.len as u64).sum();
        assert_eq!(sum, m1.size);
        for (i, c) in m1.chunks.iter().enumerate() {
            assert!(c.len as usize <= MAX_CHUNK, "chunk {i} exceeded MAX_CHUNK");
            if i + 1 < m1.chunks.len() {
                assert!(c.len as usize >= MIN_CHUNK, "chunk {i} below MIN_CHUNK");
            }
        }

        // Insert 128 bytes near the middle: most chunks before and after should remain identical!
        let mut edited = data.clone();
        edited.splice(1024 * 1024..1024 * 1024, vec![0x5A; 128]);
        let m2 = cdc.chunk_bytes(&edited);
        let set1: HashSet<ChunkHash> = m1.chunks.iter().map(|c| c.hash).collect();
        let shared = m2.chunks.iter().filter(|c| set1.contains(&c.hash)).count();
        assert!(
            shared * 2 > m2.chunks.len(),
            "expected >50% chunk reuse after mid-file insert, got {shared}/{}",
            m2.chunks.len()
        );
    }

    #[test]
    fn chunk_store_assemble_and_resumable_partial_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let cdc = FastCdc::new(FastCdcConfig::new(512, 2048, 8192));
        let data = pseudo_random_bytes(32 * 1024, 0x1234);
        let manifest = cdc.chunk_bytes(&data);
        assert!(manifest.chunks.len() >= 4);

        // Store first half of chunks (simulating interrupted transfer).
        let split = manifest.chunks.len() / 2;
        let mut offset = 0usize;
        for (i, cref) in manifest.chunks.iter().enumerate() {
            let slice = &data[offset..offset + cref.len as usize];
            offset += cref.len as usize;
            if i < split {
                assert!(put_chunk(dir.path(), cref.hash, slice).unwrap());
            }
        }
        let still_missing = missing_chunks(dir.path(), &manifest);
        assert!(!still_missing.is_empty());
        assert!(still_missing.len() <= manifest.chunks.len() - split);

        // Assemble reports missing chunks.
        assert!(matches!(
            assemble_blob(dir.path(), &manifest).unwrap(),
            AssembleOutcome::MissingChunks(_)
        ));

        // Deliver remaining chunks via framed chunk records.
        let mut wire = Vec::new();
        let mut offset = 0usize;
        for (i, cref) in manifest.chunks.iter().enumerate() {
            let slice = &data[offset..offset + cref.len as usize];
            offset += cref.len as usize;
            if i >= split {
                encode_chunk_record(&mut wire, cref.hash, slice);
            }
        }
        ingest_chunk_records(dir.path(), &wire).unwrap();

        // Now assembly succeeds and matches original data byte-for-byte.
        match assemble_blob(dir.path(), &manifest).unwrap() {
            AssembleOutcome::Assembled(path) => {
                assert_eq!(fs::read(path).unwrap(), data);
            }
            other => panic!("expected Assembled, got {other:?}"),
        }
    }
}
