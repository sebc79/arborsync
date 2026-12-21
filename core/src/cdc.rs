//! Streaming FastCDC content-defined chunking and single-`.part` blob staging.
//!
//! Zero external dependencies: uses a 256-entry Gear rolling hash table with normalized
//! two-level chunking (`mask_s` below average, `mask_l` above average) and BLAKE3 hashes
//! for both individual chunks (`ChunkHash`) and whole blobs (`ContentHash`).
//!
//! Active transfers write into a single `<root>/.arborsync-tmp/<unique>.part` file via
//! `pwrite` (`write_all_at`), verify the whole-file BLAKE3 and `sync_all()` once before
//! atomic install, and unlink on every error, rejection, disconnect, or startup wipe.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::hash::ContentHash;
use crate::path::{HostPath, RESERVED_TMP};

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

    pub fn from_content_hash(h: ContentHash) -> Self {
        Self(*h.as_bytes())
    }
}

impl fmt::Debug for ChunkHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChunkHash(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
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

const AVG_BITS: u32 = (usize::BITS - AVG_CHUNK.leading_zeros()).saturating_sub(1);
/// Normalized chunking (NC=1): stricter mask below avg, looser mask above avg.
const MASK_S: u64 = gear_mask(AVG_BITS.saturating_add(1));
const MASK_L: u64 = gear_mask(AVG_BITS.saturating_sub(1));

/// Streaming FastCDC content-defined chunker.
#[derive(Clone, Copy, Debug, Default)]
pub struct FastCdc {
    _priv: (),
}

impl FastCdc {
    /// Find the next cut point in `buf` (1..=buf.len()).
    pub fn next_cut(&self, buf: &[u8]) -> usize {
        let len = buf.len();
        if len <= MIN_CHUNK {
            return len;
        }
        let max_end = len.min(MAX_CHUNK);
        let normal_end = max_end.min(AVG_CHUNK);
        let mut fp: u64 = 0;
        let mut i = MIN_CHUNK;
        while i < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & MASK_S) == 0 {
                return i + 1;
            }
            i += 1;
        }
        while i < max_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[buf[i] as usize]);
            if (fp & MASK_L) == 0 {
                return i + 1;
            }
            i += 1;
        }
        max_end
    }

    /// Stream chunks from `reader` using a bounded buffer of `MAX_CHUNK` bytes (never loads
    /// the whole stream into RAM), invoking `on_chunk(offset, chunk_ref, bytes)` for each chunk.
    pub fn stream_chunks<R: Read>(
        &self,
        mut reader: R,
        mut on_chunk: impl FnMut(u64, ChunkRef, &[u8]) -> io::Result<()>,
    ) -> io::Result<BlobManifest> {
        let mut buf = vec![0u8; MAX_CHUNK];
        let mut valid = 0usize;
        let mut eof = false;
        let mut offset = 0u64;
        let mut whole_hasher = blake3::Hasher::new();
        let mut chunks = Vec::new();

        loop {
            while !eof && valid < MAX_CHUNK {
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

    /// Locate byte ranges `(ChunkHash, offset, len)` in `source_path` for all requested
    /// `missing` chunks without buffering file contents into RAM. Also verifies that the
    /// file's whole-file BLAKE3 matches `want_content_hash`.
    pub fn locate_chunks_in_file(
        &self,
        source_path: &HostPath,
        want_content_hash: ContentHash,
        missing: &[ChunkHash],
    ) -> io::Result<Option<LocatedFileChunks>> {
        let mut file = match crate::apply::open_nofollow_nonblock(source_path.as_path()) {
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
    host: &HostPath,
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
    let file = match crate::apply::open_nofollow_nonblock(host.as_path()) {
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
// Single-`.part` staging under `<root>/.arborsync-tmp/`
// ---------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Delete `<root>/.arborsync-tmp/` cleanly if it exists (used on startup and checkout add).
pub fn wipe_tmp_dir(root: &Path) -> io::Result<()> {
    crate::apply::remove_path_tree(&root.join(RESERVED_TMP), false, true).map_err(|err| match err {
        crate::apply::ApplyError::Io { source, .. } => source,
        other => io::Error::other(other),
    })
}

pub(crate) fn unique_part_path(root: &Path) -> io::Result<PathBuf> {
    let dir = root.join(RESERVED_TMP);
    fs::create_dir_all(&dir)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(dir.join(format!("part-{}-{seq}.part", std::process::id())))
}

/// Verified, fsynced `.arborsync-tmp/<unique>.part` file ready for atomic install.
/// Automatically unlinked on [`Drop`] unless consumed by rename (`into_path`).
#[derive(Debug)]
pub struct StagedPart {
    path: PathBuf,
    size: u64,
    content_hash: ContentHash,
}

impl StagedPart {
    pub(crate) fn from_verified(path: PathBuf, size: u64, content_hash: ContentHash) -> Self {
        Self {
            path,
            size,
            content_hash,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stage_root(&self) -> Option<&Path> {
        self.path.parent().and_then(Path::parent)
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    pub(crate) fn into_path(mut self) -> PathBuf {
        std::mem::take(&mut self.path)
    }
}

impl Drop for StagedPart {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// In-flight `.arborsync-tmp/<unique>.part` staging file populated at chunk
/// offsets via `pwrite` (`write_all_at`). Holds only its path (zero idle open
/// file descriptors) and unlinks on [`Drop`] unless finalized into a [`StagedPart`].
#[derive(Debug)]
pub struct PartBuilder {
    path: PathBuf,
    content_hash: ContentHash,
    size: u64,
    chunk_order: Vec<ChunkHash>,
    pending: HashMap<ChunkHash, (u32, Vec<u64>)>,
}

impl PartBuilder {
    /// Validate `manifest` and allocate an exclusive `.arborsync-tmp/<unique>.part`
    /// file sized to `manifest.size`, closing the handle immediately.
    /// Returns `Ok(None)` if `manifest` is invalid.
    pub fn create(stage_root: &Path, manifest: &BlobManifest) -> io::Result<Option<Self>> {
        let mut cursor = 0u64;
        let mut chunk_order = Vec::new();
        let mut pending: HashMap<ChunkHash, (u32, Vec<u64>)> = HashMap::new();
        for cref in &manifest.chunks {
            let Some(next) = cursor.checked_add(cref.len as u64) else {
                return Ok(None);
            };
            match pending.get_mut(&cref.hash) {
                Some((len, locs)) if *len == cref.len => locs.push(cursor),
                Some(_) => return Ok(None),
                None => {
                    chunk_order.push(cref.hash);
                    pending.insert(cref.hash, (cref.len, vec![cursor]));
                }
            }
            cursor = next;
        }
        if cursor != manifest.size {
            return Ok(None);
        }
        let path = unique_part_path(stage_root)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let builder = Self {
            path,
            content_hash: manifest.content_hash,
            size: manifest.size,
            chunk_order,
            pending,
        };
        file.set_len(manifest.size)?;
        Ok(Some(builder))
    }

    fn open_part(&self) -> io::Result<File> {
        OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(&self.path)
    }

    pub fn content_hash(&self) -> ContentHash { self.content_hash }
    pub fn size(&self) -> u64 { self.size }
    pub fn is_complete(&self) -> bool { self.pending.is_empty() }

    /// Deduplicated missing chunk hashes in manifest order.
    pub fn missing_chunks(&self) -> Vec<ChunkHash> {
        self.chunk_order.iter().copied().filter(|h| self.pending.contains_key(h)).collect()
    }

    /// Stream-scan `basis_paths` and `pwrite` any chunks matching the manifest directly
    /// at their target offset(s) in this `.part` file (zero fsyncs, bounded RAM).
    pub fn fill_from_basis(&mut self, basis_paths: &[HostPath]) -> io::Result<()> {
        let cdc = FastCdc::default();
        let mut part_file: Option<File> = None;
        for basis_path in basis_paths {
            if self.pending.is_empty() {
                break;
            }
            let basis_file = match crate::apply::open_nofollow_nonblock(basis_path.as_path()) {
                Ok(f) => f,
                Err(err) if crate::meta::is_missing_or_non_regular(&err) || err.kind() == io::ErrorKind::PermissionDenied => continue,
                Err(err) => return Err(err),
            };
            let file = match &part_file {
                Some(f) => f,
                None => part_file.insert(self.open_part()?),
            };
            let pending = &mut self.pending;
            cdc.stream_chunks(basis_file, |_, cref, bytes| {
                if pending.get(&cref.hash).is_some_and(|(len, _)| *len as usize == bytes.len()) {
                    for off in pending.remove(&cref.hash).expect("checked").1 {
                        file.write_all_at(bytes, off)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn write_chunk_to(&mut self, file: &File, chunk_hash: ChunkHash, bytes: &[u8]) -> io::Result<bool> {
        let Some((expected_len, _)) = self.pending.get(&chunk_hash) else { return Ok(false) };
        if *expected_len as usize != bytes.len() || ChunkHash::from_bytes(*blake3::hash(bytes).as_bytes()) != chunk_hash {
            return Ok(false);
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Err(err) = crate::test_support::io_faults::check_part_write(&self.path, bytes.len() as u64) {
            let _ = fs::remove_file(std::mem::take(&mut self.path));
            return Err(err);
        }
        for off in self.pending.remove(&chunk_hash).expect("checked").1 {
            if let Err(err) = file.write_all_at(bytes, off) {
                if crate::disk::is_out_of_space(&err) { let _ = fs::remove_file(std::mem::take(&mut self.path)); }
                return Err(err);
            }
        }
        Ok(true)
    }

    /// Verify `bytes` against `chunk_hash` in memory and `pwrite` at every manifest
    /// offset for `chunk_hash` (zero fsyncs). Returns `Ok(false)` on mismatch.
    pub fn write_chunk(&mut self, chunk_hash: ChunkHash, bytes: &[u8]) -> io::Result<bool> {
        if !self.pending.contains_key(&chunk_hash) {
            return Ok(false);
        }
        let file = self.open_part()?;
        self.write_chunk_to(&file, chunk_hash, bytes)
    }

    /// Ingest framed chunk records (`[chunk_hash: 32][len: u32be][bytes]`) into this
    /// `.part` file. Returns `Ok(false)` on framing error or chunk hash mismatch.
    pub fn write_chunk_records(&mut self, mut data: &[u8]) -> io::Result<bool> {
        if data.is_empty() {
            return Ok(true);
        }
        let file = self.open_part()?;
        while !data.is_empty() {
            if data.len() < CHUNK_RECORD_HEADER_LEN {
                return Ok(false);
            }
            let hash = ChunkHash::from_bytes(data[..32].try_into().expect("32 bytes"));
            let len = u32::from_be_bytes(data[32..36].try_into().expect("4 bytes")) as usize;
            data = &data[36..];
            if data.len() < len || !self.write_chunk_to(&file, hash, &data[..len])? {
                return Ok(false);
            }
            data = &data[len..];
        }
        Ok(true)
    }

    /// Hash the completed `.part` file once, verify `content_hash` and `size`,
    /// call `sync_all()` ONCE, and convert into a [`StagedPart`].
    pub fn finalize(mut self) -> io::Result<Option<StagedPart>> {
        if !self.pending.is_empty() {
            return Ok(None);
        }
        let mut file = self.open_part()?;
        let mut hasher = blake3::Hasher::new();
        let len = io::copy(&mut file, &mut hasher)?;
        if len != self.size
            || ContentHash::from_bytes(*hasher.finalize().as_bytes()) != self.content_hash
        {
            return Ok(None);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::test_support::io_faults::check_part_finalize(&self.path)?;
        file.sync_all()?;
        drop(file);
        Ok(Some(StagedPart::from_verified(
            std::mem::take(&mut self.path),
            self.size,
            self.content_hash,
        )))
    }
}

impl Drop for PartBuilder {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Encode a chunk record `[chunk_hash: 32][len: u32be][bytes]` into `out`.
pub fn encode_chunk_record(out: &mut Vec<u8>, hash: ChunkHash, bytes: &[u8]) {
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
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
    fn part_builder_basis_repeated_chunks_and_raii_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let cdc = FastCdc::default();
        // Build a blob with repeated identical chunks (2x same 128 KiB block + unique tail).
        let block = pseudo_random_bytes(128 * 1024, 0x1234);
        let tail = pseudo_random_bytes(48 * 1024, 0x5678);
        let mut data = Vec::new();
        data.extend_from_slice(&block);
        data.extend_from_slice(&block);
        data.extend_from_slice(&tail);
        let manifest = cdc.chunk_bytes(&data);
        assert!(manifest.chunks.len() >= 4);

        // Seed a basis file containing only the first block.
        let basis_path = HostPath::resolve(
            dir.path(),
            &crate::path::CanonicalPath::parse("/basis.bin").unwrap(),
        )
        .unwrap();
        fs::write(&basis_path, &block).unwrap();

        let mut part = PartBuilder::create(dir.path(), &manifest).unwrap().unwrap();
        let part_path = part.path.clone();
        assert!(part_path.exists());
        part.fill_from_basis(&[basis_path]).unwrap();
        let missing = part.missing_chunks();
        assert!(!missing.is_empty());
        assert!(missing.len() < manifest.chunks.len());

        // Deliver remaining chunks via framed chunk records.
        let mut wire = Vec::new();
        let missing_set: HashSet<ChunkHash> = missing.iter().copied().collect();
        let mut emitted = HashSet::new();
        let mut offset = 0usize;
        for cref in &manifest.chunks {
            let slice = &data[offset..offset + cref.len as usize];
            offset += cref.len as usize;
            if missing_set.contains(&cref.hash) && emitted.insert(cref.hash) {
                encode_chunk_record(&mut wire, cref.hash, slice);
            }
        }
        assert!(part.write_chunk_records(&wire).unwrap());
        assert!(part.is_complete());

        let staged = part.finalize().unwrap().expect("finalized part");
        assert_eq!(fs::read(staged.path()).unwrap(), data);
        assert_eq!(staged.size(), data.len() as u64);
        assert_eq!(staged.content_hash(), manifest.content_hash);
        drop(staged);
        assert!(!part_path.exists(), "StagedPart must unlink on Drop");

        // Dropping an incomplete PartBuilder also unlinks immediately.
        let incomplete = PartBuilder::create(dir.path(), &manifest).unwrap().unwrap();
        let incomplete_path = incomplete.path.clone();
        assert!(incomplete_path.exists());
        drop(incomplete);
        assert!(!incomplete_path.exists(), "PartBuilder must unlink on Drop");

        // Startup wipe removes `.arborsync-tmp/` completely.
        fs::write(dir.path().join(RESERVED_TMP).join("stale.part"), b"stale").unwrap();
        wipe_tmp_dir(dir.path()).unwrap();
        assert!(!dir.path().join(RESERVED_TMP).exists());
    }
}
