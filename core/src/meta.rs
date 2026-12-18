use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash::ContentHash;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EntryKind {
    File = 1,
    Dir = 2,
    Symlink = 3,
}

impl From<EntryKind> for u8 {
    fn from(kind: EntryKind) -> Self {
        kind as u8
    }
}

impl TryFrom<u8> for EntryKind {
    type Error = MetaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::File),
            2 => Ok(Self::Dir),
            3 => Ok(Self::Symlink),
            other => Err(MetaError::UnknownKind(other)),
        }
    }
}

impl Serialize for EntryKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(u8::from(*self))
    }
}

impl<'de> Deserialize<'de> for EntryKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::try_from(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum MetaError {
    #[error("unknown entry kind {0}")]
    UnknownKind(u8),
    #[error("expected {expected:?} metadata, got {actual:?}")]
    WrongKind {
        expected: EntryKind,
        actual: EntryKind,
    },
}

/// POSIX permission-bit mask (`rwxrwxrwx` + setuid/setgid/sticky).
const PERM_BITS: u32 = 0o7777;
/// POSIX file-type bit for regular files (`S_IFREG`).
pub const FILE_TYPE_BIT: u32 = 0o100000;
/// POSIX file-type bit for directories (`S_IFDIR`).
pub const DIR_TYPE_BIT: u32 = 0o040000;
/// Canonical POSIX mode for symlinks across platforms (Linux reports
/// `0o120777`, macOS reports umask-dependent bits such as `0o120755`, and
/// `lchmod` is not portable).
pub const SYMLINK_MODE: u32 = 0o120777;

/// Guaranteed directory metadata. Enforces the POSIX `S_IFDIR` file-type bit
/// (`0o040000`) on construction so directory-only mutations and index writes
/// cannot accept regular-file or symlink metadata.
///
/// Directory identity (`PartialEq`/`Eq`) compares only normalized permission
/// bits and ignores `mtime_ns`, because POSIX mutates directory mtime on every
/// child add, remove, or rename.
#[derive(Clone, Copy, Debug)]
pub struct DirMetadata {
    mtime_ns: i64,
    mode: u32,
}

impl PartialEq for DirMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
    }
}

impl Eq for DirMetadata {}

impl DirMetadata {
    pub const fn new(mtime_ns: i64, mode: u32) -> Self {
        Self {
            mtime_ns,
            mode: (mode & PERM_BITS) | DIR_TYPE_BIT,
        }
    }

    pub const fn mtime_ns(&self) -> i64 {
        self.mtime_ns
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub const fn with_mode(self, mode: u32) -> Self {
        Self::new(self.mtime_ns, mode)
    }

    pub const fn with_mtime(self, mtime_ns: i64) -> Self {
        Self {
            mtime_ns,
            mode: self.mode,
        }
    }

    pub const fn into_file_metadata(self) -> FileMetadata {
        FileMetadata::Dir(self)
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<DirMetadata> for FileMetadata {
    fn from(meta: DirMetadata) -> Self {
        Self::Dir(meta)
    }
}

impl TryFrom<FileMetadata> for DirMetadata {
    type Error = MetaError;

    fn try_from(meta: FileMetadata) -> Result<Self, Self::Error> {
        Self::try_from(&meta)
    }
}

impl TryFrom<&FileMetadata> for DirMetadata {
    type Error = MetaError;

    fn try_from(meta: &FileMetadata) -> Result<Self, Self::Error> {
        match *meta {
            FileMetadata::Dir(dir) => Ok(dir),
            _ => Err(MetaError::WrongKind {
                expected: EntryKind::Dir,
                actual: meta.kind(),
            }),
        }
    }
}

/// Guaranteed regular-file metadata. Enforces the POSIX `S_IFREG` file-type bit
/// (`0o100000`) on construction so file-only staging and apply paths cannot
/// accept directory or symlink metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegularFileMetadata {
    size: u64,
    mtime_ns: i64,
    mode: u32,
    content_hash: ContentHash,
}

impl RegularFileMetadata {
    pub const fn new(size: u64, mtime_ns: i64, mode: u32, content_hash: ContentHash) -> Self {
        Self {
            size,
            mtime_ns,
            mode: (mode & PERM_BITS) | FILE_TYPE_BIT,
            content_hash,
        }
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub const fn mtime_ns(&self) -> i64 {
        self.mtime_ns
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    pub const fn with_mode(self, mode: u32) -> Self {
        Self::new(self.size, self.mtime_ns, mode, self.content_hash)
    }

    pub const fn with_mtime(self, mtime_ns: i64) -> Self {
        Self { mtime_ns, ..self }
    }

    pub const fn into_file_metadata(self) -> FileMetadata {
        FileMetadata::File(self)
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<RegularFileMetadata> for FileMetadata {
    fn from(meta: RegularFileMetadata) -> Self {
        Self::File(meta)
    }
}

impl TryFrom<FileMetadata> for RegularFileMetadata {
    type Error = MetaError;

    fn try_from(meta: FileMetadata) -> Result<Self, Self::Error> {
        Self::try_from(&meta)
    }
}

impl TryFrom<&FileMetadata> for RegularFileMetadata {
    type Error = MetaError;

    fn try_from(meta: &FileMetadata) -> Result<Self, Self::Error> {
        match *meta {
            FileMetadata::File(file) => Ok(file),
            _ => Err(MetaError::WrongKind {
                expected: EntryKind::File,
                actual: meta.kind(),
            }),
        }
    }
}

/// Guaranteed symlink metadata. Enforces canonical [`SYMLINK_MODE`] (`0o120777`)
/// on construction so symlink-only staging and apply paths cannot accept
/// regular-file or directory metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymlinkMetadata {
    size: u64,
    mtime_ns: i64,
    content_hash: ContentHash,
}

impl SymlinkMetadata {
    pub const fn new(target_len: u64, mtime_ns: i64, content_hash: ContentHash) -> Self {
        Self {
            size: target_len,
            mtime_ns,
            content_hash,
        }
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub const fn mtime_ns(&self) -> i64 {
        self.mtime_ns
    }

    pub const fn mode(&self) -> u32 {
        SYMLINK_MODE
    }

    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    pub const fn with_mtime(self, mtime_ns: i64) -> Self {
        Self { mtime_ns, ..self }
    }

    pub const fn into_file_metadata(self) -> FileMetadata {
        FileMetadata::Symlink(self)
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<SymlinkMetadata> for FileMetadata {
    fn from(meta: SymlinkMetadata) -> Self {
        Self::Symlink(meta)
    }
}

impl TryFrom<FileMetadata> for SymlinkMetadata {
    type Error = MetaError;

    fn try_from(meta: FileMetadata) -> Result<Self, Self::Error> {
        Self::try_from(&meta)
    }
}

impl TryFrom<&FileMetadata> for SymlinkMetadata {
    type Error = MetaError;

    fn try_from(meta: &FileMetadata) -> Result<Self, Self::Error> {
        match *meta {
            FileMetadata::Symlink(sym) => Ok(sym),
            _ => Err(MetaError::WrongKind {
                expected: EntryKind::Symlink,
                actual: meta.kind(),
            }),
        }
    }
}

/// Index row for a path. Each variant wraps a normalized kind-specific
/// metadata payload whose private fields guarantee canonical POSIX file-type
/// bits (`S_IFREG`, `S_IFDIR`, or [`SYMLINK_MODE`]). Directories carry no size
/// or content hash at the type level (making invalid directory rows
/// unrepresentable); the Merkle identity of a directory is `DirNode`, stored
/// separately (`spec.md` §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileMetadata {
    File(RegularFileMetadata),
    Dir(DirMetadata),
    Symlink(SymlinkMetadata),
}

/// Wire and redb schema v2 layout for [`FileMetadata`]. Variant order, names,
/// and field order are part of the protocol (`spec.md` §11) and storage
/// formats and MUST NOT change.
#[derive(Serialize, Deserialize)]
#[serde(rename = "FileMetadata")]
enum WireFileMetadata {
    File {
        size: u64,
        mtime_ns: i64,
        mode: u32,
        content_hash: ContentHash,
    },
    Dir {
        mtime_ns: i64,
        mode: u32,
    },
    Symlink {
        size: u64,
        mtime_ns: i64,
        mode: u32,
        content_hash: ContentHash,
    },
}

impl Serialize for FileMetadata {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match *self {
            Self::File(file) => WireFileMetadata::File {
                size: file.size(),
                mtime_ns: file.mtime_ns(),
                mode: file.mode(),
                content_hash: file.content_hash(),
            },
            Self::Dir(dir) => WireFileMetadata::Dir {
                mtime_ns: dir.mtime_ns(),
                mode: dir.mode(),
            },
            Self::Symlink(sym) => WireFileMetadata::Symlink {
                size: sym.size(),
                mtime_ns: sym.mtime_ns(),
                mode: sym.mode(),
                content_hash: sym.content_hash(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FileMetadata {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match WireFileMetadata::deserialize(deserializer)? {
            WireFileMetadata::File {
                size,
                mtime_ns,
                mode,
                content_hash,
            } => Ok(Self::file(size, mtime_ns, mode, content_hash)),
            WireFileMetadata::Dir { mtime_ns, mode } => Ok(Self::directory(mtime_ns, mode)),
            WireFileMetadata::Symlink {
                size,
                mtime_ns,
                mode,
                content_hash,
            } => Ok(Self::symlink(size, mtime_ns, mode, content_hash)),
        }
    }
}

impl FileMetadata {
    pub const fn file(size: u64, mtime_ns: i64, mode: u32, content_hash: ContentHash) -> Self {
        Self::File(RegularFileMetadata::new(size, mtime_ns, mode, content_hash))
    }

    pub const fn directory(mtime_ns: i64, mode: u32) -> Self {
        Self::Dir(DirMetadata::new(mtime_ns, mode))
    }

    pub const fn symlink(
        target_len: u64,
        mtime_ns: i64,
        _mode: u32,
        content_hash: ContentHash,
    ) -> Self {
        Self::Symlink(SymlinkMetadata::new(target_len, mtime_ns, content_hash))
    }

    pub const fn kind(&self) -> EntryKind {
        match self {
            Self::File(_) => EntryKind::File,
            Self::Dir(_) => EntryKind::Dir,
            Self::Symlink(_) => EntryKind::Symlink,
        }
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self, Self::Dir(_))
    }

    pub const fn is_file(&self) -> bool {
        matches!(self, Self::File(_))
    }

    pub const fn is_symlink(&self) -> bool {
        matches!(self, Self::Symlink(_))
    }

    pub const fn as_dir(&self) -> Option<DirMetadata> {
        match *self {
            Self::Dir(dir) => Some(dir),
            _ => None,
        }
    }

    pub const fn as_file(&self) -> Option<RegularFileMetadata> {
        match *self {
            Self::File(file) => Some(file),
            _ => None,
        }
    }

    pub const fn as_symlink(&self) -> Option<SymlinkMetadata> {
        match *self {
            Self::Symlink(sym) => Some(sym),
            _ => None,
        }
    }

    pub const fn size(&self) -> u64 {
        match *self {
            Self::File(file) => file.size(),
            Self::Symlink(sym) => sym.size(),
            Self::Dir(_) => 0,
        }
    }

    pub const fn mtime_ns(&self) -> i64 {
        match *self {
            Self::File(file) => file.mtime_ns(),
            Self::Dir(dir) => dir.mtime_ns(),
            Self::Symlink(sym) => sym.mtime_ns(),
        }
    }

    pub const fn mode(&self) -> u32 {
        match *self {
            Self::File(file) => file.mode(),
            Self::Dir(dir) => dir.mode(),
            Self::Symlink(sym) => sym.mode(),
        }
    }

    pub const fn content_hash(&self) -> ContentHash {
        match *self {
            Self::File(file) => file.content_hash(),
            Self::Symlink(sym) => sym.content_hash(),
            Self::Dir(_) => ContentHash::ZERO,
        }
    }

    pub const fn content(&self) -> Option<(u64, ContentHash)> {
        match *self {
            Self::File(file) => Some((file.size(), file.content_hash())),
            Self::Symlink(sym) => Some((sym.size(), sym.content_hash())),
            Self::Dir(_) => None,
        }
    }

    pub const fn with_mode(self, mode: u32) -> Self {
        match self {
            Self::File(file) => Self::File(file.with_mode(mode)),
            Self::Dir(dir) => Self::Dir(dir.with_mode(mode)),
            Self::Symlink(sym) => Self::Symlink(sym),
        }
    }

    pub const fn with_mtime(self, mtime_ns: i64) -> Self {
        match self {
            Self::File(file) => Self::File(file.with_mtime(mtime_ns)),
            Self::Dir(dir) => Self::Dir(dir.with_mtime(mtime_ns)),
            Self::Symlink(sym) => Self::Symlink(sym.with_mtime(mtime_ns)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathPresence {
    Here,
    Gone,
    Unreadable,
}

pub(crate) fn is_absent_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || err.kind() == io::ErrorKind::NotADirectory
        || err.raw_os_error() == Some(libc::ENOTDIR)
}

pub(crate) fn probe_presence(host: &Path) -> io::Result<PathPresence> {
    match fs::symlink_metadata(host) {
        Ok(_) => Ok(PathPresence::Here),
        Err(err) if is_absent_err(&err) => Ok(PathPresence::Gone),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(PathPresence::Unreadable),
        Err(err) => Err(err),
    }
}

pub(crate) fn still_present(host: &Path) -> io::Result<bool> {
    match probe_presence(host)? {
        PathPresence::Here => Ok(true),
        PathPresence::Gone => Ok(false),
        PathPresence::Unreadable => {
            log::warn!("keeping {}: permission denied", host.display());
            Ok(true)
        }
    }
}

pub fn hash_bytes(bytes: &[u8]) -> ContentHash {
    ContentHash::from_bytes(*blake3::hash(bytes).as_bytes())
}

const MAX_COLLECT_RETRIES: usize = 3;

/// POSIX stat fingerprint paired with an observation timestamp for git's
/// racy-clean hash-cache rule. Because user tools cannot forge `ctime`, any
/// same-size, same-mtime rewrite still changes `ctime` and forces a rehash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StatFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

impl StatFingerprint {
    pub fn from_metadata(md: &fs::Metadata) -> Self {
        Self {
            dev: md.dev(),
            ino: md.ino(),
            size: md.len(),
            mtime_ns: mtime_ns(md),
            ctime_ns: ctime_ns(md),
        }
    }

    pub fn from_path(host: &Path) -> io::Result<Option<Self>> {
        match fs::symlink_metadata(host) {
            Ok(md) => Ok(Some(Self::from_metadata(&md))),
            Err(err) if is_absent_err(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// True iff `self` matches `current` exactly on `(dev, ino, size, mtime_ns, ctime_ns)`
    /// AND is not racily clean under git's rule (`current.mtime_ns < observed_at_ns`
    /// and `current.ctime_ns < observed_at_ns`).
    pub const fn matches_clean(&self, current: &StatFingerprint, observed_at_ns: i64) -> bool {
        self.dev == current.dev
            && self.ino == current.ino
            && self.size == current.size
            && self.mtime_ns == current.mtime_ns
            && self.ctime_ns == current.ctime_ns
            && current.mtime_ns < observed_at_ns
            && current.ctime_ns < observed_at_ns
    }
}

/// Current wall-clock time in nanoseconds since the Unix epoch.
pub fn now_wall_ns() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
        Err(_) => 0,
    }
}

fn mtime_ns_from_parts(secs: i64, nsecs: i64) -> i64 {
    let total = i128::from(secs) * 1_000_000_000 + i128::from(nsecs);
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn mtime_ns(md: &fs::Metadata) -> i64 {
    mtime_ns_from_parts(md.mtime(), md.mtime_nsec())
}

fn ctime_ns(md: &fs::Metadata) -> i64 {
    mtime_ns_from_parts(md.ctime(), md.ctime_nsec())
}

pub(crate) fn is_missing_or_non_regular(err: &io::Error) -> bool {
    is_absent_err(err)
        || err.kind() == io::ErrorKind::InvalidInput
        || matches!(
            err.raw_os_error(),
            Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
        )
}

pub(crate) fn open_regular_nofollow(host: &Path) -> io::Result<(fs::File, fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(host)?;
    let md = file.metadata()?;
    if !md.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, md))
}

pub(crate) fn hash_open_file(file: &mut fs::File) -> io::Result<ContentHash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Ok(ContentHash::from_bytes(*hasher.finalize().as_bytes()))
}

/// Streaming so a large file never lands in memory whole.
/// Opens with `O_NOFOLLOW | O_NONBLOCK` and verifies `fstat` is a regular file,
/// so symlinks fail with `ELOOP` and FIFOs never block.
pub fn hash_file(host: &Path) -> Result<ContentHash, io::Error> {
    let (mut file, _) = open_regular_nofollow(host)?;
    hash_open_file(&mut file)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Collected {
    Present(FileMetadata),
    Absent,
    Skipped,
}

/// Metadata collected with rescan-cache hash reuse (when kind, size, and mtime
/// match a prior indexed row). Suitable for change detection and rescans, NOT
/// for authorizing destructive mutations or conflict-preservation bypasses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedMetadata(FileMetadata);

impl CachedMetadata {
    pub fn new(meta: FileMetadata) -> Self {
        Self(meta)
    }

    pub fn as_meta(&self) -> &FileMetadata {
        &self.0
    }

    pub fn into_inner(self) -> FileMetadata {
        self.0
    }
}

/// Metadata verified directly against live filesystem bytes (regular files
/// opened with `O_NOFOLLOW | O_NONBLOCK` and hashed via BLAKE3, symlinks read
/// via `read_link`, directories statted via `lstat`). Required for decisions
/// that authorize discarding or overwriting user data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMetadata(FileMetadata);

impl VerifiedMetadata {
    pub(crate) fn from_disk(meta: FileMetadata) -> Self {
        Self(meta)
    }

    pub fn as_meta(&self) -> &FileMetadata {
        &self.0
    }

    pub fn into_inner(self) -> FileMetadata {
        self.0
    }

    pub fn file_node(&self) -> crate::hash::FileNode {
        crate::merkle::file_node(&self.0)
    }

    pub fn kind(&self) -> EntryKind {
        self.0.kind()
    }

    pub fn is_dir(&self) -> bool {
        self.0.is_dir()
    }

    pub fn as_dir(&self) -> Option<DirMetadata> {
        self.0.as_dir()
    }

    pub fn as_file(&self) -> Option<RegularFileMetadata> {
        self.0.as_file()
    }

    pub fn as_symlink(&self) -> Option<SymlinkMetadata> {
        self.0.as_symlink()
    }

    pub fn content_hash(&self) -> ContentHash {
        self.0.content_hash()
    }

    pub fn content(&self) -> Option<(u64, ContentHash)> {
        self.0.content()
    }

    pub fn mode(&self) -> u32 {
        self.0.mode()
    }
}

/// Verified observation of a single filesystem path. Distinguishes genuinely
/// absent paths from unreadable/special paths without reusing cached hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Absent,
    Present(VerifiedMetadata),
    Unreadable,
}

impl Observation {
    pub fn present(&self) -> Option<&VerifiedMetadata> {
        match self {
            Self::Present(meta) => Some(meta),
            Self::Absent | Self::Unreadable => None,
        }
    }

    pub fn into_present(self) -> Option<VerifiedMetadata> {
        match self {
            Self::Present(meta) => Some(meta),
            Self::Absent | Self::Unreadable => None,
        }
    }

    pub fn as_meta(&self) -> Option<&FileMetadata> {
        self.present().map(VerifiedMetadata::as_meta)
    }
}

/// Fully observe `host` on disk without ever reusing cached hashes.
pub fn observe_path(host: &Path) -> Result<Observation, io::Error> {
    Ok(match collect_from_path_status(host)? {
        Collected::Present(meta) => Observation::Present(VerifiedMetadata::from_disk(meta)),
        Collected::Absent => Observation::Absent,
        Collected::Skipped => Observation::Unreadable,
    })
}

/// Observe `host` using the rescan cache optimization when size and mtime match
/// `previous`. Returns [`CachedMetadata`] so callers cannot accidentally pass
/// cached hashes into verified-only destructive code paths.
pub fn collect_cached(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Option<CachedMetadata>, io::Error> {
    Ok(collect_for_rescan(host, previous)?.map(CachedMetadata::new))
}

/// Read one host path as an index row (`spec.md` §6). `None` for a path
/// that is gone, for `PermissionDenied`, and for the types the spec skips:
/// device files, sockets, FIFOs. Symlinks are stored, never followed.
pub fn collect_from_path(host: &Path) -> Result<Option<FileMetadata>, io::Error> {
    Ok(match collect_from_path_status(host)? {
        Collected::Present(meta) => Some(meta),
        Collected::Absent | Collected::Skipped => None,
    })
}

/// Stat `host` via `lstat` and return [`DirMetadata`] only when `host` is a
/// real directory on disk (never following symlinks and never opening/hashing
/// regular files).
pub fn collect_dir_metadata(host: &Path) -> Result<Option<DirMetadata>, io::Error> {
    match fs::symlink_metadata(host) {
        Ok(md) if md.file_type().is_dir() => Ok(Some(DirMetadata::new(mtime_ns(&md), md.mode()))),
        Ok(_) => Ok(None),
        Err(err) if is_absent_err(&err) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!("skipping {}: permission denied", host.display());
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Like [`collect_from_path`], but distinguishes genuinely absent (`NotFound`)
/// paths from `PermissionDenied` and skipped special files.
pub fn collect_from_path_status(host: &Path) -> Result<Collected, io::Error> {
    collect_from_path_with_stat(host).map(|(collected, _)| collected)
}

/// Like [`collect_from_path_status`], also returning the exact POSIX
/// [`StatFingerprint`] captured from the opened file descriptor (`fstat`) or
/// `lstat` so callers can store it alongside the cached hash without a TOCTOU
/// window.
pub fn collect_from_path_with_stat(
    host: &Path,
) -> Result<(Collected, Option<StatFingerprint>), io::Error> {
    for attempt in 0..=MAX_COLLECT_RETRIES {
        let md = match fs::symlink_metadata(host) {
            Ok(md) => md,
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((Collected::Skipped, None));
            }
            Err(err) => return Err(err),
        };
        let ft = md.file_type();

        if ft.is_symlink() {
            let link_mtime_ns = mtime_ns(&md);
            let fp = StatFingerprint::from_metadata(&md);
            match fs::read_link(host) {
                Ok(target) => {
                    let bytes = target.as_os_str().as_bytes();
                    return Ok((
                        Collected::Present(FileMetadata::symlink(
                            bytes.len() as u64,
                            link_mtime_ns,
                            SYMLINK_MODE,
                            hash_bytes(bytes),
                        )),
                        Some(fp),
                    ));
                }
                Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.display());
                    return Ok((Collected::Skipped, None));
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                    if attempt < MAX_COLLECT_RETRIES {
                        continue;
                    }
                    log::warn!(
                        "skipping {}: path type changed repeatedly during collect",
                        host.display()
                    );
                    return Ok((Collected::Skipped, None));
                }
                Err(err) => return Err(err),
            }
        }
        if ft.is_dir() {
            let fp = StatFingerprint::from_metadata(&md);
            return Ok((
                Collected::Present(FileMetadata::directory(mtime_ns(&md), md.mode())),
                Some(fp),
            ));
        }
        if !ft.is_file() {
            log::warn!("skipping special file {}", host.display());
            return Ok((Collected::Skipped, None));
        }

        let (mut file, fmd) = match open_regular_nofollow(host) {
            Ok(pair) => pair,
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((Collected::Skipped, None));
            }
            Err(err)
                if err.kind() == io::ErrorKind::InvalidInput
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP)
                    ) =>
            {
                if attempt < MAX_COLLECT_RETRIES {
                    continue;
                }
                log::warn!(
                    "skipping {}: path type changed repeatedly during collect",
                    host.display()
                );
                return Ok((Collected::Skipped, None));
            }
            Err(err) => return Err(err),
        };
        let content_hash = match hash_open_file(&mut file) {
            Ok(hash) => hash,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((Collected::Skipped, None));
            }
            Err(err) => return Err(err),
        };
        let fp = StatFingerprint::from_metadata(&fmd);
        return Ok((
            Collected::Present(FileMetadata::file(
                fmd.len(),
                mtime_ns(&fmd),
                fmd.mode(),
                content_hash,
            )),
            Some(fp),
        ));
    }
    log::warn!(
        "skipping {}: exceeded retry bound during collect",
        host.display()
    );
    Ok((Collected::Skipped, None))
}

pub enum Inspected {
    Ready(FileMetadata),
    NeedHash(PathBuf),
    Absent,
    Skipped,
}

/// Stat, directory, and symlink using a stored [`StatFingerprint`] and
/// observation timestamp under git's racy-clean rule. A regular file reuses
/// `previous.content_hash()` only when its `(dev, ino, size, mtime_ns, ctime_ns)`
/// matches `stat` exactly AND neither `mtime_ns` nor `ctime_ns` is at or after
/// `observed_at_ns`. Otherwise returns [`Inspected::NeedHash`].
pub fn inspect_for_hash_with_stat(
    host: &Path,
    previous: Option<&FileMetadata>,
    stat: Option<(StatFingerprint, i64)>,
) -> Result<Inspected, io::Error> {
    let md = match fs::symlink_metadata(host) {
        Ok(md) => md,
        Err(err) if is_absent_err(&err) => return Ok(Inspected::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!("skipping {}: permission denied", host.display());
            return Ok(Inspected::Skipped);
        }
        Err(err) => return Err(err),
    };
    let mode = md.mode();
    let file_mtime_ns = mtime_ns(&md);
    let ft = md.file_type();
    if ft.is_dir() {
        return Ok(Inspected::Ready(FileMetadata::directory(
            file_mtime_ns,
            mode,
        )));
    }
    if ft.is_symlink() {
        return match fs::read_link(host) {
            Ok(target) => {
                let bytes = target.as_os_str().as_bytes();
                Ok(Inspected::Ready(FileMetadata::symlink(
                    bytes.len() as u64,
                    file_mtime_ns,
                    SYMLINK_MODE,
                    hash_bytes(bytes),
                )))
            }
            Err(err) if is_absent_err(&err) => Ok(Inspected::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                Ok(Inspected::Skipped)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(match collect_from_path_status(host)? {
                    Collected::Present(meta) => Inspected::Ready(meta),
                    Collected::Absent => Inspected::Absent,
                    Collected::Skipped => Inspected::Skipped,
                })
            }
            Err(err) => Err(err),
        };
    }
    if !ft.is_file() {
        log::warn!("skipping special file {}", host.display());
        return Ok(Inspected::Skipped);
    }
    if let (Some(FileMetadata::File(prev)), Some((prev_fp, observed_at_ns))) = (previous, stat) {
        let current_fp = StatFingerprint::from_metadata(&md);
        if prev_fp.matches_clean(&current_fp, observed_at_ns) {
            return Ok(Inspected::Ready(prev.with_mode(mode).into_file_metadata()));
        }
    }
    Ok(Inspected::NeedHash(host.to_path_buf()))
}

/// Stat, directory, and symlink. A regular file whose mtime, size, and kind
/// match `previous` is `Ready` and reuses that content hash. Symlinks and
/// directories always re-collect (symlink target read is cheap). A file miss
/// is `NeedHash`.
pub fn inspect_for_hash(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Inspected, io::Error> {
    let md = match fs::symlink_metadata(host) {
        Ok(md) => md,
        Err(err) if is_absent_err(&err) => return Ok(Inspected::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!("skipping {}: permission denied", host.display());
            return Ok(Inspected::Skipped);
        }
        Err(err) => return Err(err),
    };
    let mode = md.mode();
    let file_mtime_ns = mtime_ns(&md);
    let ft = md.file_type();
    if ft.is_dir() {
        return Ok(Inspected::Ready(FileMetadata::directory(
            file_mtime_ns,
            mode,
        )));
    }
    if ft.is_symlink() {
        return match fs::read_link(host) {
            Ok(target) => {
                let bytes = target.as_os_str().as_bytes();
                Ok(Inspected::Ready(FileMetadata::symlink(
                    bytes.len() as u64,
                    file_mtime_ns,
                    SYMLINK_MODE,
                    hash_bytes(bytes),
                )))
            }
            Err(err) if is_absent_err(&err) => Ok(Inspected::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                Ok(Inspected::Skipped)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(match collect_from_path_status(host)? {
                    Collected::Present(meta) => Inspected::Ready(meta),
                    Collected::Absent => Inspected::Absent,
                    Collected::Skipped => Inspected::Skipped,
                })
            }
            Err(err) => Err(err),
        };
    }
    if !ft.is_file() {
        log::warn!("skipping special file {}", host.display());
        return Ok(Inspected::Skipped);
    }
    let size = md.len();
    if let Some(FileMetadata::File(prev)) = previous {
        if prev.size() == size && prev.mtime_ns() == file_mtime_ns {
            return Ok(Inspected::Ready(prev.with_mode(mode).into_file_metadata()));
        }
    }
    Ok(Inspected::NeedHash(host.to_path_buf()))
}

/// Like [`collect_for_rescan`], preserving whether a missing result was
/// `NotFound` (`Absent`) or `PermissionDenied`/special (`Skipped`).
pub fn collect_for_rescan_status(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Collected, io::Error> {
    match inspect_for_hash(host, previous)? {
        Inspected::Ready(meta) => Ok(Collected::Present(meta)),
        Inspected::Absent => Ok(Collected::Absent),
        Inspected::Skipped => Ok(Collected::Skipped),
        Inspected::NeedHash(_) => collect_from_path_status(host),
    }
}

/// Re-stat `host` and reuse `previous.content_hash` when kind, size, and
/// mtime match (`spec.md` §6 / §7). Mode is not a miss. Missing row or a
/// miss falls through to [`collect_from_path`].
pub fn collect_for_rescan(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Option<FileMetadata>, io::Error> {
    Ok(match collect_for_rescan_status(host, previous)? {
        Collected::Present(meta) => Some(meta),
        Collected::Absent | Collected::Skipped => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_re_reads_symlink_when_size_and_mtime_match() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink("first-target", &link).unwrap();
        let first = collect_from_path(&link).unwrap().unwrap();
        std::fs::remove_file(&link).unwrap();
        // Same length as "first-target" (12 bytes); content differs.
        std::os::unix::fs::symlink("second-targ!", &link).unwrap();
        let ft = filetime::FileTime::from_unix_time(
            first.mtime_ns().div_euclid(1_000_000_000),
            first.mtime_ns().rem_euclid(1_000_000_000) as u32,
        );
        filetime::set_symlink_file_times(&link, ft, ft).unwrap();
        let Inspected::Ready(second) = inspect_for_hash(&link, Some(&first)).unwrap() else {
            panic!("expected Ready after re-read");
        };
        assert_eq!(second.size(), first.size());
        assert_eq!(second.mtime_ns(), first.mtime_ns());
        assert_ne!(second.content_hash(), first.content_hash());
        assert_eq!(second.content_hash(), hash_bytes(b"second-targ!"));
    }

    #[test]
    fn hash_file_on_symlink_fails_with_os_eloop() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        let link = dir.path().join("link.txt");
        fs::write(&target, b"target-bytes").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = hash_file(&link).expect_err("hash_file must not follow symlinks");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn symlink_mode_is_canonical_0120777_in_collect_and_inspect() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("sym");
        std::os::unix::fs::symlink("some-target", &link).unwrap();

        let collected = collect_from_path(&link).unwrap().unwrap();
        assert_eq!(collected.kind(), EntryKind::Symlink);
        assert_eq!(collected.mode(), SYMLINK_MODE);
        assert_eq!(collected.mode(), 0o120777);

        let Inspected::Ready(inspected) = inspect_for_hash(&link, None).unwrap() else {
            panic!("expected Ready for symlink");
        };
        assert_eq!(inspected.kind(), EntryKind::Symlink);
        assert_eq!(inspected.mode(), 0o120777);
    }

    #[test]
    fn mtime_ns_clamps_extreme_timestamps_via_i128() {
        assert_eq!(mtime_ns_from_parts(i64::MAX, 999_999_999), i64::MAX);
        assert_eq!(mtime_ns_from_parts(i64::MIN, 0), i64::MIN);
        assert_eq!(
            mtime_ns_from_parts(1_700_000_000, 123_456_789),
            1_700_000_000_123_456_789
        );
        assert_eq!(mtime_ns_from_parts(-1, 500_000_000), -500_000_000);
    }

    #[test]
    fn typed_kind_metadata_conversions_and_mode_normalization() {
        let hash = hash_bytes(b"payload");

        // DirMetadata normalizes S_IFDIR and rejects non-dir FileMetadata.
        let dir = DirMetadata::new(42, 0o750);
        assert_eq!(dir.mtime_ns(), 42);
        assert_eq!(dir.mode(), 0o040750);
        assert_eq!(dir.with_mode(0o100700).mode(), 0o040700);
        assert_eq!(dir.with_mtime(99).mtime_ns(), 99);
        let dir_fm: FileMetadata = dir.into();
        assert_eq!(dir_fm, FileMetadata::directory(42, 0o040750));
        assert_eq!(dir_fm.as_dir(), Some(dir));
        assert_eq!(dir_fm.as_file(), None);
        assert_eq!(dir_fm.as_symlink(), None);
        assert_eq!(DirMetadata::try_from(dir_fm.clone()), Ok(dir));
        assert_eq!(
            RegularFileMetadata::try_from(dir_fm.clone()),
            Err(MetaError::WrongKind {
                expected: EntryKind::File,
                actual: EntryKind::Dir,
            })
        );
        assert_eq!(
            SymlinkMetadata::try_from(dir_fm),
            Err(MetaError::WrongKind {
                expected: EntryKind::Symlink,
                actual: EntryKind::Dir,
            })
        );

        // RegularFileMetadata normalizes S_IFREG and rejects non-file FileMetadata.
        let file = RegularFileMetadata::new(7, 100, 0o640, hash);
        assert_eq!(file.size(), 7);
        assert_eq!(file.mtime_ns(), 100);
        assert_eq!(file.mode(), 0o100640);
        assert_eq!(file.content_hash(), hash);
        assert_eq!(file.with_mode(0o040600).mode(), 0o100600);
        let file_fm: FileMetadata = file.into();
        assert_eq!(file_fm, FileMetadata::file(7, 100, 0o100640, hash));
        assert_eq!(file_fm.as_file(), Some(file));
        assert_eq!(file_fm.as_dir(), None);
        assert_eq!(file_fm.as_symlink(), None);
        assert_eq!(RegularFileMetadata::try_from(file_fm.clone()), Ok(file));
        assert_eq!(
            DirMetadata::try_from(file_fm),
            Err(MetaError::WrongKind {
                expected: EntryKind::Dir,
                actual: EntryKind::File,
            })
        );

        // SymlinkMetadata normalizes SYMLINK_MODE and rejects non-symlink FileMetadata.
        let sym = SymlinkMetadata::new(6, 200, hash);
        assert_eq!(sym.size(), 6);
        assert_eq!(sym.mtime_ns(), 200);
        assert_eq!(sym.mode(), SYMLINK_MODE);
        assert_eq!(sym.content_hash(), hash);
        let sym_fm: FileMetadata = sym.into();
        assert_eq!(sym_fm, FileMetadata::symlink(6, 200, SYMLINK_MODE, hash));
        assert_eq!(sym_fm.as_symlink(), Some(sym));
        assert_eq!(sym_fm.as_dir(), None);
        assert_eq!(sym_fm.as_file(), None);
        assert_eq!(SymlinkMetadata::try_from(sym_fm.clone()), Ok(sym));
        assert_eq!(
            DirMetadata::try_from(sym_fm),
            Err(MetaError::WrongKind {
                expected: EntryKind::Dir,
                actual: EntryKind::Symlink,
            })
        );

        // collect_dir_metadata returns Some only for real dirs, never symlinks-to-dir or files.
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let link_to_dir = tmp.path().join("link_to_dir");
        let regular = tmp.path().join("file");
        fs::create_dir(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_to_dir).unwrap();
        fs::write(&regular, b"hi").unwrap();

        let got = collect_dir_metadata(&real_dir).unwrap().expect("real dir");
        assert_eq!(got.mode() & !PERM_BITS, DIR_TYPE_BIT);
        assert_eq!(collect_dir_metadata(&link_to_dir).unwrap(), None);
        assert_eq!(collect_dir_metadata(&regular).unwrap(), None);
        assert_eq!(collect_dir_metadata(&tmp.path().join("missing")).unwrap(), None);
    }

    #[test]
    fn file_metadata_constructors_and_mutators_enforce_canonical_modes() {
        let hash = hash_bytes(b"canonical");

        let file = FileMetadata::file(9, 100, 0o644, hash);
        assert_eq!(file.mode(), 0o100644);
        assert_eq!(FileMetadata::file(9, 100, 0o040644, hash), file);
        assert_eq!(file.clone().with_mode(0o755).mode(), 0o100755);
        assert_eq!(file.clone().with_mode(0o040755).mode(), 0o100755);
        assert_eq!(file.clone().with_mtime(200).mtime_ns(), 200);

        let dir = FileMetadata::directory(100, 0o755);
        assert_eq!(dir.mode(), 0o040755);
        assert_eq!(FileMetadata::directory(100, 0o100755), dir);
        assert_eq!(dir.clone().with_mode(0o700).mode(), 0o040700);
        assert_eq!(dir.clone().with_mode(0o100700).mode(), 0o040700);
        assert_eq!(dir.clone().with_mtime(200).mtime_ns(), 200);

        let sym = FileMetadata::symlink(4, 100, 0o755, hash);
        assert_eq!(sym.mode(), SYMLINK_MODE);
        assert_eq!(FileMetadata::symlink(4, 100, 0o120755, hash), sym);
        assert_eq!(sym.clone().with_mode(0o600).mode(), SYMLINK_MODE);
        assert_eq!(sym.clone().with_mtime(200).mtime_ns(), 200);
    }

    #[test]
    fn wire_deserialization_normalizes_modes_and_matches_historical_layout() {
        // Independent mirror of the historical struct-variant wire schema.
        #[derive(Serialize, Deserialize)]
        enum HistoricalFileMetadata {
            File {
                size: u64,
                mtime_ns: i64,
                mode: u32,
                content_hash: ContentHash,
            },
            Dir {
                mtime_ns: i64,
                mode: u32,
            },
            Symlink {
                size: u64,
                mtime_ns: i64,
                mode: u32,
                content_hash: ContentHash,
            },
        }

        let cfg = bincode::config::standard();
        let hash = hash_bytes(b"wire-compat");

        // 1. Bit-for-bit bincode + named-field TOML compatibility with historical layout.
        let pairs = [
            (
                FileMetadata::file(11, 1_700_000_000_123, 0o100644, hash),
                HistoricalFileMetadata::File {
                    size: 11,
                    mtime_ns: 1_700_000_000_123,
                    mode: 0o100644,
                    content_hash: hash,
                },
            ),
            (
                FileMetadata::directory(1_700_000_000_456, 0o040755),
                HistoricalFileMetadata::Dir {
                    mtime_ns: 1_700_000_000_456,
                    mode: 0o040755,
                },
            ),
            (
                FileMetadata::symlink(6, 1_700_000_000_789, SYMLINK_MODE, hash),
                HistoricalFileMetadata::Symlink {
                    size: 6,
                    mtime_ns: 1_700_000_000_789,
                    mode: SYMLINK_MODE,
                    content_hash: hash,
                },
            ),
        ];
        for (meta, historical) in &pairs {
            let meta_bin = bincode::serde::encode_to_vec(meta, cfg).unwrap();
            let hist_bin = bincode::serde::encode_to_vec(historical, cfg).unwrap();
            assert_eq!(meta_bin, hist_bin);

            let (roundtripped, used): (FileMetadata, usize) =
                bincode::serde::decode_from_slice(&meta_bin, cfg).unwrap();
            assert_eq!(used, meta_bin.len());
            assert_eq!(&roundtripped, meta);

            let meta_toml = toml::to_string(meta).unwrap();
            let hist_toml = toml::to_string(historical).unwrap();
            assert_eq!(meta_toml, hist_toml);
            let from_toml: FileMetadata = toml::from_str(&meta_toml).unwrap();
            assert_eq!(&from_toml, meta);
        }

        // 2. Non-canonical wire payloads normalize unconditionally on decode
        // (both bincode and self-describing TOML).
        let non_canonical = [
            (
                WireFileMetadata::File {
                    size: 11,
                    mtime_ns: 42,
                    mode: 0o644,
                    content_hash: hash,
                },
                FileMetadata::file(11, 42, 0o100644, hash),
                0o100644,
            ),
            (
                WireFileMetadata::File {
                    size: 11,
                    mtime_ns: 42,
                    mode: 0o040644,
                    content_hash: hash,
                },
                FileMetadata::file(11, 42, 0o100644, hash),
                0o100644,
            ),
            (
                WireFileMetadata::Dir {
                    mtime_ns: 42,
                    mode: 0o755,
                },
                FileMetadata::directory(42, 0o040755),
                0o040755,
            ),
            (
                WireFileMetadata::Dir {
                    mtime_ns: 42,
                    mode: 0o100755,
                },
                FileMetadata::directory(42, 0o040755),
                0o040755,
            ),
            (
                WireFileMetadata::Symlink {
                    size: 6,
                    mtime_ns: 42,
                    mode: 0o777,
                    content_hash: hash,
                },
                FileMetadata::symlink(6, 42, SYMLINK_MODE, hash),
                0o120777,
            ),
            (
                WireFileMetadata::Symlink {
                    size: 6,
                    mtime_ns: 42,
                    mode: 0o120755,
                    content_hash: hash,
                },
                FileMetadata::symlink(6, 42, SYMLINK_MODE, hash),
                0o120777,
            ),
        ];

        for (raw, expected, expected_mode) in &non_canonical {
            let raw_bin = bincode::serde::encode_to_vec(raw, cfg).unwrap();
            let (decoded_bin, used): (FileMetadata, usize) =
                bincode::serde::decode_from_slice(&raw_bin, cfg).unwrap();
            assert_eq!(used, raw_bin.len());
            assert_eq!(&decoded_bin, expected);
            assert_eq!(decoded_bin.mode(), *expected_mode);

            let raw_toml = toml::to_string(raw).unwrap();
            let decoded_toml: FileMetadata = toml::from_str(&raw_toml).unwrap();
            assert_eq!(&decoded_toml, expected);
            assert_eq!(decoded_toml.mode(), *expected_mode);
        }
    }

    #[test]
    fn stat_fingerprint_catches_same_size_same_mtime_rewrite_and_racy_clean() {
        let base = StatFingerprint {
            dev: 1,
            ino: 42,
            size: 4,
            mtime_ns: 1_000,
            ctime_ns: 1_000,
        };
        // Clean match when observed strictly after both mtime and ctime.
        assert!(base.matches_clean(&base, 1_001));
        // Racily clean when ctime or mtime >= observed_at_ns -> must force rehash.
        assert!(!base.matches_clean(&base, 1_000));
        assert!(!base.matches_clean(&base, 999));
        // Any ctime change (same size, same mtime) forces rehash.
        let bumped_ctime = StatFingerprint {
            ctime_ns: 1_001,
            ..base
        };
        assert!(!base.matches_clean(&bumped_ctime, 2_000));

        // On-disk test: rewrite same-size file and restore exact same mtime.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.txt");
        fs::write(&path, b"aaaa").unwrap();
        let (Collected::Present(first_meta), Some(first_fp)) =
            collect_from_path_with_stat(&path).unwrap()
        else {
            panic!("expected file metadata and stat fingerprint");
        };

        // Clean observation strictly after ctime/mtime skips hashing.
        let clean_observed_at = first_fp.ctime_ns.max(first_fp.mtime_ns) + 1_000_000_000;
        assert!(matches!(
            inspect_for_hash_with_stat(
                &path,
                Some(&first_meta),
                Some((first_fp, clean_observed_at)),
            )
            .unwrap(),
            Inspected::Ready(m) if m.content_hash() == first_meta.content_hash()
        ));

        // Racy-clean (observed_at_ns == ctime_ns) forces rehash.
        assert!(matches!(
            inspect_for_hash_with_stat(
                &path,
                Some(&first_meta),
                Some((first_fp, first_fp.ctime_ns)),
            )
            .unwrap(),
            Inspected::NeedHash(_)
        ));

        // Same-size, same-mtime rewrite bumps ctime -> forces rehash even with future observed_at.
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(&path, b"bbbb").unwrap();
        let ft = filetime::FileTime::from_unix_time(
            first_meta.mtime_ns().div_euclid(1_000_000_000),
            first_meta.mtime_ns().rem_euclid(1_000_000_000) as u32,
        );
        filetime::set_file_mtime(&path, ft).unwrap();
        let after_fp = StatFingerprint::from_path(&path).unwrap().unwrap();
        assert_eq!(after_fp.size, first_fp.size);
        assert_eq!(after_fp.mtime_ns, first_fp.mtime_ns);
        assert_ne!(after_fp.ctime_ns, first_fp.ctime_ns);

        assert!(matches!(
            inspect_for_hash_with_stat(
                &path,
                Some(&first_meta),
                Some((first_fp, after_fp.ctime_ns + 1_000_000_000)),
            )
            .unwrap(),
            Inspected::NeedHash(_)
        ));
    }
}
