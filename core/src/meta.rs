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

/// Guaranteed directory metadata. Enforces the POSIX `S_IFDIR` file-type bit
/// (`0o040000`) on construction so directory-only mutations and index writes
/// cannot accept regular-file or symlink metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirMetadata {
    mtime_ns: i64,
    mode: u32,
}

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
        FileMetadata::Dir {
            mtime_ns: self.mtime_ns,
            mode: self.mode,
        }
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<DirMetadata> for FileMetadata {
    fn from(meta: DirMetadata) -> Self {
        meta.into_file_metadata()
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
            FileMetadata::Dir { mtime_ns, mode } => Ok(Self::new(mtime_ns, mode)),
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
        FileMetadata::File {
            size: self.size,
            mtime_ns: self.mtime_ns,
            mode: self.mode,
            content_hash: self.content_hash,
        }
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<RegularFileMetadata> for FileMetadata {
    fn from(meta: RegularFileMetadata) -> Self {
        meta.into_file_metadata()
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
            FileMetadata::File {
                size,
                mtime_ns,
                mode,
                content_hash,
            } => Ok(Self::new(size, mtime_ns, mode, content_hash)),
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
    mode: u32,
    content_hash: ContentHash,
}

impl SymlinkMetadata {
    pub const fn new(target_len: u64, mtime_ns: i64, content_hash: ContentHash) -> Self {
        Self {
            size: target_len,
            mtime_ns,
            mode: SYMLINK_MODE,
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

    pub const fn with_mtime(self, mtime_ns: i64) -> Self {
        Self { mtime_ns, ..self }
    }

    pub const fn into_file_metadata(self) -> FileMetadata {
        FileMetadata::Symlink {
            size: self.size,
            mtime_ns: self.mtime_ns,
            mode: self.mode,
            content_hash: self.content_hash,
        }
    }

    pub const fn as_file_metadata(&self) -> FileMetadata {
        self.into_file_metadata()
    }
}

impl From<SymlinkMetadata> for FileMetadata {
    fn from(meta: SymlinkMetadata) -> Self {
        meta.into_file_metadata()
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
            FileMetadata::Symlink {
                size,
                mtime_ns,
                content_hash,
                ..
            } => Ok(Self::new(size, mtime_ns, content_hash)),
            _ => Err(MetaError::WrongKind {
                expected: EntryKind::Symlink,
                actual: meta.kind(),
            }),
        }
    }
}

/// Index row for a path. Directories carry no size or content hash at the type
/// level (making invalid directory rows unrepresentable); the Merkle identity
/// of a directory is `DirNode`, stored separately (`spec.md` §6).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum FileMetadata {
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

impl FileMetadata {
    pub fn file(size: u64, mtime_ns: i64, mode: u32, content_hash: ContentHash) -> Self {
        Self::File {
            size,
            mtime_ns,
            mode,
            content_hash,
        }
    }

    pub fn directory(mtime_ns: i64, mode: u32) -> Self {
        Self::Dir { mtime_ns, mode }
    }

    pub fn symlink(target_len: u64, mtime_ns: i64, mode: u32, content_hash: ContentHash) -> Self {
        Self::Symlink {
            size: target_len,
            mtime_ns,
            mode,
            content_hash,
        }
    }

    pub fn kind(&self) -> EntryKind {
        match self {
            Self::File { .. } => EntryKind::File,
            Self::Dir { .. } => EntryKind::Dir,
            Self::Symlink { .. } => EntryKind::Symlink,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    pub fn is_file(&self) -> bool {
        matches!(self, Self::File { .. })
    }

    pub fn is_symlink(&self) -> bool {
        matches!(self, Self::Symlink { .. })
    }

    pub fn as_dir(&self) -> Option<DirMetadata> {
        DirMetadata::try_from(self).ok()
    }

    pub fn as_file(&self) -> Option<RegularFileMetadata> {
        RegularFileMetadata::try_from(self).ok()
    }

    pub fn as_symlink(&self) -> Option<SymlinkMetadata> {
        SymlinkMetadata::try_from(self).ok()
    }

    pub fn size(&self) -> u64 {
        match *self {
            Self::File { size, .. } | Self::Symlink { size, .. } => size,
            Self::Dir { .. } => 0,
        }
    }

    pub fn mtime_ns(&self) -> i64 {
        match *self {
            Self::File { mtime_ns, .. }
            | Self::Dir { mtime_ns, .. }
            | Self::Symlink { mtime_ns, .. } => mtime_ns,
        }
    }

    pub fn mode(&self) -> u32 {
        match *self {
            Self::File { mode, .. } | Self::Dir { mode, .. } | Self::Symlink { mode, .. } => mode,
        }
    }

    pub fn content_hash(&self) -> ContentHash {
        match *self {
            Self::File { content_hash, .. } | Self::Symlink { content_hash, .. } => content_hash,
            Self::Dir { .. } => ContentHash::ZERO,
        }
    }

    pub fn content(&self) -> Option<(u64, ContentHash)> {
        match *self {
            Self::File {
                size, content_hash, ..
            }
            | Self::Symlink {
                size, content_hash, ..
            } => Some((size, content_hash)),
            Self::Dir { .. } => None,
        }
    }

    pub fn with_mode(mut self, mode: u32) -> Self {
        match &mut self {
            Self::File { mode: m, .. }
            | Self::Dir { mode: m, .. }
            | Self::Symlink { mode: m, .. } => *m = mode,
        }
        self
    }

    pub fn with_mtime(mut self, mtime_ns: i64) -> Self {
        match &mut self {
            Self::File { mtime_ns: t, .. }
            | Self::Dir { mtime_ns: t, .. }
            | Self::Symlink { mtime_ns: t, .. } => *t = mtime_ns,
        }
        self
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

/// Canonical POSIX mode for symlinks across platforms (Linux reports
/// `0o120777`, macOS reports umask-dependent bits such as `0o120755`, and
/// `lchmod` is not portable).
pub const SYMLINK_MODE: u32 = 0o120777;

const MAX_COLLECT_RETRIES: usize = 3;

fn mtime_ns_from_parts(secs: i64, nsecs: i64) -> i64 {
    let total = i128::from(secs) * 1_000_000_000 + i128::from(nsecs);
    total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn mtime_ns(md: &fs::Metadata) -> i64 {
    mtime_ns_from_parts(md.mtime(), md.mtime_nsec())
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
    for attempt in 0..=MAX_COLLECT_RETRIES {
        let md = match fs::symlink_metadata(host) {
            Ok(md) => md,
            Err(err) if is_absent_err(&err) => return Ok(Collected::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok(Collected::Skipped);
            }
            Err(err) => return Err(err),
        };
        let ft = md.file_type();

        if ft.is_symlink() {
            let link_mtime_ns = mtime_ns(&md);
            match fs::read_link(host) {
                Ok(target) => {
                    let bytes = target.as_os_str().as_bytes();
                    return Ok(Collected::Present(FileMetadata::symlink(
                        bytes.len() as u64,
                        link_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(bytes),
                    )));
                }
                Err(err) if is_absent_err(&err) => return Ok(Collected::Absent),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.display());
                    return Ok(Collected::Skipped);
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                    if attempt < MAX_COLLECT_RETRIES {
                        continue;
                    }
                    log::warn!(
                        "skipping {}: path type changed repeatedly during collect",
                        host.display()
                    );
                    return Ok(Collected::Skipped);
                }
                Err(err) => return Err(err),
            }
        }
        if ft.is_dir() {
            return Ok(Collected::Present(FileMetadata::directory(
                mtime_ns(&md),
                md.mode(),
            )));
        }
        if !ft.is_file() {
            log::warn!("skipping special file {}", host.display());
            return Ok(Collected::Skipped);
        }

        let (mut file, fmd) = match open_regular_nofollow(host) {
            Ok(pair) => pair,
            Err(err) if is_absent_err(&err) => return Ok(Collected::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok(Collected::Skipped);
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
                return Ok(Collected::Skipped);
            }
            Err(err) => return Err(err),
        };
        let content_hash = match hash_open_file(&mut file) {
            Ok(hash) => hash,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok(Collected::Skipped);
            }
            Err(err) => return Err(err),
        };
        return Ok(Collected::Present(FileMetadata::file(
            fmd.len(),
            mtime_ns(&fmd),
            fmd.mode(),
            content_hash,
        )));
    }
    log::warn!(
        "skipping {}: exceeded retry bound during collect",
        host.display()
    );
    Ok(Collected::Skipped)
}

pub enum Inspected {
    Ready(FileMetadata),
    NeedHash(PathBuf),
    Absent,
    Skipped,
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
    if let Some(&FileMetadata::File {
        size: prev_size,
        mtime_ns: prev_mtime_ns,
        content_hash,
        ..
    }) = previous
    {
        if prev_size == size && prev_mtime_ns == file_mtime_ns {
            return Ok(Inspected::Ready(FileMetadata::file(
                size,
                file_mtime_ns,
                mode,
                content_hash,
            )));
        }
    }
    Ok(Inspected::NeedHash(host.to_path_buf()))
}

/// Lightweight `lstat`-based observation for recovery survey delta tracking.
/// Regular files carry [`ContentHash::ZERO`] as a stat-only placeholder so
/// on-actor survey adoption never reads or hashes file bodies; authoritative
/// content verification still runs off-actor during seal verification.
pub(crate) fn stat_for_recovery(host: &Path) -> Result<Option<FileMetadata>, io::Error> {
    for attempt in 0..=1 {
        let md = match fs::symlink_metadata(host) {
            Ok(md) => md,
            Err(err) if is_absent_err(&err) => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let mode = md.mode();
        let file_mtime_ns = mtime_ns(&md);
        let ft = md.file_type();
        if ft.is_file() {
            return Ok(Some(FileMetadata::file(
                md.len(),
                file_mtime_ns,
                mode,
                ContentHash::ZERO,
            )));
        }
        if ft.is_dir() {
            return Ok(Some(FileMetadata::directory(file_mtime_ns, mode)));
        }
        if ft.is_symlink() {
            match fs::read_link(host) {
                Ok(target) => {
                    let bytes = target.as_os_str().as_bytes();
                    return Ok(Some(FileMetadata::symlink(
                        bytes.len() as u64,
                        file_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(bytes),
                    )));
                }
                Err(err) if is_absent_err(&err) => return Ok(None),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.display());
                    return Ok(None);
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) && attempt == 0 => {
                    continue;
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        return Ok(None);
    }
    Ok(None)
}

pub(crate) fn refresh_disk_meta(
    host: &Path,
    expected: &FileMetadata,
) -> Result<FileMetadata, io::Error> {
    let md = fs::symlink_metadata(host)?;
    let ft = md.file_type();
    let disk_mtime_ns = mtime_ns(&md);
    match *expected {
        FileMetadata::Dir { .. } => {
            if !ft.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected directory on disk when refreshing metadata",
                ));
            }
            Ok(FileMetadata::directory(disk_mtime_ns, md.mode()))
        }
        FileMetadata::File {
            size, content_hash, ..
        } => {
            if !ft.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected regular file on disk when refreshing metadata",
                ));
            }
            Ok(FileMetadata::file(
                size,
                disk_mtime_ns,
                md.mode(),
                content_hash,
            ))
        }
        FileMetadata::Symlink {
            size, content_hash, ..
        } => {
            if !ft.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected symlink on disk when refreshing metadata",
                ));
            }
            Ok(FileMetadata::symlink(
                size,
                disk_mtime_ns,
                SYMLINK_MODE,
                content_hash,
            ))
        }
    }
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
}
