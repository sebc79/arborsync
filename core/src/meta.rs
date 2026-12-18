use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash::ContentHash;
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, is_reserved_root_entry, join_central,
    strip_central,
};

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

/// Wire and redb schema v2/v3 layout for [`FileMetadata`]. Variant order, names,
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

impl WireFileMetadata {
    fn into_canonical_and_raw_mode(self) -> (FileMetadata, u32) {
        match self {
            Self::File {
                size,
                mtime_ns,
                mode,
                content_hash,
            } => (FileMetadata::file(size, mtime_ns, mode, content_hash), mode),
            Self::Dir { mtime_ns, mode } => (FileMetadata::directory(mtime_ns, mode), mode),
            Self::Symlink {
                size,
                mtime_ns,
                mode,
                content_hash,
            } => (
                FileMetadata::symlink(size, mtime_ns, mode, content_hash),
                mode,
            ),
        }
    }
}

/// Decode bincode-encoded [`FileMetadata`] wire bytes into both the canonical
/// [`FileMetadata`] (with normalized POSIX file-type bits) and the raw `mode`
/// value persisted in the wire payload. Used during schema v2 -> v3 storage
/// migration to detect historical non-canonical modes and reproduce legacy
/// [`FileNode`](crate::hash::FileNode) hashes.
pub(crate) fn decode_wire_with_raw_mode(body: &[u8]) -> Result<(FileMetadata, u32), String> {
    let (wire, _): (WireFileMetadata, usize) =
        bincode::serde::decode_from_slice(body, bincode::config::standard())
            .map_err(|e| e.to_string())?;
    Ok(wire.into_canonical_and_raw_mode())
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
        Ok(WireFileMetadata::deserialize(deserializer)?
            .into_canonical_and_raw_mode()
            .0)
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
pub enum PathPresence {
    Here,
    Gone,
    Unreadable,
}

/// Error returned by [`RootedFs`] operations, carrying either a path
/// confinement error or the host path associated with an I/O failure.
#[derive(Debug, Error)]
pub enum RootedFsError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Pinned directory capability for a checkout root or central root,
/// resolved once at activation time and held as an `Arc<OwnedFd>` along
/// with its pinned `(dev, ino)` identity.
///
/// Every descriptor-relative traversal (`openat`, `fstatat`, `readlinkat`,
/// `fdopendir`) anchors at this open directory descriptor rather than
/// reopening a mutable host pathname, so moving or replacing the root path
/// with a symlink after activation can never redirect reads, hashes, or
/// directory crawls outside the originally authorized tree.
#[derive(Clone, Debug)]
pub struct RootHandle {
    dir_fd: Arc<OwnedFd>,
    dev: u64,
    ino: u64,
    display_root: PathBuf,
}

impl RootHandle {
    pub fn open(root: &Path) -> io::Result<Self> {
        let fd = open_root_dir(root)?;
        let st = fstat_fd(fd.as_raw_fd())?;
        Ok(Self {
            dir_fd: Arc::new(fd),
            dev: st.dev(),
            ino: st.ino(),
            display_root: root.to_path_buf(),
        })
    }

    pub fn display_root(&self) -> &Path {
        &self.display_root
    }

    pub fn dev(&self) -> u64 {
        self.dev
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    pub fn same_root(&self, other: &Self) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && self.display_root == other.display_root
    }

    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.dir_fd.as_raw_fd()
    }

    /// Open an independent `O_RDONLY | O_DIRECTORY | O_CLOEXEC` descriptor for
    /// this pinned root via `openat(self.as_raw_fd(), ".", ...)`.
    pub(crate) fn dup_root_fd(&self) -> io::Result<OwnedFd> {
        let fd = unsafe {
            libc::openat(
                self.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Open the parent directory of `rel` strictly beneath this pinned root via
    /// `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` and
    /// return its leaf component as a `CString`.
    pub(crate) fn open_parent_confined(&self, rel: &CanonicalPath) -> io::Result<RootedParent> {
        match open_parent_confined_from_fd(self.as_raw_fd(), rel)? {
            ConfinedParentOutcome::Root => Ok(RootedParent::Root),
            ConfinedParentOutcome::Entry { parent_fd, leaf } => {
                let owned = match parent_fd {
                    DirFdHandle::Owned(fd) => fd,
                    DirFdHandle::Borrowed(_) => self.dup_root_fd()?,
                };
                Ok(RootedParent::Entry {
                    parent_fd: owned,
                    leaf,
                })
            }
            ConfinedParentOutcome::Missing => Ok(RootedParent::Missing),
            ConfinedParentOutcome::Obstructed(anc) => Ok(RootedParent::Obstructed(anc)),
            ConfinedParentOutcome::Unreadable => Ok(RootedParent::Unreadable),
        }
    }

    /// Verify that the live host path at [`Self::display_root`] still resolves
    /// to a directory with the exact pinned `(dev, ino)` identity captured when
    /// this handle was opened.
    pub fn verify_live_root(&self) -> io::Result<()> {
        let md = fs::metadata(&self.display_root)?;
        if !md.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        if (md.dev(), md.ino()) != (self.dev, self.ino) {
            return Err(io::Error::other(format!(
                "root directory {} was replaced (expected inode {}:{}, found {}:{})",
                self.display_root.display(),
                self.dev,
                self.ino,
                md.dev(),
                md.ino(),
            )));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum RootedParent {
    Root,
    Entry { parent_fd: OwnedFd, leaf: CString },
    Missing,
    Obstructed(CanonicalPath),
    Unreadable,
}

/// Owned rooted filesystem target that crosses asynchronous worker
/// boundaries without carrying a raw unconfined host path.
///
/// Every filesystem operation on a [`RootedTarget`] resolves `relative`
/// component-by-component beneath the pinned [`RootHandle`] directory
/// descriptor via `openat(..., O_NOFOLLOW | O_DIRECTORY)`, preventing both
/// intermediate symlink swaps and post-activation root pathname swaps from
/// escaping the originally authorized tree.
#[derive(Clone, Debug)]
pub struct RootedTarget {
    root: RootHandle,
    relative: CanonicalPath,
}

impl RootedTarget {
    pub fn new(root: RootHandle, relative: CanonicalPath) -> Self {
        Self { root, relative }
    }

    pub fn root_handle(&self) -> &RootHandle {
        &self.root
    }

    pub fn root(&self) -> &Path {
        self.root.display_root()
    }

    pub fn relative(&self) -> &CanonicalPath {
        &self.relative
    }

    pub fn display_path(&self) -> PathBuf {
        canonical_to_host(self.root.display_root(), &self.relative)
    }

    /// Collect this rooted target along with a [`HashSnapshot`] of the exact
    /// inode and kernel metadata read, resolving every ancestor component
    /// beneath the pinned [`RootHandle`] with `openat(..., O_NOFOLLOW | O_DIRECTORY)`
    /// so intermediate or root symlink swaps can never escape the pinned tree.
    pub fn collect_for_hash(
        &self,
    ) -> Result<(Collected, Option<HashSnapshot>), (io::Error, Option<HashSnapshot>)> {
        match open_parent_confined_from_fd(self.root.as_raw_fd(), &self.relative) {
            Ok(ConfinedParentOutcome::Missing) => Ok((Collected::Absent, None)),
            Ok(ConfinedParentOutcome::Obstructed(rel_anc)) => {
                Ok((Collected::Obstructed(rel_anc), None))
            }
            Ok(ConfinedParentOutcome::Unreadable) => {
                log::warn!(
                    "skipping {}: permission denied",
                    self.display_path().display()
                );
                Ok((Collected::Skipped, None))
            }
            Ok(ConfinedParentOutcome::Root) => {
                let st = fstat_fd(self.root.as_raw_fd()).map_err(|err| (err, None))?;
                Ok((
                    Collected::Present(FileMetadata::directory(st.mtime_ns(), st.mode())),
                    Some(HashSnapshot::from_stat(&st, EntryKind::Dir, false)),
                ))
            }
            Ok(ConfinedParentOutcome::Entry { parent_fd, leaf }) => {
                let display_path = self.display_path();
                collect_entry_at(parent_fd.as_raw_fd(), &leaf, &display_path)
            }
            Err(err) => Err((err, None)),
        }
    }

    /// Open this target as a regular file read-only without following symlinks
    /// and without blocking on FIFOs, anchored strictly on the pinned
    /// [`RootHandle`] directory descriptor.
    pub(crate) fn open_regular_nofollow(&self) -> io::Result<(fs::File, EntryStat)> {
        match open_parent_confined_from_fd(self.root.as_raw_fd(), &self.relative)? {
            ConfinedParentOutcome::Entry { parent_fd, leaf } => {
                open_regular_at_nofollow(parent_fd.as_raw_fd(), &leaf)
            }
            ConfinedParentOutcome::Missing => Err(io::Error::from(io::ErrorKind::NotFound)),
            ConfinedParentOutcome::Obstructed(_) => {
                Err(io::Error::from_raw_os_error(libc::ENOTDIR))
            }
            ConfinedParentOutcome::Unreadable => {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
            ConfinedParentOutcome::Root => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            )),
        }
    }

    /// Read this target's symlink payload via `readlinkat` anchored strictly on
    /// the pinned [`RootHandle`] directory descriptor.
    pub(crate) fn read_link_confined(&self) -> io::Result<Vec<u8>> {
        match open_parent_confined_from_fd(self.root.as_raw_fd(), &self.relative)? {
            ConfinedParentOutcome::Entry { parent_fd, leaf } => {
                let st = fstatat_nofollow(parent_fd.as_raw_fd(), &leaf)?;
                if !st.is_symlink() {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                readlinkat_confined(parent_fd.as_raw_fd(), &leaf, st.len())
            }
            ConfinedParentOutcome::Missing => Err(io::Error::from(io::ErrorKind::NotFound)),
            ConfinedParentOutcome::Obstructed(_) => {
                Err(io::Error::from_raw_os_error(libc::ENOTDIR))
            }
            ConfinedParentOutcome::Unreadable => {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
            ConfinedParentOutcome::Root => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }

    /// Lightweight `fstatat`-based observation for recovery survey delta
    /// tracking, confined beneath the pinned [`RootHandle`].
    pub(crate) fn stat_for_recovery(&self) -> Result<Option<FileMetadata>, io::Error> {
        match open_parent_confined_from_fd(self.root.as_raw_fd(), &self.relative)? {
            ConfinedParentOutcome::Missing | ConfinedParentOutcome::Obstructed(_) => Ok(None),
            ConfinedParentOutcome::Unreadable => {
                log::warn!(
                    "skipping {}: permission denied",
                    self.display_path().display()
                );
                Ok(None)
            }
            ConfinedParentOutcome::Root => {
                let st = fstat_fd(self.root.as_raw_fd())?;
                Ok(Some(FileMetadata::directory(st.mtime_ns(), st.mode())))
            }
            ConfinedParentOutcome::Entry { parent_fd, leaf } => {
                let display_path = self.display_path();
                stat_for_recovery_at(parent_fd.as_raw_fd(), &leaf, &display_path)
            }
        }
    }
}

/// Rooted, kernel-enforced descriptor-relative filesystem observation handle
/// that accepts only [`CanonicalPath`] and walks every parent component from a
/// pinned [`RootHandle`] via `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`,
/// eliminating root pathname swaps, intermediate symlink escapes,
/// `ELOOP`/`ENOTDIR`, and host-path TOCTOU.
#[derive(Clone, Copy, Debug)]
pub struct RootedFs<'a> {
    root: &'a RootHandle,
    /// Optional central prefix mapped onto `root` (e.g. a slave checkout's
    /// `central` prefix). `None` means `root` corresponds to central `/`.
    central_prefix: Option<&'a CanonicalPath>,
}

impl<'a> RootedFs<'a> {
    pub fn from_handle(root: &'a RootHandle, central_prefix: &'a CanonicalPath) -> Self {
        Self {
            root,
            central_prefix: Some(central_prefix),
        }
    }

    pub fn at_handle(root: &'a RootHandle) -> Self {
        Self {
            root,
            central_prefix: None,
        }
    }

    pub fn handle(&self) -> &'a RootHandle {
        self.root
    }

    pub fn root(&self) -> &'a Path {
        self.root.display_root()
    }

    pub fn check_path(&self, path: &CanonicalPath) -> Result<(), PathError> {
        if let Some(prefix) = self.central_prefix {
            strip_central(prefix, path)?;
        }
        Ok(())
    }

    pub fn target(&self, path: &CanonicalPath) -> Result<RootedTarget, PathError> {
        let relative = match self.central_prefix {
            Some(prefix) => strip_central(prefix, path)?,
            None => path.clone(),
        };
        Ok(RootedTarget::new(self.root.clone(), relative))
    }

    pub(crate) fn display_path(&self, path: &CanonicalPath) -> Result<PathBuf, PathError> {
        let relative = match self.central_prefix {
            Some(prefix) => strip_central(prefix, path)?,
            None => path.clone(),
        };
        Ok(canonical_to_host(self.root.display_root(), &relative))
    }

    fn resolve(&self, path: &CanonicalPath) -> Result<(CanonicalPath, PathBuf), RootedFsError> {
        let relative = match self.central_prefix {
            Some(prefix) => strip_central(prefix, path)?,
            None => path.clone(),
        };
        let host = canonical_to_host(self.root.display_root(), &relative);
        Ok((relative, host))
    }

    fn remap_obstructed(&self, rel_anc: CanonicalPath) -> Result<CanonicalPath, RootedFsError> {
        match self.central_prefix {
            Some(prefix) => Ok(join_central(prefix, rel_anc.as_str())?),
            None => Ok(rel_anc),
        }
    }

    pub fn ensure_live_root(&self) -> Result<RawFd, RootedFsError> {
        self.root.verify_live_root().map_err(|source| RootedFsError::Io {
            path: self.root.display_root().to_path_buf(),
            source,
        })?;
        Ok(self.root.as_raw_fd())
    }

    pub fn probe_presence(&self, path: &CanonicalPath) -> Result<PathPresence, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let root_fd = self.ensure_live_root()?;
        probe_presence_confined_from_fd(root_fd, &relative)
            .map_err(|source| RootedFsError::Io { path: host, source })
    }

    pub fn still_present(&self, path: &CanonicalPath) -> Result<bool, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let root_fd = self.ensure_live_root()?;
        match probe_presence_confined_from_fd(root_fd, &relative).map_err(|source| {
            RootedFsError::Io {
                path: host.clone(),
                source,
            }
        })? {
            PathPresence::Here => Ok(true),
            PathPresence::Gone => Ok(false),
            PathPresence::Unreadable => {
                log::warn!("keeping {}: permission denied", host.display());
                Ok(true)
            }
        }
    }

    pub fn is_live_dir(&self, path: &CanonicalPath) -> Result<bool, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let root_fd = self.ensure_live_root()?;
        is_live_dir_confined_from_fd(root_fd, &relative)
            .map_err(|source| RootedFsError::Io { path: host, source })
    }

    pub fn observe(&self, path: &CanonicalPath) -> Result<Observation, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let _root_fd = self.ensure_live_root()?;
        observe_confined_from_fd(self.root, &relative)
            .map_err(|source| RootedFsError::Io { path: host, source })
    }

    /// Strict descriptor-relative observation for completeness-critical walks
    /// (such as restore manifest collection) that must never confuse an
    /// unreadable entry (`PermissionDenied`) with an absent entry or a skipped
    /// special file (FIFO, socket, device).
    pub fn observe_complete(
        &self,
        path: &CanonicalPath,
    ) -> Result<CompleteObservation, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let _root_fd = self.ensure_live_root()?;
        match observe_complete_confined_from_fd(self.root, &relative, &host)
            .map_err(|source| RootedFsError::Io { path: host, source })?
        {
            CompleteObservation::Obstructed(rel_anc) => Ok(CompleteObservation::Obstructed(
                self.remap_obstructed(rel_anc)?,
            )),
            other => Ok(other),
        }
    }

    pub fn inspect_target(&self, path: &CanonicalPath) -> Result<TargetState, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let root_fd = self.ensure_live_root()?;
        match inspect_target_confined_from_fd(root_fd, &relative)
            .map_err(|source| RootedFsError::Io { path: host, source })?
        {
            TargetState::Obstructed(rel_anc) => {
                Ok(TargetState::Obstructed(self.remap_obstructed(rel_anc)?))
            }
            other => Ok(other),
        }
    }

    pub fn inspect_for_hash(
        &self,
        path: &CanonicalPath,
        cached: Option<&FileMetadata>,
        force_rehash: bool,
    ) -> Result<(Inspected, bool), RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let _root_fd = self.ensure_live_root()?;
        let (inspected, same_stat_forced) =
            inspect_for_hash_confined_from_fd(self.root, &relative, cached, force_rehash)
                .map_err(|source| RootedFsError::Io { path: host, source })?;
        let inspected = match inspected {
            Inspected::Obstructed(rel_anc) => {
                Inspected::Obstructed(self.remap_obstructed(rel_anc)?)
            }
            other => other,
        };
        Ok((inspected, same_stat_forced))
    }

    pub fn inspect_for_hash_cached(
        &self,
        path: &CanonicalPath,
        cached: Option<&FileMetadata>,
    ) -> Result<Inspected, RootedFsError> {
        self.inspect_for_hash(path, cached, false)
            .map(|(inspected, _)| inspected)
    }

    /// Confined directory listing using `openat(..., O_NOFOLLOW | O_DIRECTORY)`
    /// + `fdopendir` + `readdir`, anchored at the pinned [`RootHandle`].
    ///
    /// Preserves the exact distinction between a listed directory (`Entries`),
    /// a missing descendant (`Missing`), a non-directory/symlink obstruction
    /// (`Obstructed`, remapped into central coordinates), and a
    /// permission-denied descendant (`Unreadable`). Callers choose their
    /// completeness policy explicitly. Verifies [`RootHandle::verify_live_root`]
    /// for EVERY path so replacing or substituting the root path fails cleanly
    /// with `Err(RootedFsError::Io { .. })`.
    pub fn read_dir_names(
        &self,
        dir: &CanonicalPath,
        skip_reserved_at_root: bool,
    ) -> Result<DirectoryListing, RootedFsError> {
        let (relative, host) = self.resolve(dir)?;
        let root_fd = self.ensure_live_root()?;
        let dir_fd = match open_dir_confined_from_fd(root_fd, &relative).map_err(|source| {
            RootedFsError::Io {
                path: host.clone(),
                source,
            }
        })? {
            ConfinedDirOutcome::Dir(fd) => fd,
            ConfinedDirOutcome::Missing => return Ok(DirectoryListing::Missing),
            ConfinedDirOutcome::Obstructed(rel_anc) => {
                return Ok(DirectoryListing::Obstructed(
                    self.remap_obstructed(rel_anc)?,
                ));
            }
            ConfinedDirOutcome::Unreadable => return Ok(DirectoryListing::Unreadable),
        };
        let skip_reserved = skip_reserved_at_root && relative.is_root();
        read_dir_names_owned_fd(dir_fd, &host, skip_reserved)
            .map(DirectoryListing::Entries)
            .map_err(|source| RootedFsError::Io { path: host, source })
    }

    /// Confined `collect_for_rescan_status` reusing `previous`'s hash when
    /// kind, size, and mtime match, and otherwise collecting directly through
    /// the confined [`RootedTarget`].
    pub(crate) fn collect_for_rescan_status(
        &self,
        path: &CanonicalPath,
        previous: Option<&FileMetadata>,
    ) -> Result<Collected, RootedFsError> {
        match self.inspect_for_hash_cached(path, previous)? {
            Inspected::Ready(meta) => Ok(Collected::Present(meta)),
            Inspected::Absent => Ok(Collected::Absent),
            Inspected::Obstructed(anc) => Ok(Collected::Obstructed(anc)),
            Inspected::Skipped => Ok(Collected::Skipped),
            Inspected::NeedHash(target) => match target.collect_for_hash() {
                Ok((Collected::Obstructed(rel_anc), _)) => {
                    Ok(Collected::Obstructed(self.remap_obstructed(rel_anc)?))
                }
                Ok((collected, _)) => Ok(collected),
                Err((source, _)) => Err(RootedFsError::Io {
                    path: target.display_path(),
                    source,
                }),
            },
        }
    }

    /// Confined readability probe for a regular file target. Returns `Ok(false)`
    /// iff opening the entry with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` fails
    /// with `PermissionDenied`.
    pub(crate) fn check_regular_readable(&self, path: &CanonicalPath) -> Result<bool, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let root_fd = self.ensure_live_root()?;
        match open_parent_confined_from_fd(root_fd, &relative).map_err(|source| {
            RootedFsError::Io {
                path: host.clone(),
                source,
            }
        })? {
            ConfinedParentOutcome::Unreadable => Ok(false),
            ConfinedParentOutcome::Missing
            | ConfinedParentOutcome::Obstructed(_)
            | ConfinedParentOutcome::Root => Ok(true),
            ConfinedParentOutcome::Entry { parent_fd, leaf } => {
                match open_regular_at_nofollow(parent_fd.as_raw_fd(), &leaf) {
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(false),
                    _ => Ok(true),
                }
            }
        }
    }

    pub(crate) fn verify_snapshot(
        &self,
        path: &CanonicalPath,
        snap: &HashSnapshot,
        expected: &FileMetadata,
    ) -> Result<bool, RootedFsError> {
        let (relative, host) = self.resolve(path)?;
        let _root_fd = self.ensure_live_root()?;
        if snap.stale {
            return Ok(false);
        }
        verify_snapshot_confined_from_fd(self.root, &relative, &host, snap, expected)
            .map_err(|source| RootedFsError::Io { path: host, source })
    }

    /// Refresh live `mtime_ns` and `mode` for `path` strictly through this
    /// pinned [`RootHandle`] (`fstatat(..., AT_SYMLINK_NOFOLLOW)` after
    /// verifying [`RootHandle::verify_live_root`]), verifying that the live
    /// entry kind matches `expected.kind()` while preserving verified
    /// `size` and `content_hash`.
    pub(crate) fn refresh_disk_meta(
        &self,
        path: &CanonicalPath,
        expected: &FileMetadata,
    ) -> Result<FileMetadata, RootedFsError> {
        let (_, host) = self.resolve(path)?;
        let st = match self.inspect_target(path)? {
            TargetState::Present(st) => st,
            TargetState::Missing => {
                return Err(RootedFsError::Io {
                    path: host,
                    source: io::Error::new(
                        io::ErrorKind::NotFound,
                        "expected entry missing on disk when refreshing metadata",
                    ),
                });
            }
            TargetState::Obstructed(anc) => {
                let anc_host = self.display_path(&anc)?;
                return Err(RootedFsError::Io {
                    path: anc_host,
                    source: io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!(
                            "path obstructed at {} when refreshing metadata",
                            anc.as_str()
                        ),
                    ),
                });
            }
            TargetState::Unreadable => {
                return Err(RootedFsError::Io {
                    path: host,
                    source: io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "permission denied when refreshing metadata",
                    ),
                });
            }
        };
        let disk_mtime_ns = st.mtime_ns();
        match *expected {
            FileMetadata::Dir(_) => {
                if !st.is_dir() {
                    return Err(RootedFsError::Io {
                        path: host,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected directory on disk when refreshing metadata",
                        ),
                    });
                }
                Ok(FileMetadata::directory(disk_mtime_ns, st.mode()))
            }
            FileMetadata::File(file) => {
                if !st.is_file() {
                    return Err(RootedFsError::Io {
                        path: host,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected regular file on disk when refreshing metadata",
                        ),
                    });
                }
                Ok(file
                    .with_mtime(disk_mtime_ns)
                    .with_mode(st.mode())
                    .into_file_metadata())
            }
            FileMetadata::Symlink(sym) => {
                if !st.is_symlink() {
                    return Err(RootedFsError::Io {
                        path: host,
                        source: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected symlink on disk when refreshing metadata",
                        ),
                    });
                }
                Ok(sym.with_mtime(disk_mtime_ns).into_file_metadata())
            }
        }
    }
}

pub(crate) fn is_absent_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || err.kind() == io::ErrorKind::NotADirectory
        || err.raw_os_error() == Some(libc::ENOTDIR)
}

/// Platform-normalized POSIX `stat` snapshot obtained from `fstatat`, `fstat`,
/// or `fs::Metadata`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryStat {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl EntryStat {
    #[allow(clippy::unnecessary_cast)]
    fn from_libc(st: &libc::stat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mode: st.st_mode as u32,
            nlink: st.st_nlink as u64,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime: st.st_ctime as i64,
            ctime_nsec: st.st_ctime_nsec as i64,
        }
    }

    fn from_metadata(md: &fs::Metadata) -> Self {
        Self {
            dev: md.dev(),
            ino: md.ino(),
            mode: md.mode(),
            nlink: md.nlink(),
            size: md.len(),
            mtime: md.mtime(),
            mtime_nsec: md.mtime_nsec(),
            ctime: md.ctime(),
            ctime_nsec: md.ctime_nsec(),
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub const fn is_file(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFREG as u32)
    }

    #[allow(clippy::unnecessary_cast)]
    pub const fn is_dir(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
    }

    #[allow(clippy::unnecessary_cast)]
    pub const fn is_symlink(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == (libc::S_IFLNK as u32)
    }

    pub const fn kind(&self) -> Option<EntryKind> {
        if self.is_file() {
            Some(EntryKind::File)
        } else if self.is_dir() {
            Some(EntryKind::Dir)
        } else if self.is_symlink() {
            Some(EntryKind::Symlink)
        } else {
            None
        }
    }

    pub const fn len(&self) -> u64 {
        self.size
    }

    pub const fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub const fn dev(&self) -> u64 {
        self.dev
    }

    pub const fn ino(&self) -> u64 {
        self.ino
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub const fn nlink(&self) -> u64 {
        self.nlink
    }

    pub const fn mtime(&self) -> i64 {
        self.mtime
    }

    pub const fn mtime_nsec(&self) -> i64 {
        self.mtime_nsec
    }

    pub fn mtime_ns(&self) -> i64 {
        mtime_ns_from_parts(self.mtime, self.mtime_nsec)
    }

    pub const fn ctime(&self) -> i64 {
        self.ctime
    }

    pub const fn ctime_nsec(&self) -> i64 {
        self.ctime_nsec
    }
}

fn clear_errno() {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd",
    ))]
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

pub(crate) fn c_string_from_bytes(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

fn open_root_dir(root: &Path) -> io::Result<OwnedFd> {
    let c_root = c_string_from_bytes(root.as_os_str().as_bytes())?;
    // Do NOT pass O_NOFOLLOW on `root` itself: configured roots may traverse
    // host symlinks such as `/var` -> `/private/var` on macOS or a configured
    // symlink root.
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn fstat_fd(fd: RawFd) -> io::Result<EntryStat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(EntryStat::from_libc(&st))
}

pub(crate) fn fstatat_nofollow(parent_fd: RawFd, leaf: &CStr) -> io::Result<EntryStat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_fd,
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(EntryStat::from_libc(&st))
}

pub(crate) fn readlinkat_confined(parent_fd: RawFd, leaf: &CStr, size_hint: u64) -> io::Result<Vec<u8>> {
    let mut cap = usize::try_from(size_hint).unwrap_or(256).clamp(64, 4096) + 1;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            libc::readlinkat(
                parent_fd,
                leaf.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(buf);
        }
        cap = cap.checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "symlink target too large")
        })?;
    }
}

pub(crate) fn open_regular_at_nofollow(parent_fd: RawFd, leaf: &CStr) -> io::Result<(fs::File, EntryStat)> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())?;
    if !st.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, st))
}

fn read_dir_names_owned_fd(
    dir_fd: OwnedFd,
    display_path: &Path,
    skip_reserved: bool,
) -> io::Result<Vec<String>> {
    let raw_fd = dir_fd.into_raw_fd();
    let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(raw_fd);
        }
        return Err(err);
    }
    let stream = DirStream(dir_ptr);
    let mut names = Vec::new();
    loop {
        clear_errno();
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err);
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(c_name.to_bytes(), b"." | b"..") {
            continue;
        }
        let Ok(name) = c_name.to_str() else {
            log::warn!("skipping non-UTF-8 name under {}", display_path.display());
            continue;
        };
        if skip_reserved && is_reserved_root_entry(name) {
            continue;
        }
        names.push(name.to_string());
    }
    Ok(names)
}

enum ConfinedDirOutcome {
    Dir(OwnedFd),
    Missing,
    Obstructed(CanonicalPath),
    Unreadable,
}

enum DirFdHandle {
    Borrowed(RawFd),
    Owned(OwnedFd),
}

impl DirFdHandle {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Borrowed(fd) => *fd,
            Self::Owned(fd) => fd.as_raw_fd(),
        }
    }
}

/// Open a child directory for path traversal without following symlinks.
/// Uses `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` first, and on
/// execute-only directories (`EACCES` on `O_RDONLY`) falls back to `O_SEARCH`
/// (macOS) or `O_PATH` (Linux, only when search bits exist) so traversing a
/// `0o111` parent to reach a child matches POSIX semantics without ever
/// following symlinks.
pub(crate) fn open_dir_traverse_at(parent_fd: RawFd, comp: &CStr) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            comp.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::PermissionDenied {
        #[cfg(target_os = "macos")]
        {
            // macOS <sys/fcntl.h>: O_EXEC = 0x40000000, O_SEARCH = O_EXEC | O_DIRECTORY
            const MACOS_O_SEARCH: libc::c_int = 0x4000_0000 | libc::O_DIRECTORY;
            let sfd = unsafe {
                libc::openat(
                    parent_fd,
                    comp.as_ptr(),
                    MACOS_O_SEARCH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sfd >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(sfd) });
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Ok(st) = fstatat_nofollow(parent_fd, comp) {
                if st.is_dir() && (st.mode() & 0o111) != 0 {
                    let pfd = unsafe {
                        libc::openat(
                            parent_fd,
                            comp.as_ptr(),
                            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if pfd >= 0 {
                        return Ok(unsafe { OwnedFd::from_raw_fd(pfd) });
                    }
                }
            }
        }
    }
    Err(err)
}

fn open_dir_confined_from_fd(
    root_fd: RawFd,
    relative: &CanonicalPath,
) -> io::Result<ConfinedDirOutcome> {
    open_dir_confined_from_fd_mode(root_fd, relative, false)
}

fn open_dir_confined_for_traverse(
    root_fd: RawFd,
    relative: &CanonicalPath,
) -> io::Result<ConfinedDirOutcome> {
    open_dir_confined_from_fd_mode(root_fd, relative, true)
}

fn open_dir_confined_from_fd_mode(
    root_fd: RawFd,
    relative: &CanonicalPath,
    traverse_only_final: bool,
) -> io::Result<ConfinedDirOutcome> {
    let rel = relative.as_str().trim_start_matches('/');
    if rel.is_empty() {
        let fd = unsafe {
            libc::openat(
                root_fd,
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(ConfinedDirOutcome::Dir(unsafe { OwnedFd::from_raw_fd(fd) }));
    }
    let parts: Vec<&str> = rel.split('/').filter(|part| !part.is_empty()).collect();
    let last_idx = parts.len() - 1;
    let mut cur_fd: Option<OwnedFd> = None;
    let mut anc_rel = String::with_capacity(relative.as_str().len());
    for (idx, part) in parts.into_iter().enumerate() {
        anc_rel.push('/');
        anc_rel.push_str(part);
        let c_comp = c_string_from_bytes(part.as_bytes())?;
        let parent_raw = cur_fd.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
        let allow_traverse_only = traverse_only_final || idx < last_idx;
        let open_res = if allow_traverse_only {
            open_dir_traverse_at(parent_raw, &c_comp)
        } else {
            let next_fd = unsafe {
                libc::openat(
                    parent_raw,
                    c_comp.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if next_fd >= 0 {
                Ok(unsafe { OwnedFd::from_raw_fd(next_fd) })
            } else {
                Err(io::Error::last_os_error())
            }
        };
        match open_res {
            Ok(owned) => {
                cur_fd = Some(owned);
                continue;
            }
            Err(err) => match err.raw_os_error() {
                Some(libc::ENOENT) => return Ok(ConfinedDirOutcome::Missing),
                Some(libc::ELOOP | libc::ENOTDIR | libc::EMLINK) => {
                    let obstructed = CanonicalPath::parse(&anc_rel)
                        .expect("prefix of valid CanonicalPath is canonical");
                    return Ok(ConfinedDirOutcome::Obstructed(obstructed));
                }
                Some(libc::EACCES | libc::EPERM) => {
                    if let Ok(st) = fstatat_nofollow(parent_raw, &c_comp) {
                        if !st.is_dir() {
                            let obstructed = CanonicalPath::parse(&anc_rel)
                                .expect("prefix of valid CanonicalPath is canonical");
                            return Ok(ConfinedDirOutcome::Obstructed(obstructed));
                        }
                    }
                    return Ok(ConfinedDirOutcome::Unreadable);
                }
                _ => return Err(err),
            },
        }
    }
    Ok(ConfinedDirOutcome::Dir(
        cur_fd.expect("non-empty relative path yields OwnedFd"),
    ))
}

enum ConfinedParentOutcome {
    Root,
    Entry { parent_fd: DirFdHandle, leaf: CString },
    Missing,
    Obstructed(CanonicalPath),
    Unreadable,
}

fn open_parent_confined_from_fd(
    root_fd: RawFd,
    relative: &CanonicalPath,
) -> io::Result<ConfinedParentOutcome> {
    if relative.is_root() {
        return Ok(ConfinedParentOutcome::Root);
    }
    let parent_rel = relative
        .parent()
        .expect("non-root CanonicalPath has a parent");
    let leaf = c_string_from_bytes(relative.name().as_bytes())?;
    if parent_rel.is_root() {
        return Ok(ConfinedParentOutcome::Entry {
            parent_fd: DirFdHandle::Borrowed(root_fd),
            leaf,
        });
    }
    match open_dir_confined_for_traverse(root_fd, &parent_rel) {
        Ok(ConfinedDirOutcome::Dir(parent_fd)) => Ok(ConfinedParentOutcome::Entry {
            parent_fd: DirFdHandle::Owned(parent_fd),
            leaf,
        }),
        Ok(ConfinedDirOutcome::Missing) => Ok(ConfinedParentOutcome::Missing),
        Ok(ConfinedDirOutcome::Obstructed(anc)) => Ok(ConfinedParentOutcome::Obstructed(anc)),
        Ok(ConfinedDirOutcome::Unreadable) => Ok(ConfinedParentOutcome::Unreadable),
        Err(err) if is_absent_err(&err) => Ok(ConfinedParentOutcome::Missing),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            Ok(ConfinedParentOutcome::Unreadable)
        }
        Err(err) => Err(err),
    }
}

/// Confined classification of a checkout-relative target path obtained by
/// walking each parent component via `openat(..., O_NOFOLLOW | O_DIRECTORY)`
/// and `fstatat(..., AT_SYMLINK_NOFOLLOW)` (eliminating `ELOOP`, `ENOTDIR`,
/// and host-path TOCTOU).
#[derive(Debug)]
pub enum TargetState {
    /// Every parent component is a real directory and the final component
    /// exists with this `fstatat`/`lstat` snapshot.
    Present(EntryStat),
    /// Either the final component or a parent directory does not exist,
    /// with no non-directory obstruction along the existing prefix.
    Missing,
    /// A strict ancestor component exists as a non-directory (regular file,
    /// symlink, symlink loop, etc.), obstructing traversal at that
    /// canonical path.
    Obstructed(CanonicalPath),
    /// A parent component or the final component returned `PermissionDenied`.
    Unreadable,
}

/// Inspect `relative` beneath `root_fd` by walking each parent component via
/// `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` and stating
/// the final component via `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
fn inspect_target_confined_from_fd(
    root_fd: RawFd,
    relative: &CanonicalPath,
) -> io::Result<TargetState> {
    match open_parent_confined_from_fd(root_fd, relative)? {
        ConfinedParentOutcome::Missing => Ok(TargetState::Missing),
        ConfinedParentOutcome::Obstructed(anc) => Ok(TargetState::Obstructed(anc)),
        ConfinedParentOutcome::Unreadable => Ok(TargetState::Unreadable),
        ConfinedParentOutcome::Root => match fstat_fd(root_fd) {
            Ok(st) => Ok(TargetState::Present(st)),
            Err(err) if is_absent_err(&err) => Ok(TargetState::Missing),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                Ok(TargetState::Unreadable)
            }
            Err(err) => Err(err),
        },
        ConfinedParentOutcome::Entry { parent_fd, leaf } => {
            match fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => Ok(TargetState::Present(st)),
                Err(err) if is_absent_err(&err) => Ok(TargetState::Missing),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(TargetState::Unreadable)
                }
                Err(err) => Err(err),
            }
        }
    }
}

/// Probe whether `relative` exists beneath `root_fd` by validating each parent
/// component one step at a time via [`inspect_target_confined_from_fd`].
fn probe_presence_confined_from_fd(
    root_fd: RawFd,
    relative: &CanonicalPath,
) -> io::Result<PathPresence> {
    match inspect_target_confined_from_fd(root_fd, relative)? {
        TargetState::Present(_) => Ok(PathPresence::Here),
        TargetState::Missing | TargetState::Obstructed(_) => Ok(PathPresence::Gone),
        TargetState::Unreadable => Ok(PathPresence::Unreadable),
    }
}

/// Return `true` iff every parent component of `relative` beneath `root_fd` is a
/// real directory and the final component itself is a real directory (via
/// [`inspect_target_confined_from_fd`], never following symlinks).
fn is_live_dir_confined_from_fd(root_fd: RawFd, relative: &CanonicalPath) -> io::Result<bool> {
    match inspect_target_confined_from_fd(root_fd, relative)? {
        TargetState::Present(st) => Ok(st.is_dir()),
        TargetState::Missing | TargetState::Obstructed(_) | TargetState::Unreadable => Ok(false),
    }
}

/// Outcome of a confined [`RootedFs::read_dir_names`] call. Distinguishes
/// missing, obstructed, and permission-denied descendant directories so
/// completeness-critical walks (e.g. restore) cannot silently treat an
/// unreadable directory as empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryListing {
    Entries(Vec<String>),
    Missing,
    Obstructed(CanonicalPath),
    Unreadable,
}

/// Strict observation of a single filesystem path for completeness-critical
/// walks (such as restore manifest collection) that must never confuse a
/// permission-denied file (`Unreadable`) with a missing entry (`Absent`) or a
/// skipped special file (`Special`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompleteObservation {
    Present(VerifiedMetadata),
    Absent,
    Obstructed(CanonicalPath),
    Unreadable,
    /// Non-regular special file (FIFO, socket, device) skipped by spec §6.
    Special,
}

/// Fully observe `relative` beneath the pinned `root` using descriptor-relative
/// confined traversal (`openat(..., O_NOFOLLOW | O_DIRECTORY)` +
/// `fstatat`/`openat`/`readlinkat`).
fn observe_confined_from_fd(
    root: &RootHandle,
    relative: &CanonicalPath,
) -> io::Result<Observation> {
    match open_parent_confined_from_fd(root.as_raw_fd(), relative)? {
        ConfinedParentOutcome::Missing | ConfinedParentOutcome::Obstructed(_) => {
            Ok(Observation::Absent)
        }
        ConfinedParentOutcome::Unreadable => Ok(Observation::Unreadable),
        ConfinedParentOutcome::Root => {
            let st = fstat_fd(root.as_raw_fd())?;
            Ok(Observation::Present(VerifiedMetadata::from_disk(
                FileMetadata::directory(st.mtime_ns(), st.mode()),
            )))
        }
        ConfinedParentOutcome::Entry { parent_fd, leaf } => {
            let display_path = canonical_to_host(root.display_root(), relative);
            match collect_entry_at(parent_fd.as_raw_fd(), &leaf, &display_path)
                .map_err(|(err, _)| err)?
                .0
            {
                Collected::Present(meta) => {
                    Ok(Observation::Present(VerifiedMetadata::from_disk(meta)))
                }
                Collected::Absent | Collected::Obstructed(_) => Ok(Observation::Absent),
                Collected::Skipped => Ok(Observation::Unreadable),
            }
        }
    }
}

fn observe_complete_confined_from_fd(
    root: &RootHandle,
    relative: &CanonicalPath,
    display_path: &Path,
) -> io::Result<CompleteObservation> {
    match open_parent_confined_from_fd(root.as_raw_fd(), relative)? {
        ConfinedParentOutcome::Missing => Ok(CompleteObservation::Absent),
        ConfinedParentOutcome::Obstructed(rel_anc) => Ok(CompleteObservation::Obstructed(rel_anc)),
        ConfinedParentOutcome::Unreadable => Ok(CompleteObservation::Unreadable),
        ConfinedParentOutcome::Root => {
            let st = fstat_fd(root.as_raw_fd())?;
            Ok(CompleteObservation::Present(VerifiedMetadata::from_disk(
                FileMetadata::directory(st.mtime_ns(), st.mode()),
            )))
        }
        ConfinedParentOutcome::Entry { parent_fd, leaf } => {
            observe_complete_entry_at(parent_fd.as_raw_fd(), &leaf, display_path)
        }
    }
}

fn observe_complete_entry_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> io::Result<CompleteObservation> {
    for attempt in 0..=MAX_COLLECT_RETRIES {
        let st = match fstatat_nofollow(parent_fd, leaf) {
            Ok(st) => st,
            Err(err) if is_absent_err(&err) => return Ok(CompleteObservation::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(CompleteObservation::Unreadable);
            }
            Err(err) => return Err(err),
        };
        if st.is_dir() {
            return Ok(CompleteObservation::Present(VerifiedMetadata::from_disk(
                FileMetadata::directory(st.mtime_ns(), st.mode()),
            )));
        }
        if st.is_symlink() {
            let link_mtime_ns = st.mtime_ns();
            match readlinkat_confined(parent_fd, leaf, st.len()) {
                Ok(bytes) => {
                    let st_after = match fstatat_nofollow(parent_fd, leaf) {
                        Ok(after) => after,
                        Err(err) if is_absent_err(&err) => return Ok(CompleteObservation::Absent),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            return Ok(CompleteObservation::Unreadable);
                        }
                        Err(err) => return Err(err),
                    };
                    if !symlink_stat_stable(&st, &st_after) {
                        if attempt < MAX_COLLECT_RETRIES {
                            continue;
                        }
                        return Err(io::Error::other(
                            "symlink changed concurrently during complete observation",
                        ));
                    }
                    let meta = FileMetadata::symlink(
                        bytes.len() as u64,
                        link_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(&bytes),
                    );
                    return Ok(CompleteObservation::Present(VerifiedMetadata::from_disk(
                        meta,
                    )));
                }
                Err(err) if is_absent_err(&err) => return Ok(CompleteObservation::Absent),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Ok(CompleteObservation::Unreadable);
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                    if attempt < MAX_COLLECT_RETRIES {
                        continue;
                    }
                    return Err(io::Error::other(
                        "entry type changed repeatedly during complete observation",
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        if entry_kind(&st).is_none() {
            log::warn!("skipping special file {}", display_path.display());
            return Ok(CompleteObservation::Special);
        }

        let (mut file, fst_before) = match open_regular_at_nofollow(parent_fd, leaf) {
            Ok(pair) => pair,
            Err(err) if is_absent_err(&err) => return Ok(CompleteObservation::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(CompleteObservation::Unreadable);
            }
            Err(err)
                if err.kind() == io::ErrorKind::InvalidInput
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP | libc::EMLINK)
                    ) =>
            {
                if attempt < MAX_COLLECT_RETRIES {
                    continue;
                }
                return Err(io::Error::other(
                    "entry type changed repeatedly during complete observation",
                ));
            }
            Err(err) => return Err(err),
        };
        let content_hash = match hash_open_file(&mut file) {
            Ok(hash) => hash,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(CompleteObservation::Unreadable);
            }
            Err(err) => return Err(err),
        };
        let fst_after = match fstat_fd(file.as_raw_fd()) {
            Ok(after) => after,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(CompleteObservation::Unreadable);
            }
            Err(err) => return Err(err),
        };
        if !regular_stat_stable(&fst_before, &fst_after) {
            if attempt < MAX_COLLECT_RETRIES {
                continue;
            }
            return Err(io::Error::other(
                "file changed concurrently during complete observation",
            ));
        }
        let meta = FileMetadata::file(
            fst_after.len(),
            fst_after.mtime_ns(),
            fst_after.mode(),
            content_hash,
        );
        return Ok(CompleteObservation::Present(VerifiedMetadata::from_disk(
            meta,
        )));
    }
    Err(io::Error::other(
        "exceeded retry bound during complete observation",
    ))
}

pub fn hash_bytes(bytes: &[u8]) -> ContentHash {
    ContentHash::from_bytes(*blake3::hash(bytes).as_bytes())
}

const MAX_COLLECT_RETRIES: usize = 3;
/// Maximum regular-file size re-verified directly at commit time when its
/// observed `ctime` was still inside the coarse kernel clock window.
pub(crate) const COARSE_CTIME_REVERIFY_MAX_LEN: u64 = 64 * 1024;
/// Guard window covering coarse-resolution kernel `ctime` clocks (e.g. 4ms
/// Linux `CLOCK_REALTIME_COARSE`) relative to observation/install time.
pub(crate) const COARSE_CTIME_GUARD_WINDOW: Duration = Duration::from_millis(20);

fn system_time_now_ns() -> Option<i128> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(dur.as_nanos() as i128)
}

fn ctime_to_unix_ns(sec: i64, nsec: i64) -> i128 {
    i128::from(sec) * 1_000_000_000 + i128::from(nsec)
}

pub(crate) fn is_ctime_racy(sec: i64, nsec: i64) -> bool {
    let Some(now_ns) = system_time_now_ns() else {
        return true;
    };
    let ctime_ns = ctime_to_unix_ns(sec, nsec);
    let guard_ns = COARSE_CTIME_GUARD_WINDOW.as_nanos() as i128;
    now_ns - ctime_ns < guard_ns
}

pub(crate) fn coarse_tick_passed(sec: i64, nsec: i64) -> bool {
    !is_ctime_racy(sec, nsec)
}

/// Kernel `lstat`/`fstat` snapshot captured when an off-actor hash worker reads
/// a filesystem entry. Verified against live disk at commit time so a delayed
/// or torn [`crate::hashing::HashDone`] cannot override a vanished, modified,
/// or type-replaced entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashSnapshot {
    dev: u64,
    ino: u64,
    kind: EntryKind,
    size: u64,
    mtime_ns: i64,
    mode: u32,
    ctime: (i64, i64),
    nlink: u64,
    ctime_racy: bool,
    stale: bool,
}

pub(crate) fn entry_kind(st: &EntryStat) -> Option<EntryKind> {
    st.kind()
}

fn regular_stat_stable(before: &EntryStat, after: &EntryStat) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime_ns() == after.mtime_ns()
        && (before.mode() & PERM_BITS) == (after.mode() & PERM_BITS)
        && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec())
}

fn symlink_stat_stable(before: &EntryStat, after: &EntryStat) -> bool {
    after.is_symlink()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime_ns() == after.mtime_ns()
        && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec())
}

impl HashSnapshot {
    fn from_stat_with_racy(
        st: &EntryStat,
        kind: EntryKind,
        ctime_racy: bool,
        stale: bool,
    ) -> Self {
        let ctime = (st.ctime(), st.ctime_nsec());
        Self {
            dev: st.dev(),
            ino: st.ino(),
            kind,
            size: st.len(),
            mtime_ns: st.mtime_ns(),
            mode: st.mode() & PERM_BITS,
            ctime,
            nlink: st.nlink(),
            ctime_racy,
            stale,
        }
    }

    fn from_stat(st: &EntryStat, kind: EntryKind, stale: bool) -> Self {
        let ctime_racy = is_ctime_racy(st.ctime(), st.ctime_nsec());
        Self::from_stat_with_racy(st, kind, ctime_racy, stale)
    }

    #[cfg(test)]
    fn from_metadata_with_racy(
        md: &fs::Metadata,
        kind: EntryKind,
        ctime_racy: bool,
        stale: bool,
    ) -> Self {
        Self::from_stat_with_racy(&EntryStat::from_metadata(md), kind, ctime_racy, stale)
    }

    #[cfg(test)]
    fn from_metadata(md: &fs::Metadata, kind: EntryKind, stale: bool) -> Self {
        Self::from_stat(&EntryStat::from_metadata(md), kind, stale)
    }

    #[cfg(test)]
    pub(crate) fn verify_fresh(
        &self,
        host: &Path,
        expected: &FileMetadata,
    ) -> io::Result<bool> {
        if self.stale {
            return Ok(false);
        }
        let md = match fs::symlink_metadata(host) {
            Ok(md) => EntryStat::from_metadata(&md),
            Err(err) if is_absent_err(&err) || err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        self.verify_fresh_stat(&md, expected, || collect_from_path_with_snapshot(host))
    }

    fn verify_fresh_stat(
        &self,
        st: &EntryStat,
        expected: &FileMetadata,
        recollect: impl FnOnce() -> io::Result<(Collected, Option<HashSnapshot>)>,
    ) -> io::Result<bool> {
        if st.dev() != self.dev || st.ino() != self.ino || st.kind() != Some(self.kind) {
            return Ok(false);
        }
        match self.kind {
            EntryKind::Dir => {
                Ok((st.mode() & PERM_BITS) == self.mode && st.mtime_ns() == self.mtime_ns)
            }
            EntryKind::Symlink => {
                if st.len() != self.size || st.mtime_ns() != self.mtime_ns {
                    return Ok(false);
                }
                if (st.ctime(), st.ctime_nsec()) != self.ctime
                    || st.nlink() != self.nlink
                    || self.ctime_racy
                {
                    return Ok(matches!(
                        recollect()?,
                        (Collected::Present(ref live), Some(ref snap))
                            if !snap.stale && live == expected
                    ));
                }
                Ok(true)
            }
            EntryKind::File => {
                if st.len() != self.size
                    || st.mtime_ns() != self.mtime_ns
                    || (st.mode() & PERM_BITS) != self.mode
                {
                    return Ok(false);
                }
                if (st.ctime(), st.ctime_nsec()) != self.ctime || st.nlink() != self.nlink {
                    return Ok(false);
                }
                if self.ctime_racy {
                    if st.len() <= COARSE_CTIME_REVERIFY_MAX_LEN {
                        return Ok(matches!(
                            recollect()?,
                            (Collected::Present(ref live), Some(ref snap))
                                if !snap.stale && live == expected
                        ));
                    }
                    if coarse_tick_passed(self.ctime.0, self.ctime.1) {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }

    pub(crate) fn still_same_unreadable_entry(&self, st: &EntryStat) -> bool {
        !self.stale
            && st.dev() == self.dev
            && st.ino() == self.ino
            && st.kind() == Some(self.kind)
            && (st.mode() & PERM_BITS) == self.mode
            && (st.ctime(), st.ctime_nsec()) == self.ctime
    }

    pub(crate) fn still_same_failing_entry(&self, st: &EntryStat) -> bool {
        !self.stale
            && st.dev() == self.dev
            && st.ino() == self.ino
            && st.kind() == Some(self.kind)
            && st.len() == self.size
            && st.mtime_ns() == self.mtime_ns
            && (st.mode() & PERM_BITS) == self.mode
            && (st.ctime(), st.ctime_nsec()) == self.ctime
            && st.nlink() == self.nlink
    }
}

fn verify_snapshot_confined_from_fd(
    root: &RootHandle,
    relative: &CanonicalPath,
    display_path: &Path,
    snap: &HashSnapshot,
    expected: &FileMetadata,
) -> io::Result<bool> {
    match open_parent_confined_from_fd(root.as_raw_fd(), relative)? {
        ConfinedParentOutcome::Missing
        | ConfinedParentOutcome::Obstructed(_)
        | ConfinedParentOutcome::Unreadable => Ok(false),
        ConfinedParentOutcome::Root => {
            let st = fstat_fd(root.as_raw_fd())?;
            snap.verify_fresh_stat(&st, expected, || {
                let st = fstat_fd(root.as_raw_fd())?;
                Ok((
                    Collected::Present(FileMetadata::directory(st.mtime_ns(), st.mode())),
                    Some(HashSnapshot::from_stat(&st, EntryKind::Dir, false)),
                ))
            })
        }
        ConfinedParentOutcome::Entry { parent_fd, leaf } => {
            let st = match fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => st,
                Err(err)
                    if is_absent_err(&err) || err.kind() == io::ErrorKind::PermissionDenied =>
                {
                    return Ok(false);
                }
                Err(err) => return Err(err),
            };
            snap.verify_fresh_stat(&st, expected, || {
                collect_entry_at(parent_fd.as_raw_fd(), &leaf, display_path)
                    .map_err(|(err, _)| err)
            })
        }
    }
}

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
    /// A strict ancestor component exists as a non-directory (regular file,
    /// symlink, symlink loop, etc.), obstructing traversal at this canonical
    /// path (root-relative for [`RootedTarget::collect_for_hash`], remapped
    /// into central coordinates for [`RootedFs::collect_for_rescan_status`]).
    Obstructed(CanonicalPath),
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
        Collected::Absent | Collected::Obstructed(_) => Observation::Absent,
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
        Collected::Absent | Collected::Obstructed(_) | Collected::Skipped => None,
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
    Ok(collect_from_path_with_snapshot(host)?.0)
}

/// Collect `(parent_fd, leaf)` along with a [`HashSnapshot`] using only
/// descriptor-relative syscalls (`fstatat`, `openat`, `readlinkat`, `fstat`).
fn collect_entry_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> Result<(Collected, Option<HashSnapshot>), (io::Error, Option<HashSnapshot>)> {
    for attempt in 0..=MAX_COLLECT_RETRIES {
        let st = match fstatat_nofollow(parent_fd, leaf) {
            Ok(st) => st,
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                return Ok((Collected::Skipped, None));
            }
            Err(err) => return Err((err, None)),
        };

        if st.is_symlink() {
            let before_racy = is_ctime_racy(st.ctime(), st.ctime_nsec());
            let link_mtime_ns = st.mtime_ns();
            match readlinkat_confined(parent_fd, leaf, st.len()) {
                Ok(bytes) => {
                    let meta = FileMetadata::symlink(
                        bytes.len() as u64,
                        link_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(&bytes),
                    );
                    let st_after = match fstatat_nofollow(parent_fd, leaf) {
                        Ok(after) => after,
                        Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            log::warn!("skipping {}: permission denied", display_path.display());
                            return Ok((Collected::Skipped, None));
                        }
                        Err(err) => return Err((err, None)),
                    };
                    let after_racy =
                        before_racy || is_ctime_racy(st_after.ctime(), st_after.ctime_nsec());
                    if !symlink_stat_stable(&st, &st_after) {
                        if attempt < MAX_COLLECT_RETRIES {
                            continue;
                        }
                        return Ok((
                            Collected::Present(meta),
                            Some(HashSnapshot::from_stat_with_racy(
                                &st_after,
                                EntryKind::Symlink,
                                after_racy,
                                true,
                            )),
                        ));
                    }
                    return Ok((
                        Collected::Present(meta),
                        Some(HashSnapshot::from_stat_with_racy(
                            &st_after,
                            EntryKind::Symlink,
                            after_racy,
                            false,
                        )),
                    ));
                }
                Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", display_path.display());
                    return Ok((
                        Collected::Skipped,
                        Some(HashSnapshot::from_stat_with_racy(
                            &st,
                            EntryKind::Symlink,
                            before_racy,
                            false,
                        )),
                    ));
                }
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                    if attempt < MAX_COLLECT_RETRIES {
                        continue;
                    }
                    log::warn!(
                        "skipping {}: path type changed repeatedly during collect",
                        display_path.display()
                    );
                    return Ok((Collected::Skipped, None));
                }
                Err(err) => {
                    return Err((
                        err,
                        Some(HashSnapshot::from_stat_with_racy(
                            &st,
                            EntryKind::Symlink,
                            before_racy,
                            false,
                        )),
                    ));
                }
            }
        }
        if st.is_dir() {
            return Ok((
                Collected::Present(FileMetadata::directory(st.mtime_ns(), st.mode())),
                Some(HashSnapshot::from_stat(&st, EntryKind::Dir, false)),
            ));
        }
        if !st.is_file() {
            log::warn!("skipping special file {}", display_path.display());
            return Ok((Collected::Skipped, None));
        }

        let (mut file, fst_before) = match open_regular_at_nofollow(parent_fd, leaf) {
            Ok(pair) => pair,
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat(&st, EntryKind::File, false)),
                ));
            }
            Err(err)
                if err.kind() == io::ErrorKind::InvalidInput
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP | libc::EMLINK)
                    ) =>
            {
                if attempt < MAX_COLLECT_RETRIES {
                    continue;
                }
                log::warn!(
                    "skipping {}: path type changed repeatedly during collect",
                    display_path.display()
                );
                return Ok((Collected::Skipped, None));
            }
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat(&st, EntryKind::File, false)),
                ));
            }
        };
        let before_racy = is_ctime_racy(fst_before.ctime(), fst_before.ctime_nsec());
        let content_hash = match hash_open_file(&mut file) {
            Ok(hash) => hash,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fst_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fst_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
        };
        let fst_after = match fstat_fd(file.as_raw_fd()) {
            Ok(after) => after,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fst_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fst_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
        };
        let meta = FileMetadata::file(
            fst_after.len(),
            fst_after.mtime_ns(),
            fst_after.mode(),
            content_hash,
        );
        let after_racy = before_racy || is_ctime_racy(fst_after.ctime(), fst_after.ctime_nsec());
        if !regular_stat_stable(&fst_before, &fst_after) {
            if attempt < MAX_COLLECT_RETRIES {
                continue;
            }
            return Ok((
                Collected::Present(meta),
                Some(HashSnapshot::from_stat_with_racy(
                    &fst_after,
                    EntryKind::File,
                    after_racy,
                    true,
                )),
            ));
        }
        return Ok((
            Collected::Present(meta),
            Some(HashSnapshot::from_stat_with_racy(
                &fst_after,
                EntryKind::File,
                after_racy,
                false,
            )),
        ));
    }
    log::warn!(
        "skipping {}: exceeded retry bound during collect",
        display_path.display()
    );
    Ok((Collected::Skipped, None))
}

/// Private host-path collector used only for standalone host paths (e.g., root
/// inspection or public `collect_from_path*` APIs). Asynchronous hash workers
/// must go through [`RootedTarget::collect_for_hash`].
fn collect_for_hash_host(
    host: &Path,
) -> Result<(Collected, Option<HashSnapshot>), (io::Error, Option<HashSnapshot>)> {
    for attempt in 0..=MAX_COLLECT_RETRIES {
        let st = match fs::symlink_metadata(host) {
            Ok(md) => EntryStat::from_metadata(&md),
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((Collected::Skipped, None));
            }
            Err(err) => return Err((err, None)),
        };

        if st.is_symlink() {
            let before_racy = is_ctime_racy(st.ctime(), st.ctime_nsec());
            let link_mtime_ns = st.mtime_ns();
            match fs::read_link(host) {
                Ok(target) => {
                    let bytes = target.as_os_str().as_bytes();
                    let meta = FileMetadata::symlink(
                        bytes.len() as u64,
                        link_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(bytes),
                    );
                    let st_after = match fs::symlink_metadata(host) {
                        Ok(after) => EntryStat::from_metadata(&after),
                        Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            log::warn!("skipping {}: permission denied", host.display());
                            return Ok((Collected::Skipped, None));
                        }
                        Err(err) => return Err((err, None)),
                    };
                    let after_racy =
                        before_racy || is_ctime_racy(st_after.ctime(), st_after.ctime_nsec());
                    if !symlink_stat_stable(&st, &st_after) {
                        if attempt < MAX_COLLECT_RETRIES {
                            continue;
                        }
                        return Ok((
                            Collected::Present(meta),
                            Some(HashSnapshot::from_stat_with_racy(
                                &st_after,
                                EntryKind::Symlink,
                                after_racy,
                                true,
                            )),
                        ));
                    }
                    return Ok((
                        Collected::Present(meta),
                        Some(HashSnapshot::from_stat_with_racy(
                            &st_after,
                            EntryKind::Symlink,
                            after_racy,
                            false,
                        )),
                    ));
                }
                Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.display());
                    return Ok((
                        Collected::Skipped,
                        Some(HashSnapshot::from_stat_with_racy(
                            &st,
                            EntryKind::Symlink,
                            before_racy,
                            false,
                        )),
                    ));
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
                Err(err) => {
                    return Err((
                        err,
                        Some(HashSnapshot::from_stat_with_racy(
                            &st,
                            EntryKind::Symlink,
                            before_racy,
                            false,
                        )),
                    ));
                }
            }
        }
        if st.is_dir() {
            return Ok((
                Collected::Present(FileMetadata::directory(st.mtime_ns(), st.mode())),
                Some(HashSnapshot::from_stat(&st, EntryKind::Dir, false)),
            ));
        }
        if !st.is_file() {
            log::warn!("skipping special file {}", host.display());
            return Ok((Collected::Skipped, None));
        }

        let (mut file, fmd_before) = match open_regular_nofollow(host) {
            Ok((f, md)) => (f, EntryStat::from_metadata(&md)),
            Err(err) if is_absent_err(&err) => return Ok((Collected::Absent, None)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat(&st, EntryKind::File, false)),
                ));
            }
            Err(err)
                if err.kind() == io::ErrorKind::InvalidInput
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP | libc::EMLINK)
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
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat(&st, EntryKind::File, false)),
                ));
            }
        };
        let before_racy = is_ctime_racy(fmd_before.ctime(), fmd_before.ctime_nsec());
        let content_hash = match hash_open_file(&mut file) {
            Ok(hash) => hash,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fmd_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fmd_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
        };
        let fmd_after = match file.metadata() {
            Ok(after) => EntryStat::from_metadata(&after),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                return Ok((
                    Collected::Skipped,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fmd_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
            Err(err) => {
                return Err((
                    err,
                    Some(HashSnapshot::from_stat_with_racy(
                        &fmd_before,
                        EntryKind::File,
                        before_racy,
                        false,
                    )),
                ));
            }
        };
        let meta = FileMetadata::file(
            fmd_after.len(),
            fmd_after.mtime_ns(),
            fmd_after.mode(),
            content_hash,
        );
        let after_racy = before_racy || is_ctime_racy(fmd_after.ctime(), fmd_after.ctime_nsec());
        if !regular_stat_stable(&fmd_before, &fmd_after) {
            if attempt < MAX_COLLECT_RETRIES {
                continue;
            }
            return Ok((
                Collected::Present(meta),
                Some(HashSnapshot::from_stat_with_racy(
                    &fmd_after,
                    EntryKind::File,
                    after_racy,
                    true,
                )),
            ));
        }
        return Ok((
            Collected::Present(meta),
            Some(HashSnapshot::from_stat_with_racy(
                &fmd_after,
                EntryKind::File,
                after_racy,
                false,
            )),
        ));
    }
    log::warn!(
        "skipping {}: exceeded retry bound during collect",
        host.display()
    );
    Ok((Collected::Skipped, None))
}

pub(crate) fn collect_from_path_with_snapshot(
    host: &Path,
) -> Result<(Collected, Option<HashSnapshot>), io::Error> {
    collect_for_hash_host(host).map_err(|(err, _)| err)
}

#[derive(Debug)]
pub enum Inspected {
    Ready(FileMetadata),
    NeedHash(RootedTarget),
    Absent,
    /// A strict ancestor component exists as a non-directory (regular file,
    /// symlink, symlink loop, etc.), obstructing traversal at this canonical path.
    Obstructed(CanonicalPath),
    Skipped,
}

fn inspect_stat_for_hash_confined(
    root: &RootHandle,
    relative: &CanonicalPath,
    display_path: &Path,
    (parent_fd, leaf): (RawFd, &CStr),
    st: &EntryStat,
    previous: Option<&FileMetadata>,
    force_rehash: bool,
) -> Result<(Inspected, bool), io::Error> {
    let mode = st.mode();
    let file_mtime_ns = st.mtime_ns();
    if st.is_dir() {
        return Ok((
            Inspected::Ready(FileMetadata::directory(file_mtime_ns, mode)),
            false,
        ));
    }
    if st.is_symlink() {
        let inspected = match readlinkat_confined(parent_fd, leaf, st.len()) {
            Ok(bytes) => Inspected::Ready(FileMetadata::symlink(
                bytes.len() as u64,
                file_mtime_ns,
                SYMLINK_MODE,
                hash_bytes(&bytes),
            )),
            Err(err) if is_absent_err(&err) => Inspected::Absent,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                Inspected::Skipped
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                match collect_entry_at(parent_fd, leaf, display_path)
                    .map_err(|(e, _)| e)?
                    .0
                {
                    Collected::Present(meta) => Inspected::Ready(meta),
                    Collected::Absent => Inspected::Absent,
                    Collected::Obstructed(anc) => Inspected::Obstructed(anc),
                    Collected::Skipped => Inspected::Skipped,
                }
            }
            Err(err) => return Err(err),
        };
        return Ok((inspected, false));
    }
    if !st.is_file() {
        log::warn!("skipping special file {}", display_path.display());
        return Ok((Inspected::Skipped, false));
    }
    let size = st.len();
    if let Some(FileMetadata::File(prev)) = previous {
        if prev.size() == size && prev.mtime_ns() == file_mtime_ns {
            if !force_rehash {
                return Ok((
                    Inspected::Ready(prev.with_mode(mode).into_file_metadata()),
                    false,
                ));
            }
            return Ok((
                Inspected::NeedHash(RootedTarget::new(root.clone(), relative.clone())),
                true,
            ));
        }
    }
    Ok((
        Inspected::NeedHash(RootedTarget::new(root.clone(), relative.clone())),
        false,
    ))
}

enum HostInspected {
    Ready(FileMetadata),
    NeedHash,
    Absent,
    Obstructed(CanonicalPath),
    Skipped,
}

/// Standalone host-path rescan inspection used only by public
/// [`collect_for_rescan_status`]. All rooted actor operations go through
/// [`RootedFs::inspect_for_hash`].
fn inspect_host_for_rescan(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<HostInspected, io::Error> {
    let st = match fs::symlink_metadata(host) {
        Ok(md) => EntryStat::from_metadata(&md),
        Err(err) if is_absent_err(&err) => return Ok(HostInspected::Absent),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!("skipping {}: permission denied", host.display());
            return Ok(HostInspected::Skipped);
        }
        Err(err) => return Err(err),
    };
    let mode = st.mode();
    let file_mtime_ns = st.mtime_ns();
    if st.is_dir() {
        return Ok(HostInspected::Ready(FileMetadata::directory(
            file_mtime_ns,
            mode,
        )));
    }
    if st.is_symlink() {
        return match fs::read_link(host) {
            Ok(target) => {
                let bytes = target.as_os_str().as_bytes();
                Ok(HostInspected::Ready(FileMetadata::symlink(
                    bytes.len() as u64,
                    file_mtime_ns,
                    SYMLINK_MODE,
                    hash_bytes(bytes),
                )))
            }
            Err(err) if is_absent_err(&err) => Ok(HostInspected::Absent),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.display());
                Ok(HostInspected::Skipped)
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                Ok(match collect_from_path_status(host)? {
                    Collected::Present(meta) => HostInspected::Ready(meta),
                    Collected::Absent => HostInspected::Absent,
                    Collected::Obstructed(anc) => HostInspected::Obstructed(anc),
                    Collected::Skipped => HostInspected::Skipped,
                })
            }
            Err(err) => Err(err),
        };
    }
    if !st.is_file() {
        log::warn!("skipping special file {}", host.display());
        return Ok(HostInspected::Skipped);
    }
    let size = st.len();
    if let Some(FileMetadata::File(prev)) = previous {
        if prev.size() == size && prev.mtime_ns() == file_mtime_ns {
            return Ok(HostInspected::Ready(
                prev.with_mode(mode).into_file_metadata(),
            ));
        }
    }
    Ok(HostInspected::NeedHash)
}

/// Confined descriptor-relative hash inspection that walks each parent
/// component beneath the pinned `root` via `openat(..., O_NOFOLLOW | O_DIRECTORY)`
/// and stats/reads the final component via `fstatat`/`readlinkat`.
fn inspect_for_hash_confined_from_fd(
    root: &RootHandle,
    relative: &CanonicalPath,
    cached: Option<&FileMetadata>,
    force_rehash: bool,
) -> io::Result<(Inspected, bool)> {
    match open_parent_confined_from_fd(root.as_raw_fd(), relative)? {
        ConfinedParentOutcome::Obstructed(anc_rel) => Ok((Inspected::Obstructed(anc_rel), false)),
        ConfinedParentOutcome::Missing => Ok((Inspected::Absent, false)),
        ConfinedParentOutcome::Unreadable => {
            let host = canonical_to_host(root.display_root(), relative);
            log::warn!("skipping {}: permission denied", host.display());
            Ok((Inspected::Skipped, false))
        }
        ConfinedParentOutcome::Root => {
            let st = fstat_fd(root.as_raw_fd())?;
            Ok((
                Inspected::Ready(FileMetadata::directory(st.mtime_ns(), st.mode())),
                false,
            ))
        }
        ConfinedParentOutcome::Entry { parent_fd, leaf } => {
            let host = canonical_to_host(root.display_root(), relative);
            let st = match fstatat_nofollow(parent_fd.as_raw_fd(), &leaf) {
                Ok(st) => st,
                Err(err) if is_absent_err(&err) => return Ok((Inspected::Absent, false)),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.display());
                    return Ok((Inspected::Skipped, false));
                }
                Err(err) => return Err(err),
            };
            inspect_stat_for_hash_confined(
                root,
                relative,
                &host,
                (parent_fd.as_raw_fd(), &leaf),
                &st,
                cached,
                force_rehash,
            )
        }
    }
}

fn stat_for_recovery_at(
    parent_fd: RawFd,
    leaf: &CStr,
    display_path: &Path,
) -> Result<Option<FileMetadata>, io::Error> {
    for attempt in 0..=1 {
        let st = match fstatat_nofollow(parent_fd, leaf) {
            Ok(st) => st,
            Err(err) if is_absent_err(&err) => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", display_path.display());
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let mode = st.mode();
        let file_mtime_ns = st.mtime_ns();
        if st.is_file() {
            return Ok(Some(FileMetadata::file(
                st.len(),
                file_mtime_ns,
                mode,
                ContentHash::ZERO,
            )));
        }
        if st.is_dir() {
            return Ok(Some(FileMetadata::directory(file_mtime_ns, mode)));
        }
        if st.is_symlink() {
            match readlinkat_confined(parent_fd, leaf, st.len()) {
                Ok(bytes) => {
                    return Ok(Some(FileMetadata::symlink(
                        bytes.len() as u64,
                        file_mtime_ns,
                        SYMLINK_MODE,
                        hash_bytes(&bytes),
                    )));
                }
                Err(err) if is_absent_err(&err) => return Ok(None),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", display_path.display());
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

/// Like [`collect_for_rescan`], preserving whether a missing result was
/// `NotFound` (`Absent`) or `PermissionDenied`/special (`Skipped`).
pub fn collect_for_rescan_status(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Collected, io::Error> {
    match inspect_host_for_rescan(host, previous)? {
        HostInspected::Ready(meta) => Ok(Collected::Present(meta)),
        HostInspected::Absent => Ok(Collected::Absent),
        HostInspected::Obstructed(anc) => Ok(Collected::Obstructed(anc)),
        HostInspected::Skipped => Ok(Collected::Skipped),
        HostInspected::NeedHash => collect_from_path_status(host),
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
        Collected::Absent | Collected::Obstructed(_) | Collected::Skipped => None,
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
        let handle = RootHandle::open(dir.path()).unwrap();
        let Inspected::Ready(second) = RootedFs::at_handle(&handle)
            .inspect_for_hash_cached(&CanonicalPath::parse("/alias").unwrap(), Some(&first))
            .unwrap()
        else {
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

        let handle = RootHandle::open(dir.path()).unwrap();
        let Inspected::Ready(inspected) = RootedFs::at_handle(&handle)
            .inspect_for_hash_cached(&CanonicalPath::parse("/sym").unwrap(), None)
            .unwrap()
        else {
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

            let (canon_with_raw, raw_mode) = decode_wire_with_raw_mode(&raw_bin).unwrap();
            assert_eq!(&canon_with_raw, expected);
            assert_ne!(raw_mode, *expected_mode);
            let expected_raw_mode = match *raw {
                WireFileMetadata::File { mode, .. }
                | WireFileMetadata::Dir { mode, .. }
                | WireFileMetadata::Symlink { mode, .. } => mode,
            };
            assert_eq!(raw_mode, expected_raw_mode);

            let raw_toml = toml::to_string(raw).unwrap();
            let decoded_toml: FileMetadata = toml::from_str(&raw_toml).unwrap();
            assert_eq!(&decoded_toml, expected);
            assert_eq!(decoded_toml.mode(), *expected_mode);
        }
    }

    #[test]
    fn hash_snapshot_verifies_freshness_for_files_dirs_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1. Regular file: unchanged is fresh; same-stat overwrite, mode change,
        // stale flag, and deletion are all rejected.
        let file = dir.path().join("f.txt");
        fs::write(&file, b"old").unwrap();
        let (Collected::Present(old_meta), Some(snap)) =
            collect_from_path_with_snapshot(&file).unwrap()
        else {
            panic!("expected file with snapshot");
        };
        assert!(!snap.stale);
        assert!(snap.verify_fresh(&file, &old_meta).unwrap());

        let mut forced_stale = snap.clone();
        forced_stale.stale = true;
        assert!(!forced_stale.verify_fresh(&file, &old_meta).unwrap());

        let orig_md = fs::symlink_metadata(&file).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
        let orig_mode = orig_md.mode() & PERM_BITS;
        fs::write(&file, b"new").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(&file, orig_mtime).unwrap();
        assert!(
            !snap.verify_fresh(&file, &old_meta).unwrap(),
            "same-stat overwrite within coarse ctime window must be detected as stale"
        );

        fs::remove_file(&file).unwrap();
        assert!(!snap.verify_fresh(&file, &old_meta).unwrap());

        // 2. Directory: unchanged is fresh; mtime_ns change, mode change, or
        // replacement all reject.
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let (Collected::Present(dir_meta), Some(dir_snap)) =
            collect_from_path_with_snapshot(&sub).unwrap()
        else {
            panic!("expected dir with snapshot");
        };
        assert!(dir_snap.verify_fresh(&sub, &dir_meta).unwrap());

        let shifted_dir_mtime = filetime::FileTime::from_unix_time(
            dir_meta.mtime_ns().div_euclid(1_000_000_000) + 10,
            0,
        );
        filetime::set_file_mtime(&sub, shifted_dir_mtime).unwrap();
        assert!(
            !dir_snap.verify_fresh(&sub, &dir_meta).unwrap(),
            "directory mtime_ns change must invalidate dir snapshot"
        );

        let (Collected::Present(dir_meta2), Some(dir_snap2)) =
            collect_from_path_with_snapshot(&sub).unwrap()
        else {
            panic!("expected refreshed dir with snapshot");
        };
        assert!(dir_snap2.verify_fresh(&sub, &dir_meta2).unwrap());
        let new_dir_mode = if (dir_meta2.mode() & PERM_BITS) == 0o700 {
            0o755
        } else {
            0o700
        };
        fs::set_permissions(&sub, fs::Permissions::from_mode(new_dir_mode)).unwrap();
        assert!(!dir_snap2.verify_fresh(&sub, &dir_meta2).unwrap());

        // 3. Symlink: unchanged is fresh; replaced same-length/same-mtime symlink rejects.
        let link = dir.path().join("sym");
        std::os::unix::fs::symlink("aaaa", &link).unwrap();
        let (Collected::Present(link_meta), Some(link_snap)) =
            collect_from_path_with_snapshot(&link).unwrap()
        else {
            panic!("expected symlink with snapshot");
        };
        assert!(link_snap.verify_fresh(&link, &link_meta).unwrap());
        let link_mtime = filetime::FileTime::from_unix_time(
            link_meta.mtime_ns().div_euclid(1_000_000_000),
            link_meta.mtime_ns().rem_euclid(1_000_000_000) as u32,
        );
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("bbbb", &link).unwrap();
        filetime::set_symlink_file_times(&link, link_mtime, link_mtime).unwrap();
        assert!(!link_snap.verify_fresh(&link, &link_meta).unwrap());
    }

    #[test]
    fn hash_snapshot_racy_ctime_detects_delayed_small_file_overwrite_and_triggers_large_file_rediscovery()
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1. Small regular file (<= 64 KiB): racy ctime at observation time
        // MUST still re-verify content even after a delayed delivery (> 20ms).
        let small = dir.path().join("small.txt");
        fs::write(&small, b"old-small").unwrap();
        let (Collected::Present(old_meta), Some(mut small_snap)) =
            collect_from_path_with_snapshot(&small).unwrap()
        else {
            panic!("expected small file with snapshot");
        };
        assert!(
            small_snap.ctime_racy,
            "freshly written file must be marked ctime_racy"
        );

        let orig_md = fs::symlink_metadata(&small).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
        let orig_mode = orig_md.mode() & PERM_BITS;

        // Simulate a same-coarse-tick overwrite that leaves size, mtime, mode,
        // nlink, and ctime identical to the snapshot captured before the write.
        fs::write(&small, b"new-small").unwrap();
        fs::set_permissions(&small, fs::Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(&small, orig_mtime).unwrap();
        let live_after_overwrite = fs::symlink_metadata(&small).unwrap();
        small_snap.ctime = (
            live_after_overwrite.ctime(),
            live_after_overwrite.ctime_nsec(),
        );
        small_snap.ctime_racy = true;

        std::thread::sleep(Duration::from_millis(30));
        assert!(
            !small_snap.verify_fresh(&small, &old_meta).unwrap(),
            "delayed delivery of a racy-ctime small file must still detect altered bytes"
        );

        // Matching bytes with racy ctime still verify as fresh after delay.
        fs::write(&small, b"old-small").unwrap();
        fs::set_permissions(&small, fs::Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(&small, orig_mtime).unwrap();
        let live_restored = fs::symlink_metadata(&small).unwrap();
        small_snap.ctime = (live_restored.ctime(), live_restored.ctime_nsec());
        assert!(
            small_snap.verify_fresh(&small, &old_meta).unwrap(),
            "matching bytes on a racy-ctime small file must remain fresh"
        );

        // 2. Large regular file (> 64 KiB): stays fresh before the coarse tick
        // passes, triggers one off-actor rediscovery once coarse_tick_passed is
        // true, and the follow-up snapshot has ctime_racy == false.
        let large = dir.path().join("large.bin");
        fs::write(&large, vec![b'x'; 70 * 1024]).unwrap();
        let (Collected::Present(large_meta), Some(large_snap)) =
            collect_from_path_with_snapshot(&large).unwrap()
        else {
            panic!("expected large file with snapshot");
        };
        assert!(
            large_snap.ctime_racy,
            "freshly written large file must be marked ctime_racy"
        );
        if !coarse_tick_passed(large_snap.ctime.0, large_snap.ctime.1) {
            assert!(
                large_snap.verify_fresh(&large, &large_meta).unwrap(),
                "large racy-ctime file must not rediscover before coarse tick passes"
            );
        }

        std::thread::sleep(Duration::from_millis(30));
        assert!(coarse_tick_passed(large_snap.ctime.0, large_snap.ctime.1));
        assert!(
            !large_snap.verify_fresh(&large, &large_meta).unwrap(),
            "large racy-ctime file must trigger one rediscovery once coarse tick passes"
        );

        let (Collected::Present(large_meta2), Some(large_snap2)) =
            collect_from_path_with_snapshot(&large).unwrap()
        else {
            panic!("expected refreshed large file with snapshot");
        };
        assert!(
            !large_snap2.ctime_racy,
            "follow-up snapshot after coarse tick must not be ctime_racy"
        );
        assert!(large_snap2.verify_fresh(&large, &large_meta2).unwrap());

        // 3. Backwards clock skew (ctime in the future): ctime stays racy and
        // coarse_tick_passed remains false so large files never spin.
        let future_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 60;
        assert!(is_ctime_racy(future_sec, 0));
        assert!(!coarse_tick_passed(future_sec, 0));
    }

    #[test]
    fn hash_snapshot_from_metadata_with_racy_preserves_preread_racy_after_slow_read() {
        let dir = tempfile::tempdir().unwrap();
        let large = dir.path().join("slow-large.bin");
        let payload = vec![b'z'; 70 * 1024];
        fs::write(&large, &payload).unwrap();

        let (mut file, fmd_before) = open_regular_nofollow(&large).unwrap();
        let before_racy = is_ctime_racy(fmd_before.ctime(), fmd_before.ctime_nsec());
        assert!(
            before_racy,
            "freshly written large file must start in a racy coarse ctime window"
        );
        let content_hash = hash_open_file(&mut file).unwrap();

        // Simulate a slow read (> 20ms) that finishes after the coarse tick has passed.
        std::thread::sleep(Duration::from_millis(30));
        let fmd_after = file.metadata().unwrap();
        assert!(
            coarse_tick_passed(fmd_after.ctime(), fmd_after.ctime_nsec()),
            "coarse tick must have passed by the time the simulated slow read finishes"
        );

        let large_meta = FileMetadata::file(
            fmd_after.len(),
            mtime_ns(&fmd_after),
            fmd_after.mode(),
            content_hash,
        );

        // Post-read-only classification would misclassify this snapshot as non-racy.
        let post_only = HashSnapshot::from_metadata(&fmd_after, EntryKind::File, false);
        assert!(!post_only.ctime_racy);

        // Preserving pre-read racy state via from_metadata_with_racy keeps ctime_racy = true
        // so commit-time verify_fresh returns false (scheduling one clean off-actor rehash).
        let snap = HashSnapshot::from_metadata_with_racy(
            &fmd_after,
            EntryKind::File,
            before_racy || is_ctime_racy(fmd_after.ctime(), fmd_after.ctime_nsec()),
            false,
        );
        assert!(snap.ctime_racy);
        assert!(
            !snap.verify_fresh(&large, &large_meta).unwrap(),
            "large file whose read started in a racy coarse tick must trigger off-actor rehash"
        );

        // Follow-up collect after the coarse tick produces a clean non-racy snapshot.
        let (Collected::Present(refreshed_meta), Some(refreshed_snap)) =
            collect_from_path_with_snapshot(&large).unwrap()
        else {
            panic!("expected refreshed large file with snapshot");
        };
        assert!(!refreshed_snap.ctime_racy);
        assert!(refreshed_snap.verify_fresh(&large, &refreshed_meta).unwrap());
    }

    #[test]
    fn probe_presence_confined_stops_at_symlink_loops_and_non_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();
        let fd = handle.as_raw_fd();

        // 1. Self-referential symlink loop `d -> d`:
        //    probing `/d` succeeds as `Here` (final symlink is not followed),
        //    while probing `/d/x` returns `Gone` without `ELOOP`.
        std::os::unix::fs::symlink("d", root.join("d")).unwrap();
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/d").unwrap()).unwrap(),
            PathPresence::Here
        );
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/d/x").unwrap()).unwrap(),
            PathPresence::Gone
        );
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/d/a/b").unwrap()).unwrap(),
            PathPresence::Gone
        );

        // 2. Regular file `f`:
        //    probing `/f` returns `Here`, while `/f/x` returns `Gone` without `ENOTDIR`.
        fs::write(root.join("f"), b"regular").unwrap();
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/f").unwrap()).unwrap(),
            PathPresence::Here
        );
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/f/x").unwrap()).unwrap(),
            PathPresence::Gone
        );

        // 3. Real directory `dir/x`:
        //    existing child returns `Here`, missing child returns `Gone`.
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("dir/x"), b"hello").unwrap();
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/dir").unwrap()).unwrap(),
            PathPresence::Here
        );
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/dir/x").unwrap()).unwrap(),
            PathPresence::Here
        );
        assert_eq!(
            probe_presence_confined_from_fd(fd, &CanonicalPath::parse("/dir/missing").unwrap())
                .unwrap(),
            PathPresence::Gone
        );
    }

    #[test]
    fn is_live_dir_confined_and_observe_confined_stop_at_symlink_loops_and_non_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();
        let fd = handle.as_raw_fd();

        // 1. Self-referential symlink loop `d -> d`:
        //    neither `/d` nor `/d/x` is a live directory; observing `/d` yields
        //    the symlink itself while `/d/x` yields `Observation::Absent` (ZERO ELOOP).
        std::os::unix::fs::symlink("d", root.join("d")).unwrap();
        assert!(!is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/d").unwrap()).unwrap());
        assert!(!is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/d/x").unwrap()).unwrap());
        assert!(
            !is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/d/a/b").unwrap()).unwrap()
        );
        assert!(matches!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/d").unwrap()).unwrap(),
            Observation::Present(meta) if meta.as_meta().is_symlink()
        ));
        assert_eq!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/d/x").unwrap()).unwrap(),
            Observation::Absent
        );
        assert_eq!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/d/a/b").unwrap()).unwrap(),
            Observation::Absent
        );

        // 2. Regular file `f`:
        //    `/f` is not a directory and `/f/x` returns `false` / `Absent` (ZERO ENOTDIR).
        fs::write(root.join("f"), b"regular").unwrap();
        assert!(!is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/f").unwrap()).unwrap());
        assert!(!is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/f/x").unwrap()).unwrap());
        assert!(matches!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/f").unwrap()).unwrap(),
            Observation::Present(meta) if meta.as_meta().is_file()
        ));
        assert_eq!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/f/x").unwrap()).unwrap(),
            Observation::Absent
        );

        // 3. Real directory `real/sub` and regular child `real/file`:
        fs::create_dir_all(root.join("real/sub")).unwrap();
        fs::write(root.join("real/file"), b"hello").unwrap();
        assert!(is_live_dir_confined_from_fd(fd, &CanonicalPath::root()).unwrap());
        assert!(is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/real").unwrap()).unwrap());
        assert!(
            is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/real/sub").unwrap()).unwrap()
        );
        assert!(
            !is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/real/file").unwrap()).unwrap()
        );
        assert!(
            !is_live_dir_confined_from_fd(fd, &CanonicalPath::parse("/real/missing").unwrap())
                .unwrap()
        );
        assert!(matches!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/real/sub").unwrap()).unwrap(),
            Observation::Present(meta) if meta.as_meta().is_dir()
        ));
        assert!(matches!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/real/file").unwrap())
                .unwrap(),
            Observation::Present(meta) if meta.as_meta().is_file()
        ));
        assert_eq!(
            observe_confined_from_fd(&handle, &CanonicalPath::parse("/real/missing").unwrap())
                .unwrap(),
            Observation::Absent
        );
    }

    #[test]
    fn inspect_target_confined_reports_obstructed_ancestor_for_symlink_loop_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();
        let fd = handle.as_raw_fd();

        // 1. Self-referential symlink loop `d -> d`:
        //    `/d` itself is Present(symlink), while descendants report Obstructed("/d") with ZERO ELOOP.
        std::os::unix::fs::symlink("d", root.join("d")).unwrap();
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/d").unwrap()).unwrap(),
            TargetState::Present(st) if st.is_symlink()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/d/x").unwrap()).unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/d").unwrap()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/d/a/b").unwrap()).unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/d").unwrap()
        ));

        // 2. Regular file `f`:
        //    `/f` itself is Present(file), while descendants report Obstructed("/f") with ZERO ENOTDIR.
        fs::write(root.join("f"), b"regular").unwrap();
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/f").unwrap()).unwrap(),
            TargetState::Present(st) if st.is_file()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/f/x").unwrap()).unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/f").unwrap()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/f/a/b").unwrap()).unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/f").unwrap()
        ));

        // 3. Nested symlink and nested regular file under real directory `real`:
        fs::create_dir_all(root.join("real/sub")).unwrap();
        fs::write(root.join("real/file"), b"hello").unwrap();
        std::os::unix::fs::symlink("sub", root.join("real/link")).unwrap();
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::root()).unwrap(),
            TargetState::Present(st) if st.is_dir()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/real/sub").unwrap())
                .unwrap(),
            TargetState::Present(st) if st.is_dir()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/real/file").unwrap())
                .unwrap(),
            TargetState::Present(st) if st.is_file()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(
                fd,
                &CanonicalPath::parse("/real/file/child").unwrap()
            )
            .unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/real/file").unwrap()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/real/link").unwrap())
                .unwrap(),
            TargetState::Present(st) if st.is_symlink()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/real/link/x").unwrap())
                .unwrap(),
            TargetState::Obstructed(anc) if anc == CanonicalPath::parse("/real/link").unwrap()
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(fd, &CanonicalPath::parse("/real/missing").unwrap())
                .unwrap(),
            TargetState::Missing
        ));
        assert!(matches!(
            inspect_target_confined_from_fd(
                fd,
                &CanonicalPath::parse("/missing/deep/path").unwrap()
            )
            .unwrap(),
            TargetState::Missing
        ));
    }

    #[test]
    fn inspect_for_hash_confined_returns_obstructed_for_symlink_loop_and_file_parent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();

        // 1. Self-referential symlink loop `d -> d`:
        //    `/d` itself is Ready(Symlink), while descendants report Obstructed("/d") with ZERO ELOOP.
        std::os::unix::fs::symlink("d", root.join("d")).unwrap();
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/d").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::Ready(meta), false) if meta.is_symlink()
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/d/x").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::Obstructed(anc), false) if anc == CanonicalPath::parse("/d").unwrap()
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/d/a/b").unwrap(),
                None,
                true
            )
            .unwrap(),
            (Inspected::Obstructed(anc), false) if anc == CanonicalPath::parse("/d").unwrap()
        ));

        // 2. Regular file parent `f`:
        //    `/f` hits stat-cache/force_rehash semantics, while `/f/x` reports Obstructed("/f") with ZERO ENOTDIR.
        fs::write(root.join("f"), b"regular").unwrap();
        let cached_f = collect_from_path(&root.join("f")).unwrap().unwrap();
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/f").unwrap(),
                Some(&cached_f),
                false
            )
            .unwrap(),
            (Inspected::Ready(meta), false) if meta == cached_f
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/f").unwrap(),
                Some(&cached_f),
                true
            )
            .unwrap(),
            (Inspected::NeedHash(_), true)
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/f/x").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::Obstructed(anc), false) if anc == CanonicalPath::parse("/f").unwrap()
        ));

        // 3. Real directory `real/file` and missing paths:
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/file"), b"hello").unwrap();
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/real").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::Ready(meta), false) if meta.is_dir()
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/real/file").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::NeedHash(target), false)
                if target.root() == root
                    && target.relative() == &CanonicalPath::parse("/real/file").unwrap()
        ));
        assert!(matches!(
            inspect_for_hash_confined_from_fd(
                &handle,
                &CanonicalPath::parse("/real/missing").unwrap(),
                None,
                false
            )
            .unwrap(),
            (Inspected::Absent, false)
        ));
    }

    #[test]
    fn rooted_fs_remaps_obstructed_ancestors_for_root_and_prefixed_checkouts() {
        let p = |raw: &str| CanonicalPath::parse(raw).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();

        // Populate `root` with a symlink loop `d -> d`, a regular file `f`,
        // and a real directory `sub/file`.
        std::os::unix::fs::symlink("d", root.join("d")).unwrap();
        fs::write(root.join("f"), b"regular").unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/file"), b"hello").unwrap();

        // 1. Rooted at `/` (Master central_root or `/` checkout).
        let at_root = RootedFs::at_handle(&handle);
        assert_eq!(at_root.root(), root);
        assert_eq!(at_root.probe_presence(&p("/d")).unwrap(), PathPresence::Here);
        assert_eq!(at_root.probe_presence(&p("/d/x")).unwrap(), PathPresence::Gone);
        assert!(!at_root.still_present(&p("/d/x")).unwrap());
        assert!(at_root.still_present(&p("/d")).unwrap());
        assert!(at_root.is_live_dir(&p("/sub")).unwrap());
        assert!(!at_root.is_live_dir(&p("/d")).unwrap());
        assert!(!at_root.is_live_dir(&p("/d/x")).unwrap());
        assert_eq!(at_root.observe(&p("/d/x")).unwrap(), Observation::Absent);
        assert!(matches!(
            at_root.inspect_target(&p("/d/x")).unwrap(),
            TargetState::Obstructed(anc) if anc == p("/d")
        ));
        assert!(matches!(
            at_root.inspect_target(&p("/f/a/b")).unwrap(),
            TargetState::Obstructed(anc) if anc == p("/f")
        ));
        assert!(matches!(
            at_root.inspect_for_hash_cached(&p("/d/x"), None).unwrap(),
            Inspected::Obstructed(anc) if anc == p("/d")
        ));
        assert!(matches!(
            at_root.inspect_for_hash(&p("/f/child"), None, true).unwrap(),
            (Inspected::Obstructed(anc), false) if anc == p("/f")
        ));
        assert!(matches!(
            at_root.inspect_for_hash_cached(&p("/sub/file"), None).unwrap(),
            Inspected::NeedHash(target)
                if target.root() == root && target.relative() == &p("/sub/file")
        ));

        // 2. Rooted at central prefix `/src` (prefixed Slave checkout).
        let prefix = p("/src");
        let prefixed = RootedFs::from_handle(&handle, &prefix);
        assert_eq!(prefixed.root(), root);
        assert_eq!(
            prefixed.probe_presence(&p("/src/d")).unwrap(),
            PathPresence::Here
        );
        assert_eq!(
            prefixed.probe_presence(&p("/src/d/x")).unwrap(),
            PathPresence::Gone
        );
        assert!(prefixed.is_live_dir(&p("/src/sub")).unwrap());
        assert!(!prefixed.is_live_dir(&p("/src/d/x")).unwrap());
        assert_eq!(
            prefixed.observe(&p("/src/d/x")).unwrap(),
            Observation::Absent
        );
        assert!(matches!(
            prefixed.inspect_target(&p("/src/d/x")).unwrap(),
            TargetState::Obstructed(anc) if anc == p("/src/d")
        ));
        assert!(matches!(
            prefixed.inspect_target(&p("/src/f/a/b")).unwrap(),
            TargetState::Obstructed(anc) if anc == p("/src/f")
        ));
        assert!(matches!(
            prefixed.inspect_for_hash_cached(&p("/src/d/x"), None).unwrap(),
            Inspected::Obstructed(anc) if anc == p("/src/d")
        ));
        assert!(matches!(
            prefixed.inspect_for_hash(&p("/src/f/child"), None, true).unwrap(),
            (Inspected::Obstructed(anc), false) if anc == p("/src/f")
        ));
        assert!(matches!(
            prefixed.inspect_for_hash_cached(&p("/src/sub/file"), None).unwrap(),
            Inspected::NeedHash(target)
                if target.root() == root && target.relative() == &p("/sub/file")
        ));

        // Out-of-prefix path returns RootedFsError::Path(PathError::EscapesRoot).
        assert!(matches!(
            prefixed.inspect_target(&p("/other/d/x")),
            Err(RootedFsError::Path(PathError::EscapesRoot))
        ));
    }

    #[test]
    fn read_dir_names_and_observe_complete_distinguish_missing_obstructed_special_and_unreadable() {
        let p = |raw: &str| CanonicalPath::parse(raw).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = RootHandle::open(root).unwrap();

        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/file.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("file.txt", root.join("sub/link")).unwrap();
        let fifo = root.join("sub/pipe");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

        let prefix = p("/src");
        let prefixed = RootedFs::from_handle(&handle, &prefix);

        // DirectoryListing: Entries, Missing, Obstructed (remapped).
        let DirectoryListing::Entries(mut names) =
            prefixed.read_dir_names(&p("/src/sub"), false).unwrap()
        else {
            panic!("expected Entries for /src/sub");
        };
        names.sort();
        assert_eq!(names, vec!["file.txt", "link", "pipe"]);
        assert_eq!(
            prefixed.read_dir_names(&p("/src/missing"), false).unwrap(),
            DirectoryListing::Missing
        );
        assert_eq!(
            prefixed
                .read_dir_names(&p("/src/sub/file.txt"), false)
                .unwrap(),
            DirectoryListing::Obstructed(p("/src/sub/file.txt"))
        );
        assert_eq!(
            prefixed.read_dir_names(&p("/src/sub/link"), false).unwrap(),
            DirectoryListing::Obstructed(p("/src/sub/link"))
        );

        // CompleteObservation: Present (dir/file/symlink), Absent, Obstructed, Special (FIFO).
        assert!(matches!(
            prefixed.observe_complete(&p("/src/sub")).unwrap(),
            CompleteObservation::Present(v) if v.is_dir()
        ));
        assert!(matches!(
            prefixed.observe_complete(&p("/src/sub/file.txt")).unwrap(),
            CompleteObservation::Present(v) if v.as_meta().is_file()
        ));
        assert!(matches!(
            prefixed.observe_complete(&p("/src/sub/link")).unwrap(),
            CompleteObservation::Present(v) if v.as_meta().is_symlink()
        ));
        assert_eq!(
            prefixed.observe_complete(&p("/src/sub/missing")).unwrap(),
            CompleteObservation::Absent
        );
        assert_eq!(
            prefixed
                .observe_complete(&p("/src/sub/file.txt/child"))
                .unwrap(),
            CompleteObservation::Obstructed(p("/src/sub/file.txt"))
        );
        assert_eq!(
            prefixed.observe_complete(&p("/src/sub/pipe")).unwrap(),
            CompleteObservation::Special
        );

        // Unreadable directory and unreadable regular file (skipped when running as root).
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;

            let locked_dir = root.join("locked_dir");
            fs::create_dir(&locked_dir).unwrap();
            fs::write(locked_dir.join("inside.txt"), b"secret").unwrap();
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

            let locked_file = root.join("sub/locked.txt");
            fs::write(&locked_file, b"cant-read").unwrap();
            fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();

            assert_eq!(
                prefixed
                    .read_dir_names(&p("/src/locked_dir"), false)
                    .unwrap(),
                DirectoryListing::Unreadable
            );
            assert_eq!(
                prefixed
                    .observe_complete(&p("/src/locked_dir/inside.txt"))
                    .unwrap(),
                CompleteObservation::Unreadable
            );
            // chmod 000 regular file MUST be Unreadable, NEVER Special!
            assert_eq!(
                prefixed
                    .observe_complete(&p("/src/sub/locked.txt"))
                    .unwrap(),
                CompleteObservation::Unreadable
            );

            // Restore permissions so tempdir cleanup succeeds.
            let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644));
        }
    }
}
