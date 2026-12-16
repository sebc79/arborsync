mod displacement;
mod filesystem;
mod recovery;
mod rollback;
mod sidecar;
mod staging;
mod transaction;

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, FileNode};
use crate::meta::{self, EntryKind, FileMetadata, Observation, VerifiedMetadata, hash_bytes, hash_file};
use crate::path::{CanonicalPath, confine_host};
use crate::storage::RedbStoreError;

pub use displacement::DisplacedEntry;
pub(crate) use displacement::DisplacedDisposition;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use displacement::write_test_displaced_record_v2;

pub use filesystem::remove_trash;
pub(crate) use filesystem::{
    DirSyncBatch, StableStatObservation, StatSnapshot, observe_path_once_stable_with_stat,
    open_nofollow_nonblock, walk_raw_dir_tree,
};
#[cfg(test)]
pub(crate) use filesystem::file_time;

#[cfg(test)]
use recovery::{prepare_root, prepare_slave_root};
pub(crate) use recovery::{
    RootRole, prepare_root_with_store, prepare_slave_root_with_store,
    recover_and_wipe_tmp_with_store,
};

pub(crate) use sidecar::write_sidecar_hashed;

pub use staging::{ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, BulkStage, VerifiedContent};
pub(crate) use staging::MAX_INLINE_SYMLINK;

pub(crate) use transaction::{
    CommittedMutation, PreparedMutation, PreparedRename, RenameOutcome, TxOutcome,
    ValidatedMutation,
};

#[derive(Debug, thiserror::Error)]
pub enum RollbackError {
    #[error(
        "rollback aborted for {target}: concurrent writer modified target (displaced retained at {retained_displaced:?})"
    )]
    TargetChanged {
        target: PathBuf,
        retained_displaced: Option<PathBuf>,
    },
    #[error("rollback failed for {path}: {source} (displaced retained at {retained_displaced:?})")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
        retained_displaced: Option<PathBuf>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("staged bytes do not hash to the announced content hash")]
    ContentMismatch,
    #[error("staged byte length {got} does not match announced size {want}")]
    SizeMismatch { got: u64, want: u64 },
    #[error("path leaves the checkout root")]
    EscapesRoot,
    #[error("index: {0}")]
    Index(#[from] RedbStoreError),
    #[error(transparent)]
    Rollback(#[from] RollbackError),
}

pub(super) fn host_in_root(root: &Path, path: &CanonicalPath) -> Result<PathBuf, ApplyError> {
    confine_host(root, path).map_err(|_| ApplyError::EscapesRoot)
}

pub(super) fn at(path: &Path) -> impl Fn(io::Error) -> ApplyError + '_ {
    move |source| ApplyError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub(super) fn apply_err_into_io(err: ApplyError) -> io::Error {
    match err {
        ApplyError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    }
}

/// Expected on-disk state for a conditional filesystem mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectedEntry {
    /// Regular file or symlink: must match kind, size, mtime, permission bits,
    /// and verified BLAKE3 content hash.
    Exact(FileMetadata),
    /// Exact match against a [`FileNode`] hash.
    #[allow(dead_code)]
    ExactNode(FileNode),
    /// Directory: POSIX mutates a directory's mtime whenever children are added
    /// or removed, so disk validation checks entry kind and permission bits
    /// (plus actual emptiness on destructive removal / type change).
    Dir { mode: u32 },
}

impl ExpectedEntry {
    pub fn from_meta(meta: &FileMetadata) -> Self {
        if meta.is_dir() {
            Self::Dir { mode: meta.mode() }
        } else {
            Self::Exact(meta.clone())
        }
    }

    pub fn expects_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    pub fn matches(&self, observed: &VerifiedMetadata) -> bool {
        match self {
            Self::Exact(want) => match (want, observed.as_meta()) {
                (
                    FileMetadata::File {
                        size: w_size,
                        mtime_ns: w_mtime,
                        mode: w_mode,
                        content_hash: w_hash,
                    },
                    FileMetadata::File {
                        size: o_size,
                        mtime_ns: o_mtime,
                        mode: o_mode,
                        content_hash: o_hash,
                    },
                ) => {
                    w_size == o_size
                        && w_mtime == o_mtime
                        && (w_mode & 0o7777) == (o_mode & 0o7777)
                        && w_hash == o_hash
                }
                (
                    FileMetadata::Symlink {
                        size: w_size,
                        mtime_ns: w_mtime,
                        content_hash: w_hash,
                        ..
                    },
                    FileMetadata::Symlink {
                        size: o_size,
                        mtime_ns: o_mtime,
                        content_hash: o_hash,
                        ..
                    },
                ) => w_size == o_size && w_mtime == o_mtime && w_hash == o_hash,
                (FileMetadata::Dir { mode: w_mode, .. }, FileMetadata::Dir { mode: o_mode, .. }) => {
                    (w_mode & 0o7777) == (o_mode & 0o7777)
                }
                _ => false,
            },
            Self::ExactNode(want) => observed.file_node() == *want,
            Self::Dir { mode } => {
                observed.is_dir() && (observed.mode() & 0o7777) == (*mode & 0o7777)
            }
        }
    }
}

pub(crate) enum LiveSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
    HostFile(&'a Path),
    SymlinkTarget(&'a OsStr),
}

/// Prepared target entry for a filesystem mutation.
pub(crate) enum PreparedEntry<'a> {
    File(LiveSource<'a>, FileMetadata),
    Symlink(LiveSource<'a>, FileMetadata),
    Dir(FileMetadata),
    MetaOnly(FileMetadata),
}

impl<'a> PreparedEntry<'a> {
    pub(crate) fn from_source(meta: FileMetadata, source: LiveSource<'a>) -> Self {
        match meta.kind() {
            EntryKind::File => Self::File(source, meta),
            EntryKind::Symlink => Self::Symlink(source, meta),
            EntryKind::Dir => Self::Dir(meta),
        }
    }

    pub(crate) fn meta(&self) -> &FileMetadata {
        match self {
            Self::File(_, m) | Self::Symlink(_, m) | Self::Dir(m) | Self::MetaOnly(m) => m,
        }
    }
}

/// Conditional or authoritative filesystem mutation executed through
/// [`PreparedMutation`].
pub(crate) enum Mutation<'a> {
    /// Conditional create: succeeds only if nothing exists at `path` on disk
    /// and all ancestors are directories. Uses atomic no-replace primitives.
    Create(PreparedEntry<'a>),
    /// Conditional replace: succeeds only if `path` currently matches `expected`
    /// on disk (and, when replacing a directory with a non-directory, that
    /// directory is empty on disk). Preserves the displaced entry until validated
    /// and committed.
    Replace {
        expected: ExpectedEntry,
        new: PreparedEntry<'a>,
    },
    /// Conditional remove: succeeds only if `path` currently matches `expected`
    /// on disk (and, for directories, is empty via atomic `rmdir`).
    Remove { expected: ExpectedEntry },
    /// Authoritative install (slave apply or master recovery). Displaces any
    /// pre-existing entry into [`transaction::ValidatedMutation::displaced`] so
    /// callers can inspect and sidecar the exact displaced entry before committing.
    ForceInstall(PreparedEntry<'a>),
    /// Authoritative remove (slave delete or master recovery delete). Moves any
    /// existing entry into [`transaction::ValidatedMutation::displaced`] (or fails
    /// with `Diverged(NonEmptyDir)` when `recursive == false` and the directory is
    /// non-empty).
    ForceRemove { recursive: bool },
}

/// Verified disk state observed when a conditional mutation detects divergence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedEntry {
    Absent,
    Present(VerifiedMetadata),
    NonEmptyDir(VerifiedMetadata),
    NonDirAncestor,
    Unreadable,
}

impl ObservedEntry {
    pub fn from_observation(obs: Observation) -> Self {
        match obs {
            Observation::Absent => Self::Absent,
            Observation::Present(meta) => Self::Present(meta),
            Observation::Unreadable => Self::Unreadable,
        }
    }

    pub fn into_meta(self) -> Option<FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.into_inner()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
    }
}

/// True when the live file or symlink target hashes to `want`, without
/// reading a regular file into one buffer.
pub fn content_matches(host: &Path, want: ContentHash) -> io::Result<bool> {
    match fs::symlink_metadata(host) {
        Err(err) if meta::is_absent_err(&err) => Ok(false),
        Err(err) => Err(err),
        Ok(md) if md.file_type().is_symlink() => {
            Ok(hash_bytes(fs::read_link(host)?.as_os_str().as_bytes()) == want)
        }
        Ok(md) if md.file_type().is_file() => Ok(hash_file(host)? == want),
        Ok(_) => Ok(false),
    }
}

#[cfg(test)]
pub(super) mod test_helpers {
    use super::*;

    pub(super) fn atomic_put(
        root: &Path,
        path: &CanonicalPath,
        meta: &FileMetadata,
        bytes: &[u8],
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceInstall(PreparedEntry::from_source(
                meta.clone(),
                LiveSource::Bytes(bytes),
            )),
            DisplacedDisposition::DisposableTrash,
            None,
        )?
        else {
            unreachable!();
        };
        validated
            .commit_with(|_| Ok::<_, ()>(()))
            .unwrap()
            .0
            .reclaim()
    }

    pub(super) fn replace_live(
        root: &Path,
        path: &CanonicalPath,
        new: &FileMetadata,
        body: &[u8],
        _previous: Option<&FileMetadata>,
    ) -> Result<(), ApplyError> {
        atomic_put(root, path, new, body)
    }

    pub(super) fn remove_live(
        root: &Path,
        path: &CanonicalPath,
        defer: Option<&mut DirSyncBatch>,
    ) -> Result<(), ApplyError> {
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            root,
            path,
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            defer,
        )?
        else {
            unreachable!();
        };
        validated
            .commit_with(|_| Ok::<_, ()>(()))
            .unwrap()
            .0
            .reclaim()
    }
}
