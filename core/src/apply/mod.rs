mod displacement;
mod filesystem;
mod recovery;
mod rollback;
mod sidecar;
mod staging;
mod transaction;

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hash::FileNode;
use crate::meta::{
    self, DirMetadata, FileMetadata, Observation, RegularFileMetadata, SymlinkMetadata,
    VerifiedMetadata,
};
#[cfg(test)]
use crate::path::CanonicalPath;
use crate::storage::RedbStoreError;

pub use displacement::DisplacedEntry;
pub(crate) use displacement::DisplacedDisposition;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use displacement::write_test_displaced_record_v2;

pub use filesystem::remove_trash;
pub(crate) use filesystem::{
    DirSyncBatch, StableStatObservation, StatSnapshot, fchmod_fd_or_proc,
    observe_path_once_stable_with_stat, open_nofollow_nonblock, rename_in_root, walk_raw_dir_tree,
    widen_dir_in_root,
};
#[cfg(test)]
pub(crate) use filesystem::file_time;

#[cfg(test)]
use recovery::{prepare_root, prepare_slave_root};
pub(crate) use recovery::{
    PreparedRoot, RootRole, prepare_opened_root_with_store, prepare_root_with_handle,
    prepare_root_with_store, prepare_slave_root_with_store,
};

pub(crate) use sidecar::write_sidecar_hashed;

pub use staging::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, BulkJobId, BulkStage, VerifiedContent,
};
pub(crate) use staging::{ActiveJobGuard, MAX_INLINE_SYMLINK, PendingGen, open_shared_tmp_dir};
#[cfg(test)]
pub(crate) use staging::ApplyBulkOutcomeKind;

pub(crate) use transaction::{
    CommitOutcome, CommittedMutation, InstalledObservation, PreparedMutation, PreparedRename,
    RenameOutcome, TxOutcome, ValidatedMutation, VerifyMetaResult,
    apply_verified_file_meta_in_place, verify_regular_file_for_meta,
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

pub(super) fn verify_live_root(root: &meta::RootHandle) -> Result<(), ApplyError> {
    root.verify_live_root().map_err(at(root.display_root()))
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
    /// Directory pinned to an exact `(dev, ino)` identity and permission bits
    /// (`mode & 0o7777`). Rejects a directory substituted with a different
    /// inode even when its permission bits are identical.
    DirExact { mode: u32, dev: u64, ino: u64 },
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
        matches!(self, Self::Dir { .. } | Self::DirExact { .. })
    }

    pub fn matches(&self, observed: &VerifiedMetadata) -> bool {
        match self {
            Self::Exact(want) => match (want, observed.as_meta()) {
                (FileMetadata::File(w), FileMetadata::File(o)) => w == o,
                (FileMetadata::Symlink(w), FileMetadata::Symlink(o)) => w == o,
                (FileMetadata::Dir(w), FileMetadata::Dir(o)) => w.mode() == o.mode(),
                _ => false,
            },
            Self::ExactNode(want) => observed.file_node() == *want,
            Self::Dir { mode } => {
                observed.is_dir() && (observed.mode() & 0o7777) == (*mode & 0o7777)
            }
            // `DirExact` requires live `(dev, ino)` verification via
            // `matches_with_identity`; fail closed if checked without identity.
            Self::DirExact { .. } => false,
        }
    }

    pub(crate) fn matches_with_identity(
        &self,
        observed: &VerifiedMetadata,
        identity: Option<meta::FileIdentity>,
    ) -> bool {
        match self {
            Self::DirExact { mode, dev, ino } => {
                observed.is_dir()
                    && (observed.mode() & 0o7777) == (*mode & 0o7777)
                    && identity == Some(meta::FileIdentity { dev: *dev, ino: *ino })
            }
            _ => self.matches(observed),
        }
    }
}

pub(crate) enum LiveSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
}

pub(crate) enum FileSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
}

pub(crate) enum SymlinkSource<'a> {
    Bytes(&'a [u8]),
    Verified(VerifiedContent),
}

/// Prepared target entry for a filesystem mutation.
///
/// Each variant pairs a kind-specific content source with kind-specific
/// metadata so mismatched entry kinds or source types are unrepresentable at
/// compile time.
pub(crate) enum PreparedEntry<'a> {
    File(FileSource<'a>, RegularFileMetadata),
    Symlink(SymlinkSource<'a>, SymlinkMetadata),
    Dir(DirMetadata),
    MetaOnly(FileMetadata),
}

impl<'a> PreparedEntry<'a> {
    pub(crate) fn from_source(meta: FileMetadata, source: LiveSource<'a>) -> Self {
        match meta {
            FileMetadata::File(file) => {
                let file_source = match source {
                    LiveSource::Bytes(bytes) => FileSource::Bytes(bytes),
                    LiveSource::Verified(verified) => FileSource::Verified(verified),
                };
                Self::File(file_source, file)
            }
            FileMetadata::Symlink(sym) => {
                let sym_source = match source {
                    LiveSource::Bytes(bytes) => SymlinkSource::Bytes(bytes),
                    LiveSource::Verified(verified) => SymlinkSource::Verified(verified),
                };
                Self::Symlink(sym_source, sym)
            }
            FileMetadata::Dir(dir) => Self::Dir(dir),
        }
    }

    pub(crate) fn file_metadata(&self) -> FileMetadata {
        match self {
            Self::File(_, m) => m.into_file_metadata(),
            Self::Symlink(_, m) => m.into_file_metadata(),
            Self::Dir(m) => m.into_file_metadata(),
            Self::MetaOnly(m) => m.clone(),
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

    pub fn as_meta(&self) -> Option<&FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.as_meta()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
    }

    pub fn into_meta(self) -> Option<FileMetadata> {
        match self {
            Self::Present(meta) | Self::NonEmptyDir(meta) => Some(meta.into_inner()),
            Self::Absent | Self::NonDirAncestor | Self::Unreadable => None,
        }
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
        let handle = meta::RootHandle::open(root).map_err(at(root))?;
        let target = meta::RootedTarget::new(handle, path.clone());
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target,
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
            .commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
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
        let handle = meta::RootHandle::open(root).map_err(at(root))?;
        let target = meta::RootedTarget::new(handle, path.clone());
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &target,
            Mutation::ForceRemove { recursive: true },
            DisplacedDisposition::DisposableTrash,
            defer,
        )?
        else {
            unreachable!();
        };
        validated
            .commit_with(|_, _| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_committed()
            .0
            .reclaim()
    }
}
