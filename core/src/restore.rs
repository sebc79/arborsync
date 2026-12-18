use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::apply;
use crate::index::{self, LastSynced, LeafChange};
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{
    CanonicalPath, PathError, canonical_to_host, local_paths_overlap, resolve_existing_ancestor,
};
use crate::recovery::{EpochId, MasterRecoveryMark, SealedEpoch, unix_now};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreAction {
    Copy,
    Replace,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreChange {
    pub path: CanonicalPath,
    pub action: RestoreAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub prefix: CanonicalPath,
    pub generation: u64,
    pub copied: u64,
    pub replaced: u64,
    pub deleted: u64,
    pub already_matched: bool,
}

impl RestoreOutcome {
    pub fn summary(&self) -> String {
        let lead = if self.already_matched {
            format!("{} already matches", self.prefix.as_str())
        } else {
            format!("restored {}", self.prefix.as_str())
        };
        format!(
            "{lead} at generation {}, copied {}, replaced {}, deleted {}",
            self.generation, self.copied, self.replaced, self.deleted
        )
    }
}

#[derive(Debug, Error)]
pub enum RestoreError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Apply(#[from] apply::ApplyError),
    #[error("index: {0}")]
    Index(#[from] RedbStoreError),
    #[error("source {} is not a directory", .0.display())]
    SourceNotDirectory(PathBuf),
    #[error("source {} overlaps restore target {}", source_dir.display(), target.display())]
    SourceOverlapsTarget {
        source_dir: PathBuf,
        target: PathBuf,
    },
}

impl From<meta::RootedFsError> for RestoreError {
    fn from(err: meta::RootedFsError) -> Self {
        match err {
            meta::RootedFsError::Io { path, source } => io_at(&path, source),
            meta::RootedFsError::Path(err) => Self::Path(err),
        }
    }
}

fn io_at(path: &Path, source: io::Error) -> RestoreError {
    RestoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Shared file-descriptor budget across restore pre-staging, directory sync
/// batching, and spillable directory-widening stacks.
///
/// Keeping the aggregate cap at 12 descriptors leaves generous headroom under a
/// 64-descriptor soft `RLIMIT_NOFILE` limit alongside stdio, redb, pinned root
/// handles, and transient `openat` descriptors.
#[derive(Clone, Copy, Debug)]
struct DescriptorBudget {
    max_prestage_fds: usize,
    max_sync_fds: usize,
    max_widen_fds: usize,
}

impl DescriptorBudget {
    const RESTORE_DEFAULT: Self = Self {
        max_prestage_fds: 4,
        max_sync_fds: 4,
        max_widen_fds: 4,
    };
}

/// Canonical restore equivalence covering ALL synchronized Merkle attributes
/// (`kind`, `size`, `content_hash`, `mode`, `mtime_ns`). Used identically
/// across planning (`RestorePlan::build`), live destination verification
/// (`VerifiedDestinationManifest::verify`), and `already_matched` checks.
fn restore_entry_matches(actual: &FileMetadata, expected: &FileMetadata) -> bool {
    actual == expected
}

/// Compare `source` with the central tree under `prefix`. `source` is that prefix.
pub fn plan_prefix(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<Vec<RestoreChange>, RestoreError> {
    Ok(RestoreContext::collect(central_root, source, prefix)?
        .plan()
        .changes)
}

/// What `restore` would change that a slave holding `source` would otherwise pull.
pub fn pretend_lines(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<Vec<String>, RestoreError> {
    Ok(RestoreContext::collect(central_root, source, prefix)?.pretend_lines())
}

fn require_source_dir(source: &Path) -> Result<(), RestoreError> {
    if !fs::symlink_metadata(source)
        .map_err(|err| io_at(source, err))?
        .is_dir()
    {
        return Err(RestoreError::SourceNotDirectory(source.to_path_buf()));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedDirectory {
    identity: meta::FileIdentity,
    mode: u32,
}

/// Verified complete manifest of a restore tree. Private construction ensures
/// restore planning, pretend, and apply paths can never operate on a partial
/// walk that silently dropped unreadable directories or files, and requires a
/// trusted rooted [`meta::RootedFs`] anchored at the pinned [`meta::RootHandle`]
/// so intermediate symlinks along `prefix` can never be followed before
/// descriptor-relative confinement begins.
struct CompleteManifest {
    entries: BTreeMap<CanonicalPath, FileMetadata>,
    dir_identities: BTreeMap<CanonicalPath, meta::FileIdentity>,
}

impl CompleteManifest {
    fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
            dir_identities: BTreeMap::new(),
        }
    }

    fn collect(
        rooted: meta::RootedFs<'_>,
        prefix: &CanonicalPath,
        allow_missing_prefix: bool,
    ) -> Result<Self, RestoreError> {
        let mut entries = BTreeMap::new();
        let mut dir_identities = BTreeMap::new();
        let host = rooted.display_path(prefix)?;
        let (root_meta, root_identity) = match rooted.observe_complete_with_identity(prefix) {
            Ok((meta::CompleteObservation::Present(v), id)) => (v.into_inner(), id),
            Ok((meta::CompleteObservation::Absent, _)) if allow_missing_prefix => {
                return Ok(Self::empty());
            }
            Ok((meta::CompleteObservation::Absent, _)) => {
                return Err(io_at(
                    &host,
                    io::Error::new(io::ErrorKind::NotFound, "restore source missing"),
                ));
            }
            Ok((meta::CompleteObservation::Unreadable, _)) => {
                return Err(io_at(
                    &host,
                    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
                ));
            }
            Ok((meta::CompleteObservation::Obstructed(anc), _)) => {
                let anc_host = rooted.display_path(&anc)?;
                return Err(io_at(
                    &anc_host,
                    io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!("restore prefix obstructed at {}", anc.as_str()),
                    ),
                ));
            }
            Ok((meta::CompleteObservation::Special, _)) => {
                if !allow_missing_prefix {
                    return Err(RestoreError::SourceNotDirectory(host));
                }
                return Err(io_at(
                    &host,
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "restore root is a special file",
                    ),
                ));
            }
            Err(meta::RootedFsError::Io { path, source }) => return Err(io_at(&path, source)),
            Err(meta::RootedFsError::Path(err)) => return Err(RestoreError::from(err)),
        };
        let is_dir = root_meta.is_dir();
        if is_dir {
            let id = root_identity.expect("Present directory observation always has FileIdentity");
            dir_identities.insert(prefix.clone(), id);
        }
        entries.insert(prefix.clone(), root_meta);
        if is_dir {
            crate::crawl::walk_children(
                rooted,
                prefix,
                prefix.as_str() == "/",
                false,
                false,
                io_at,
                RestoreError::from,
                |child| {
                    let child_host = rooted.display_path(&child)?;
                    let (meta, child_identity) =
                        match rooted.observe_complete_with_identity(&child) {
                            Ok((meta::CompleteObservation::Present(v), id)) => {
                                (v.into_inner(), id)
                            }
                            Ok((meta::CompleteObservation::Special, _)) => return Ok(false),
                            Ok((meta::CompleteObservation::Unreadable, _)) => {
                                return Err(io_at(
                                    &child_host,
                                    io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        "permission denied",
                                    ),
                                ));
                            }
                            Ok((meta::CompleteObservation::Absent, _)) => {
                                return Err(io_at(
                                    &child_host,
                                    io::Error::new(
                                        io::ErrorKind::NotFound,
                                        "entry vanished during restore manifest collection",
                                    ),
                                ));
                            }
                            Ok((meta::CompleteObservation::Obstructed(anc), _)) => {
                                let anc_host = rooted.display_path(&anc)?;
                                return Err(io_at(
                                    &anc_host,
                                    io::Error::new(
                                        io::ErrorKind::NotADirectory,
                                        format!(
                                            "entry obstructed at {} during restore manifest collection",
                                            anc.as_str()
                                        ),
                                    ),
                                ));
                            }
                            Err(meta::RootedFsError::Io { path, source }) => {
                                return Err(io_at(&path, source));
                            }
                            Err(meta::RootedFsError::Path(err)) => {
                                return Err(RestoreError::from(err));
                            }
                        };
                    let descend = meta.is_dir();
                    if descend {
                        let id = child_identity
                            .expect("Present directory observation always has FileIdentity");
                        dir_identities.insert(child.clone(), id);
                    }
                    entries.insert(child, meta);
                    Ok(descend)
                },
            )?;
        }
        Ok(Self {
            entries,
            dir_identities,
        })
    }

    fn entries(&self) -> &BTreeMap<CanonicalPath, FileMetadata> {
        &self.entries
    }

    fn get(&self, path: &CanonicalPath) -> Option<&FileMetadata> {
        self.entries.get(path)
    }

    fn dir_identity(&self, path: &CanonicalPath) -> Option<meta::FileIdentity> {
        self.dir_identities.get(path).copied()
    }

    fn expected_dir(&self, path: &CanonicalPath) -> Option<ExpectedDirectory> {
        let dir = self.entries.get(path)?.as_dir()?;
        let identity = self.dir_identity(path)?;
        Some(ExpectedDirectory {
            identity,
            mode: dir.mode(),
        })
    }

    fn keys(&self) -> std::collections::btree_map::Keys<'_, CanonicalPath, FileMetadata> {
        self.entries.keys()
    }

    fn iter(&self) -> std::collections::btree_map::Iter<'_, CanonicalPath, FileMetadata> {
        self.entries.iter()
    }

    fn contains_key(&self, path: &CanonicalPath) -> bool {
        self.entries.contains_key(path)
    }

    fn into_entries(self) -> BTreeMap<CanonicalPath, FileMetadata> {
        self.entries
    }
}

mod verified_manifest {
    use std::cmp::Ordering;
    use std::collections::BTreeMap;
    use std::io;

    use crate::hash::DirNode;
    use crate::index;
    use crate::meta::{self, FileMetadata};
    use crate::path::CanonicalPath;

    use super::{CompleteManifest, RestoreError, io_at, restore_entry_matches};

    /// Complete, descriptor-confined, cryptographically re-verified live
    /// manifest of the restore destination under `prefix`.
    ///
    /// Private construction guarantees that `commit_manifest` and epoch
    /// sealing can ONLY accept a destination tree whose live entries (both
    /// newly installed and retained) have been freshly hashed and proven to
    /// match `expected_source` on every synchronized attribute (`kind`,
    /// `size`, `content_hash`, `mode`, `mtime_ns`) with zero missing,
    /// mutated, or unexpected entries.
    pub(super) struct VerifiedDestinationManifest {
        entries: BTreeMap<CanonicalPath, FileMetadata>,
        verified_root: DirNode,
    }

    impl VerifiedDestinationManifest {
        pub(super) fn verify(
            central_fs: meta::RootedFs<'_>,
            prefix: &CanonicalPath,
            expected_source: &CompleteManifest,
        ) -> Result<Self, RestoreError> {
            central_fs.ensure_live_root()?;
            let live_dest = CompleteManifest::collect(central_fs, prefix, false)?;

            // Single ordered lockstep walk over both `BTreeMap`s verifying exact
            // path membership and canonical metadata/content equivalence.
            let mut exp_iter = expected_source.iter().peekable();
            let mut act_iter = live_dest.iter().peekable();
            loop {
                match (exp_iter.peek(), act_iter.peek()) {
                    (None, None) => break,
                    (None, Some(&(act_path, _))) => {
                        let host = central_fs.display_path(act_path)?;
                        return Err(io_at(
                            &host,
                            io::Error::other(
                                "unexpected entry appeared in restore destination before sealing",
                            ),
                        ));
                    }
                    (Some(&(exp_path, _)), None) => {
                        let host = central_fs.display_path(exp_path)?;
                        return Err(io_at(
                            &host,
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "expected restore destination entry missing before sealing",
                            ),
                        ));
                    }
                    (Some(&(exp_path, exp_meta)), Some(&(act_path, act_meta))) => {
                        match exp_path.cmp(act_path) {
                            Ordering::Greater => {
                                let host = central_fs.display_path(act_path)?;
                                return Err(io_at(
                                    &host,
                                    io::Error::other(
                                        "unexpected entry appeared in restore destination before sealing",
                                    ),
                                ));
                            }
                            Ordering::Less => {
                                let host = central_fs.display_path(exp_path)?;
                                return Err(io_at(
                                    &host,
                                    io::Error::new(
                                        io::ErrorKind::NotFound,
                                        "expected restore destination entry missing before sealing",
                                    ),
                                ));
                            }
                            Ordering::Equal => {
                                if !restore_entry_matches(act_meta, exp_meta) {
                                    let host = central_fs.display_path(exp_path)?;
                                    return Err(io_at(
                                        &host,
                                        io::Error::other(
                                            "restore destination metadata or content diverged from manifest before sealing",
                                        ),
                                    ));
                                }
                                exp_iter.next();
                                act_iter.next();
                            }
                        }
                    }
                }
            }

            let verified_root = index::manifest_dir_node(prefix, live_dest.entries());
            let expected_root = index::manifest_dir_node(prefix, expected_source.entries());
            debug_assert_eq!(
                verified_root, expected_root,
                "verified live destination manifest must match expected source Merkle root"
            );
            if verified_root != expected_root {
                let host = central_fs.display_path(prefix)?;
                return Err(io_at(
                    &host,
                    io::Error::other(
                        "restore destination Merkle root diverged from manifest before sealing",
                    ),
                ));
            }

            Ok(Self {
                entries: live_dest.into_entries(),
                verified_root,
            })
        }

        #[cfg(test)]
        pub(super) fn from_test_entries(
            prefix: &CanonicalPath,
            entries: BTreeMap<CanonicalPath, FileMetadata>,
        ) -> Self {
            let verified_root = index::manifest_dir_node(prefix, &entries);
            Self {
                entries,
                verified_root,
            }
        }

        pub(super) fn verified_root(&self) -> DirNode {
            self.verified_root
        }

        pub(super) fn contains_key(&self, path: &CanonicalPath) -> bool {
            self.entries.contains_key(path)
        }

        pub(super) fn iter(
            &self,
        ) -> std::collections::btree_map::Iter<'_, CanonicalPath, FileMetadata> {
            self.entries.iter()
        }
    }
}

use verified_manifest::VerifiedDestinationManifest;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlannedLeaf {
    Install,
    Retain,
    Delete,
}

/// Typed restore execution plan derived solely from verified complete
/// manifests of `source` and `central`, modeling every entry explicitly as
/// `Install`, `Retain`, or `Delete`.
struct RestorePlan {
    changes: Vec<RestoreChange>,
    planned: BTreeMap<CanonicalPath, PlannedLeaf>,
    writes: Vec<CanonicalPath>,
    copied: u64,
    replaced: u64,
    deleted: u64,
}

impl RestorePlan {
    fn build(source_manifest: &CompleteManifest, central_manifest: &CompleteManifest) -> Self {
        let mut changes = Vec::new();
        let mut planned = BTreeMap::new();
        let mut writes = Vec::new();
        let mut copied = 0u64;
        let mut replaced = 0u64;
        let mut deleted = 0u64;

        for (path, meta) in source_manifest.iter() {
            match central_manifest.get(path) {
                None => {
                    copied += 1;
                    changes.push(RestoreChange {
                        path: path.clone(),
                        action: RestoreAction::Copy,
                    });
                    writes.push(path.clone());
                    planned.insert(path.clone(), PlannedLeaf::Install);
                }
                Some(live) if !restore_entry_matches(live, meta) => {
                    replaced += 1;
                    changes.push(RestoreChange {
                        path: path.clone(),
                        action: RestoreAction::Replace,
                    });
                    writes.push(path.clone());
                    planned.insert(path.clone(), PlannedLeaf::Install);
                }
                Some(_) => {
                    planned.insert(path.clone(), PlannedLeaf::Retain);
                }
            }
        }

        for path in central_manifest.keys() {
            if !source_manifest.contains_key(path) {
                deleted += 1;
                changes.push(RestoreChange {
                    path: path.clone(),
                    action: RestoreAction::Delete,
                });
                planned.insert(path.clone(), PlannedLeaf::Delete);
            }
        }

        changes.sort_by(|left, right| left.path.cmp(&right.path));
        writes.sort_by(|a, b| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));

        Self {
            changes,
            planned,
            writes,
            copied,
            replaced,
            deleted,
        }
    }
}

/// Capability-backed restore destination state captured once at `collect()`
/// time so neither an existing nor a missing `central_root` can ever be
/// redirected via post-collect symlink substitution or path-based `create_dir_all`.
enum RestoreDestination {
    Existing(meta::RootHandle),
    Missing {
        /// Pinned capability for the deepest existing directory ancestor of
        /// `central_root`.
        parent: meta::RootHandle,
        /// Relative directory components below `parent` to create strictly via
        /// `mkdirat` + `openat(..., O_NOFOLLOW | O_DIRECTORY)`.
        remaining: Vec<String>,
        /// Full display path of `central_root`.
        central_root: PathBuf,
    },
}

impl RestoreDestination {
    fn capture(central_root: &Path) -> Result<Self, RestoreError> {
        match meta::RootHandle::open(central_root) {
            Ok(handle) => Ok(Self::Existing(handle)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Reject a dangling symlink occupying `central_root`.
                if fs::symlink_metadata(central_root).is_ok() {
                    return Err(io_at(central_root, err));
                }
                let abs_root = if central_root.is_absolute() {
                    central_root.to_path_buf()
                } else {
                    std::env::current_dir()
                        .map_err(|e| io_at(central_root, e))?
                        .join(central_root)
                };
                let mut remaining = Vec::new();
                let mut cur = abs_root.as_path();
                let parent = loop {
                    let mut comps = cur.components();
                    let Some(last) = comps.next_back() else {
                        return Err(io_at(
                            central_root,
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "restore destination has no existing ancestor directory",
                            ),
                        ));
                    };
                    match last {
                        Component::Normal(os_name) => {
                            let name = os_name.to_str().ok_or_else(|| {
                                io_at(
                                    cur,
                                    io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "non-UTF-8 component in missing restore destination",
                                    ),
                                )
                            })?;
                            remaining.push(name.to_string());
                            cur = comps.as_path();
                        }
                        Component::CurDir => {
                            cur = comps.as_path();
                            continue;
                        }
                        Component::ParentDir => {
                            return Err(io_at(
                                cur,
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "parent traversal '..' is not allowed in missing restore destination",
                                ),
                            ));
                        }
                        Component::RootDir | Component::Prefix(_) => {
                            break meta::RootHandle::open(cur).map_err(|e| io_at(cur, e))?;
                        }
                    }
                    if cur.as_os_str().is_empty() {
                        return Err(io_at(
                            central_root,
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "restore destination has no existing ancestor directory",
                            ),
                        ));
                    }
                    match fs::symlink_metadata(cur) {
                        Ok(_) => {
                            break meta::RootHandle::open(cur).map_err(|e| io_at(cur, e))?;
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(io_at(cur, e)),
                    }
                };
                remaining.reverse();
                if remaining.is_empty() {
                    return Err(io_at(central_root, err));
                }
                Ok(Self::Missing {
                    parent,
                    remaining,
                    central_root: central_root.to_path_buf(),
                })
            }
            Err(err) => Err(io_at(central_root, err)),
        }
    }

    fn central_root(&self) -> &Path {
        match self {
            Self::Existing(handle) => handle.display_root(),
            Self::Missing { central_root, .. } => central_root,
        }
    }

    fn materialize(self, store: &RedbStorage) -> Result<meta::RootHandle, RestoreError> {
        match self {
            Self::Existing(handle) => {
                handle
                    .verify_live_root()
                    .map_err(|err| io_at(handle.display_root(), err))?;
                Ok(handle)
            }
            Self::Missing {
                parent,
                remaining,
                central_root,
            } => {
                parent
                    .verify_live_root()
                    .map_err(|err| io_at(parent.display_root(), err))?;
                let mut cur_fd = parent
                    .dup_root_fd()
                    .map_err(|err| io_at(parent.display_root(), err))?;
                let mut cur_display = parent.display_root().to_path_buf();
                for comp in remaining {
                    let parent_display = cur_display.clone();
                    cur_display.push(&comp);
                    let c_comp = meta::c_string_from_bytes(comp.as_bytes())
                        .map_err(|err| io_at(&cur_display, err))?;
                    if unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), 0o755) } < 0 {
                        return Err(io_at(&cur_display, io::Error::last_os_error()));
                    }
                    let next_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            c_comp.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if next_raw < 0 {
                        return Err(io_at(&cur_display, io::Error::last_os_error()));
                    }
                    let next_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                    if unsafe { libc::fsync(cur_fd.as_raw_fd()) } < 0 {
                        let err = io::Error::last_os_error();
                        if !matches!(
                            err.raw_os_error(),
                            Some(libc::EINVAL | libc::EBADF | libc::EROFS)
                        ) {
                            return Err(io_at(&parent_display, err));
                        }
                    }
                    cur_fd = next_fd;
                }
                let handle = meta::RootHandle::from_owned_fd(cur_fd, central_root.clone())
                    .map_err(|err| io_at(&central_root, err))?;
                handle
                    .verify_live_root()
                    .map_err(|err| io_at(&central_root, err))?;
                apply::prepare_root_with_handle(&handle, apply::RootRole::Master, Some(store))?;
                Ok(handle)
            }
        }
    }
}

/// Anchored restore session context holding pinned capability handles for
/// `source` and `destination` along with their complete manifests collected
/// strictly through those handles.
struct RestoreContext {
    prefix: CanonicalPath,
    source_handle: meta::RootHandle,
    destination: RestoreDestination,
    source_manifest: CompleteManifest,
    central_manifest: CompleteManifest,
}

impl RestoreContext {
    fn collect(
        central_root: &Path,
        source: &Path,
        prefix: &CanonicalPath,
    ) -> Result<Self, RestoreError> {
        require_source_dir(source)?;
        let source_handle = meta::RootHandle::open(source).map_err(|err| io_at(source, err))?;
        let source_fs = meta::RootedFs::from_handle(&source_handle, prefix);
        let source_manifest = CompleteManifest::collect(source_fs, prefix, false)?;

        let destination = RestoreDestination::capture(central_root)?;
        let central_manifest = match &destination {
            RestoreDestination::Existing(handle) => {
                CompleteManifest::collect(meta::RootedFs::at_handle(handle), prefix, true)?
            }
            RestoreDestination::Missing { .. } => CompleteManifest::empty(),
        };

        Ok(Self {
            prefix: prefix.clone(),
            source_handle,
            destination,
            source_manifest,
            central_manifest,
        })
    }

    fn plan(&self) -> RestorePlan {
        RestorePlan::build(&self.source_manifest, &self.central_manifest)
    }

    fn pretend_lines(&self) -> Vec<String> {
        let paths: BTreeSet<&CanonicalPath> = self
            .source_manifest
            .keys()
            .chain(self.central_manifest.keys())
            .collect();
        paths
            .into_iter()
            .filter_map(|path| {
                match (
                    self.source_manifest.get(path),
                    self.central_manifest.get(path),
                ) {
                    (None, Some(_)) => Some(format!("delete {}", path.as_str())),
                    (Some(src), Some(live))
                        if !(src.is_dir() && live.is_dir())
                            && file_node(src) != file_node(live) =>
                    {
                        Some(format!("replace {}", path.as_str()))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    fn execute(self, store: &RedbStorage) -> Result<RestoreOutcome, RestoreError> {
        let plan = self.plan();
        let Self {
            prefix,
            source_handle,
            destination,
            source_manifest,
            central_manifest,
        } = self;
        let walk_node = index::manifest_dir_node(&prefix, source_manifest.entries());
        let mark = store.recovery_mark(&prefix)?;
        let indexed_node = store.get_dir_node(&CheckoutId::master(), &prefix)?;

        if let Some(MasterRecoveryMark::Sealed(sealed)) = &mark {
            if sealed.sealed_root == Some(walk_node.into())
                && plan.changes.is_empty()
                && indexed_node == Some(walk_node)
            {
                let RestoreDestination::Existing(ref handle) = destination else {
                    return Err(io_at(
                        destination.central_root(),
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "sealed restore destination is missing",
                        ),
                    ));
                };
                let verified = VerifiedDestinationManifest::verify(
                    meta::RootedFs::at_handle(handle),
                    &prefix,
                    &source_manifest,
                )?;
                if verified.verified_root() != walk_node {
                    return Err(io_at(
                        handle.display_root(),
                        io::Error::other(
                            "restore destination metadata diverged from sealed manifest before returning already_matched",
                        ),
                    ));
                }
                return Ok(RestoreOutcome {
                    prefix,
                    generation: sealed.seq,
                    copied: plan.copied,
                    replaced: plan.replaced,
                    deleted: plan.deleted,
                    already_matched: true,
                });
            }
        }

        let budget = DescriptorBudget::RESTORE_DEFAULT;
        let central_handle = destination.materialize(store)?;

        // Pre-materialize and verify ALL required source content into
        // destination `.arborsync-tmp` via the pinned `source_handle` BEFORE
        // allocating `Replacing` or running any destructive central deletes.
        let source_fs = meta::RootedFs::from_handle(&source_handle, &prefix);
        source_fs.ensure_live_root()?;
        let mut pre_staged: BTreeMap<CanonicalPath, apply::VerifiedContent> = BTreeMap::new();
        let has_content_writes = plan.writes.iter().any(|path| {
            source_manifest
                .get(path)
                .is_some_and(|meta| !meta.is_dir())
        });
        if has_content_writes {
            let (tmp_dir_fd, tmp_dir_dev, tmp_dir_ino, tmp_dir_display) =
                apply::open_shared_tmp_dir(&central_handle)?;
            for path in &plan.writes {
                let meta = source_manifest
                    .get(path)
                    .expect("write change exists in source manifest");
                if meta.is_dir() {
                    continue;
                }
                let source_target = source_fs.target(path)?;
                let mut verified = apply::VerifiedContent::stage_from_rooted_source(
                    &source_target,
                    &tmp_dir_fd,
                    tmp_dir_dev,
                    tmp_dir_ino,
                    &tmp_dir_display,
                    meta,
                )?;
                if pre_staged.len() >= budget.max_prestage_fds {
                    verified.release_fd();
                }
                pre_staged.insert(path.clone(), verified);
            }
        }
        // Release source root descriptor before disk apply to preserve FD headroom.
        drop(source_handle);

        let (generation, epoch_id) = match mark {
            Some(MasterRecoveryMark::Replacing { seq, epoch_id }) => (seq, epoch_id),
            _ => {
                let epoch_id = EpochId::random();
                let allocated = store.allocate_recovery_mark(&prefix, |seq| {
                    MasterRecoveryMark::Replacing { seq, epoch_id }
                })?;
                (allocated.seq(), epoch_id)
            }
        };

        apply_disk(
            &central_handle,
            &prefix,
            &plan,
            &source_manifest,
            &central_manifest,
            &mut pre_staged,
            budget,
        )?;
        // Drop any remaining staged state (and shared tmp_dir_fd) before full verification.
        drop(pre_staged);

        let central_fs = meta::RootedFs::at_handle(&central_handle);
        let verified_dest =
            VerifiedDestinationManifest::verify(central_fs, &prefix, &source_manifest)?;
        commit_manifest(store, central_fs, &prefix, &verified_dest)?;
        let expected_sealed_root = Some(verified_dest.verified_root().into());
        let indexed_sealed_root = index::subtree_root_opt(store, &CheckoutId::master(), &prefix)?;
        if indexed_sealed_root != expected_sealed_root {
            let host = central_fs.display_path(&prefix)?;
            return Err(io_at(
                &host,
                io::Error::other(
                    "committed restore index root diverged from verified destination manifest before sealing",
                ),
            ));
        }
        let sealed = SealedEpoch {
            seq: generation,
            epoch_id,
            sealed_root: expected_sealed_root,
            sealed_at_unix: unix_now(),
        };
        store.seal_recovery_epoch(&prefix, &sealed, None)?;
        Ok(RestoreOutcome {
            prefix,
            generation,
            copied: plan.copied,
            replaced: plan.replaced,
            deleted: plan.deleted,
            already_matched: false,
        })
    }
}

/// Test-only handle exposing the collect -> execute boundary of
/// [`RestoreContext`] so integration tests can deterministically exercise
/// post-collect source tampering or root swaps.
#[cfg(any(test, feature = "test-support"))]
pub struct RestoreSession(RestoreContext);

#[cfg(any(test, feature = "test-support"))]
impl RestoreSession {
    pub fn collect(
        central_root: &Path,
        source: &Path,
        prefix: &CanonicalPath,
    ) -> Result<Self, RestoreError> {
        Ok(Self(RestoreContext::collect(central_root, source, prefix)?))
    }

    pub fn execute(self, store: &RedbStorage) -> Result<RestoreOutcome, RestoreError> {
        self.0.execute(store)
    }
}

/// Copy `source` onto `prefix`, commit the index, then seal the epoch.
pub fn restore_prefix(
    store: &RedbStorage,
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<RestoreOutcome, RestoreError> {
    require_source_dir(source)?;
    let canon_source = fs::canonicalize(source).map_err(|err| io_at(source, err))?;
    let target_host = canonical_to_host(central_root, prefix);
    let canon_target =
        resolve_existing_ancestor(&target_host).map_err(|err| io_at(&target_host, err))?;
    if local_paths_overlap(&canon_source, &canon_target) {
        return Err(RestoreError::SourceOverlapsTarget {
            source_dir: canon_source,
            target: canon_target,
        });
    }

    RestoreContext::collect(central_root, source, prefix)?.execute(store)
}

enum WidenEntry {
    Pinned {
        fd: OwnedFd,
        path: CanonicalPath,
        dev: u64,
        ino: u64,
        orig_mode: u32,
    },
    Spilled {
        path: CanonicalPath,
        dev: u64,
        ino: u64,
        orig_mode: u32,
    },
}

impl WidenEntry {
    fn path(&self) -> &CanonicalPath {
        match self {
            Self::Pinned { path, .. } | Self::Spilled { path, .. } => path,
        }
    }

    fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned { .. })
    }
}

/// Bounded-FD directory widening stack shared across strict prefix ancestors
/// and iterative subtree traversal.
///
/// Keeps at most `max_pinned` open directory descriptors at any time; older
/// ancestors spill to inode-pinned `(path, dev, ino, orig_mode)` records and
/// are reopened descriptor-relatively beneath `central_handle` (verifying
/// `(dev, ino)` before calling `fchmod`) when unwinding deepest-first.
struct WidenStack<'a> {
    central_handle: &'a meta::RootHandle,
    entries: Vec<WidenEntry>,
    pinned_count: usize,
    max_pinned: usize,
}

impl<'a> WidenStack<'a> {
    fn new(central_handle: &'a meta::RootHandle, max_pinned: usize) -> Self {
        Self {
            central_handle,
            entries: Vec::new(),
            pinned_count: 0,
            max_pinned: max_pinned.max(1),
        }
    }

    fn spill_oldest(&mut self) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.is_pinned()) {
            let placeholder = WidenEntry::Spilled {
                path: CanonicalPath::root(),
                dev: 0,
                ino: 0,
                orig_mode: 0,
            };
            let prev = std::mem::replace(slot, placeholder);
            let WidenEntry::Pinned {
                fd,
                path,
                dev,
                ino,
                orig_mode,
            } = prev
            else {
                unreachable!("found Pinned entry");
            };
            drop(fd);
            *slot = WidenEntry::Spilled {
                path,
                dev,
                ino,
                orig_mode,
            };
            self.pinned_count -= 1;
        }
    }

    fn widen_dir(
        &mut self,
        dir: &CanonicalPath,
    ) -> Result<Option<(meta::FileIdentity, u32)>, RestoreError> {
        while self.pinned_count >= self.max_pinned {
            self.spill_oldest();
        }
        let Some((fd, orig_mode)) = apply::widen_dir_in_root(self.central_handle, dir)? else {
            return Ok(None);
        };
        let display = canonical_to_host(self.central_handle.display_root(), dir);
        let st = match meta::fstat_fd(fd.as_raw_fd()) {
            Ok(st) => st,
            Err(err) => {
                let _ = apply::fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode);
                return Err(io_at(&display, err));
            }
        };
        let identity = meta::FileIdentity::from_stat(&st);
        self.entries.push(WidenEntry::Pinned {
            fd,
            path: dir.clone(),
            dev: identity.dev,
            ino: identity.ino,
            orig_mode,
        });
        self.pinned_count += 1;
        Ok(Some((identity, orig_mode)))
    }

    fn disarm_top(&mut self, expected_path: &CanonicalPath) {
        debug_assert!(
            self.entries
                .last()
                .is_some_and(|e| e.path() == expected_path),
            "widen stack top must match disarmed path {}",
            expected_path.as_str()
        );
        if self
            .entries
            .last()
            .is_some_and(|e| e.path() == expected_path)
        {
            if let Some(entry) = self.entries.pop() {
                if entry.is_pinned() {
                    self.pinned_count -= 1;
                }
            }
        }
    }

    fn restore_entry(central_handle: &meta::RootHandle, entry: WidenEntry) {
        match entry {
            WidenEntry::Pinned { fd, orig_mode, .. } => {
                let _ = apply::fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode);
            }
            WidenEntry::Spilled {
                path,
                dev,
                ino,
                orig_mode,
            } => {
                if path.is_root() {
                    if let Ok(st) = meta::fstat_fd(central_handle.as_raw_fd()) {
                        if st.is_dir() && st.dev() == dev && st.ino() == ino {
                            let _ =
                                apply::fchmod_fd_or_proc(central_handle.as_raw_fd(), orig_mode);
                        }
                    }
                    return;
                }
                if let Ok(meta::RootedParent::Entry { parent_fd, leaf }) =
                    central_handle.open_parent_confined(&path)
                {
                    if let Ok(fd) = meta::open_dir_traverse_at(parent_fd.as_raw_fd(), &leaf) {
                        if let Ok(st) = meta::fstat_fd(fd.as_raw_fd()) {
                            if st.is_dir() && st.dev() == dev && st.ino() == ino {
                                let _ = apply::fchmod_fd_or_proc(fd.as_raw_fd(), orig_mode);
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Drop for WidenStack<'_> {
    fn drop(&mut self) {
        while let Some(entry) = self.entries.pop() {
            if entry.is_pinned() {
                self.pinned_count -= 1;
            }
            Self::restore_entry(self.central_handle, entry);
        }
    }
}

fn widen_prefix_ancestors(
    widen_stack: &mut WidenStack<'_>,
    central_fs: meta::RootedFs<'_>,
    prefix: &CanonicalPath,
) -> Result<(), RestoreError> {
    let mut ancestors: Vec<CanonicalPath> = prefix.ancestors().collect();
    ancestors.reverse();
    for anc in ancestors {
        let host = central_fs.display_path(&anc)?;
        match central_fs.inspect_target(&anc)? {
            meta::TargetState::Present(st) if st.is_dir() => {
                if (st.mode() & 0o700) != 0o700 {
                    widen_stack.widen_dir(&anc)?;
                }
            }
            meta::TargetState::Missing => break,
            meta::TargetState::Present(_) => {
                return Err(io_at(
                    &host,
                    io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!("restore ancestor obstructed at {}", anc.as_str()),
                    ),
                ));
            }
            meta::TargetState::Obstructed(obs) => {
                let obs_host = central_fs.display_path(&obs)?;
                return Err(io_at(
                    &obs_host,
                    io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!("restore ancestor obstructed at {}", obs.as_str()),
                    ),
                ));
            }
            meta::TargetState::Unreadable => {
                return Err(io_at(
                    &host,
                    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_and_prepare_central_dir(
    central_handle: &meta::RootHandle,
    widen_stack: &mut WidenStack<'_>,
    path: &CanonicalPath,
    expected: ExpectedDirectory,
    need_write: bool,
) -> Result<(u32, bool), RestoreError> {
    let central_fs = meta::RootedFs::at_handle(central_handle);
    let host = central_fs.display_path(path)?;
    let expected_mode = expected.mode & 0o7777;
    match central_fs.inspect_target(path)? {
        meta::TargetState::Present(st)
            if st.is_dir()
                && st.dev() == expected.identity.dev
                && st.ino() == expected.identity.ino
                && (st.mode() & 0o7777) == expected_mode => {}
        _ => {
            return Err(io_at(
                &host,
                io::Error::other(format!(
                    "restore destination directory diverged at {}",
                    path.as_str()
                )),
            ));
        }
    }
    if need_write && (expected_mode & 0o700) != 0o700 {
        match widen_stack.widen_dir(path)? {
            Some((widened_id, orig_mode))
                if widened_id == expected.identity && (orig_mode & 0o7777) == expected_mode =>
            {
                Ok(((expected_mode | 0o700) | meta::DIR_TYPE_BIT, true))
            }
            _ => Err(io_at(
                &host,
                io::Error::other(format!(
                    "restore destination directory diverged while widening at {}",
                    path.as_str()
                )),
            )),
        }
    } else {
        Ok((expected.mode, false))
    }
}

fn inspect_created_dir_identity(
    central_fs: meta::RootedFs<'_>,
    path: &CanonicalPath,
) -> Result<meta::FileIdentity, RestoreError> {
    let host = central_fs.display_path(path)?;
    match central_fs.inspect_target(path)? {
        meta::TargetState::Present(st) if st.is_dir() => Ok(meta::FileIdentity::from_stat(&st)),
        _ => Err(io_at(
            &host,
            io::Error::other(format!(
                "newly created restore directory diverged at {}",
                path.as_str()
            )),
        )),
    }
}

fn commit_disposable_reclaim(
    validated: apply::ValidatedMutation,
    central_root: &Path,
    path: &CanonicalPath,
) -> Result<(), RestoreError> {
    match validated.commit_with(|mid, _obs| {
        debug_assert!(mid.is_none(), "restore uses DisposableTrash");
        Ok::<_, RestoreError>(())
    }) {
        Ok(apply::CommitOutcome::Committed(committed, ())) => {
            committed.reclaim()?;
            Ok(())
        }
        Ok(apply::CommitOutcome::Diverged) => Err(io_at(
            &canonical_to_host(central_root, path),
            io::Error::other("restore target changed concurrently before commit"),
        )),
        Err(err) => Err(err.into_error_logged("restore")),
    }
}

fn execute_conditional(
    central_fs: meta::RootedFs<'_>,
    path: &CanonicalPath,
    mutation: apply::Mutation<'_>,
    dirty_dirs: &mut apply::DirSyncBatch,
) -> Result<(), RestoreError> {
    let target = central_fs.target(path)?;
    match apply::PreparedMutation::execute(
        &target,
        mutation,
        apply::DisplacedDisposition::DisposableTrash,
        Some(dirty_dirs),
    )? {
        apply::TxOutcome::Ready(validated) => {
            commit_disposable_reclaim(validated, central_fs.root(), path)
        }
        apply::TxOutcome::Diverged(obs) => {
            let host = central_fs.display_path(path)?;
            Err(io_at(
                &host,
                io::Error::other(format!(
                    "restore destination diverged at {}: {obs:?}",
                    path.as_str()
                )),
            ))
        }
    }
}

fn prepared_leaf_entry(
    meta: &FileMetadata,
    verified: Option<apply::VerifiedContent>,
) -> apply::PreparedEntry<'static> {
    match *meta {
        FileMetadata::File(file_meta) => {
            let verified = verified.expect("regular file write must be pre-staged");
            apply::PreparedEntry::File(apply::FileSource::Verified(verified), file_meta)
        }
        FileMetadata::Symlink(sym_meta) => {
            let verified = verified.expect("symlink write must be pre-staged");
            apply::PreparedEntry::Symlink(apply::SymlinkSource::Verified(verified), sym_meta)
        }
        FileMetadata::Dir(_) => unreachable!("prepared_leaf_entry only accepts files or symlinks"),
    }
}

fn install_leaf_conditional(
    central_fs: meta::RootedFs<'_>,
    path: &CanonicalPath,
    source_meta: &FileMetadata,
    central_expected: Option<&FileMetadata>,
    verified: Option<apply::VerifiedContent>,
    dirty_dirs: &mut apply::DirSyncBatch,
) -> Result<(), RestoreError> {
    let entry = prepared_leaf_entry(source_meta, verified);
    let mutation = match central_expected {
        None => apply::Mutation::Create(entry),
        Some(expected_meta) => apply::Mutation::Replace {
            expected: apply::ExpectedEntry::Exact(expected_meta.clone()),
            new: entry,
        },
    };
    execute_conditional(central_fs, path, mutation, dirty_dirs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmptyDirFinalAction {
    RemoveDir,
    ReplaceWithLeaf,
}

enum TraversalFrame {
    EnterSourceDir(CanonicalPath),
    FinishSourceDir {
        path: CanonicalPath,
        dir_meta: meta::DirMetadata,
        dir_identity: meta::FileIdentity,
        current_live_mode: u32,
        widened: bool,
        dir_needs_mutation: bool,
    },
    EnterEmptyCentralDir {
        path: CanonicalPath,
        action: EmptyDirFinalAction,
    },
    FinishEmptyCentralDir {
        path: CanonicalPath,
        dir_identity: meta::FileIdentity,
        current_live_mode: u32,
        widened: bool,
        action: EmptyDirFinalAction,
    },
    RemoveCentralLeaf(CanonicalPath),
    InstallSourceLeaf(CanonicalPath),
}

fn apply_disk(
    central_handle: &meta::RootHandle,
    prefix: &CanonicalPath,
    plan: &RestorePlan,
    source_manifest: &CompleteManifest,
    central_manifest: &CompleteManifest,
    pre_staged: &mut BTreeMap<CanonicalPath, apply::VerifiedContent>,
    budget: DescriptorBudget,
) -> Result<(), RestoreError> {
    let central_fs = meta::RootedFs::at_handle(central_handle);
    let mut widen_stack = WidenStack::new(central_handle, budget.max_widen_fds);
    widen_prefix_ancestors(&mut widen_stack, central_fs, prefix)?;
    let mut dirty_dirs = apply::DirSyncBatch::with_max_fds(budget.max_sync_fds);

    let mut source_children: BTreeMap<CanonicalPath, Vec<CanonicalPath>> = BTreeMap::new();
    for path in source_manifest.keys() {
        if path == prefix {
            continue;
        }
        if let Some(parent) = path.parent() {
            source_children.entry(parent).or_default().push(path.clone());
        }
    }

    let mut central_children: BTreeMap<CanonicalPath, Vec<CanonicalPath>> = BTreeMap::new();
    for path in central_manifest.keys() {
        if path == prefix {
            continue;
        }
        if let Some(parent) = path.parent() {
            central_children
                .entry(parent)
                .or_default()
                .push(path.clone());
        }
    }

    let mut stack = vec![TraversalFrame::EnterSourceDir(prefix.clone())];
    while let Some(frame) = stack.pop() {
        match frame {
            TraversalFrame::EnterSourceDir(path) => {
                let meta = source_manifest
                    .get(&path)
                    .expect("source directory path exists in source manifest");
                let dir_meta = meta
                    .as_dir()
                    .expect("EnterSourceDir only handles directory entries");

                let direct_sources = source_children
                    .get(&path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let direct_deletes: Vec<&CanonicalPath> = central_children
                    .get(&path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                    .iter()
                    .filter(|c| !source_manifest.contains_key(c))
                    .collect();
                let path_needs_install =
                    matches!(plan.planned.get(&path), Some(PlannedLeaf::Install));
                let has_direct_child_install = direct_sources
                    .iter()
                    .any(|c| matches!(plan.planned.get(c), Some(PlannedLeaf::Install)));
                // Restoring at `/` may create `.arborsync-tmp/` inside `/`
                // during pre-staging or mutation staging, mutating `/`'s mtime.
                let root_tmp_dirty = path.is_root() && !plan.changes.is_empty();
                let dir_needs_mutation = path_needs_install
                    || !direct_deletes.is_empty()
                    || has_direct_child_install
                    || root_tmp_dirty;

                let (dir_identity, current_live_mode, widened) = match central_manifest.get(&path) {
                    Some(FileMetadata::Dir(_)) => {
                        let expected = central_manifest
                            .expected_dir(&path)
                            .expect("existing central directory has recorded FileIdentity");
                        let (live_mode, widened) = validate_and_prepare_central_dir(
                            central_handle,
                            &mut widen_stack,
                            &path,
                            expected,
                            dir_needs_mutation,
                        )?;
                        (expected.identity, live_mode, widened)
                    }
                    Some(existing_leaf) => {
                        let writable = dir_meta.with_mode((dir_meta.mode() & 0o7777) | 0o700);
                        execute_conditional(
                            central_fs,
                            &path,
                            apply::Mutation::Replace {
                                expected: apply::ExpectedEntry::Exact(existing_leaf.clone()),
                                new: apply::PreparedEntry::Dir(writable),
                            },
                            &mut dirty_dirs,
                        )?;
                        let created_id = inspect_created_dir_identity(central_fs, &path)?;
                        (created_id, writable.mode(), false)
                    }
                    None if path.is_root() => {
                        // `RestoreDestination::Missing::materialize` already created
                        // the root directory on disk; capture its live identity/mode
                        // and validate/widen if needed under restrictive umasks.
                        let st = meta::fstat_fd(central_handle.as_raw_fd())
                            .map_err(|err| io_at(central_handle.display_root(), err))?;
                        if !st.is_dir() {
                            return Err(io_at(
                                central_handle.display_root(),
                                io::Error::from_raw_os_error(libc::ENOTDIR),
                            ));
                        }
                        let expected = ExpectedDirectory {
                            identity: meta::FileIdentity::from_stat(&st),
                            mode: meta::DirMetadata::new(st.mtime_ns(), st.mode()).mode(),
                        };
                        let (live_mode, widened) = validate_and_prepare_central_dir(
                            central_handle,
                            &mut widen_stack,
                            &path,
                            expected,
                            dir_needs_mutation,
                        )?;
                        (expected.identity, live_mode, widened)
                    }
                    None => {
                        let writable = dir_meta.with_mode((dir_meta.mode() & 0o7777) | 0o700);
                        execute_conditional(
                            central_fs,
                            &path,
                            apply::Mutation::Create(apply::PreparedEntry::Dir(writable)),
                            &mut dirty_dirs,
                        )?;
                        let created_id = inspect_created_dir_identity(central_fs, &path)?;
                        (created_id, writable.mode(), false)
                    }
                };

                stack.push(TraversalFrame::FinishSourceDir {
                    path: path.clone(),
                    dir_meta,
                    dir_identity,
                    current_live_mode,
                    widened,
                    dir_needs_mutation,
                });

                // Push `direct_sources` first (reversed) so `direct_deletes`
                // pop and execute first, followed by `direct_sources` in
                // lexicographical order.
                for child in direct_sources.iter().rev() {
                    let child_meta = source_manifest
                        .get(child)
                        .expect("source child exists in source manifest");
                    if child_meta.is_dir() {
                        stack.push(TraversalFrame::EnterSourceDir(child.clone()));
                    } else if matches!(plan.planned.get(child), Some(PlannedLeaf::Install)) {
                        if matches!(central_manifest.get(child), Some(FileMetadata::Dir(_))) {
                            stack.push(TraversalFrame::EnterEmptyCentralDir {
                                path: child.clone(),
                                action: EmptyDirFinalAction::ReplaceWithLeaf,
                            });
                        } else {
                            stack.push(TraversalFrame::InstallSourceLeaf(child.clone()));
                        }
                    }
                }

                for del_child in direct_deletes.into_iter().rev() {
                    let del_meta = central_manifest
                        .get(del_child)
                        .expect("deleted central child exists in central manifest");
                    if del_meta.is_dir() {
                        stack.push(TraversalFrame::EnterEmptyCentralDir {
                            path: del_child.clone(),
                            action: EmptyDirFinalAction::RemoveDir,
                        });
                    } else {
                        stack.push(TraversalFrame::RemoveCentralLeaf(del_child.clone()));
                    }
                }
            }
            TraversalFrame::FinishSourceDir {
                path,
                dir_meta,
                dir_identity,
                current_live_mode,
                widened,
                dir_needs_mutation,
            } => {
                if dir_needs_mutation {
                    execute_conditional(
                        central_fs,
                        &path,
                        apply::Mutation::Replace {
                            expected: apply::ExpectedEntry::DirExact {
                                mode: current_live_mode,
                                dev: dir_identity.dev,
                                ino: dir_identity.ino,
                            },
                            new: apply::PreparedEntry::Dir(dir_meta),
                        },
                        &mut dirty_dirs,
                    )?;
                    if widened {
                        widen_stack.disarm_top(&path);
                    }
                }
            }
            TraversalFrame::EnterEmptyCentralDir { path, action } => {
                let expected = central_manifest
                    .expected_dir(&path)
                    .expect("central directory exists in central manifest with FileIdentity");
                let (current_live_mode, widened) = validate_and_prepare_central_dir(
                    central_handle,
                    &mut widen_stack,
                    &path,
                    expected,
                    true,
                )?;

                stack.push(TraversalFrame::FinishEmptyCentralDir {
                    path: path.clone(),
                    dir_identity: expected.identity,
                    current_live_mode,
                    widened,
                    action,
                });

                let children = central_children
                    .get(&path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for child in children.iter().rev() {
                    let child_meta = central_manifest
                        .get(child)
                        .expect("central descendant exists in central manifest");
                    if child_meta.is_dir() {
                        stack.push(TraversalFrame::EnterEmptyCentralDir {
                            path: child.clone(),
                            action: EmptyDirFinalAction::RemoveDir,
                        });
                    } else {
                        stack.push(TraversalFrame::RemoveCentralLeaf(child.clone()));
                    }
                }
            }
            TraversalFrame::FinishEmptyCentralDir {
                path,
                dir_identity,
                current_live_mode,
                widened,
                action,
            } => {
                let expected = apply::ExpectedEntry::DirExact {
                    mode: current_live_mode,
                    dev: dir_identity.dev,
                    ino: dir_identity.ino,
                };
                match action {
                    EmptyDirFinalAction::RemoveDir => {
                        execute_conditional(
                            central_fs,
                            &path,
                            apply::Mutation::Remove { expected },
                            &mut dirty_dirs,
                        )?;
                    }
                    EmptyDirFinalAction::ReplaceWithLeaf => {
                        let source_meta = source_manifest
                            .get(&path)
                            .expect("dir-to-leaf replacement exists in source manifest");
                        let verified = pre_staged.remove(&path);
                        let entry = prepared_leaf_entry(source_meta, verified);
                        execute_conditional(
                            central_fs,
                            &path,
                            apply::Mutation::Replace {
                                expected,
                                new: entry,
                            },
                            &mut dirty_dirs,
                        )?;
                    }
                }
                if widened {
                    widen_stack.disarm_top(&path);
                }
            }
            TraversalFrame::RemoveCentralLeaf(path) => {
                let central_meta = central_manifest
                    .get(&path)
                    .expect("deleted central leaf exists in central manifest");
                execute_conditional(
                    central_fs,
                    &path,
                    apply::Mutation::Remove {
                        expected: apply::ExpectedEntry::Exact(central_meta.clone()),
                    },
                    &mut dirty_dirs,
                )?;
            }
            TraversalFrame::InstallSourceLeaf(path) => {
                let source_meta = source_manifest
                    .get(&path)
                    .expect("installed source leaf exists in source manifest");
                let verified = pre_staged.remove(&path);
                install_leaf_conditional(
                    central_fs,
                    &path,
                    source_meta,
                    central_manifest.get(&path),
                    verified,
                    &mut dirty_dirs,
                )?;
            }
        }
    }

    dirty_dirs.sync_all()?;
    drop(widen_stack);
    Ok(())
}

fn commit_manifest(
    store: &RedbStorage,
    central_fs: meta::RootedFs<'_>,
    prefix: &CanonicalPath,
    manifest: &VerifiedDestinationManifest,
) -> Result<(), RestoreError> {
    let ck = CheckoutId::master();
    let indexed: BTreeMap<CanonicalPath, FileMetadata> =
        store.range_meta(&ck, prefix)?.into_iter().collect();
    let mut rows: Vec<(CanonicalPath, Option<FileMetadata>)> = Vec::new();
    let mut ancestors: Vec<CanonicalPath> = prefix.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors {
        if store.get_meta(&ck, &dir)?.is_some() {
            continue;
        }
        let host = central_fs.display_path(&dir)?;
        let found = match central_fs.inspect_target(&dir)? {
            meta::TargetState::Present(st) if st.is_dir() => {
                meta::DirMetadata::new(st.mtime_ns(), st.mode())
            }
            meta::TargetState::Present(_)
            | meta::TargetState::Missing
            | meta::TargetState::Obstructed(_) => {
                return Err(io_at(
                    &host,
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "restore ancestor directory is missing or not a directory",
                    ),
                ));
            }
            meta::TargetState::Unreadable => {
                return Err(io_at(
                    &host,
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "restore ancestor directory is unreadable",
                    ),
                ));
            }
        };
        rows.push((dir, Some(found.into_file_metadata())));
    }
    for path in indexed.keys() {
        let reserved = prefix.as_str() == "/" && path.has_reserved_root_name();
        if !manifest.contains_key(path) && !reserved {
            rows.push((path.clone(), None));
        }
    }
    for (path, meta) in manifest.iter() {
        if indexed.get(path) != Some(meta) {
            rows.push((path.clone(), Some(meta.clone())));
        }
    }
    let changes: Vec<LeafChange<'_>> = rows
        .iter()
        .map(|(path, meta)| LeafChange {
            path,
            meta: meta.as_ref(),
            last_synced: LastSynced::AdoptLeaf,
        })
        .collect();
    let extra_dirs = std::iter::once(prefix.clone()).chain(prefix.ancestors());
    index::commit_leaves_with_dirs(store, &ck, changes, extra_dirs)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crate::merkle::DirChild;
    use crate::rules::{LocalReconcileState, WalkAction, decide_child};
    use crate::storage::RedbStorage;
    use crate::test_support::name;

    fn prefix(path: &str) -> CanonicalPath {
        CanonicalPath::parse(path).unwrap()
    }

    fn set_mtime(path: &Path, mtime_ns: i64) {
        filetime::set_file_mtime(path, apply::file_time(mtime_ns)).unwrap();
    }

    #[test]
    fn prefix_plan_does_not_touch_a_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(central.join("other")).unwrap();
        fs::write(central.join("src/keep.txt"), b"old").unwrap();
        fs::write(central.join("other/stay.txt"), b"stay").unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.txt"), b"new").unwrap();

        let plan = plan_prefix(&central, &source, &prefix("/src")).unwrap();
        assert!(
            plan.iter()
                .all(|change| change.path.as_str().starts_with("/src"))
        );
        assert!(plan.iter().all(|change| change.path.as_str() != "/other"));
        assert!(
            plan.iter()
                .all(|change| change.path.as_str() != "/other/stay.txt")
        );
        assert_eq!(fs::read(central.join("other/stay.txt")).unwrap(), b"stay");
    }

    #[test]
    fn same_size_same_mtime_byte_change_is_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        let central_file = central.join("src/file.txt");
        let source_file = source.join("file.txt");
        fs::write(&central_file, b"aaaa").unwrap();
        fs::write(&source_file, b"bbbb").unwrap();
        let mtime = 1_700_000_000_000;
        set_mtime(&central_file, mtime);
        set_mtime(&source_file, mtime);
        fs::set_permissions(&central_file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&source_file, fs::Permissions::from_mode(0o644)).unwrap();

        let plan = plan_prefix(&central, &source, &prefix("/src")).unwrap();
        let file = plan
            .iter()
            .find(|change| change.path.as_str() == "/src/file.txt")
            .expect("file is in the plan");
        assert_eq!(file.action, RestoreAction::Replace);
    }

    #[test]
    fn second_plan_against_the_restored_tree_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(central.join("other")).unwrap();
        fs::write(central.join("src/keep.txt"), b"old").unwrap();
        fs::write(central.join("other/stay.txt"), b"stay").unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.txt"), b"new-bytes").unwrap();
        fs::write(source.join("added.txt"), b"added").unwrap();

        let db = tmp.path().join("index.redb");
        let store = RedbStorage::open(&db).unwrap();
        let first = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(first.generation, 1);
        assert!(first.copied >= 1);
        assert_eq!(
            fs::read(central.join("src/keep.txt")).unwrap(),
            b"new-bytes"
        );
        assert_eq!(fs::read(central.join("src/added.txt")).unwrap(), b"added");
        assert_eq!(fs::read(central.join("other/stay.txt")).unwrap(), b"stay");

        let again = plan_prefix(&central, &source, &prefix("/src")).unwrap();
        assert_eq!(again, Vec::new());

        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert!(second.already_matched);
        assert_eq!(second.generation, 1);
        assert_eq!(second.copied, 0);
        assert_eq!(second.replaced, 0);
        assert_eq!(second.deleted, 0);
        assert_eq!(
            second.summary(),
            "/src already matches at generation 1, copied 0, replaced 0, deleted 0"
        );
        assert!(matches!(
            store.recovery_mark(&prefix("/src")).unwrap(),
            Some(MasterRecoveryMark::Sealed(SealedEpoch { seq: 1, .. }))
        ));
    }

    #[test]
    fn pretend_prints_nothing_when_the_slave_would_only_push() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        let central_file = central.join("src/keep.txt");
        let source_file = source.join("keep.txt");
        fs::write(&central_file, b"same").unwrap();
        fs::write(&source_file, b"same").unwrap();
        fs::write(source.join("added.txt"), b"added").unwrap();
        set_mtime(&central_file, 1_700_000_000_000);
        set_mtime(&source_file, 1_700_000_000_000);
        fs::set_permissions(&central_file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&source_file, fs::Permissions::from_mode(0o644)).unwrap();

        let lines = pretend_lines(&central, &source, &prefix("/src")).unwrap();
        assert_eq!(lines, Vec::<String>::new());

        let added = meta::collect_from_path(&source.join("added.txt"))
            .unwrap()
            .unwrap();
        let node = file_node(&added);
        let slave = DirChild::File {
            name: name("added.txt"),
            node,
        };
        assert_eq!(
            decide_child(
                Some(&slave),
                None,
                Some(node),
                LocalReconcileState::Present(node),
            ),
            WalkAction::AnnounceCreate
        );
        assert_eq!(fs::read(&central_file).unwrap(), b"same");
        assert!(!central.join("src/added.txt").exists());
    }

    #[test]
    fn pretend_lists_the_replace_and_delete_a_slave_would_pull() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        let central_keep = central.join("src/keep.txt");
        let source_keep = source.join("keep.txt");
        fs::write(&central_keep, b"old").unwrap();
        fs::write(central.join("src/extra.txt"), b"extra").unwrap();
        fs::write(&source_keep, b"new").unwrap();
        fs::write(source.join("added.txt"), b"added").unwrap();

        let lines = pretend_lines(&central, &source, &prefix("/src")).unwrap();
        assert_eq!(
            lines,
            vec![
                "delete /src/extra.txt".to_string(),
                "replace /src/keep.txt".to_string(),
            ]
        );

        let old = meta::collect_from_path(&central_keep).unwrap().unwrap();
        let new = meta::collect_from_path(&source_keep).unwrap().unwrap();
        let old_node = file_node(&old);
        let new_node = file_node(&new);
        let local = DirChild::File {
            name: name("keep.txt"),
            node: new_node,
        };
        let master = DirChild::File {
            name: name("keep.txt"),
            node: old_node,
        };
        assert_eq!(
            decide_child(
                Some(&local),
                Some(&master),
                Some(new_node),
                LocalReconcileState::Present(new_node),
            ),
            WalkAction::Pull
        );
        let extra = meta::collect_from_path(&central.join("src/extra.txt"))
            .unwrap()
            .unwrap();
        let extra_node = file_node(&extra);
        let extra_child = DirChild::File {
            name: name("extra.txt"),
            node: extra_node,
        };
        assert_eq!(
            decide_child(None, Some(&extra_child), None, LocalReconcileState::Absent),
            WalkAction::Pull
        );
        assert_eq!(fs::read(&central_keep).unwrap(), b"old");
        assert!(central.join("src/extra.txt").exists());
        assert!(!central.join("src/added.txt").exists());
    }

    #[test]
    fn an_already_correct_tree_seals_generation_one() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(central.join("src/keep.txt"), b"same").unwrap();
        fs::write(source.join("keep.txt"), b"same").unwrap();
        let mtime = 1_700_000_000_000;
        for path in [
            central.join("src"),
            central.join("src/keep.txt"),
            source.clone(),
            source.join("keep.txt"),
        ] {
            set_mtime(&path, mtime);
        }
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let first = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert!(!first.already_matched);
        assert_eq!(first.generation, 1);
        assert_eq!(first.copied, 0);
        assert_eq!(first.replaced, 0);
        assert_eq!(first.deleted, 0);
        assert!(matches!(
            store.recovery_mark(&prefix("/src")).unwrap(),
            Some(MasterRecoveryMark::Sealed(SealedEpoch { seq: 1, .. }))
        ));

        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert!(second.already_matched);
        assert_eq!(second.generation, 1);
        assert_eq!(
            second.summary(),
            "/src already matches at generation 1, copied 0, replaced 0, deleted 0"
        );
    }

    #[test]
    fn a_retry_keeps_the_replacing_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(central.join("src/keep.txt"), b"old").unwrap();
        fs::write(source.join("keep.txt"), b"new").unwrap();
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let first = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(first.generation, 1);
        store
            .put_recovery_mark(
                &prefix("/src"),
                &MasterRecoveryMark::Replacing {
                    seq: 2,
                    epoch_id: EpochId::random(),
                },
            )
            .unwrap();
        fs::write(source.join("keep.txt"), b"newer").unwrap();

        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(second.generation, 2);
        assert!(!second.already_matched);
        assert_eq!(fs::read(central.join("src/keep.txt")).unwrap(), b"newer");
        match store.recovery_mark(&prefix("/src")).unwrap() {
            Some(MasterRecoveryMark::Sealed(SealedEpoch { seq, .. })) => assert_eq!(seq, 2),
            other => panic!("expected a sealed epoch, got {other:?}"),
        }
    }

    #[test]
    fn re_restoring_a_previously_sealed_snapshot_after_divergence_bumps_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.txt"), b"v1-snapshot").unwrap();
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();

        let first = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(first.generation, 1);
        assert!(!first.already_matched);

        // Tree diverges after the first restore.
        fs::write(central.join("src/keep.txt"), b"v2-later-edit").unwrap();
        fs::write(central.join("src/extra.txt"), b"post-restore-file").unwrap();

        // Restoring the exact same snapshot again must bump generation so slaves
        // that already applied generation 1 treat /src under Restore authority.
        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert!(!second.already_matched);
        assert_eq!(second.generation, 2);
        assert_eq!(fs::read(central.join("src/keep.txt")).unwrap(), b"v1-snapshot");
        assert!(!central.join("src/extra.txt").exists());
        match store.recovery_mark(&prefix("/src")).unwrap() {
            Some(MasterRecoveryMark::Sealed(SealedEpoch { seq, .. })) => assert_eq!(seq, 2),
            other => panic!("expected sealed generation 2, got {other:?}"),
        }
    }

    #[test]
    fn restore_rejects_source_overlapping_central_target_without_deleting_it() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        fs::create_dir_all(central.join("src/backup")).unwrap();
        fs::write(central.join("src/backup/keep.txt"), b"precious-backup").unwrap();
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();

        // Source inside target: must fail before deleting anything.
        let inside = restore_prefix(&store, &central, &central.join("src/backup"), &prefix("/src"));
        assert!(
            matches!(inside, Err(RestoreError::SourceOverlapsTarget { .. })),
            "source inside target must be rejected, got {inside:?}"
        );
        assert_eq!(
            fs::read(central.join("src/backup/keep.txt")).unwrap(),
            b"precious-backup",
            "source inside target must not be deleted"
        );

        // Source equal to target: must be rejected.
        let equal = restore_prefix(&store, &central, &central.join("src"), &prefix("/src"));
        assert!(
            matches!(equal, Err(RestoreError::SourceOverlapsTarget { .. })),
            "source equal to target must be rejected, got {equal:?}"
        );

        // Source ancestor of target: must be rejected.
        let ancestor = restore_prefix(&store, &central, &central, &prefix("/src"));
        assert!(
            matches!(ancestor, Err(RestoreError::SourceOverlapsTarget { .. })),
            "source ancestor of target must be rejected, got {ancestor:?}"
        );
        assert_eq!(
            fs::read(central.join("src/backup/keep.txt")).unwrap(),
            b"precious-backup"
        );
    }

    #[test]
    fn commit_manifest_skips_unchanged_rows_and_scopes_dir_updates_to_prefix_ancestors() {
        use crate::hash::{ContentHash, DirNode, FileNode};

        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let ck = CheckoutId::master();

        let dir_meta = FileMetadata::directory(1_700_000_000_000, 0o040755);
        let unchanged = FileMetadata::file(
            4,
            1_700_000_000_000,
            0o100644,
            ContentHash::from_bytes([1; 32]),
        );
        let old_changed = FileMetadata::file(
            4,
            1_700_000_000_000,
            0o100644,
            ContentHash::from_bytes([2; 32]),
        );
        let new_changed = FileMetadata::file(
            5,
            1_700_000_000_001,
            0o100644,
            ContentHash::from_bytes([3; 32]),
        );
        let other_file = FileMetadata::file(
            4,
            1_700_000_000_000,
            0o100644,
            ContentHash::from_bytes([4; 32]),
        );

        let initial = [
            (prefix("/src"), &dir_meta),
            (prefix("/src/unchanged.txt"), &unchanged),
            (prefix("/src/changed.txt"), &old_changed),
            (prefix("/other"), &dir_meta),
            (prefix("/other/stay.txt"), &other_file),
        ];
        index::commit_leaves(
            &store,
            &ck,
            initial.iter().map(|(path, meta)| LeafChange {
                path,
                meta: Some(*meta),
                last_synced: LastSynced::AdoptLeaf,
            }),
        )
        .unwrap();

        // Install sentinel values:
        // 1. Custom last_synced on /src/unchanged.txt — overwritten only if commit_manifest fails to skip it.
        // 2. Corrupt DIR_NODES on sibling /other — touched only if commit_manifest scans the whole tree.
        let sentinel_node = FileNode::from_bytes([0xEE; 32]);
        let sentinel_other_dir = DirNode::from_bytes([0xDD; 32]);
        store
            .write_batch(|batch| {
                batch.put_last_synced(&ck, &prefix("/src/unchanged.txt"), sentinel_node, None)?;
                batch.put_dir_node(&ck, &prefix("/other"), sentinel_other_dir)?;
                Ok(())
            })
            .unwrap();

        let mut manifest = BTreeMap::new();
        manifest.insert(prefix("/src"), dir_meta.clone());
        manifest.insert(prefix("/src/unchanged.txt"), unchanged.clone());
        manifest.insert(prefix("/src/changed.txt"), new_changed.clone());

        let verified_manifest =
            VerifiedDestinationManifest::from_test_entries(&prefix("/src"), manifest.clone());
        let tmp_handle = meta::RootHandle::open(tmp.path()).unwrap();
        let tmp_fs = meta::RootedFs::at_handle(&tmp_handle);
        commit_manifest(&store, tmp_fs, &prefix("/src"), &verified_manifest).unwrap();

        assert_eq!(
            store.get_last_synced(&ck, &prefix("/src/unchanged.txt")).unwrap(),
            Some(sentinel_node),
            "unchanged manifest rows must be skipped without rewriting DB"
        );
        assert_eq!(
            store.get_meta(&ck, &prefix("/src/changed.txt")).unwrap(),
            Some(new_changed.clone())
        );
        assert_eq!(
            store.get_last_synced(&ck, &prefix("/src/changed.txt")).unwrap(),
            Some(file_node(&new_changed))
        );
        assert_eq!(
            store.get_dir_node(&ck, &prefix("/other")).unwrap(),
            Some(sentinel_other_dir),
            "DIR_NODES updates must be scoped to prefix and its ancestors, not unrelated siblings"
        );
        assert_eq!(
            store.get_dir_node(&ck, &prefix("/src")).unwrap(),
            Some(index::manifest_dir_node(&prefix("/src"), &manifest))
        );

        // Even when all manifest rows already match META (zero leaf changes),
        // commit_manifest still refreshes prefix and ancestor DIR_NODES atomically.
        store
            .write_batch(|batch| {
                batch.del_dir_node(&ck, &prefix("/src"))?;
                Ok(())
            })
            .unwrap();
        commit_manifest(&store, tmp_fs, &prefix("/src"), &verified_manifest).unwrap();
        assert_eq!(
            store.get_dir_node(&ck, &prefix("/src")).unwrap(),
            Some(index::manifest_dir_node(&prefix("/src"), &manifest))
        );
        assert_eq!(
            store.get_last_synced(&ck, &prefix("/src/unchanged.txt")).unwrap(),
            Some(sentinel_node)
        );
        assert_eq!(
            store.get_dir_node(&ck, &prefix("/other")).unwrap(),
            Some(sentinel_other_dir)
        );
    }

    #[test]
    fn install_leaf_conditional_checks_expected_state_and_does_not_block_on_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();

        let existing_file = central.join("src/replace.txt");
        fs::write(&existing_file, b"old-expected").unwrap();
        let expected_meta = meta::collect_from_path(&existing_file).unwrap().unwrap();

        let fifo_path = central.join("src/was_fifo.txt");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .unwrap()
                .success()
        );

        fs::write(source.join("replace.txt"), b"fresh-bytes").unwrap();
        fs::write(source.join("was_fifo.txt"), b"now-regular").unwrap();
        let replace_meta = meta::collect_from_path(&source.join("replace.txt"))
            .unwrap()
            .unwrap();
        let fifo_meta = meta::collect_from_path(&source.join("was_fifo.txt"))
            .unwrap()
            .unwrap();

        let central_handle = meta::RootHandle::open(&central).unwrap();
        let central_fs = meta::RootedFs::at_handle(&central_handle);
        let source_handle = meta::RootHandle::open(&source).unwrap();
        let src_prefix = prefix("/src");
        let source_fs = meta::RootedFs::from_handle(&source_handle, &src_prefix);
        let (tmp_dir_fd, tmp_dir_dev, tmp_dir_ino, tmp_dir_display) =
            apply::open_shared_tmp_dir(&central_handle).unwrap();
        let replace_verified = apply::VerifiedContent::stage_from_rooted_source(
            &source_fs.target(&prefix("/src/replace.txt")).unwrap(),
            &tmp_dir_fd,
            tmp_dir_dev,
            tmp_dir_ino,
            &tmp_dir_display,
            &replace_meta,
        )
        .unwrap();
        let fifo_verified = apply::VerifiedContent::stage_from_rooted_source(
            &source_fs.target(&prefix("/src/was_fifo.txt")).unwrap(),
            &tmp_dir_fd,
            tmp_dir_dev,
            tmp_dir_ino,
            &tmp_dir_display,
            &fifo_meta,
        )
        .unwrap();
        let mut dirty_dirs = apply::DirSyncBatch::default();

        // Matching expected state replaces cleanly.
        install_leaf_conditional(
            central_fs,
            &prefix("/src/replace.txt"),
            &replace_meta,
            Some(&expected_meta),
            Some(replace_verified),
            &mut dirty_dirs,
        )
        .unwrap();
        assert_eq!(fs::read(central.join("src/replace.txt")).unwrap(), b"fresh-bytes");

        // Creating into a slot occupied by an unexpected FIFO diverges cleanly
        // without blocking or overwriting the FIFO.
        let fifo_err = install_leaf_conditional(
            central_fs,
            &prefix("/src/was_fifo.txt"),
            &fifo_meta,
            None,
            Some(fifo_verified),
            &mut dirty_dirs,
        )
        .expect_err("Create over unexpected FIFO must diverge cleanly");
        assert!(matches!(fifo_err, RestoreError::Io { .. }));
        dirty_dirs.sync_all().unwrap();
    }

    #[test]
    fn nested_prefix_restore_commits_ancestor_meta_and_updates_root_dir_node() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(&central).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("leaf.txt"), b"nested-payload").unwrap();

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let outcome = restore_prefix(&store, &central, &source, &prefix("/a/b")).unwrap();
        assert_eq!(outcome.generation, 1);

        let ck = CheckoutId::master();
        assert!(
            store.get_meta(&ck, &prefix("/")).unwrap().is_some(),
            "root META must be committed for nested restore"
        );
        assert!(
            store.get_meta(&ck, &prefix("/a")).unwrap().is_some(),
            "intermediate ancestor /a META must be committed for nested restore"
        );
        assert!(store.get_meta(&ck, &prefix("/a/b")).unwrap().is_some());
        assert!(store.get_meta(&ck, &prefix("/a/b/leaf.txt")).unwrap().is_some());
        assert_ne!(
            store.get_dir_node(&ck, &prefix("/")).unwrap(),
            Some(crate::merkle::empty_dir_node()),
            "DIR_NODES[\"/\"] must not remain empty_dir_node() after nested restore"
        );
        assert!(
            !index::recompute_all(&store, &ck).unwrap(),
            "all ancestor DIR_NODES must be consistent after nested restore"
        );
    }

    #[test]
    fn restore_handles_readonly_0555_dirs_on_create_update_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(&central).unwrap();
        fs::create_dir_all(source.join("ro/sub")).unwrap();
        fs::write(source.join("ro/sub/file.txt"), b"v1").unwrap();
        fs::set_permissions(source.join("ro/sub/file.txt"), fs::Permissions::from_mode(0o444))
            .unwrap();
        fs::set_permissions(source.join("ro/sub"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let first = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(first.generation, 1);
        assert_eq!(fs::read(central.join("src/ro/sub/file.txt")).unwrap(), b"v1");
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro")).unwrap().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro/sub")).unwrap().mode() & 0o777,
            0o555
        );

        // Post-apply disk metadata committed to store must match disk without re-hashing.
        let walk = crate::master::survey_central(&central, &store).unwrap();
        assert!(
            walk.needs.is_empty(),
            "post-restore survey should need zero re-hashes: {:?}",
            walk.needs.len()
        );

        // Plant an extra file inside existing 0o555 dir in central, and update source's file.
        fs::set_permissions(central.join("src/ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(central.join("src/ro/sub"), fs::Permissions::from_mode(0o755))
            .unwrap();
        fs::write(central.join("src/ro/sub/extra.txt"), b"stale").unwrap();
        fs::set_permissions(central.join("src/ro/sub"), fs::Permissions::from_mode(0o555))
            .unwrap();
        fs::set_permissions(central.join("src/ro"), fs::Permissions::from_mode(0o555)).unwrap();

        fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(source.join("ro/sub"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(source.join("ro/sub/file.txt"), fs::Permissions::from_mode(0o644))
            .unwrap();
        fs::write(source.join("ro/sub/file.txt"), b"v2-updated").unwrap();
        fs::write(source.join("ro/sub/added.txt"), b"added").unwrap();
        fs::set_permissions(source.join("ro/sub/file.txt"), fs::Permissions::from_mode(0o444))
            .unwrap();
        fs::set_permissions(source.join("ro/sub"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();

        // Restoring over existing 0o555 directories must delete extra.txt, replace file.txt,
        // add added.txt, and restore 0o555 modes bottom-up.
        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(second.generation, 2);
        assert!(!central.join("src/ro/sub/extra.txt").exists());
        assert_eq!(
            fs::read(central.join("src/ro/sub/file.txt")).unwrap(),
            b"v2-updated"
        );
        assert_eq!(
            fs::read(central.join("src/ro/sub/added.txt")).unwrap(),
            b"added"
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro")).unwrap().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro/sub")).unwrap().mode() & 0o777,
            0o555
        );

        // Restore writable perms so tempdir cleanup succeeds cleanly.
        for path in [
            source.join("ro"),
            source.join("ro/sub"),
            central.join("src/ro"),
            central.join("src/ro/sub"),
        ] {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn commit_manifest_rejects_missing_or_non_dir_ancestor_instead_of_fabricating() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        fs::create_dir_all(&central).unwrap();
        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let ck = CheckoutId::master();

        // Missing ancestor `/a` for prefix `/a/b` must error instead of fabricating Dir(0, 0o40755).
        let central_handle = meta::RootHandle::open(&central).unwrap();
        let central_fs = meta::RootedFs::at_handle(&central_handle);
        let manifest =
            VerifiedDestinationManifest::from_test_entries(&prefix("/a/b"), BTreeMap::new());
        let missing_err = commit_manifest(&store, central_fs, &prefix("/a/b"), &manifest)
            .expect_err("missing ancestor must fail rather than fabricate directory metadata");
        assert!(matches!(missing_err, RestoreError::Io { .. }));
        assert_eq!(store.get_meta(&ck, &prefix("/a")).unwrap(), None);

        // Regular file occupying ancestor `/a` must also error rather than fabricate a directory.
        fs::write(central.join("a"), b"not-a-dir").unwrap();
        let file_err = commit_manifest(&store, central_fs, &prefix("/a/b"), &manifest)
            .expect_err("regular file ancestor must fail rather than fabricate directory metadata");
        assert!(matches!(file_err, RestoreError::Io { .. }));
        assert_eq!(store.get_meta(&ck, &prefix("/a")).unwrap(), None);
    }

    #[test]
    fn restore_fails_closed_on_unreadable_source_dir_or_file_without_deleting_central() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src/sub")).unwrap();
        fs::write(central.join("src/sub/keep.txt"), b"central-precious").unwrap();
        fs::write(central.join("src/top.txt"), b"central-top").unwrap();

        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("sub/keep.txt"), b"source-precious").unwrap();
        fs::write(source.join("top.txt"), b"source-top").unwrap();

        // A FIFO in source is still cleanly skipped per spec §6 when everything else is readable.
        let fifo = source.join("ignored.pipe");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
        assert!(plan_prefix(&central, &source, &prefix("/src")).is_ok());

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();

        // 1. Unreadable descendant directory (`chmod 000 source/sub`):
        //    plan_prefix, pretend_lines, and restore_prefix MUST fail with PermissionDenied
        //    and MUST NOT emit or execute RestoreAction::Delete on central/src/sub/keep.txt.
        fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        for res in [
            plan_prefix(&central, &source, &prefix("/src")).map(|_| ()),
            pretend_lines(&central, &source, &prefix("/src")).map(|_| ()),
            restore_prefix(&store, &central, &source, &prefix("/src")).map(|_| ()),
        ] {
            match res {
                Err(RestoreError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied => {}
                other => panic!(
                    "unreadable source dir must fail with PermissionDenied, got {other:?}"
                ),
            }
        }
        assert_eq!(
            fs::read(central.join("src/sub/keep.txt")).unwrap(),
            b"central-precious",
            "central file under unreadable source dir must never be deleted"
        );
        fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();

        // 2. Unreadable regular file (`chmod 000 source/top.txt`):
        //    plan_prefix, pretend_lines, and restore_prefix MUST fail with PermissionDenied
        //    and MUST NOT emit or execute RestoreAction::Delete on central/src/top.txt.
        fs::set_permissions(source.join("top.txt"), fs::Permissions::from_mode(0o000)).unwrap();
        for res in [
            plan_prefix(&central, &source, &prefix("/src")).map(|_| ()),
            pretend_lines(&central, &source, &prefix("/src")).map(|_| ()),
            restore_prefix(&store, &central, &source, &prefix("/src")).map(|_| ()),
        ] {
            match res {
                Err(RestoreError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied => {}
                other => panic!(
                    "unreadable source file must fail with PermissionDenied, got {other:?}"
                ),
            }
        }
        assert_eq!(
            fs::read(central.join("src/top.txt")).unwrap(),
            b"central-top",
            "central file matching unreadable source file must never be deleted"
        );
        fs::set_permissions(source.join("top.txt"), fs::Permissions::from_mode(0o644)).unwrap();

        // 3. Unreadable source root (`chmod 000 source`):
        //    MUST fail with PermissionDenied and leave central untouched.
        fs::set_permissions(&source, fs::Permissions::from_mode(0o000)).unwrap();
        for res in [
            plan_prefix(&central, &source, &prefix("/src")).map(|_| ()),
            pretend_lines(&central, &source, &prefix("/src")).map(|_| ()),
            restore_prefix(&store, &central, &source, &prefix("/src")).map(|_| ()),
        ] {
            match res {
                Err(RestoreError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied => {}
                other => panic!(
                    "unreadable source root must fail with PermissionDenied, got {other:?}"
                ),
            }
        }
        assert_eq!(
            fs::read(central.join("src/sub/keep.txt")).unwrap(),
            b"central-precious"
        );
        assert_eq!(
            fs::read(central.join("src/top.txt")).unwrap(),
            b"central-top"
        );
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn restore_fails_closed_on_intermediate_symlink_in_central_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let outside = tmp.path().join("outside");
        let source = tmp.path().join("source");
        fs::create_dir_all(&central).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("sub/secret.txt"), b"outside-secret").unwrap();
        std::os::unix::fs::symlink(&outside, central.join("alias")).unwrap();

        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("replacement.txt"), b"from-source").unwrap();

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let target = prefix("/alias/sub");

        for res in [
            plan_prefix(&central, &source, &target).map(|_| ()),
            pretend_lines(&central, &source, &target).map(|_| ()),
            restore_prefix(&store, &central, &source, &target).map(|_| ()),
        ] {
            match res {
                Err(RestoreError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotADirectory => {}
                other => panic!(
                    "intermediate symlink in central prefix must fail closed with NotADirectory, got {other:?}"
                ),
            }
        }
        assert_eq!(
            fs::read(outside.join("sub/secret.txt")).unwrap(),
            b"outside-secret",
            "outside directory must never be modified or deleted through intermediate symlink"
        );
        assert!(!outside.join("sub/replacement.txt").exists());
    }

    #[test]
    fn widen_stack_spills_under_cap_and_restores_all_nested_dirs_verifying_inode() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        fs::create_dir_all(&central).unwrap();

        let mut dir_paths = Vec::new();
        let mut cur_host = central.clone();
        let mut cur_rel = String::new();
        for i in 0..10 {
            let seg = format!("d{i:02}");
            cur_host.push(&seg);
            cur_rel.push('/');
            cur_rel.push_str(&seg);
            fs::create_dir(&cur_host).unwrap();
            dir_paths.push((cur_host.clone(), prefix(&cur_rel)));
        }
        // Make all 10 nested directories 0o555 bottom-up.
        for (host, _) in dir_paths.iter().rev() {
            fs::set_permissions(host, fs::Permissions::from_mode(0o555)).unwrap();
        }

        let handle = meta::RootHandle::open(&central).unwrap();
        {
            let mut stack = WidenStack::new(&handle, 2);
            for (host, rel) in &dir_paths {
                let md = fs::symlink_metadata(host).unwrap();
                let orig = stack.widen_dir(rel).unwrap();
                assert_eq!(
                    orig,
                    Some((
                        meta::FileIdentity {
                            dev: md.dev(),
                            ino: md.ino(),
                        },
                        0o555,
                    ))
                );
                assert!(
                    stack.pinned_count <= 2,
                    "pinned_count {} exceeded max_pinned 2",
                    stack.pinned_count
                );
            }
            assert_eq!(stack.entries.len(), 10);
            assert_eq!(stack.pinned_count, 2);
            assert_eq!(
                stack.entries.iter().filter(|e| !e.is_pinned()).count(),
                8,
                "oldest 8 entries must be spilled"
            );
            // Drop `stack` without disarming: all 10 (2 pinned + 8 spilled)
            // must be restored deepest-first to 0o555.
        }

        for (host, _) in &dir_paths {
            assert_eq!(
                fs::symlink_metadata(host).unwrap().mode() & 0o777,
                0o555,
                "{} must be restored to 0o555 after WidenStack drop",
                host.display()
            );
        }

        // Restore writable modes top-down before tempdir cleanup.
        for (host, _) in &dir_paths {
            fs::set_permissions(host, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}
