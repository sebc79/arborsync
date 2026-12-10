use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::apply;
use crate::index::{self, LastSynced, LeafChange};
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, PathError, canonical_to_host, confine_host, strip_central};
use crate::recovery::{EpochId, MasterRecoveryMark, SealedEpoch, unix_now};
use crate::storage::{CheckoutId, RedbStorage, RestoreMark};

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
    Index(String),
    #[error("source {} is not a directory", .0.display())]
    SourceNotDirectory(PathBuf),
    #[error("source {} overlaps restore target {}", source_dir.display(), target.display())]
    SourceOverlapsTarget {
        source_dir: PathBuf,
        target: PathBuf,
    },
}

fn io_at(path: &Path, source: io::Error) -> RestoreError {
    RestoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn index_err(err: impl std::fmt::Display) -> RestoreError {
    RestoreError::Index(err.to_string())
}

/// Compare `source` with the central tree under `prefix`. `source` is that prefix.
pub fn plan_prefix(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<Vec<RestoreChange>, RestoreError> {
    Ok(diff_trees(central_root, source, prefix)?.0)
}

/// What `restore` would change that a slave holding `source` would otherwise pull.
///
/// The slave's live tree is `source`, and `last_synced` matches those files.
/// A path only in `source` is `AnnounceCreate` (a push), so it is not listed.
/// A path only on central is a pull (`delete`). A file or symlink whose
/// `FileNode` differs is a pull (`replace`). Two directories are not a pull.
/// Reconcile recurses on their child hash. No pulls is an empty vec, including
/// when the only differences are pushes.
pub fn pretend_lines(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<Vec<String>, RestoreError> {
    let (from_source, on_central) = collect_pair(central_root, source, prefix)?;
    let mut paths: BTreeSet<CanonicalPath> = from_source.keys().cloned().collect();
    paths.extend(on_central.keys().cloned());
    Ok(paths
        .into_iter()
        .filter_map(|path| pull_line(&path, on_central.get(&path), from_source.get(&path)))
        .collect())
}

fn pull_line(
    path: &CanonicalPath,
    central: Option<&FileMetadata>,
    source: Option<&FileMetadata>,
) -> Option<String> {
    match (source, central) {
        (None, Some(_)) => Some(format!("delete {}", path.as_str())),
        (Some(src), Some(live)) if src.kind == EntryKind::Dir && live.kind == EntryKind::Dir => {
            None
        }
        (Some(src), Some(live)) if file_node(src) != file_node(live) => {
            Some(format!("replace {}", path.as_str()))
        }
        _ => None,
    }
}

fn collect_pair(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<(BTreeMap<CanonicalPath, FileMetadata>, BTreeMap<CanonicalPath, FileMetadata>), RestoreError> {
    require_source_dir(source)?;
    let from_source = collect_tree(source, prefix)?;
    let on_central = collect_tree(&canonical_to_host(central_root, prefix), prefix)?;
    Ok((from_source, on_central))
}

fn diff_trees(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<(Vec<RestoreChange>, BTreeMap<CanonicalPath, FileMetadata>), RestoreError> {
    let (from_source, on_central) = collect_pair(central_root, source, prefix)?;
    let mut changes = Vec::new();
    for (path, meta) in &from_source {
        match on_central.get(path) {
            None => changes.push(RestoreChange {
                path: path.clone(),
                action: RestoreAction::Copy,
            }),
            Some(live) if live != meta => changes.push(RestoreChange {
                path: path.clone(),
                action: RestoreAction::Replace,
            }),
            Some(_) => {}
        }
    }
    for path in on_central.keys() {
        if !from_source.contains_key(path) {
            changes.push(RestoreChange {
                path: path.clone(),
                action: RestoreAction::Delete,
            });
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    Ok((changes, from_source))
}

/// Copy `source` onto `prefix`, commit the index, then seal the epoch.
pub fn restore_prefix(
    store: &RedbStorage,
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<RestoreOutcome, RestoreError> {
    require_source_dir(source)?;
    reject_overlapping_source(central_root, source, prefix)?;
    let (changes, manifest) = diff_trees(central_root, source, prefix)?;
    let copied = count(&changes, RestoreAction::Copy);
    let replaced = count(&changes, RestoreAction::Replace);
    let deleted = count(&changes, RestoreAction::Delete);
    let walk_node = index::manifest_dir_node(prefix, &manifest);
    let mark = store.restore_mark(prefix).map_err(index_err)?;
    let indexed_node = store
        .get_dir_node(&CheckoutId::master(), prefix)
        .map_err(index_err)?;

    if let Some(RestoreMark::Sealed {
        generation,
        dir_node,
    }) = mark
    {
        if dir_node == walk_node && changes.is_empty() && indexed_node == Some(walk_node) {
            return Ok(RestoreOutcome {
                prefix: prefix.clone(),
                generation,
                copied,
                replaced,
                deleted,
                already_matched: true,
            });
        }
    }

    let generation = match mark {
        Some(RestoreMark::Replacing { generation }) => generation,
        Some(RestoreMark::Sealed { generation, .. }) => generation.saturating_add(1),
        None => 1,
    };
    if !changes.is_empty() || indexed_node != Some(walk_node) {
        store
            .put_restore_mark(prefix, RestoreMark::Replacing { generation })
            .map_err(index_err)?;
    }
    let committed = apply_disk(central_root, source, prefix, &changes, &manifest)?;
    commit_manifest(store, central_root, prefix, &committed)?;
    let dir_node = store
        .get_dir_node(&CheckoutId::master(), prefix)
        .map_err(index_err)?
        .unwrap_or(walk_node);
    store
        .put_restore_mark(
            prefix,
            RestoreMark::Sealed {
                generation,
                dir_node,
            },
        )
        .map_err(index_err)?;
    let sealed_root = index::subtree_root_opt(store, &CheckoutId::master(), prefix)
        .map_err(index_err)?;
    let epoch_id = EpochId::random();
    let sealed_at_unix = unix_now();
    let allocated = store
        .allocate_recovery_mark(prefix, |seq| {
            MasterRecoveryMark::Sealed(SealedEpoch {
                seq,
                epoch_id,
                sealed_root,
                sealed_at_unix,
            })
        })
        .map_err(index_err)?;
    if let MasterRecoveryMark::Sealed(sealed) = allocated {
        store
            .seal_recovery_epoch(prefix, &sealed, None)
            .map_err(index_err)?;
    }
    Ok(RestoreOutcome {
        prefix: prefix.clone(),
        generation,
        copied,
        replaced,
        deleted,
        already_matched: false,
    })
}

fn count(changes: &[RestoreChange], action: RestoreAction) -> u64 {
    changes
        .iter()
        .filter(|change| change.action == action)
        .count() as u64
}

fn require_source_dir(source: &Path) -> Result<(), RestoreError> {
    let meta = fs::symlink_metadata(source).map_err(|err| io_at(source, err))?;
    if !meta.is_dir() {
        return Err(RestoreError::SourceNotDirectory(source.to_path_buf()));
    }
    Ok(())
}

fn reject_overlapping_source(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
) -> Result<(), RestoreError> {
    let canon_source = fs::canonicalize(source).map_err(|err| io_at(source, err))?;
    let target_host = canonical_to_host(central_root, prefix);
    let canon_target = crate::path::resolve_existing_ancestor(&target_host)
        .map_err(|err| io_at(&target_host, err))?;
    if crate::path::local_paths_overlap(&canon_source, &canon_target) {
        return Err(RestoreError::SourceOverlapsTarget {
            source_dir: canon_source,
            target: canon_target,
        });
    }
    Ok(())
}

fn collect_tree(
    host_root: &Path,
    prefix: &CanonicalPath,
) -> Result<BTreeMap<CanonicalPath, FileMetadata>, RestoreError> {
    let mut out = BTreeMap::new();
    let Some(root_meta) = meta::collect_from_path(host_root).map_err(|err| io_at(host_root, err))?
    else {
        return Ok(out);
    };
    let is_dir = root_meta.kind == EntryKind::Dir;
    out.insert(prefix.clone(), root_meta);
    if is_dir {
        crate::crawl::walk_children(
            host_root,
            prefix,
            prefix,
            prefix.as_str() == "/",
            false,
            false,
            io_at,
            RestoreError::from,
            |child, host_child| {
                let Some(meta) =
                    meta::collect_from_path(&host_child).map_err(|err| io_at(&host_child, err))?
                else {
                    return Ok(false);
                };
                let descend = meta.kind == EntryKind::Dir;
                out.insert(child, meta);
                Ok(descend)
            },
        )?;
    }
    Ok(out)
}

struct WidenGuard {
    restored: Vec<(PathBuf, u32)>,
}

impl WidenGuard {
    fn new() -> Self {
        Self {
            restored: Vec::new(),
        }
    }

    fn record(&mut self, path: PathBuf, orig_mode: u32) {
        self.restored.push((path, orig_mode));
    }

    fn disarm(&mut self) {
        self.restored.clear();
    }
}

impl Drop for WidenGuard {
    fn drop(&mut self) {
        for (path, orig_mode) in self.restored.drain(..).rev() {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(orig_mode));
        }
    }
}

fn widen_readonly_dirs(
    central_root: &Path,
    prefix: &CanonicalPath,
    changes: &[RestoreChange],
    manifest: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<WidenGuard, RestoreError> {
    let mut dirs: BTreeSet<CanonicalPath> = BTreeSet::new();
    dirs.insert(prefix.clone());
    for change in changes {
        dirs.insert(change.path.clone());
        for anc in change.path.ancestors() {
            if prefix.covers(&anc) {
                dirs.insert(anc);
            }
        }
    }
    for (path, meta) in manifest {
        if meta.kind == EntryKind::Dir {
            dirs.insert(path.clone());
        }
        for anc in path.ancestors() {
            if prefix.covers(&anc) {
                dirs.insert(anc);
            }
        }
    }
    let mut ordered: Vec<CanonicalPath> = dirs.into_iter().collect();
    ordered.sort_by(|a, b| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));

    let mut guard = WidenGuard::new();
    for dir in ordered {
        let host = confine_host(central_root, &dir)?;
        match fs::symlink_metadata(&host) {
            Ok(md) if md.file_type().is_dir() => {
                let mode = md.mode() & 0o7777;
                if (mode & 0o700) != 0o700 {
                    fs::set_permissions(&host, fs::Permissions::from_mode(mode | 0o700))
                        .map_err(|err| io_at(&host, err))?;
                    guard.record(host, mode);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_at(&host, err)),
        }
    }
    Ok(guard)
}

fn apply_disk(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
    changes: &[RestoreChange],
    manifest: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<BTreeMap<CanonicalPath, FileMetadata>, RestoreError> {
    let mut widen_guard = widen_readonly_dirs(central_root, prefix, changes, manifest)?;
    let mut dirty_dirs = apply::DirSyncBatch::default();
    let mut deletes: Vec<&RestoreChange> = changes
        .iter()
        .filter(|change| change.action == RestoreAction::Delete)
        .collect();
    deletes.sort_by_key(|change| std::cmp::Reverse(change.path.depth()));
    for change in deletes {
        apply::remove_live_deferred(central_root, &change.path, &mut dirty_dirs)?;
    }

    let mut writes: Vec<&RestoreChange> = changes
        .iter()
        .filter(|change| change.action != RestoreAction::Delete)
        .collect();
    writes.sort_by_key(|change| change.path.depth());
    for change in writes {
        let Some(meta) = manifest.get(&change.path) else {
            return Err(RestoreError::Index(format!(
                "missing manifest row {}",
                change.path.as_str()
            )));
        };
        install(
            central_root,
            source,
            prefix,
            &change.path,
            meta,
            &mut dirty_dirs,
        )?;
    }
    dirty_dirs.sync_all()?;

    let mut committed = BTreeMap::new();
    for (path, meta) in manifest {
        if meta.kind != EntryKind::Dir {
            let host = confine_host(central_root, path)?;
            let live = meta::refresh_disk_meta(&host, meta).map_err(|err| io_at(&host, err))?;
            committed.insert(path.clone(), live);
        }
    }

    let mut dirs: Vec<(&CanonicalPath, &FileMetadata)> = manifest
        .iter()
        .filter(|(_, meta)| meta.kind == EntryKind::Dir)
        .collect();
    dirs.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
    for (path, meta) in dirs {
        apply::mkdir_live_deferred(central_root, path, meta, &mut dirty_dirs)?;
        let host = confine_host(central_root, path)?;
        let live = meta::refresh_disk_meta(&host, meta).map_err(|err| io_at(&host, err))?;
        committed.insert(path.clone(), live);
    }
    widen_guard.disarm();
    dirty_dirs.sync_all()?;
    Ok(committed)
}

fn install(
    central_root: &Path,
    source: &Path,
    prefix: &CanonicalPath,
    path: &CanonicalPath,
    meta: &FileMetadata,
    dirty_dirs: &mut apply::DirSyncBatch,
) -> Result<(), RestoreError> {
    let host = confine_host(central_root, path)?;
    match fs::symlink_metadata(&host) {
        Ok(md) => {
            let ft = md.file_type();
            let same_kind = match meta.kind {
                EntryKind::File => ft.is_file(),
                EntryKind::Dir => ft.is_dir(),
                EntryKind::Symlink => ft.is_symlink(),
            };
            if !same_kind {
                apply::remove_live_deferred(central_root, path, dirty_dirs)?;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_at(&host, err)),
    }
    let src_host = canonical_to_host(source, &strip_central(prefix, path)?);
    match meta.kind {
        EntryKind::Dir => {
            let mut writable = meta.clone();
            writable.mode = (meta.mode & 0o7777) | 0o700;
            apply::mkdir_live_deferred(central_root, path, &writable, dirty_dirs)?;
        }
        EntryKind::File => {
            apply::copy_file_live_deferred(central_root, &src_host, &host, meta, dirty_dirs)?
        }
        EntryKind::Symlink => {
            let link_target = fs::read_link(&src_host).map_err(|err| io_at(&src_host, err))?;
            apply::stage_symlink_target_deferred(
                central_root,
                link_target.as_os_str(),
                &host,
                meta,
                dirty_dirs,
            )?;
        }
    }
    Ok(())
}

fn reserved_kept(prefix: &CanonicalPath, path: &CanonicalPath) -> bool {
    prefix.as_str() == "/" && path.has_reserved_root_name()
}

fn commit_manifest(
    store: &RedbStorage,
    central_root: &Path,
    prefix: &CanonicalPath,
    manifest: &BTreeMap<CanonicalPath, FileMetadata>,
) -> Result<(), RestoreError> {
    let ck = CheckoutId::master();
    let indexed: BTreeMap<CanonicalPath, FileMetadata> = store
        .range_meta(&ck, prefix)
        .map_err(index_err)?
        .into_iter()
        .collect();
    let mut rows: Vec<(CanonicalPath, Option<FileMetadata>)> = Vec::new();
    let mut ancestors: Vec<CanonicalPath> = prefix.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors {
        if store.get_meta(&ck, &dir).map_err(index_err)?.is_some() {
            continue;
        }
        let host = canonical_to_host(central_root, &dir);
        let found = meta::collect_from_path(&host)
            .map_err(|err| io_at(&host, err))?
            .unwrap_or_else(|| FileMetadata::directory(0, 0o040755));
        rows.push((dir, Some(found)));
    }
    for path in indexed.keys() {
        if manifest.contains_key(path) || reserved_kept(prefix, path) {
            continue;
        }
        rows.push((path.clone(), None));
    }
    for (path, meta) in manifest {
        if indexed.get(path) == Some(meta) {
            continue;
        }
        rows.push((path.clone(), Some(meta.clone())));
    }
    let changes: Vec<LeafChange<'_>> = rows
        .iter()
        .map(|(path, meta)| LeafChange {
            path,
            meta: meta.as_ref(),
            last_synced: LastSynced::AdoptLeaf,
        })
        .collect();
    if !changes.is_empty() {
        index::commit_leaves(store, &ck, changes).map_err(index_err)?;
    }
    index::repair_dir_nodes_with_ancestors(store, &ck, prefix).map_err(index_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::merkle::DirChild;
    use crate::reconcile::{WalkAction, decide_child};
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
        assert_eq!(
            store
                .restore_epochs()
                .unwrap()
                .into_iter()
                .find(|(path, _)| path.as_str() == "/src")
                .map(|(_, generation)| generation),
            Some(1)
        );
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
            decide_child(Some(&slave), None, Some(node), Some(node)),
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
            decide_child(Some(&local), Some(&master), Some(new_node), Some(new_node)),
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
            decide_child(None, Some(&extra_child), None, None),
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
            store.restore_mark(&prefix("/src")).unwrap(),
            Some(RestoreMark::Sealed { generation: 1, .. })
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
            .put_restore_mark(&prefix("/src"), RestoreMark::Replacing { generation: 2 })
            .unwrap();
        fs::write(source.join("keep.txt"), b"newer").unwrap();

        let second = restore_prefix(&store, &central, &source, &prefix("/src")).unwrap();
        assert_eq!(second.generation, 2);
        assert!(!second.already_matched);
        assert_eq!(fs::read(central.join("src/keep.txt")).unwrap(), b"newer");
        match store.restore_mark(&prefix("/src")).unwrap() {
            Some(RestoreMark::Sealed { generation, .. }) => assert_eq!(generation, 2),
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
        match store.restore_mark(&prefix("/src")).unwrap() {
            Some(RestoreMark::Sealed { generation, .. }) => assert_eq!(generation, 2),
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
    fn commit_manifest_skips_unchanged_rows_and_scopes_repair_to_prefix_ancestors() {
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
        // 2. Corrupt DIR_NODES on sibling /other — repaired only if repair_dir_nodes scans the whole tree.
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

        commit_manifest(&store, tmp.path(), &prefix("/src"), &manifest).unwrap();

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
            "repair_dir_nodes must be scoped to prefix and its ancestors, not unrelated siblings"
        );
        assert_eq!(
            store.get_dir_node(&ck, &prefix("/src")).unwrap(),
            Some(index::manifest_dir_node(&prefix("/src"), &manifest))
        );
    }

    #[test]
    fn install_replaces_existing_file_without_opening_or_rehashing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();

        // Put an unreadable regular file AND a FIFO in central; install checks symlink_metadata
        // rather than collect_from_path so it neither opens/hashes the old file nor blocks on FIFO.
        let old_file = central.join("src/replace.txt");
        fs::write(&old_file, b"old-unreadable").unwrap();
        fs::set_permissions(&old_file, fs::Permissions::from_mode(0o000)).unwrap();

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

        let mut dirty_dirs = apply::DirSyncBatch::default();
        install(
            &central,
            &source,
            &prefix("/src"),
            &prefix("/src/replace.txt"),
            &replace_meta,
            &mut dirty_dirs,
        )
        .unwrap();
        install(
            &central,
            &source,
            &prefix("/src"),
            &prefix("/src/was_fifo.txt"),
            &fifo_meta,
            &mut dirty_dirs,
        )
        .unwrap();
        dirty_dirs.sync_all().unwrap();

        assert_eq!(fs::read(central.join("src/replace.txt")).unwrap(), b"fresh-bytes");
        assert_eq!(fs::read(central.join("src/was_fifo.txt")).unwrap(), b"now-regular");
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
            !index::repair_dir_nodes(&store, &ck, &prefix("/")).unwrap(),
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
}
