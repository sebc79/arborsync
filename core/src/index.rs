use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Bound, ControlFlow};

use crate::hash::{DirNode, SubtreeRoot};
use crate::merkle::{DirChild, dir_node, empty_dir_node, file_node, hash_dir_entry};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::{CanonicalPath, EntryName, join_central, strip_central};
use crate::storage::{
    CheckoutId, LastSyncedRow, RedbReadTxn, RedbStorage, RedbStoreError, RedbWriteBatch,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastSynced {
    AdoptLeaf,
    Keep,
}

pub struct LeafChange<'a> {
    pub path: &'a CanonicalPath,
    pub meta: Option<&'a FileMetadata>,
    pub last_synced: LastSynced,
}

type DirEntries = BTreeMap<EntryName, (EntryKind, [u8; 32])>;

/// Direct children of each loaded directory. Lives across `commit_leaf_with`
/// calls so later ancestor hashes do not re-query storage.
#[derive(Clone, Debug, Default)]
pub struct DirChildren {
    by_parent: BTreeMap<CanonicalPath, DirEntries>,
}

impl DirChildren {
    pub fn clear(&mut self) {
        self.by_parent.clear();
    }

    fn ensure_loaded(
        &mut self,
        txn: &RedbReadTxn,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        if self.by_parent.contains_key(dir) {
            return Ok(());
        }
        let mut kids = DirEntries::new();
        for (path, meta) in txn.range_meta_children(ck, dir, None)? {
            let Ok(name) = EntryName::parse(path.name()) else {
                continue;
            };
            let node = match meta.kind {
                EntryKind::File | EntryKind::Symlink => *file_node(&meta).as_bytes(),
                EntryKind::Dir => *txn
                    .get_dir_node(ck, &path)?
                    .unwrap_or_else(empty_dir_node)
                    .as_bytes(),
            };
            kids.insert(name, (meta.kind, node));
        }
        self.by_parent.insert(dir.clone(), kids);
        Ok(())
    }

    fn kind_of(&self, path: &CanonicalPath) -> Option<EntryKind> {
        let parent = path.parent()?;
        let name = EntryName::parse(path.name()).ok()?;
        self.by_parent
            .get(&parent)
            .and_then(|kids| kids.get(&name))
            .map(|(kind, _)| *kind)
    }

    fn apply(&mut self, path: &CanonicalPath, meta: Option<&FileMetadata>) {
        match meta {
            Some(meta) if meta.kind == EntryKind::Dir => {
                if let (Some(parent), Ok(name)) = (path.parent(), EntryName::parse(path.name())) {
                    if let Some(kids) = self.by_parent.get_mut(&parent) {
                        if kids.get(&name).map(|(k, _)| *k) != Some(EntryKind::Dir) {
                            kids.insert(name, (EntryKind::Dir, *empty_dir_node().as_bytes()));
                        }
                    }
                }
                self.by_parent.entry(path.clone()).or_default();
            }
            Some(meta) => {
                self.drop_subtree(path);
                if let (Some(parent), Ok(name)) = (path.parent(), EntryName::parse(path.name())) {
                    if let Some(kids) = self.by_parent.get_mut(&parent) {
                        kids.insert(name, (meta.kind, *file_node(meta).as_bytes()));
                    }
                }
            }
            None => {
                self.drop_subtree(path);
                if let (Some(parent), Ok(name)) = (path.parent(), EntryName::parse(path.name())) {
                    if let Some(kids) = self.by_parent.get_mut(&parent) {
                        kids.remove(&name);
                    }
                }
            }
        }
    }

    fn drop_subtree(&mut self, prefix: &CanonicalPath) {
        if prefix.as_str() == "/" {
            self.by_parent.clear();
            return;
        }
        self.by_parent.remove(prefix);
        let mut start = String::with_capacity(prefix.as_str().len() + 1);
        start.push_str(prefix.as_str());
        start.push('/');
        let mut end = String::with_capacity(prefix.as_str().len() + 1);
        end.push_str(prefix.as_str());
        end.push('0');
        let doomed: Vec<CanonicalPath> = self
            .by_parent
            .range::<str, _>((Bound::Included(start.as_str()), Bound::Excluded(end.as_str())))
            .map(|(dir, _)| dir.clone())
            .collect();
        for dir in doomed {
            self.by_parent.remove(&dir);
        }
    }

    fn hash_dir(&self, dir: &CanonicalPath) -> DirNode {
        let Some(kids) = self.by_parent.get(dir) else {
            return empty_dir_node();
        };
        let mut hasher = blake3::Hasher::new();
        for (name, (kind, node)) in kids {
            hash_dir_entry(&mut hasher, *kind, name, node);
        }
        DirNode::from_bytes(*hasher.finalize().as_bytes())
    }

    fn set_child_node(&mut self, parent: &CanonicalPath, child: &CanonicalPath, node: DirNode) {
        let (Some(kids), Ok(name)) = (
            self.by_parent.get_mut(parent),
            EntryName::parse(child.name()),
        ) else {
            return;
        };
        if let Some((_, slot)) = kids.get_mut(&name) {
            *slot = *node.as_bytes();
        }
    }
}

/// Commit one leaf and every directory hash it changes in a single batch.
/// `leaf` of `None` removes the path and, for a directory, everything under it.
#[cfg(test)]
pub fn commit_leaf_with(
    store: &RedbStorage,
    ck: &CheckoutId,
    path: &CanonicalPath,
    leaf: Option<&FileMetadata>,
    last_synced: LastSynced,
    cache: &mut DirChildren,
) -> Result<(), RedbStoreError> {
    commit_leaves_with(
        store,
        ck,
        [LeafChange {
            path,
            meta: leaf,
            last_synced,
        }],
        cache,
    )
}

/// Commit many leaves and recompute each dirty directory once.
pub fn commit_leaves<'a>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
) -> Result<(), RedbStoreError> {
    commit_leaves_with(store, ck, changes, &mut DirChildren::default())
}

struct CacheGuard<'a> {
    cache: &'a mut DirChildren,
    armed: bool,
}

impl<'a> CacheGuard<'a> {
    fn new(cache: &'a mut DirChildren) -> Self {
        Self { cache, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CacheGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cache.clear();
        }
    }
}

pub fn commit_leaves_with<'a>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
    cache: &mut DirChildren,
) -> Result<(), RedbStoreError> {
    commit_leaves_with_hook(store, ck, changes, cache, |_| Ok(()))
}

fn remap_prefix(
    from: &CanonicalPath,
    to: &CanonicalPath,
    path: &CanonicalPath,
) -> CanonicalPath {
    if path == from {
        return to.clone();
    }
    let rel = strip_central(from, path).expect("descendant under from");
    join_central(to, rel.as_str().trim_start_matches('/')).expect("valid remapped path")
}

/// Atomically remap `from` (and any indexed descendants when `to_new` is a
/// directory) to `to` in a single write transaction, moving descendant
/// `last_synced` rows and updating all affected `DIR_NODES` and ancestors.
pub fn rename_subtree_with(
    store: &RedbStorage,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    to_new: &FileMetadata,
    last_synced: LastSynced,
    cache: &mut DirChildren,
) -> Result<(), RedbStoreError> {
    let read_txn = store.begin_read()?;
    let purge_to = to != from
        && (read_txn.get_meta(ck, to)?.is_some()
            || (to_new.kind == EntryKind::Dir && last_synced == LastSynced::AdoptLeaf));
    let (descendant_meta, descendant_last_synced) = if to_new.kind == EntryKind::Dir {
        let metas: Vec<(CanonicalPath, FileMetadata)> = read_txn
            .range_meta(ck, from)?
            .into_iter()
            .filter(|(path, _)| path != from)
            .map(|(old_path, meta)| (remap_prefix(from, to, &old_path), meta))
            .collect();
        let synced: Vec<(CanonicalPath, CanonicalPath, LastSyncedRow)> = read_txn
            .range_last_synced(ck, from)?
            .into_iter()
            .filter(|(path, _)| path != from)
            .map(|(old_path, row)| {
                let new_path = remap_prefix(from, to, &old_path);
                (old_path, new_path, row)
            })
            .collect();
        (metas, synced)
    } else {
        (Vec::new(), Vec::new())
    };
    drop(read_txn);

    let mut changes: Vec<LeafChange<'_>> = Vec::with_capacity(descendant_meta.len() + 3);
    changes.push(LeafChange {
        path: from,
        meta: None,
        last_synced,
    });
    if purge_to {
        changes.push(LeafChange {
            path: to,
            meta: None,
            last_synced,
        });
    }
    changes.push(LeafChange {
        path: to,
        meta: Some(to_new),
        last_synced,
    });
    for (new_path, meta) in &descendant_meta {
        changes.push(LeafChange {
            path: new_path,
            meta: Some(meta),
            last_synced: LastSynced::Keep,
        });
    }

    commit_leaves_with_hook(store, ck, changes, cache, |batch| {
        if last_synced == LastSynced::Keep {
            for (old_path, _, _) in &descendant_last_synced {
                batch.del_last_synced(ck, old_path)?;
            }
        }
        for (_, new_path, row) in &descendant_last_synced {
            batch.put_last_synced(ck, new_path, row.node, row.content_hash)?;
        }
        Ok(())
    })
}

fn commit_leaves_with_hook<'a>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
    cache: &mut DirChildren,
    before_commit: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<(), RedbStoreError>,
) -> Result<(), RedbStoreError> {
    let changes: Vec<LeafChange<'a>> = changes.into_iter().collect();
    if changes.is_empty() {
        return Ok(());
    }

    let mut dirty = HashSet::new();
    for change in &changes {
        if matches!(change.meta, Some(meta) if meta.kind == EntryKind::Dir) {
            dirty.insert(change.path.clone());
        }
        dirty.extend(change.path.ancestors());
    }

    let read_txn = store.begin_read()?;
    for dir in &dirty {
        cache.ensure_loaded(&read_txn, ck, dir)?;
    }

    let mut dirty: Vec<CanonicalPath> = dirty.into_iter().collect();
    dirty.sort_by_key(|path| std::cmp::Reverse(path.depth()));
    #[cfg(debug_assertions)]
    let mut written = Vec::with_capacity(dirty.len());

    let mut guard = CacheGuard::new(cache);
    store.write_batch(|batch| {
        for change in &changes {
            let was_dir = if change.path.as_str() == "/" {
                matches!(read_txn.get_meta(ck, change.path)?, Some(old) if old.kind == EntryKind::Dir)
            } else {
                guard.cache.kind_of(change.path) == Some(EntryKind::Dir)
            };
            apply_leaf(&read_txn, batch, ck, change, was_dir)?;
            guard.cache.apply(change.path, change.meta);
        }

        for dir in dirty {
            let is_live_dir = dir.as_str() == "/"
                || guard.cache.kind_of(&dir) == Some(EntryKind::Dir)
                || (guard.cache.kind_of(&dir).is_none()
                    && guard
                        .cache
                        .by_parent
                        .get(&dir)
                        .is_some_and(|kids| !kids.is_empty()));
            if is_live_dir {
                let node = guard.cache.hash_dir(&dir);
                if let Some(parent) = dir.parent() {
                    guard.cache.set_child_node(&parent, &dir, node);
                }
                batch.put_dir_node(ck, &dir, node)?;
                #[cfg(debug_assertions)]
                written.push(dir);
            } else {
                batch.del_dir_node(ck, &dir)?;
            }
        }
        before_commit(batch)?;
        Ok(())
    })?;
    guard.disarm();
    drop(read_txn);

    #[cfg(debug_assertions)]
    debug_check_committed_dirs(store, ck, &written);
    Ok(())
}

#[cfg(debug_assertions)]
fn debug_check_committed_dirs(store: &RedbStorage, ck: &CheckoutId, dirs: &[CanonicalPath]) {
    match committed_dirs_match(store, ck, dirs) {
        Ok(true) => {}
        Ok(false) => panic!("committed DirNode does not match a recompute from children"),
        Err(err) => panic!("committed DirNode recompute failed: {err}"),
    }
}

#[cfg(any(debug_assertions, test))]
fn committed_dirs_match(
    store: &RedbStorage,
    ck: &CheckoutId,
    dirs: &[CanonicalPath],
) -> Result<bool, RedbStoreError> {
    let txn = store.begin_read()?;
    let mut ordered = dirs.to_vec();
    ordered.sort_by_key(|path| std::cmp::Reverse(path.depth()));
    let mut computed = HashMap::new();
    for dir in ordered {
        let fresh = recompute(&txn, ck, &dir, &computed)?;
        if txn.get_dir_node(ck, &dir)? != Some(fresh) {
            return Ok(false);
        }
        computed.insert(dir, fresh);
    }
    Ok(true)
}

/// `DirNode(central)`, or the `FileNode` when a checkout maps a single file,
/// or the empty directory when the master has never seen the path.
pub fn subtree_root(
    store: &RedbStorage,
    ck: &CheckoutId,
    central: &CanonicalPath,
) -> Result<SubtreeRoot, RedbStoreError> {
    let txn = store.begin_read()?;
    if let Some(node) = txn.get_dir_node(ck, central)? {
        return Ok(node.into());
    }
    match txn.get_meta(ck, central)? {
        Some(meta) if meta.kind != EntryKind::Dir => Ok(file_node(&meta).into()),
        _ => Ok(empty_dir_node().into()),
    }
}

/// Like [`subtree_root`], but returns `None` when `path` is absent from the index
/// instead of conflating absence with an existing empty directory.
pub fn subtree_root_opt(
    store: &RedbStorage,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<Option<SubtreeRoot>, RedbStoreError> {
    let txn = store.begin_read()?;
    let Some(meta) = txn.get_meta(ck, path)? else {
        if path.as_str() == "/" {
            return Ok(Some(
                txn.get_dir_node(ck, path)?
                    .unwrap_or_else(empty_dir_node)
                    .into(),
            ));
        }
        return Ok(None);
    };
    if meta.kind == EntryKind::Dir {
        Ok(Some(
            txn.get_dir_node(ck, path)?
                .unwrap_or_else(empty_dir_node)
                .into(),
        ))
    } else {
        Ok(Some(file_node(&meta).into()))
    }
}

/// Compare a follower checkout's reported subtree root against master's.
///
/// For paths strictly below `central`, absence (`None`) and an empty directory
/// (`Some(empty_dir_node)`) are distinct so a deleted empty subdirectory cannot
/// silently pass convergence. For `path == central` (a checkout's own root,
/// which always exists on disk on the slave), an empty checkout root matches an
/// absent central prefix.
pub fn roots_match_for_checkout(
    central: &CanonicalPath,
    path: &CanonicalPath,
    slave_root: Option<SubtreeRoot>,
    master_root: Option<SubtreeRoot>,
) -> bool {
    if slave_root == master_root {
        return true;
    }
    if path == central && path.as_str() != "/" {
        let empty = Some(SubtreeRoot::from(empty_dir_node()));
        return (slave_root == empty && master_root.is_none())
            || (slave_root.is_none() && master_root == empty);
    }
    false
}

pub fn root_is_dirty(store: &RedbStorage, ck: &CheckoutId) -> Result<bool, RedbStoreError> {
    let txn = store.begin_read()?;
    let root = CanonicalPath::root();
    let recomputed = recompute(&txn, ck, &root, &HashMap::new())?;
    Ok(txn.get_dir_node(ck, &root)? != Some(recomputed))
}

fn apply_leaf(
    read_txn: &RedbReadTxn,
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    change: &LeafChange<'_>,
    was_dir: bool,
) -> Result<(), RedbStoreError> {
    match change.meta {
        Some(meta) => {
            if meta.kind != EntryKind::Dir && was_dir {
                let kept = match change.last_synced {
                    LastSynced::Keep => read_txn.get_last_synced_row(ck, change.path)?,
                    LastSynced::AdoptLeaf => None,
                };
                batch.purge_prefix(ck, change.path)?;
                if let Some(row) = kept {
                    batch.put_last_synced(ck, change.path, row.node, row.content_hash)?;
                }
            }
            batch.put_meta(ck, change.path, meta)?;
            if change.last_synced == LastSynced::AdoptLeaf {
                batch.put_last_synced(ck, change.path, file_node(meta), Some(meta.content_hash))?;
            }
        }
        None if change.last_synced == LastSynced::Keep => {
            batch.del_meta_prefix(ck, change.path)?;
            batch.del_dir_prefix(ck, change.path)?;
        }
        None => batch.purge_prefix(ck, change.path)?,
    }
    Ok(())
}

/// Rewrite directory hashes that do not match their indexed children.
/// Files in a repaired directory lose `last_synced` so reconcile announces them.
pub fn repair_dir_nodes(
    store: &RedbStorage,
    ck: &CheckoutId,
    root: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    repair_dir_nodes_inner(store, ck, root, false)
}

/// Like [`repair_dir_nodes`], also repairing `root`'s ancestor chain up to `/`
/// without scanning unrelated sibling subtrees.
pub fn repair_dir_nodes_with_ancestors(
    store: &RedbStorage,
    ck: &CheckoutId,
    root: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    repair_dir_nodes_inner(store, ck, root, true)
}

fn repair_dir_nodes_inner(
    store: &RedbStorage,
    ck: &CheckoutId,
    root: &CanonicalPath,
    include_ancestors: bool,
) -> Result<bool, RedbStoreError> {
    let txn = store.begin_read()?;
    let rows = txn.range_meta(ck, root)?;
    let (by_parent, dirs) = group_by_parent(root, rows.iter().map(|(p, m)| (p, m)));

    let mut computed: HashMap<CanonicalPath, DirNode> = HashMap::new();
    let mut stale_files: Vec<CanonicalPath> = Vec::new();
    let mut writes: Vec<(CanonicalPath, DirNode)> = Vec::new();
    for dir in &dirs {
        let kids = by_parent.get(dir).map(Vec::as_slice).unwrap_or(&[]);
        check_and_record_dir(
            &txn,
            ck,
            dir,
            kids,
            &mut computed,
            &mut stale_files,
            &mut writes,
        )?;
    }
    if include_ancestors {
        for ancestor in root.ancestors() {
            let children = txn.range_meta_children(ck, &ancestor, None)?;
            let refs: Vec<_> = children.iter().map(|(p, m)| (p, m)).collect();
            check_and_record_dir(
                &txn,
                ck,
                &ancestor,
                &refs,
                &mut computed,
                &mut stale_files,
                &mut writes,
            )?;
        }
    }
    drop(txn);
    if writes.is_empty() {
        return Ok(false);
    }
    store.write_batch(|batch| {
        for path in &stale_files {
            batch.del_last_synced(ck, path)?;
        }
        for (dir, node) in &writes {
            batch.put_dir_node(ck, dir, *node)?;
        }
        Ok(())
    })?;
    Ok(true)
}

fn check_and_record_dir(
    txn: &RedbReadTxn,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    kids: &[(&CanonicalPath, &FileMetadata)],
    computed: &mut HashMap<CanonicalPath, DirNode>,
    stale_files: &mut Vec<CanonicalPath>,
    writes: &mut Vec<(CanonicalPath, DirNode)>,
) -> Result<(), RedbStoreError> {
    let fresh = dir_node(&rows_to_dir_children(kids, computed, Some((txn, ck)))?);
    let stored = txn.get_dir_node(ck, dir)?;
    if stored != Some(fresh) {
        let against_stored =
            dir_node(&rows_to_dir_children(kids, &HashMap::new(), Some((txn, ck)))?);
        if stored != Some(against_stored) {
            for (path, meta) in kids {
                if matches!(meta.kind, EntryKind::File | EntryKind::Symlink) {
                    stale_files.push((*path).clone());
                }
            }
        }
        writes.push((dir.clone(), fresh));
    }
    computed.insert(dir.clone(), fresh);
    Ok(())
}

/// Compute the Merkle [`DirNode`] for `prefix` from an in-memory manifest in O(N).
pub(crate) fn manifest_dir_node(
    prefix: &CanonicalPath,
    manifest: &BTreeMap<CanonicalPath, FileMetadata>,
) -> DirNode {
    let (by_parent, dirs) = group_by_parent(prefix, manifest.iter());
    let mut computed: HashMap<CanonicalPath, DirNode> = HashMap::new();
    for dir in dirs {
        let kids = by_parent.get(&dir).map(Vec::as_slice).unwrap_or(&[]);
        let entries = rows_to_dir_children(kids, &computed, None).expect("in-memory manifest");
        computed.insert(dir, dir_node(&entries));
    }
    computed.get(prefix).copied().unwrap_or_else(empty_dir_node)
}

fn group_by_parent<'a>(
    root: &CanonicalPath,
    rows: impl Iterator<Item = (&'a CanonicalPath, &'a FileMetadata)>,
) -> (
    HashMap<CanonicalPath, Vec<(&'a CanonicalPath, &'a FileMetadata)>>,
    Vec<CanonicalPath>,
) {
    let mut by_parent: HashMap<CanonicalPath, Vec<(&'a CanonicalPath, &'a FileMetadata)>> =
        HashMap::new();
    let mut dirs = Vec::new();
    for (path, meta) in rows {
        if let Some(parent) = path.parent() {
            by_parent.entry(parent).or_default().push((path, meta));
        }
        if meta.kind == EntryKind::Dir {
            dirs.push(path.clone());
        }
    }
    if !dirs.iter().any(|dir| dir == root) {
        dirs.push(root.clone());
    }
    dirs.sort_by_key(|path| std::cmp::Reverse(path.depth()));
    (by_parent, dirs)
}

fn rows_to_dir_children(
    rows: &[(&CanonicalPath, &FileMetadata)],
    computed: &HashMap<CanonicalPath, DirNode>,
    read: Option<(&RedbReadTxn, &CheckoutId)>,
) -> Result<Vec<DirChild>, RedbStoreError> {
    let mut entries = Vec::with_capacity(rows.len());
    for &(path, meta) in rows {
        let Ok(name) = EntryName::parse(path.name()) else {
            continue;
        };
        entries.push(match meta.kind {
            EntryKind::File => DirChild::File {
                name,
                node: file_node(meta),
            },
            EntryKind::Symlink => DirChild::Symlink {
                name,
                node: file_node(meta),
            },
            EntryKind::Dir => DirChild::Directory {
                name,
                node: match computed.get(path) {
                    Some(node) => *node,
                    None => match read {
                        Some((txn, ck)) => txn
                            .get_dir_node(ck, path)?
                            .unwrap_or_else(empty_dir_node),
                        None => empty_dir_node(),
                    },
                },
            },
        });
    }
    Ok(entries)
}

fn recompute(
    txn: &RedbReadTxn,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    computed: &HashMap<CanonicalPath, DirNode>,
) -> Result<DirNode, RedbStoreError> {
    let children = txn.range_meta_children(ck, dir, None)?;
    let refs: Vec<_> = children.iter().map(|(p, m)| (p, m)).collect();
    Ok(dir_node(&rows_to_dir_children(&refs, computed, Some((txn, ck)))?))
}

#[cfg(test)]
pub(crate) fn list_children(
    store: &RedbStorage,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<Vec<DirChild>, RedbStoreError> {
    list_children_range(store, ck, dir, None, None)
}

pub(crate) fn dir_has_children(
    store: &RedbStorage,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    let txn = store.begin_read()?;
    let mut found = false;
    txn.visit_meta_children(ck, dir, None, |_, _| {
        found = true;
        Ok(ControlFlow::Break(()))
    })?;
    Ok(found)
}

fn meta_to_dir_child(
    txn: &RedbReadTxn,
    ck: &CheckoutId,
    path: &CanonicalPath,
    meta: &FileMetadata,
) -> Result<Option<DirChild>, RedbStoreError> {
    let Ok(name) = EntryName::parse(path.name()) else {
        return Ok(None);
    };
    Ok(Some(match meta.kind {
        EntryKind::File => DirChild::File {
            name,
            node: file_node(meta),
        },
        EntryKind::Symlink => DirChild::Symlink {
            name,
            node: file_node(meta),
        },
        EntryKind::Dir => DirChild::Directory {
            name,
            node: txn
                .get_dir_node(ck, path)?
                .unwrap_or_else(empty_dir_node),
        },
    }))
}

/// Cursor-based page of direct children strictly after `after`, stopping as
/// soon as the next entry would exceed `max_payload` (setting `more = true`
/// via 1-entry lookahead).
pub(crate) fn list_children_page(
    store: &RedbStorage,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
    base_payload_len: usize,
    max_payload: usize,
) -> Result<(Vec<DirChild>, bool), RedbStoreError> {
    let txn = store.begin_read()?;
    let mut entries = Vec::new();
    let mut entries_bytes = 0usize;
    let mut more = false;
    txn.visit_meta_children(ck, dir, after, |path, meta| {
        let Some(child) = meta_to_dir_child(&txn, ck, &path, &meta)? else {
            return Ok(ControlFlow::Continue(()));
        };
        let child_len = crate::protocol::dir_entry_wire_len(&child);
        let next_bytes = entries_bytes + child_len;
        let next_n = entries.len() + 1;
        let total = base_payload_len + crate::protocol::bincode_varint_len(next_n) + next_bytes;
        if total > max_payload && !entries.is_empty() {
            more = true;
            return Ok(ControlFlow::Break(()));
        }
        entries_bytes = next_bytes;
        entries.push(child);
        Ok(ControlFlow::Continue(()))
    })?;
    Ok((entries, more))
}

/// Direct children strictly after `after` and (when set) at or before
/// `until_inclusive` in UTF-8 byte order.
pub(crate) fn list_children_range(
    store: &RedbStorage,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
    until_inclusive: Option<&str>,
) -> Result<Vec<DirChild>, RedbStoreError> {
    let txn = store.begin_read()?;
    let mut entries = Vec::new();
    txn.visit_meta_children(ck, dir, after, |path, meta| {
        if until_inclusive.is_some_and(|end| path.name().as_bytes() > end.as_bytes()) {
            return Ok(ControlFlow::Break(()));
        }
        if let Some(child) = meta_to_dir_child(&txn, ck, &path, &meta)? {
            entries.push(child);
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::ContentHash;
    use crate::test_support::{expected_dir_node, mem_store, p};

    fn file(byte: u8) -> FileMetadata {
        FileMetadata::file(1, 0, 0o100644, ContentHash::from_bytes([byte; 32]))
    }

    fn dir_meta() -> FileMetadata {
        FileMetadata::directory(0, 0o040755)
    }

    fn commit_cold(
        store: &RedbStorage,
        ck: &CheckoutId,
        path: &CanonicalPath,
        leaf: Option<&FileMetadata>,
        last_synced: LastSynced,
    ) -> Result<(), RedbStoreError> {
        commit_leaf_with(store, ck, path, leaf, last_synced, &mut DirChildren::default())
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "committed DirNode does not match a recompute from children")]
    fn a_cached_child_missing_from_meta_fails_the_post_commit_check() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let mut cache = DirChildren::default();
        let mut kids = DirEntries::new();
        kids.insert(EntryName::parse("ghost.txt").unwrap(), (EntryKind::File, [9; 32]));
        cache.by_parent.insert(CanonicalPath::root(), kids);
        let path = p("/real.txt");
        let meta = file(1);
        commit_leaf_with(&store, &ck, &path, Some(&meta), LastSynced::AdoptLeaf, &mut cache)
            .unwrap();
    }

    #[test]
    fn a_committed_file_matches_a_recompute_from_children() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        commit_cold(&store, &ck, &p("/src/foo.rs"), Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        assert!(committed_dirs_match(&store, &ck, &[CanonicalPath::root(), p("/src")]).unwrap());
    }

    #[test]
    fn keep_leaves_last_synced_untouched_when_local_meta_changes() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let path = p("/src/foo.rs");
        let first = file(1);
        commit_cold(&store, &ck, &path, Some(&first), LastSynced::AdoptLeaf).unwrap();
        let committed = store.get_last_synced(&ck, &path).unwrap().unwrap();

        let edited = file(2);
        commit_cold(&store, &ck, &path, Some(&edited), LastSynced::Keep).unwrap();
        assert_eq!(store.get_meta(&ck, &path).unwrap().unwrap(), edited);
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(committed));
        assert_eq!(
            store.get_last_synced_content(&ck, &path).unwrap(),
            Some(first.content_hash)
        );
        assert_eq!(store.get_meta(&CheckoutId::master(), &path).unwrap(), None);
    }

    #[test]
    fn adopt_leaf_stores_file_node_for_a_directory() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let path = p("/src/nested");
        let dir = dir_meta();
        commit_cold(&store, &ck, &path, Some(&dir), LastSynced::AdoptLeaf).unwrap();
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(file_node(&dir)));

        let edited = FileMetadata::directory(1, 0o040700);
        commit_cold(&store, &ck, &path, Some(&edited), LastSynced::Keep).unwrap();
        assert_eq!(store.get_meta(&ck, &path).unwrap().unwrap(), edited);
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(file_node(&dir)));
    }

    #[test]
    fn commit_leaf_file_over_a_dir_drops_the_child() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let dir_path = p("/src/nested");
        let child = p("/src/nested/child.txt");
        let mut cache = DirChildren::default();
        commit_leaf_with(&store, &ck, &dir_path, Some(&dir_meta()), LastSynced::AdoptLeaf, &mut cache)
            .unwrap();
        commit_leaf_with(&store, &ck, &child, Some(&file(1)), LastSynced::AdoptLeaf, &mut cache)
            .unwrap();
        commit_leaf_with(&store, &ck, &dir_path, Some(&file(2)), LastSynced::AdoptLeaf, &mut cache)
            .unwrap();
        assert_eq!(store.get_meta(&ck, &child).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &dir_path).unwrap().unwrap(), file(2));
        commit_leaf_with(&store, &ck, &p("/src/other.txt"), Some(&file(3)), LastSynced::AdoptLeaf, &mut cache)
            .unwrap();
        assert_eq!(store.get_meta(&ck, &dir_path).unwrap().unwrap(), file(2));
        assert_eq!(store.get_meta(&ck, &p("/src/other.txt")).unwrap().unwrap(), file(3));
    }

    #[test]
    fn repair_dir_nodes_rebuilds_a_stale_hash_and_drops_last_synced() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let dir = p("/src");
        let file_path = p("/src/a");
        let link_path = p("/src/link");
        let link = FileMetadata::symlink(4, 0, 0o120777, ContentHash::from_bytes([9; 32]));
        commit_cold(&store, &ck, &dir, Some(&dir_meta()), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &file_path, Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &link_path, Some(&link), LastSynced::AdoptLeaf).unwrap();
        let good = store.get_dir_node(&ck, &dir).unwrap().unwrap();
        let synced = store.get_last_synced(&ck, &file_path).unwrap();
        assert!(!repair_dir_nodes(&store, &ck, &dir).unwrap());
        assert_eq!(store.get_last_synced(&ck, &file_path).unwrap(), synced);

        store
            .write_batch(|batch| batch.put_dir_node(&ck, &dir, empty_dir_node()))
            .unwrap();

        assert!(repair_dir_nodes(&store, &ck, &dir).unwrap());
        assert_eq!(store.get_dir_node(&ck, &dir).unwrap(), Some(good));
        assert!(store.get_last_synced(&ck, &file_path).unwrap().is_none());
        assert!(store.get_last_synced(&ck, &link_path).unwrap().is_none());
        assert!(!repair_dir_nodes(&store, &ck, &dir).unwrap());
    }

    #[test]
    fn commit_leaves_and_cached_commits_match_cold_commits() {
        let cold = mem_store();
        let hot = mem_store();
        let batched = mem_store();
        let ck = CheckoutId::new("src");
        let dir = p("/src");
        let d = dir_meta();
        let files: Vec<(CanonicalPath, FileMetadata)> = (0..8)
            .map(|i| (p(&format!("/src/f{i:02}")), file(i as u8 + 1)))
            .collect();

        commit_cold(&cold, &ck, &dir, Some(&d), LastSynced::Keep).unwrap();
        let mut cache = DirChildren::default();
        commit_leaf_with(&hot, &ck, &dir, Some(&d), LastSynced::Keep, &mut cache).unwrap();
        for (path, meta) in &files {
            commit_cold(&cold, &ck, path, Some(meta), LastSynced::Keep).unwrap();
            commit_leaf_with(&hot, &ck, path, Some(meta), LastSynced::Keep, &mut cache).unwrap();
        }

        let mut changes = vec![LeafChange {
            path: &dir,
            meta: Some(&d),
            last_synced: LastSynced::Keep,
        }];
        changes.extend(files.iter().map(|(path, meta)| LeafChange {
            path,
            meta: Some(meta),
            last_synced: LastSynced::Keep,
        }));
        commit_leaves(&batched, &ck, changes).unwrap();

        for store in [&hot, &batched] {
            assert_eq!(cold.range_meta(&ck, &p("/")).unwrap(), store.range_meta(&ck, &p("/")).unwrap());
            assert_eq!(cold.get_dir_node(&ck, &dir).unwrap(), store.get_dir_node(&ck, &dir).unwrap());
            assert_eq!(cold.get_dir_node(&ck, &p("/")).unwrap(), store.get_dir_node(&ck, &p("/")).unwrap());
        }
    }

    #[test]
    fn commit_leaves_of_a_wide_directory_finishes() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let dir = p("/src");
        let d = dir_meta();
        let files: Vec<(CanonicalPath, FileMetadata)> = (0..8_000)
            .map(|i| (p(&format!("/src/f{i:05}")), file((i % 200) as u8 + 1)))
            .collect();
        let mut changes = vec![LeafChange {
            path: &dir,
            meta: Some(&d),
            last_synced: LastSynced::Keep,
        }];
        changes.extend(files.iter().map(|(path, meta)| LeafChange {
            path,
            meta: Some(meta),
            last_synced: LastSynced::Keep,
        }));
        let started = std::time::Instant::now();
        commit_leaves(&store, &ck, changes).unwrap();
        let elapsed = started.elapsed();
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(2)
        } else {
            std::time::Duration::from_millis(500)
        };
        assert!(elapsed < limit, "wide directory commit took {elapsed:?}");
        assert_ne!(store.get_dir_node(&ck, &dir).unwrap(), Some(empty_dir_node()));
        assert_eq!(store.range_meta(&ck, &dir).unwrap().len(), 8_001);
    }

    #[test]
    fn cached_utf8_order_and_delete_match_dir_node() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let dir = p("/src");
        let mut cache = DirChildren::default();
        commit_leaf_with(&store, &ck, &dir, Some(&dir_meta()), LastSynced::Keep, &mut cache).unwrap();
        for (path, m) in [
            ("/src/ζed", file(2)),
            ("/src/alpha", file(1)),
            ("/src/alpha", file(9)),
            ("/src/mid", file(5)),
        ] {
            commit_leaf_with(&store, &ck, &p(path), Some(&m), LastSynced::Keep, &mut cache).unwrap();
        }
        commit_leaf_with(&store, &ck, &p("/src/mid"), None, LastSynced::Keep, &mut cache).unwrap();

        assert_eq!(
            store.get_dir_node(&ck, &dir).unwrap(),
            Some(expected_dir_node(vec![
                (EntryKind::File as u8, "ζed".into(), *file_node(&file(2)).as_bytes()),
                (EntryKind::File as u8, "alpha".into(), *file_node(&file(9)).as_bytes()),
            ]))
        );
    }

    #[test]
    fn directory_cache_loads_only_direct_children() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let src = p("/src");
        let d = dir_meta();
        commit_cold(&store, &ck, &src, Some(&d), LastSynced::Keep).unwrap();
        commit_cold(&store, &ck, &p("/src/a"), Some(&d), LastSynced::Keep).unwrap();
        commit_cold(&store, &ck, &p("/src/a/nested.txt"), Some(&file(1)), LastSynced::Keep).unwrap();
        commit_cold(&store, &ck, &p("/src/b.txt"), Some(&file(2)), LastSynced::Keep).unwrap();

        let names: Vec<_> = list_children(&store, &ck, &src)
            .unwrap()
            .into_iter()
            .map(|c| c.name().as_str().to_string())
            .collect();
        assert_eq!(names, ["a", "b.txt"]);

        let mut cache = DirChildren::default();
        let read_txn = store.begin_read().unwrap();
        cache.ensure_loaded(&read_txn, &ck, &src).unwrap();
        let kids = cache.by_parent.get(&src).expect("src loaded");
        assert_eq!(
            kids.keys().map(|n| n.as_str()).collect::<Vec<_>>(),
            ["a", "b.txt"]
        );
    }

    #[test]
    fn dir_to_file_to_dir_drops_cached_descendants_even_when_parent_was_not_cached() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let dir = p("/src/a");
        let sub = p("/src/a/sub");
        let ghost = p("/src/a/sub/ghost.txt");
        let sibling_dir = p("/src/a-2");

        commit_cold(&store, &ck, &p("/src"), Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &dir, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &sub, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &ghost, Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &sibling_dir, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_cold(&store, &ck, &p("/src/a-2/keep.txt"), Some(&file(9)), LastSynced::AdoptLeaf).unwrap();

        let mut cache = DirChildren::default();
        {
            let read_txn = store.begin_read().unwrap();
            cache.ensure_loaded(&read_txn, &ck, &sub).unwrap();
            cache.ensure_loaded(&read_txn, &ck, &sibling_dir).unwrap();
        }
        assert!(!cache.by_parent.contains_key(&dir));
        assert!(cache.by_parent.contains_key(&sub));

        commit_leaf_with(&store, &ck, &dir, Some(&file(2)), LastSynced::AdoptLeaf, &mut cache).unwrap();
        assert!(!cache.by_parent.contains_key(&sub));
        assert!(cache.by_parent.contains_key(&sibling_dir));

        commit_leaf_with(&store, &ck, &dir, Some(&d), LastSynced::AdoptLeaf, &mut cache).unwrap();
        commit_leaf_with(&store, &ck, &sub, Some(&d), LastSynced::AdoptLeaf, &mut cache).unwrap();
        assert_eq!(store.get_dir_node(&ck, &sub).unwrap(), Some(empty_dir_node()));
        assert!(committed_dirs_match(&store, &ck, &[p("/"), p("/src"), dir, sub, sibling_dir]).unwrap());
    }

    #[test]
    fn replacing_dir_with_file_or_deleting_dir_with_children_leaves_no_ghost_dir_nodes() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let d = dir_meta();
        let src = p("/src");
        let replaced = p("/src/replaced");
        let replaced_child = p("/src/replaced/child.txt");
        let deleted = p("/src/deleted");
        let deleted_child = p("/src/deleted/child.txt");
        let mut cache = DirChildren::default();

        commit_leaves_with(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced_child, meta: Some(&file(1)), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted_child, meta: Some(&file(2)), last_synced: LastSynced::AdoptLeaf },
            ],
            &mut cache,
        )
        .unwrap();
        assert!(store.get_dir_node(&ck, &replaced).unwrap().is_some());
        assert!(store.get_dir_node(&ck, &deleted).unwrap().is_some());

        // Replace `replaced` with a file and delete `deleted` + its child in the same batch.
        let replacement_file = file(9);
        commit_leaves_with(
            &store,
            &ck,
            [
                LeafChange { path: &replaced_child, meta: None, last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced, meta: Some(&replacement_file), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted, meta: None, last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted_child, meta: None, last_synced: LastSynced::AdoptLeaf },
            ],
            &mut cache,
        )
        .unwrap();

        assert_eq!(store.get_dir_node(&ck, &replaced).unwrap(), None);
        assert_eq!(store.get_dir_node(&ck, &deleted).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &replaced).unwrap(), Some(replacement_file.clone()));
        assert_eq!(store.get_meta(&ck, &replaced_child).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &deleted).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &deleted_child).unwrap(), None);
        assert_eq!(
            subtree_root(&store, &ck, &replaced).unwrap(),
            file_node(&replacement_file).into()
        );
        assert!(committed_dirs_match(&store, &ck, &[p("/"), src]).unwrap());
    }

    #[test]
    fn failed_commit_invalidates_dir_children_cache() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let src = p("/src");
        let a = p("/src/a.txt");
        let b = p("/src/b.txt");
        let c = p("/src/c.txt");
        let mut cache = DirChildren::default();

        commit_leaves_with(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &a, meta: Some(&file(1)), last_synced: LastSynced::AdoptLeaf },
            ],
            &mut cache,
        )
        .unwrap();
        let before = store.get_dir_node(&ck, &src).unwrap();

        // Inject a failure after cache mutations have run and before commit completes.
        let b_meta = file(2);
        let err = commit_leaves_with_hook(
            &store,
            &ck,
            [LeafChange {
                path: &b,
                meta: Some(&b_meta),
                last_synced: LastSynced::AdoptLeaf,
            }],
            &mut cache,
            |_| Err(RedbStoreError::Bincode("injected mid-batch failure".into())),
        )
        .unwrap_err();
        assert!(err.to_string().contains("injected mid-batch failure"));

        // DB rolled back and cache was invalidated rather than staying poisoned with `b.txt`.
        assert_eq!(store.get_meta(&ck, &b).unwrap(), None);
        assert_eq!(store.get_dir_node(&ck, &src).unwrap(), before);
        assert!(cache.by_parent.is_empty());

        // Subsequent commit using the same cache reloads cleanly from DB and matches recompute.
        commit_leaf_with(&store, &ck, &c, Some(&file(3)), LastSynced::AdoptLeaf, &mut cache).unwrap();
        assert_eq!(store.get_meta(&ck, &b).unwrap(), None);
        assert_eq!(
            store.get_dir_node(&ck, &src).unwrap(),
            Some(expected_dir_node(vec![
                (EntryKind::File as u8, "a.txt".into(), *file_node(&file(1)).as_bytes()),
                (EntryKind::File as u8, "c.txt".into(), *file_node(&file(3)).as_bytes()),
            ]))
        );
        assert!(committed_dirs_match(&store, &ck, &[p("/"), src]).unwrap());
    }
}
