use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::ControlFlow;

use crate::hash::{DirNode, SubtreeRoot};
use crate::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::{CanonicalPath, EntryName, join_central, strip_central};
use crate::storage::{
    CheckoutId, LastSyncedRow, RedbReadTxn, RedbStorage, RedbStoreError, RedbWriteBatch,
    VerificationPolicy, VerificationReceipt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastSynced {
    AdoptLeaf,
    Keep,
}

#[derive(Clone, Copy)]
pub struct LeafChange<'a> {
    pub path: &'a CanonicalPath,
    pub meta: Option<&'a FileMetadata>,
    pub last_synced: LastSynced,
}

/// Commit one leaf and every directory hash it changes in a single write transaction.
/// `leaf` of `None` removes the path and, for a directory, everything under it.
#[cfg(test)]
pub fn commit_leaf(
    store: &RedbStorage,
    ck: &CheckoutId,
    path: &CanonicalPath,
    leaf: Option<&FileMetadata>,
    last_synced: LastSynced,
) -> Result<(), RedbStoreError> {
    commit_leaves(
        store,
        ck,
        [LeafChange {
            path,
            meta: leaf,
            last_synced,
        }],
    )
}

/// Commit many leaves and recompute each dirty directory once inside a single
/// ACID write transaction backed by the parent-indexed `CHILDREN` table.
pub fn commit_leaves<'a>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
) -> Result<(), RedbStoreError> {
    let changes: Vec<LeafChange<'a>> = changes.into_iter().collect();
    if changes.is_empty() {
        return Ok(());
    }
    commit_leaves_with_hook(store, ck, changes, |_| Ok(()))
}

/// Commit leaves and execute `hook` inside ONE single redb write transaction
/// so index updates and auxiliary bookkeeping (such as recovery write
/// accounting) commit or roll back atomically together.
pub fn commit_leaves_with_hook<'a, T>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
    hook: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
) -> Result<T, RedbStoreError> {
    let changes: Vec<LeafChange<'a>> = changes.into_iter().collect();
    store.write_batch(|batch| {
        apply_leaves_in_batch(batch, ck, &changes, &[])?;
        hook(batch)
    })
}

/// Like [`commit_leaves`], additionally recomputing `DIR_NODES` for `extra_dirs`
/// inside the same atomic write batch even when `changes` is empty.
pub(crate) fn commit_leaves_with_dirs<'a>(
    store: &RedbStorage,
    ck: &CheckoutId,
    changes: impl IntoIterator<Item = LeafChange<'a>>,
    extra_dirs: impl IntoIterator<Item = CanonicalPath>,
) -> Result<(), RedbStoreError> {
    let changes: Vec<LeafChange<'a>> = changes.into_iter().collect();
    let extra_dirs: Vec<CanonicalPath> = extra_dirs.into_iter().collect();
    if changes.is_empty() && extra_dirs.is_empty() {
        return Ok(());
    }
    store.write_batch(|batch| apply_leaves_in_batch(batch, ck, &changes, &extra_dirs))
}

pub(crate) fn remap_prefix(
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

/// Controls whether a subtree rename transaction should also mark moved
/// regular-file destinations in `UNVERIFIED_HASHES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameVerification {
    /// Only remap existing unverified markers under `from` to `to`
    /// (used by verified remote protocol renames).
    PreserveExisting,
    /// In addition to remapping existing markers, atomically mark `to`
    /// (when `to_new` is a regular file) or every indexed regular-file
    /// descendant under `to` (when `to_new` is a directory) in
    /// `UNVERIFIED_HASHES` inside the same rename transaction (used by
    /// local renames and local rename undos).
    MarkDestinationFiles,
}

/// Atomically remap `from` (and any indexed descendants when `to_new` is a
/// directory) to `to` in a single write transaction, moving descendant
/// `last_synced` rows and updating all affected `DIR_NODES` and ancestors.
#[cfg(test)]
pub fn rename_subtree(
    store: &RedbStorage,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    to_new: &FileMetadata,
    last_synced: LastSynced,
    verification: RenameVerification,
) -> Result<(), RedbStoreError> {
    rename_subtree_with_hook(
        store,
        ck,
        from,
        to,
        to_new,
        &[],
        last_synced,
        verification,
        |_| Ok(()),
    )
}

/// Like [`rename_subtree_with_hook`], additionally certifying `to` with
/// `policy` and minting a [`VerificationReceipt`] via
/// [`RedbStorage::write_batch_with_receipts`] when
/// `verification == RenameVerification::MarkDestinationFiles` and the `redb`
/// write transaction commits with `Ok`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rename_subtree_verified<T>(
    store: &RedbStorage,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    to_new: &FileMetadata,
    missing_ancestors: &[(CanonicalPath, FileMetadata)],
    last_synced: LastSynced,
    verification: RenameVerification,
    policy: VerificationPolicy,
    hook: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
) -> Result<(T, Option<VerificationReceipt>), RedbStoreError> {
    let cert_policy =
        (verification == RenameVerification::MarkDestinationFiles).then_some(policy);
    let (value, mut receipts) = store.write_batch_with_receipts(|batch| {
        apply_rename_in_batch(
            batch,
            ck,
            from,
            to,
            to_new,
            missing_ancestors,
            last_synced,
            verification,
            cert_policy.as_ref(),
        )?;
        hook(batch)
    })?;
    Ok((value, receipts.pop()))
}

/// Like [`rename_subtree`], additionally indexing `missing_ancestors` for `to`
/// and running `hook` inside the SAME `redb` write transaction so ancestor
/// directories, the subtree rename, and auxiliary bookkeeping (such as
/// recording a committed [`MutationId`](crate::storage::MutationId)) commit or
/// roll back atomically together.
#[allow(clippy::too_many_arguments)]
pub fn rename_subtree_with_hook<T>(
    store: &RedbStorage,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    to_new: &FileMetadata,
    missing_ancestors: &[(CanonicalPath, FileMetadata)],
    last_synced: LastSynced,
    verification: RenameVerification,
    hook: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
) -> Result<T, RedbStoreError> {
    store.write_batch(|batch| {
        apply_rename_in_batch(
            batch,
            ck,
            from,
            to,
            to_new,
            missing_ancestors,
            last_synced,
            verification,
            None,
        )?;
        hook(batch)
    })
}

/// Apply a subtree rename inside an existing [`RedbWriteBatch`], optionally
/// marking moved regular-file destinations in `UNVERIFIED_HASHES` and queueing
/// a policy-bound [`RedbWriteBatch::certify_subtree`] receipt when `policy` is
/// supplied alongside [`RenameVerification::MarkDestinationFiles`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_rename_in_batch(
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    to_new: &FileMetadata,
    missing_ancestors: &[(CanonicalPath, FileMetadata)],
    last_synced: LastSynced,
    verification: RenameVerification,
    policy: Option<&VerificationPolicy>,
) -> Result<(), RedbStoreError> {
    let purge_to = to != from
        && (batch.get_meta(ck, to)?.is_some()
            || (to_new.is_dir() && last_synced == LastSynced::AdoptLeaf));
    let (descendant_meta, descendant_last_synced, descendant_unverified) = if to_new.is_dir() {
        let metas: Vec<(CanonicalPath, FileMetadata)> = batch
            .range_meta(ck, from)?
            .into_iter()
            .filter(|(path, _)| path != from)
            .map(|(old_path, meta)| (remap_prefix(from, to, &old_path), meta))
            .collect();
        let synced: Vec<(CanonicalPath, CanonicalPath, LastSyncedRow)> = batch
            .range_last_synced(ck, from)?
            .into_iter()
            .filter(|(path, _)| path != from)
            .map(|(old_path, row)| {
                let new_path = remap_prefix(from, to, &old_path);
                (old_path, new_path, row)
            })
            .collect();
        let unverified: Vec<CanonicalPath> = batch
            .range_unverified_hashes(ck, from)?
            .into_iter()
            .filter(|path| path != from)
            .map(|old_path| remap_prefix(from, to, &old_path))
            .collect();
        (metas, synced, unverified)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };

    let mut changes: Vec<LeafChange<'_>> =
        Vec::with_capacity(missing_ancestors.len() + descendant_meta.len() + 3);
    for (dir, found) in missing_ancestors {
        changes.push(LeafChange {
            path: dir,
            meta: Some(found),
            last_synced,
        });
    }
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

    apply_leaves_in_batch(batch, ck, &changes, &[])?;

    if to != from && !purge_to && to_new.is_dir() {
        batch.clear_hash_unverified_prefix(ck, to)?;
    }
    for new_path in &descendant_unverified {
        batch.mark_hash_unverified(ck, new_path)?;
    }
    if verification == RenameVerification::MarkDestinationFiles {
        let allowed = |path: &CanonicalPath| policy.is_none_or(|p| p.allows_entry(path));
        if to_new.is_file() {
            if allowed(to) {
                batch.mark_hash_unverified(ck, to)?;
            }
        } else if to_new.is_dir() {
            for (new_path, meta) in &descendant_meta {
                if meta.is_file() && allowed(new_path) {
                    batch.mark_hash_unverified(ck, new_path)?;
                }
            }
        }
        if let Some(policy) = policy {
            batch.certify_subtree(ck.clone(), to.clone(), policy.clone());
        }
    }

    if last_synced == LastSynced::Keep {
        for (old_path, _, _) in &descendant_last_synced {
            batch.del_last_synced(ck, old_path)?;
        }
    }
    for (_, new_path, row) in &descendant_last_synced {
        batch.put_last_synced(ck, new_path, row.node, row.content_hash)?;
    }
    Ok(())
}

pub(crate) fn apply_leaves_in_batch<'a>(
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    changes: &[LeafChange<'a>],
    extra_dirty: &[CanonicalPath],
) -> Result<(), RedbStoreError> {
    if changes.is_empty() && extra_dirty.is_empty() {
        return Ok(());
    }

    let mut dirty: HashSet<CanonicalPath> = extra_dirty.iter().cloned().collect();
    for change in changes {
        if matches!(change.meta, Some(meta) if meta.is_dir()) {
            dirty.insert(change.path.clone());
        }
        dirty.extend(change.path.ancestors());
    }

    for change in changes {
        apply_leaf(batch, ck, change)?;
    }

    let mut dirty: Vec<CanonicalPath> = dirty.into_iter().collect();
    dirty.sort_by_key(|path| std::cmp::Reverse(path.depth()));

    for dir in dirty {
        let is_live_dir = if dir.as_str() == "/" {
            true
        } else {
            match batch.entry_kind(ck, &dir)? {
                Some(EntryKind::Dir) => true,
                Some(_) => false,
                None => batch.dir_has_children(ck, &dir)?,
            }
        };
        if is_live_dir {
            let node = batch.hash_dir_from_children(ck, &dir)?;
            batch.put_dir_node(ck, &dir, node)?;
        } else {
            batch.del_dir_node(ck, &dir)?;
        }
    }
    Ok(())
}

fn apply_leaf(
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    change: &LeafChange<'_>,
) -> Result<(), RedbStoreError> {
    match change.meta {
        Some(meta) => {
            if !meta.is_dir() && batch.entry_kind(ck, change.path)? == Some(EntryKind::Dir) {
                let kept = match change.last_synced {
                    LastSynced::Keep => batch.get_last_synced_row(ck, change.path)?,
                    LastSynced::AdoptLeaf => None,
                };
                batch.purge_prefix(ck, change.path)?;
                if let Some(row) = kept {
                    batch.put_last_synced(ck, change.path, row.node, row.content_hash)?;
                }
            }
            batch.put_meta(ck, change.path, meta)?;
            if meta.is_dir() {
                batch.clear_hash_unverified(ck, change.path)?;
                batch.del_pending_outbound(ck, change.path)?;
                batch.remove_pending_delete_under_ancestors(ck, change.path, false)?;
            } else {
                batch.clear_hash_unverified_prefix(ck, change.path)?;
                batch.remove_pending_delete_prefix(ck, change.path)?;
            }
            if change.last_synced == LastSynced::AdoptLeaf {
                batch.put_last_synced(
                    ck,
                    change.path,
                    file_node(meta),
                    Some(meta.content_hash()),
                )?;
            }
        }
        None if change.last_synced == LastSynced::Keep => {
            batch.del_meta_prefix(ck, change.path)?;
            batch.del_dir_prefix(ck, change.path)?;
            batch.clear_hash_unverified_prefix(ck, change.path)?;
        }
        None => batch.purge_prefix(ck, change.path)?,
    }
    Ok(())
}

#[cfg(test)]
fn committed_dirs_match(
    store: &RedbStorage,
    ck: &CheckoutId,
    dirs: &[CanonicalPath],
) -> Result<bool, RedbStoreError> {
    let root = CanonicalPath::root();
    let txn = store.begin_read()?;
    let rows = txn.range_meta(ck, &root)?;
    let (by_parent, all_dirs) = group_by_parent(&root, rows.iter().map(|(p, m)| (p, m)));
    let mut computed = HashMap::new();
    for dir in all_dirs {
        let kids = by_parent.get(&dir).map(Vec::as_slice).unwrap_or(&[]);
        let fresh = dir_node(&rows_to_dir_children(kids, &computed, Some((&txn, ck)))?);
        computed.insert(dir, fresh);
    }
    for dir in dirs {
        let Some(&fresh) = computed.get(dir) else {
            return Ok(false);
        };
        if txn.get_dir_node(ck, dir)? != Some(fresh) {
            return Ok(false);
        }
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
        Some(meta) if !meta.is_dir() => Ok(file_node(&meta).into()),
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
    if meta.is_dir() {
        Ok(Some(
            txn.get_dir_node(ck, path)?
                .unwrap_or_else(empty_dir_node)
                .into(),
        ))
    } else {
        Ok(Some(file_node(&meta).into()))
    }
}

pub(crate) fn subtree_root_in_batch(
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    central: &CanonicalPath,
) -> Result<SubtreeRoot, RedbStoreError> {
    if let Some(node) = batch.get_dir_node(ck, central)? {
        return Ok(node.into());
    }
    match batch.get_meta(ck, central)? {
        Some(meta) if !meta.is_dir() => Ok(file_node(&meta).into()),
        _ => Ok(empty_dir_node().into()),
    }
}

pub(crate) fn subtree_root_opt_in_batch(
    batch: &mut RedbWriteBatch<'_>,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<Option<SubtreeRoot>, RedbStoreError> {
    let Some(meta) = batch.get_meta(ck, path)? else {
        if path.as_str() == "/" {
            return Ok(Some(
                batch
                    .get_dir_node(ck, path)?
                    .unwrap_or_else(empty_dir_node)
                    .into(),
            ));
        }
        return Ok(None);
    };
    if meta.is_dir() {
        Ok(Some(
            batch
                .get_dir_node(ck, path)?
                .unwrap_or_else(empty_dir_node)
                .into(),
        ))
    } else {
        Ok(Some(file_node(&meta).into()))
    }
}

/// Recompute every directory hash under `/` from indexed `META` rows and
/// rewrite any missing, stale, or orphaned `DIR_NODES` rows in one write batch.
/// Intended exclusively for offline `arborsync recompute` maintenance (not hot
/// sync paths). Files and symlinks directly inside a repaired directory lose
/// `last_synced` so reconciliation re-announces them.
pub fn recompute_all(store: &RedbStorage, ck: &CheckoutId) -> Result<bool, RedbStoreError> {
    let root = CanonicalPath::root();
    let txn = store.begin_read()?;
    let rows = txn.range_meta(ck, &root)?;
    let (by_parent, dirs) = group_by_parent(&root, rows.iter().map(|(p, m)| (p, m)));

    let mut computed: HashMap<CanonicalPath, DirNode> = HashMap::new();
    let mut stale_files: Vec<CanonicalPath> = Vec::new();
    let mut writes: Vec<(CanonicalPath, DirNode)> = Vec::new();
    for dir in &dirs {
        let kids = by_parent.get(dir).map(Vec::as_slice).unwrap_or(&[]);
        let fresh = dir_node(&rows_to_dir_children(kids, &computed, Some((&txn, ck)))?);
        let stored = txn.get_dir_node(ck, dir)?;
        if stored != Some(fresh) {
            let against_stored =
                dir_node(&rows_to_dir_children(kids, &HashMap::new(), Some((&txn, ck)))?);
            if stored != Some(against_stored) {
                for (path, meta) in kids {
                    if !meta.is_dir() {
                        stale_files.push((*path).clone());
                    }
                }
            }
            writes.push((dir.clone(), fresh));
        }
        computed.insert(dir.clone(), fresh);
    }
    let orphans: Vec<CanonicalPath> = txn
        .range_dir_nodes(ck, &root)?
        .into_iter()
        .filter_map(|(path, _)| (!computed.contains_key(&path)).then_some(path))
        .collect();
    drop(txn);
    if writes.is_empty() && orphans.is_empty() {
        return Ok(false);
    }
    store.write_batch(|batch| {
        for path in &stale_files {
            batch.del_last_synced(ck, path)?;
        }
        for path in &orphans {
            batch.del_dir_node(ck, path)?;
        }
        for (dir, node) in &writes {
            batch.put_dir_node(ck, dir, *node)?;
        }
        Ok(())
    })?;
    Ok(true)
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

type ParentMetaMap<'a> = HashMap<CanonicalPath, Vec<(&'a CanonicalPath, &'a FileMetadata)>>;

fn group_by_parent<'a>(
    root: &CanonicalPath,
    rows: impl Iterator<Item = (&'a CanonicalPath, &'a FileMetadata)>,
) -> (ParentMetaMap<'a>, Vec<CanonicalPath>) {
    let mut by_parent: HashMap<CanonicalPath, Vec<(&'a CanonicalPath, &'a FileMetadata)>> =
        HashMap::new();
    let mut dir_set: HashSet<CanonicalPath> = HashSet::new();
    dir_set.insert(root.clone());
    for (path, meta) in rows {
        if let Some(parent) = path.parent() {
            if root.covers(&parent) {
                dir_set.insert(parent.clone());
            }
            by_parent.entry(parent).or_default().push((path, meta));
        }
        if meta.is_dir() {
            dir_set.insert(path.clone());
        }
    }
    let mut dirs: Vec<CanonicalPath> = dir_set.into_iter().collect();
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
        entries.push(match meta.kind() {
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
    store.begin_read()?.dir_has_children(ck, dir)
}

/// Cursor-based page of direct children strictly after `after`, stopping as
/// soon as the next entry would exceed `max_payload` (setting `more = true`
/// via 1-entry lookahead). Reads directly from the parent-indexed `CHILDREN` table.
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
    txn.visit_dir_children(ck, dir, after, |child| {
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
    txn.visit_dir_children(ck, dir, after, |child| {
        if until_inclusive.is_some_and(|end| child.name().as_str().as_bytes() > end.as_bytes()) {
            return Ok(ControlFlow::Break(()));
        }
        entries.push(child);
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

    #[test]
    fn a_committed_file_matches_a_recompute_from_children() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        commit_leaf(&store, &ck, &p("/src/foo.rs"), Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        assert!(committed_dirs_match(&store, &ck, &[CanonicalPath::root(), p("/src")]).unwrap());
    }

    #[test]
    fn keep_leaves_last_synced_untouched_when_local_meta_changes() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let path = p("/src/foo.rs");
        let first = file(1);
        commit_leaf(&store, &ck, &path, Some(&first), LastSynced::AdoptLeaf).unwrap();
        let committed = store.get_last_synced(&ck, &path).unwrap().unwrap();

        let edited = file(2);
        commit_leaf(&store, &ck, &path, Some(&edited), LastSynced::Keep).unwrap();
        assert_eq!(store.get_meta(&ck, &path).unwrap().unwrap(), edited);
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(committed));
        assert_eq!(
            store.get_last_synced_content(&ck, &path).unwrap(),
            Some(first.content_hash())
        );
        assert_eq!(store.get_meta(&CheckoutId::master(), &path).unwrap(), None);
    }

    #[test]
    fn adopt_leaf_stores_file_node_for_a_directory() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let path = p("/src/nested");
        let dir = dir_meta();
        commit_leaf(&store, &ck, &path, Some(&dir), LastSynced::AdoptLeaf).unwrap();
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(file_node(&dir)));

        let edited = FileMetadata::directory(1, 0o040700);
        commit_leaf(&store, &ck, &path, Some(&edited), LastSynced::Keep).unwrap();
        assert_eq!(store.get_meta(&ck, &path).unwrap().unwrap(), edited);
        assert_eq!(store.get_last_synced(&ck, &path).unwrap(), Some(file_node(&dir)));
    }

    #[test]
    fn commit_leaf_file_over_a_dir_drops_the_child() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let dir_path = p("/src/nested");
        let child = p("/src/nested/child.txt");
        commit_leaf(&store, &ck, &dir_path, Some(&dir_meta()), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &child, Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &dir_path, Some(&file(2)), LastSynced::AdoptLeaf).unwrap();
        assert_eq!(store.get_meta(&ck, &child).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &dir_path).unwrap().unwrap(), file(2));
        commit_leaf(&store, &ck, &p("/src/other.txt"), Some(&file(3)), LastSynced::AdoptLeaf)
            .unwrap();
        assert_eq!(store.get_meta(&ck, &dir_path).unwrap().unwrap(), file(2));
        assert_eq!(store.get_meta(&ck, &p("/src/other.txt")).unwrap().unwrap(), file(3));
        assert!(committed_dirs_match(&store, &ck, &[p("/"), p("/src")]).unwrap());
    }

    #[test]
    fn recompute_all_rebuilds_a_stale_hash_drops_last_synced_and_prunes_orphans() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let dir = p("/src");
        let file_path = p("/src/a");
        let link_path = p("/src/link");
        let orphan = p("/ghost");
        let link = FileMetadata::symlink(4, 0, 0o120777, ContentHash::from_bytes([9; 32]));
        commit_leaf(&store, &ck, &dir, Some(&dir_meta()), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &file_path, Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &link_path, Some(&link), LastSynced::AdoptLeaf).unwrap();
        let good = store.get_dir_node(&ck, &dir).unwrap().unwrap();
        let synced = store.get_last_synced(&ck, &file_path).unwrap();
        assert!(!recompute_all(&store, &ck).unwrap());
        assert_eq!(store.get_last_synced(&ck, &file_path).unwrap(), synced);

        store
            .write_batch(|batch| {
                batch.put_dir_node(&ck, &dir, empty_dir_node())?;
                batch.put_dir_node(&ck, &orphan, empty_dir_node())?;
                Ok(())
            })
            .unwrap();

        assert!(recompute_all(&store, &ck).unwrap());
        assert_eq!(store.get_dir_node(&ck, &dir).unwrap(), Some(good));
        assert_eq!(store.get_dir_node(&ck, &orphan).unwrap(), None);
        assert!(store.get_last_synced(&ck, &file_path).unwrap().is_none());
        assert!(store.get_last_synced(&ck, &link_path).unwrap().is_none());
        assert!(!recompute_all(&store, &ck).unwrap());
    }

    #[test]
    fn commit_leaves_matches_individual_commits() {
        let individual = mem_store();
        let batched = mem_store();
        let ck = CheckoutId::new("src");
        let dir = p("/src");
        let d = dir_meta();
        let files: Vec<(CanonicalPath, FileMetadata)> = (0..8)
            .map(|i| (p(&format!("/src/f{i:02}")), file(i as u8 + 1)))
            .collect();

        commit_leaf(&individual, &ck, &dir, Some(&d), LastSynced::Keep).unwrap();
        for (path, meta) in &files {
            commit_leaf(&individual, &ck, path, Some(meta), LastSynced::Keep).unwrap();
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

        assert_eq!(
            individual.range_meta(&ck, &p("/")).unwrap(),
            batched.range_meta(&ck, &p("/")).unwrap()
        );
        assert_eq!(
            individual.get_dir_node(&ck, &dir).unwrap(),
            batched.get_dir_node(&ck, &dir).unwrap()
        );
        assert_eq!(
            individual.get_dir_node(&ck, &p("/")).unwrap(),
            batched.get_dir_node(&ck, &p("/")).unwrap()
        );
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
    fn utf8_order_and_delete_match_dir_node() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let dir = p("/src");
        commit_leaf(&store, &ck, &dir, Some(&dir_meta()), LastSynced::Keep).unwrap();
        for (path, m) in [
            ("/src/ζed", file(2)),
            ("/src/alpha", file(1)),
            ("/src/alpha", file(9)),
            ("/src/mid", file(5)),
        ] {
            commit_leaf(&store, &ck, &p(path), Some(&m), LastSynced::Keep).unwrap();
        }
        commit_leaf(&store, &ck, &p("/src/mid"), None, LastSynced::Keep).unwrap();

        assert_eq!(
            store.get_dir_node(&ck, &dir).unwrap(),
            Some(expected_dir_node(vec![
                (EntryKind::File as u8, "ζed".into(), *file_node(&file(2)).as_bytes()),
                (EntryKind::File as u8, "alpha".into(), *file_node(&file(9)).as_bytes()),
            ]))
        );
    }

    #[test]
    fn list_children_returns_only_direct_children() {
        let store = mem_store();
        let ck = CheckoutId::master();
        let src = p("/src");
        let d = dir_meta();
        commit_leaf(&store, &ck, &src, Some(&d), LastSynced::Keep).unwrap();
        commit_leaf(&store, &ck, &p("/src/a"), Some(&d), LastSynced::Keep).unwrap();
        commit_leaf(&store, &ck, &p("/src/a/nested.txt"), Some(&file(1)), LastSynced::Keep)
            .unwrap();
        commit_leaf(&store, &ck, &p("/src/b.txt"), Some(&file(2)), LastSynced::Keep).unwrap();

        let names: Vec<_> = list_children(&store, &ck, &src)
            .unwrap()
            .into_iter()
            .map(|c| c.name().as_str().to_string())
            .collect();
        assert_eq!(names, ["a", "b.txt"]);
    }

    #[test]
    fn dir_to_file_to_dir_drops_descendants_cleanly() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let dir = p("/src/a");
        let sub = p("/src/a/sub");
        let ghost = p("/src/a/sub/ghost.txt");
        let sibling_dir = p("/src/a-2");

        commit_leaf(&store, &ck, &p("/src"), Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &dir, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &sub, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &ghost, Some(&file(1)), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &sibling_dir, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &p("/src/a-2/keep.txt"), Some(&file(9)), LastSynced::AdoptLeaf)
            .unwrap();

        commit_leaf(&store, &ck, &dir, Some(&file(2)), LastSynced::AdoptLeaf).unwrap();
        assert!(!dir_has_children(&store, &ck, &sub).unwrap());
        assert!(dir_has_children(&store, &ck, &sibling_dir).unwrap());

        commit_leaf(&store, &ck, &dir, Some(&d), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &sub, Some(&d), LastSynced::AdoptLeaf).unwrap();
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

        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced_child, meta: Some(&file(1)), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted_child, meta: Some(&file(2)), last_synced: LastSynced::AdoptLeaf },
            ],
        )
        .unwrap();
        assert!(store.get_dir_node(&ck, &replaced).unwrap().is_some());
        assert!(store.get_dir_node(&ck, &deleted).unwrap().is_some());

        let replacement_file = file(9);
        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &replaced_child, meta: None, last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &replaced, meta: Some(&replacement_file), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted, meta: None, last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &deleted_child, meta: None, last_synced: LastSynced::AdoptLeaf },
            ],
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
    fn failed_write_batch_rolls_back_all_tables_atomically() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let src = p("/src");
        let a = p("/src/a.txt");
        let b = p("/src/b.txt");
        let c = p("/src/c.txt");

        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &a, meta: Some(&file(1)), last_synced: LastSynced::AdoptLeaf },
            ],
        )
        .unwrap();
        let before = store.get_dir_node(&ck, &src).unwrap();

        let b_meta = file(2);
        let err = store
            .write_batch(|batch| {
                apply_leaves_in_batch(
                    batch,
                    &ck,
                    &[LeafChange {
                        path: &b,
                        meta: Some(&b_meta),
                        last_synced: LastSynced::AdoptLeaf,
                    }],
                    &[],
                )?;
                Err::<(), _>(RedbStoreError::Bincode("injected mid-batch failure".into()))
            })
            .unwrap_err();
        assert!(err.to_string().contains("injected mid-batch failure"));

        assert_eq!(store.get_meta(&ck, &b).unwrap(), None);
        assert_eq!(store.get_dir_node(&ck, &src).unwrap(), before);
        assert_eq!(list_children(&store, &ck, &src).unwrap().len(), 1);

        commit_leaf(&store, &ck, &c, Some(&file(3)), LastSynced::AdoptLeaf).unwrap();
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

    #[test]
    fn commit_leaves_with_hook_commits_and_rolls_back_atomically() {
        use crate::recovery::{EpochId, MasterRecoveryMark, RecoveryWriteIntent};

        let store = mem_store();
        let ck = CheckoutId::master();
        let src = p("/src");
        let f1 = p("/src/f1.txt");
        let f2 = p("/src/f2.txt");
        let epoch_id = EpochId::random();

        store
            .put_recovery_mark(
                &src,
                &MasterRecoveryMark::Recovering {
                    seq: 1,
                    epoch_id,
                    source_slave: "dev-alice".into(),
                    source_checkout: "src".into(),
                    token: None,
                    writes_applied: 0,
                    previous_sealed: None,
                    started_at_unix: 1,
                },
            )
            .unwrap();
        let intent = RecoveryWriteIntent {
            epoch_id,
            path: f1.clone(),
        };
        store.put_recovery_intent(&src, &intent).unwrap();

        // Hook error rolls back BOTH leaf changes and recovery accounting.
        let d = dir_meta();
        let m1 = file(1);
        let err = commit_leaves_with_hook(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &f1, meta: Some(&m1), last_synced: LastSynced::AdoptLeaf },
            ],
            |batch| {
                let _ = batch.bump_recovery_writes_and_clear_intent(&src, epoch_id)?;
                Err::<(), _>(RedbStoreError::Bincode("hook failed".into()))
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("hook failed"));
        assert_eq!(store.get_meta(&ck, &src).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &f1).unwrap(), None);
        assert_eq!(store.recovery_intent(&src).unwrap(), Some(intent));
        assert!(matches!(
            store.recovery_mark(&src).unwrap(),
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 0,
                ..
            })
        ));

        // Successful hook commits index + recovery bump + intent removal in one transaction.
        let updated = commit_leaves_with_hook(
            &store,
            &ck,
            [
                LeafChange { path: &src, meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &f1, meta: Some(&m1), last_synced: LastSynced::AdoptLeaf },
            ],
            |batch| batch.bump_recovery_writes_and_clear_intent(&src, epoch_id),
        )
        .unwrap();
        assert!(matches!(
            updated,
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 1,
                ..
            })
        ));
        assert_eq!(store.get_meta(&ck, &f1).unwrap(), Some(m1));
        assert_eq!(store.recovery_intent(&src).unwrap(), None);
        assert!(committed_dirs_match(&store, &ck, &[p("/"), src.clone()]).unwrap());

        // Hook still executes when `changes` is empty.
        store
            .put_recovery_intent(
                &src,
                &RecoveryWriteIntent {
                    epoch_id,
                    path: f2,
                },
            )
            .unwrap();
        let ensured = commit_leaves_with_hook(&store, &ck, std::iter::empty(), |batch| {
            batch.ensure_recovery_dirty_and_clear_intent(&src, epoch_id)
        })
        .unwrap();
        assert!(matches!(
            ensured,
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 1,
                ..
            })
        ));
        assert_eq!(store.recovery_intent(&src).unwrap(), None);
    }

    #[test]
    fn rename_subtree_with_hook_commits_and_rolls_back_mutation_id_atomically() {
        use crate::storage::MutationId;

        let store = mem_store();
        let ck = CheckoutId::new("src");
        let from = p("/src/a");
        let to = p("/src/sub/b");
        let missing_ancestors = vec![(p("/src/sub"), dir_meta())];
        let m = file(3);
        commit_leaf(&store, &ck, &p("/src"), Some(&dir_meta()), LastSynced::AdoptLeaf).unwrap();
        commit_leaf(&store, &ck, &from, Some(&m), LastSynced::AdoptLeaf).unwrap();

        let bad_mid = MutationId::random();
        let err = rename_subtree_with_hook(
            &store,
            &ck,
            &from,
            &to,
            &m,
            &missing_ancestors,
            LastSynced::AdoptLeaf,
            RenameVerification::PreserveExisting,
            |b| {
                b.put_committed_mutation(bad_mid)?;
                Err::<(), _>(RedbStoreError::BadHash)
            },
        )
        .unwrap_err();
        assert!(matches!(err, RedbStoreError::BadHash));
        assert_eq!(store.get_meta(&ck, &from).unwrap(), Some(m.clone()));
        assert_eq!(store.get_meta(&ck, &p("/src/sub")).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &to).unwrap(), None);
        assert!(!store.has_committed_mutation(bad_mid).unwrap());

        let good_mid = MutationId::random();
        rename_subtree_with_hook(
            &store,
            &ck,
            &from,
            &to,
            &m,
            &missing_ancestors,
            LastSynced::AdoptLeaf,
            RenameVerification::PreserveExisting,
            |b| b.put_committed_mutation(good_mid),
        )
        .unwrap();
        assert_eq!(store.get_meta(&ck, &from).unwrap(), None);
        assert_eq!(store.get_meta(&ck, &p("/src/sub")).unwrap(), Some(dir_meta()));
        assert_eq!(store.get_meta(&ck, &to).unwrap(), Some(m));
        assert!(store.has_committed_mutation(good_mid).unwrap());
        assert!(
            committed_dirs_match(&store, &ck, &[p("/"), p("/src"), p("/src/sub")]).unwrap()
        );

        // Exercise rename_subtree convenience wrapper as well.
        rename_subtree(
            &store,
            &ck,
            &to,
            &from,
            &file(3),
            LastSynced::AdoptLeaf,
            RenameVerification::PreserveExisting,
        )
        .unwrap();
        assert_eq!(store.get_meta(&ck, &from).unwrap(), Some(file(3)));
        assert_eq!(store.get_meta(&ck, &to).unwrap(), None);
    }

    #[test]
    fn commit_leaves_clears_unverified_atomically_and_preserves_dir_descendants() {
        use crate::storage::IndexedMeta;

        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let m_a = file(1);
        let m_b = file(2);
        let m_c = file(3);

        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &p("/src"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/dir"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/dir/a"), meta: Some(&m_a), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/dir/b"), meta: Some(&m_b), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/dir2"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/dir2/c"), meta: Some(&m_c), last_synced: LastSynced::AdoptLeaf },
            ],
        )
        .unwrap();

        store
            .mark_hashes_unverified(
                &ck,
                [
                    &p("/src/dir"),
                    &p("/src/dir/a"),
                    &p("/src/dir/b"),
                    &p("/src/dir2/c"),
                ],
            )
            .unwrap();

        // Committing a directory leaf clears `/src/dir` while PRESERVING unverified descendants!
        let updated_dir = FileMetadata::directory(42, 0o040755);
        commit_leaf(&store, &ck, &p("/src/dir"), Some(&updated_dir), LastSynced::Keep).unwrap();
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir")).unwrap(),
            IndexedMeta::Cached(updated_dir)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir/a")).unwrap(),
            IndexedMeta::NeedsVerification(m_a.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir/b")).unwrap(),
            IndexedMeta::NeedsVerification(m_b.clone())
        );

        // Hook failure rolls back unverified-marker clearing atomically.
        let m_a2 = file(11);
        let err = commit_leaves_with_hook(
            &store,
            &ck,
            [LeafChange {
                path: &p("/src/dir/a"),
                meta: Some(&m_a2),
                last_synced: LastSynced::Keep,
            }],
            |_| Err::<(), _>(RedbStoreError::BadHash),
        )
        .unwrap_err();
        assert!(matches!(err, RedbStoreError::BadHash));
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir/a")).unwrap(),
            IndexedMeta::NeedsVerification(m_a)
        );

        // Committing a file leaf clears `/src/dir/a` atomically without touching `/src/dir/b`.
        commit_leaf(&store, &ck, &p("/src/dir/a"), Some(&m_a2), LastSynced::AdoptLeaf).unwrap();
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir/a")).unwrap(),
            IndexedMeta::Cached(m_a2)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/dir/b")).unwrap(),
            IndexedMeta::NeedsVerification(m_b)
        );

        // Deleting `/src/dir` (Keep arm) clears `/src/dir` and all unverified descendants,
        // without touching sibling `/src/dir2/c`.
        store.mark_hash_unverified(&ck, &p("/src/dir")).unwrap();
        commit_leaf(&store, &ck, &p("/src/dir"), None, LastSynced::Keep).unwrap();
        assert!(!store.is_hash_unverified(&ck, &p("/src/dir")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/dir/b")).unwrap());
        assert_eq!(
            store.list_unverified_hashes(&ck).unwrap(),
            vec![p("/src/dir2/c")]
        );

        // Deleting `/src/dir2` (AdoptLeaf arm via purge_prefix) clears `/src/dir2/c` too.
        commit_leaf(&store, &ck, &p("/src/dir2"), None, LastSynced::AdoptLeaf).unwrap();
        assert!(store.list_unverified_hashes(&ck).unwrap().is_empty());
    }

    #[test]
    fn rename_subtree_remaps_unverified_descendants_atomically() {
        use crate::storage::IndexedMeta;

        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let mx = file(1);
        let my = file(2);
        let mz = file(3);

        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &p("/src"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/x"), meta: Some(&mx), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/y"), meta: Some(&my), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/sub"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/sub/z"), meta: Some(&mz), last_synced: LastSynced::AdoptLeaf },
            ],
        )
        .unwrap();

        store
            .mark_hashes_unverified(
                &ck,
                [
                    &p("/src/a"),
                    &p("/src/a/x"),
                    &p("/src/a/sub/z"),
                    &p("/src/b/stale"),
                ],
            )
            .unwrap();

        // Failed hook rolls back unverified remapping atomically.
        let err = rename_subtree_with_hook(
            &store,
            &ck,
            &p("/src/a"),
            &p("/src/b"),
            &d,
            &[],
            LastSynced::Keep,
            RenameVerification::PreserveExisting,
            |_| Err::<(), _>(RedbStoreError::BadHash),
        )
        .unwrap_err();
        assert!(matches!(err, RedbStoreError::BadHash));
        assert!(store.is_hash_unverified(&ck, &p("/src/a/x")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/b/x")).unwrap());

        // Rename `/src/a` -> `/src/b`: strict unverified descendants remap under `/src/b`,
        // `/src/a` itself is cleared, stale `/src/b/stale` is cleared, and `/src/b/y` stays Cached.
        rename_subtree(
            &store,
            &ck,
            &p("/src/a"),
            &p("/src/b"),
            &d,
            LastSynced::Keep,
            RenameVerification::PreserveExisting,
        )
        .unwrap();

        assert!(!store.is_hash_unverified(&ck, &p("/src/a")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/a/x")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/a/sub/z")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/b")).unwrap());
        assert!(!store.is_hash_unverified(&ck, &p("/src/b/stale")).unwrap());

        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b")).unwrap(),
            IndexedMeta::Cached(d)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/x")).unwrap(),
            IndexedMeta::NeedsVerification(mx)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/sub/z")).unwrap(),
            IndexedMeta::NeedsVerification(mz)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/y")).unwrap(),
            IndexedMeta::Cached(my)
        );
        assert_eq!(
            store.list_unverified_hashes(&ck).unwrap(),
            vec![p("/src/b/sub/z"), p("/src/b/x")]
        );
    }

    #[test]
    fn rename_subtree_mark_destination_files_persists_dir_descendants_and_file_target_atomically() {
        use crate::storage::IndexedMeta;

        let store = mem_store();
        let ck = CheckoutId::new("src");
        let d = dir_meta();
        let mx = file(1);
        let my = file(2);
        let mz = file(3);
        let link = FileMetadata::symlink(4, 0, 0o120777, ContentHash::from_bytes([9; 32]));
        let single = file(4);

        commit_leaves(
            &store,
            &ck,
            [
                LeafChange { path: &p("/src"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/x"), meta: Some(&mx), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/y"), meta: Some(&my), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/sub"), meta: Some(&d), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/sub/z"), meta: Some(&mz), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/a/link"), meta: Some(&link), last_synced: LastSynced::AdoptLeaf },
                LeafChange { path: &p("/src/f1"), meta: Some(&single), last_synced: LastSynced::AdoptLeaf },
            ],
        )
        .unwrap();

        // Directory rename with MarkDestinationFiles marks every regular-file descendant
        // (and not directories or symlinks) atomically inside ONE single write transaction.
        store.reset_write_txn_count();
        rename_subtree(
            &store,
            &ck,
            &p("/src/a"),
            &p("/src/b"),
            &d,
            LastSynced::Keep,
            RenameVerification::MarkDestinationFiles,
        )
        .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b")).unwrap(),
            IndexedMeta::Cached(d.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/sub")).unwrap(),
            IndexedMeta::Cached(d.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/link")).unwrap(),
            IndexedMeta::Cached(link.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/x")).unwrap(),
            IndexedMeta::NeedsVerification(mx.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/y")).unwrap(),
            IndexedMeta::NeedsVerification(my.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/b/sub/z")).unwrap(),
            IndexedMeta::NeedsVerification(mz.clone())
        );
        assert_eq!(
            store.list_unverified_hashes(&ck).unwrap(),
            vec![p("/src/b/sub/z"), p("/src/b/x"), p("/src/b/y")]
        );

        // Regular-file rename with MarkDestinationFiles marks `to` atomically in ONE write txn.
        store.reset_write_txn_count();
        rename_subtree(
            &store,
            &ck,
            &p("/src/f1"),
            &p("/src/f2"),
            &single,
            LastSynced::Keep,
            RenameVerification::MarkDestinationFiles,
        )
        .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(!store.is_hash_unverified(&ck, &p("/src/f1")).unwrap());
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/f2")).unwrap(),
            IndexedMeta::NeedsVerification(single.clone())
        );

        // PreserveExisting on a regular-file rename does NOT mark `to` unverified,
        // and on a directory rename ONLY remaps previously unverified descendants.
        store.clear_hash_unverified(&ck, &p("/src/b/y")).unwrap();
        store.reset_write_txn_count();
        rename_subtree(
            &store,
            &ck,
            &p("/src/b"),
            &p("/src/c"),
            &d,
            LastSynced::Keep,
            RenameVerification::PreserveExisting,
        )
        .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/c/x")).unwrap(),
            IndexedMeta::NeedsVerification(mx)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/c/sub/z")).unwrap(),
            IndexedMeta::NeedsVerification(mz)
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/c/y")).unwrap(),
            IndexedMeta::Cached(my)
        );

        store.reset_write_txn_count();
        rename_subtree(
            &store,
            &ck,
            &p("/src/f2"),
            &p("/src/f3"),
            &single,
            LastSynced::AdoptLeaf,
            RenameVerification::PreserveExisting,
        )
        .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/f3")).unwrap(),
            IndexedMeta::Cached(single)
        );
    }

    #[test]
    fn rename_subtree_verified_mints_receipt_only_on_mark_destination_commit() {
        let store = mem_store();
        let ck = CheckoutId::new("src");
        let other_ck = CheckoutId::new("other");
        let d = dir_meta();
        let f = file(1);
        commit_leaves(
            &store,
            &ck,
            [
                LeafChange {
                    path: &p("/src/a"),
                    meta: Some(&d),
                    last_synced: LastSynced::Keep,
                },
                LeafChange {
                    path: &p("/src/a/x"),
                    meta: Some(&f),
                    last_synced: LastSynced::Keep,
                },
            ],
        )
        .unwrap();

        let policy = VerificationPolicy::for_root(p("/src"));

        // Hook error rolls back transaction and yields Err (no receipt).
        let err = rename_subtree_verified(
            &store,
            &ck,
            &p("/src/a"),
            &p("/src/b"),
            &d,
            &[],
            LastSynced::Keep,
            RenameVerification::MarkDestinationFiles,
            policy.clone(),
            |_| Err::<(), _>(RedbStoreError::BadHash),
        );
        assert!(err.is_err());

        // PreserveExisting commits without minting a VerificationReceipt.
        let ((), none_receipt) = rename_subtree_verified(
            &store,
            &ck,
            &p("/src/a"),
            &p("/src/b"),
            &d,
            &[],
            LastSynced::Keep,
            RenameVerification::PreserveExisting,
            policy.clone(),
            |_| Ok(()),
        )
        .unwrap();
        assert!(none_receipt.is_none());

        // MarkDestinationFiles commits and mints a checkout-bound subtree receipt covering `to`.
        let ((), some_receipt) = rename_subtree_verified(
            &store,
            &ck,
            &p("/src/b"),
            &p("/src/c"),
            &d,
            &[],
            LastSynced::Keep,
            RenameVerification::MarkDestinationFiles,
            policy,
            |_| Ok(()),
        )
        .unwrap();
        let receipt = some_receipt.expect("MarkDestinationFiles must mint a VerificationReceipt");
        assert!(receipt.covers_subtree(&ck, &p("/src/c")));
        assert!(receipt.covers_entry(&ck, &p("/src/c/x")));
        assert!(!receipt.covers_subtree(&ck, &p("/src/b")));
        assert!(!receipt.covers_subtree(&other_ck, &p("/src/c")));
    }

    #[test]
    fn pending_outbound_persists_across_reopen_sorts_deepest_first_and_clears_on_replacement() {
        use crate::storage::{DurableDeleteBasis, DurableDeleteEntry, DurableOutboundOp};

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck1 = CheckoutId::new("ck1");
        let ck2 = CheckoutId::new("ck2");

        let f1 = file(1);
        let f2 = file(2);
        let d = dir_meta();

        // 1. Validated `DurableOutboundOp::delete` filters out-of-root entries,
        //    returns None when empty, deduplicates, and sorts strictly deepest-first.
        assert!(
            DurableOutboundOp::delete(
                p("/src/dir"),
                vec![DurableDeleteEntry {
                    path: p("/src/other"),
                    basis: DurableDeleteBasis::Leaf(file_node(&f1)),
                }],
            )
            .is_none()
        );
        assert!(DurableOutboundOp::delete(p("/src/dir"), Vec::new()).is_none());

        let delete_op = DurableOutboundOp::delete(
            p("/src/dir"),
            vec![
                DurableDeleteEntry {
                    path: p("/src/dir"),
                    basis: DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                    },
                },
                DurableDeleteEntry {
                    path: p("/src/dir/a"),
                    basis: DurableDeleteBasis::Leaf(file_node(&f1)),
                },
                DurableDeleteEntry {
                    path: p("/src/dir/sub/deep"),
                    basis: DurableDeleteBasis::Leaf(file_node(&f2)),
                },
                DurableDeleteEntry {
                    path: p("/src/dir/sub"),
                    basis: DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                    },
                },
                // Out-of-root entry must be filtered out; duplicate path deduplicated.
                DurableDeleteEntry {
                    path: p("/src/dir2/outside"),
                    basis: DurableDeleteBasis::Leaf(file_node(&f1)),
                },
                DurableDeleteEntry {
                    path: p("/src/dir/a"),
                    basis: DurableDeleteBasis::Leaf(file_node(&f1)),
                },
            ],
        )
        .expect("non-empty delete op");

        let expected_order = vec![
            p("/src/dir/sub/deep"),
            p("/src/dir/a"),
            p("/src/dir/sub"),
            p("/src/dir"),
        ];
        match &delete_op {
            DurableOutboundOp::Delete { root, entries } => {
                assert_eq!(root, &p("/src/dir"));
                let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
                assert_eq!(paths, expected_order);
            }
            _ => panic!("expected Delete op"),
        }

        let rename_op = DurableOutboundOp::Rename {
            from: p("/src/old"),
            to: p("/src/new"),
            from_basis: file_node(&f1),
            from_dir_mode: None,
            to_new: f2.clone(),
        };

        // 2. Persist on disk, close, reopen, and verify durability & checkout isolation.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .put_pending_outbound(&ck1, delete_op.key_path(), &delete_op)
                .unwrap();
            store
                .put_pending_outbound(&ck1, rename_op.key_path(), &rename_op)
                .unwrap();
            store
                .put_pending_outbound(&ck2, delete_op.key_path(), &delete_op)
                .unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(
            store.get_pending_outbound(&ck1, &p("/src/dir")).unwrap(),
            Some(delete_op.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck1, &p("/src/old")).unwrap(),
            Some(rename_op.clone())
        );
        assert_eq!(
            store.list_pending_outbound(&ck1).unwrap(),
            vec![
                (p("/src/dir"), delete_op.clone()),
                (p("/src/old"), rename_op.clone()),
            ]
        );
        assert_eq!(
            store.range_pending_outbound(&ck1, &p("/src/dir")).unwrap(),
            vec![(p("/src/dir"), delete_op.clone())]
        );

        // 3. `remove_pending_delete_entry` and `clear_pending_outbound_if_present`
        //    short-circuit with 0 write txns when no matching row/entry exists.
        store.reset_write_txn_count();
        store
            .remove_pending_delete_entry(&ck1, &p("/src/missing"), &p("/src/missing/x"))
            .unwrap();
        store
            .remove_pending_delete_entry(&ck1, &p("/src/dir"), &p("/src/dir/nonexistent"))
            .unwrap();
        store
            .remove_pending_delete_entry(&ck1, &p("/src/old"), &p("/src/old"))
            .unwrap();
        store
            .clear_pending_outbound_if_present(&ck1, &p("/src/missing"))
            .unwrap();
        assert_eq!(store.write_txn_count(), 0);

        // Removing settled entries one by one preserves remaining entries until empty.
        store
            .remove_pending_delete_entry(&ck1, &p("/src/dir"), &p("/src/dir/sub/deep"))
            .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        match store
            .get_pending_outbound(&ck1, &p("/src/dir"))
            .unwrap()
            .unwrap()
        {
            DurableOutboundOp::Delete { entries, .. } => {
                let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
                assert_eq!(paths, vec![p("/src/dir/a"), p("/src/dir/sub"), p("/src/dir")]);
            }
            _ => panic!("expected Delete op"),
        }
        for path in [p("/src/dir/a"), p("/src/dir/sub"), p("/src/dir")] {
            store
                .remove_pending_delete_entry(&ck1, &p("/src/dir"), &path)
                .unwrap();
        }
        assert_eq!(
            store.get_pending_outbound(&ck1, &p("/src/dir")).unwrap(),
            None
        );

        // 4. Atomic clearing when `index::commit_leaves` writes a new file or dir:
        //    - Replacing `/src/dir` with a File clears `/src/dir` AND descendant pending ops.
        //    - Replacing `/src/keep` with a Dir clears exact `/src/keep`, preserving `/src/keep/child`.
        let child_delete = DurableOutboundOp::delete(
            p("/src/dir/child"),
            vec![DurableDeleteEntry {
                path: p("/src/dir/child"),
                basis: DurableDeleteBasis::Leaf(file_node(&f1)),
            }],
        )
        .unwrap();
        let keep_root_delete = DurableOutboundOp::delete(
            p("/src/keep"),
            vec![DurableDeleteEntry {
                path: p("/src/keep"),
                basis: DurableDeleteBasis::Directory {
                    basis: file_node(&d),
                    mode: 0o040755,
                },
            }],
        )
        .unwrap();
        let keep_child_delete = DurableOutboundOp::delete(
            p("/src/keep/child"),
            vec![DurableDeleteEntry {
                path: p("/src/keep/child"),
                basis: DurableDeleteBasis::Leaf(file_node(&f1)),
            }],
        )
        .unwrap();
        store
            .put_pending_outbound(&ck1, &p("/src/dir"), &delete_op)
            .unwrap();
        store
            .put_pending_outbound(&ck1, &p("/src/dir/child"), &child_delete)
            .unwrap();
        store
            .put_pending_outbound(&ck1, &p("/src/keep"), &keep_root_delete)
            .unwrap();
        store
            .put_pending_outbound(&ck1, &p("/src/keep/child"), &keep_child_delete)
            .unwrap();

        commit_leaves(
            &store,
            &ck1,
            [
                LeafChange {
                    path: &p("/src/dir"),
                    meta: Some(&f1),
                    last_synced: LastSynced::Keep,
                },
                LeafChange {
                    path: &p("/src/keep"),
                    meta: Some(&d),
                    last_synced: LastSynced::Keep,
                },
            ],
        )
        .unwrap();
        assert_eq!(
            store.get_pending_outbound(&ck1, &p("/src/dir")).unwrap(),
            None
        );
        assert_eq!(
            store
                .get_pending_outbound(&ck1, &p("/src/dir/child"))
                .unwrap(),
            None
        );
        assert_eq!(
            store.get_pending_outbound(&ck1, &p("/src/keep")).unwrap(),
            None
        );
        assert_eq!(
            store
                .get_pending_outbound(&ck1, &p("/src/keep/child"))
                .unwrap(),
            Some(keep_child_delete)
        );
        // `ck2` remains untouched until `delete_checkout(&ck2)`.
        assert_eq!(
            store.get_pending_outbound(&ck2, &p("/src/dir")).unwrap(),
            Some(delete_op)
        );
        store.delete_checkout(&ck2).unwrap();
        assert!(store.list_pending_outbound(&ck2).unwrap().is_empty());
    }
}
