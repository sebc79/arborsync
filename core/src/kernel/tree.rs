use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{ContentHash, DirNode, SubtreeRoot};
use crate::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use crate::meta::{EntryKind, FileMetadata, hash_bytes};
use crate::path::{CanonicalPath, EntryName, join_central, strip_central};

/// Pure in-memory directory tree with content blobs and incrementally
/// maintained Merkle [`DirNode`] hashes.
///
/// Mirrors the exact invariants of `redb` (`META` + `CHILDREN` + `DIR_NODES`)
/// plus the live filesystem, using deterministic `BTreeMap` storage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleTree {
    meta: BTreeMap<CanonicalPath, FileMetadata>,
    dir_nodes: BTreeMap<CanonicalPath, DirNode>,
    blobs: BTreeMap<CanonicalPath, Vec<u8>>,
}

impl MerkleTree {
    pub fn new() -> Self {
        let mut tree = Self::default();
        tree.dir_nodes.insert(CanonicalPath::root(), empty_dir_node());
        tree
    }

    pub fn get_meta(&self, path: &CanonicalPath) -> Option<&FileMetadata> {
        self.meta.get(path)
    }

    pub fn get_blob(&self, path: &CanonicalPath) -> Option<&[u8]> {
        self.blobs.get(path).map(Vec::as_slice)
    }

    pub fn get_dir_node(&self, path: &CanonicalPath) -> Option<DirNode> {
        self.dir_nodes.get(path).copied()
    }

    pub fn meta_iter(&self) -> impl Iterator<Item = (&CanonicalPath, &FileMetadata)> {
        self.meta.iter()
    }

    pub fn blob_iter(&self) -> impl Iterator<Item = (&CanonicalPath, &Vec<u8>)> {
        self.blobs.iter()
    }

    pub fn entries_under(&self, prefix: &CanonicalPath) -> Vec<(CanonicalPath, FileMetadata)> {
        self.meta
            .iter()
            .filter(|(p, _)| prefix.covers(p))
            .map(|(p, m)| (p.clone(), m.clone()))
            .collect()
    }

    pub fn has_children(&self, dir: &CanonicalPath) -> bool {
        self.meta
            .keys()
            .any(|p| p != dir && p.parent().as_ref() == Some(dir))
    }

    pub fn children_of(&self, dir: &CanonicalPath) -> Vec<DirChild> {
        let mut out = Vec::new();
        for (path, meta) in &self.meta {
            if path == dir || path.parent().as_ref() != Some(dir) {
                continue;
            }
            let Ok(name) = EntryName::parse(path.name()) else {
                continue;
            };
            let child = match meta.kind {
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
                    node: self
                        .dir_nodes
                        .get(path)
                        .copied()
                        .unwrap_or_else(empty_dir_node),
                },
            };
            out.push(child);
        }
        out.sort_by(|a, b| {
            a.name()
                .as_str()
                .as_bytes()
                .cmp(b.name().as_str().as_bytes())
        });
        out
    }

    pub fn subtree_root_opt(&self, path: &CanonicalPath) -> Option<SubtreeRoot> {
        let Some(meta) = self.meta.get(path) else {
            if path.as_str() == "/" {
                return Some(
                    self.dir_nodes
                        .get(path)
                        .copied()
                        .unwrap_or_else(empty_dir_node)
                        .into(),
                );
            }
            return None;
        };
        if meta.kind == EntryKind::Dir {
            Some(
                self.dir_nodes
                    .get(path)
                    .copied()
                    .unwrap_or_else(empty_dir_node)
                    .into(),
            )
        } else {
            Some(file_node(meta).into())
        }
    }

    /// Ensure all ancestor directories of `path` down from `root_floor` exist as
    /// directories in the tree, matching `index_ancestors` / `create_dir_all`.
    pub fn ensure_ancestors(&mut self, path: &CanonicalPath, root_floor: &CanonicalPath) {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let mut dirty = BTreeSet::new();
        for anc in ancestors {
            if !root_floor.covers(&anc) || anc.as_str() == "/" {
                continue;
            }
            if !self.meta.contains_key(&anc) {
                self.meta
                    .insert(anc.clone(), FileMetadata::directory(0, 0o040755));
                dirty.insert(anc.clone());
                dirty.extend(anc.ancestors());
            }
        }
        self.recompute_dirs(dirty);
    }

    /// Insert or replace a single entry, purging descendants if a directory is
    /// replaced by a non-directory, and updating all ancestor Merkle hashes.
    pub fn put(&mut self, path: CanonicalPath, meta: FileMetadata, blob: Option<Vec<u8>>) {
        let mut dirty = BTreeSet::new();
        if meta.kind != EntryKind::Dir
            && self
                .meta
                .get(&path)
                .is_some_and(|prev| prev.kind == EntryKind::Dir)
        {
            self.remove_prefix_raw(&path);
        }
        match meta.kind {
            EntryKind::Dir => {
                self.blobs.remove(&path);
                dirty.insert(path.clone());
            }
            EntryKind::File | EntryKind::Symlink => {
                self.dir_nodes.remove(&path);
                if let Some(bytes) = blob {
                    self.blobs.insert(path.clone(), bytes);
                }
            }
        }
        dirty.extend(path.ancestors());
        self.meta.insert(path, meta);
        self.recompute_dirs(dirty);
    }

    /// Remove `prefix` and everything beneath it, updating ancestor Merkle hashes.
    pub fn delete_prefix(&mut self, prefix: &CanonicalPath) {
        let mut dirty: BTreeSet<CanonicalPath> = prefix.ancestors().collect();
        if prefix.as_str() == "/" {
            self.meta.clear();
            self.blobs.clear();
            self.dir_nodes.clear();
            dirty.insert(CanonicalPath::root());
        } else {
            self.remove_prefix_raw(prefix);
        }
        self.recompute_dirs(dirty);
    }

    /// Atomically move `from` (and any descendants if directory) to `to`, setting
    /// `to`'s metadata to `to_new` and replacing any previous entry at `to`.
    pub fn rename_subtree(
        &mut self,
        from: &CanonicalPath,
        to: &CanonicalPath,
        to_new: FileMetadata,
    ) {
        if from == to {
            let blob = self.blobs.get(from).cloned();
            self.put(to.clone(), to_new, blob);
            return;
        }
        let mut moved_meta = Vec::new();
        let mut moved_blobs = Vec::new();
        if to_new.kind == EntryKind::Dir {
            for (p, m) in self.entries_under(from) {
                if &p != from {
                    let new_p = remap_path(from, to, &p);
                    if let Some(b) = self.blobs.get(&p).cloned() {
                        moved_blobs.push((new_p.clone(), b));
                    }
                    moved_meta.push((new_p, m));
                }
            }
        }
        let root_blob = self.blobs.get(from).cloned();

        let mut dirty = BTreeSet::new();
        dirty.extend(from.ancestors());
        dirty.extend(to.ancestors());
        if to_new.kind == EntryKind::Dir {
            dirty.insert(to.clone());
        }

        self.remove_prefix_raw(from);
        self.remove_prefix_raw(to);

        self.meta.insert(to.clone(), to_new.clone());
        if to_new.kind != EntryKind::Dir {
            if let Some(b) = root_blob {
                self.blobs.insert(to.clone(), b);
            }
        }
        for (p, m) in moved_meta {
            if m.kind == EntryKind::Dir {
                dirty.insert(p.clone());
            }
            dirty.extend(p.ancestors());
            self.meta.insert(p, m);
        }
        for (p, b) in moved_blobs {
            self.blobs.insert(p, b);
        }

        self.recompute_dirs(dirty);
    }

    fn remove_prefix_raw(&mut self, prefix: &CanonicalPath) {
        let doomed: Vec<CanonicalPath> = self
            .meta
            .keys()
            .filter(|p| prefix.covers(p))
            .cloned()
            .collect();
        for p in doomed {
            self.meta.remove(&p);
            self.blobs.remove(&p);
            self.dir_nodes.remove(&p);
        }
        let doomed_dirs: Vec<CanonicalPath> = self
            .dir_nodes
            .keys()
            .filter(|p| prefix.covers(p))
            .cloned()
            .collect();
        for p in doomed_dirs {
            self.dir_nodes.remove(&p);
        }
    }

    fn recompute_dirs(&mut self, dirty: BTreeSet<CanonicalPath>) {
        let mut ordered: Vec<CanonicalPath> = dirty.into_iter().collect();
        ordered.sort_by_key(|p| std::cmp::Reverse(p.depth()));
        for dir in ordered {
            let is_live = dir.as_str() == "/"
                || self
                    .meta
                    .get(&dir)
                    .is_some_and(|m| m.kind == EntryKind::Dir)
                || (!self.meta.contains_key(&dir) && self.has_children(&dir));
            if is_live {
                let kids = self.children_of(&dir);
                self.dir_nodes.insert(dir, dir_node(&kids));
            } else {
                self.dir_nodes.remove(&dir);
            }
        }
    }

    /// Machine-checked structural & Merkle well-formedness invariant.
    ///
    /// Verifies:
    /// 1. Every `File`/`Symlink` has valid metadata (`is_valid`) and matching blob bytes & BLAKE3 hash.
    /// 2. Every `Dir` has zero size, zero content hash, and no blob.
    /// 3. No entry exists beneath a non-directory ancestor.
    /// 4. Every `DirNode` in `dir_nodes` matches a fresh bottom-up Merkle recompute, and no
    ///    non-directory holds a stale `DirNode`.
    pub fn verify_invariants(&self, check_blobs: bool) -> Result<(), String> {
        for (path, meta) in &self.meta {
            if !meta.is_valid() {
                return Err(format!("invalid metadata at {}", path.as_str()));
            }
            for anc in path.ancestors() {
                if let Some(anc_meta) = self.meta.get(&anc) {
                    if anc_meta.kind != EntryKind::Dir {
                        return Err(format!(
                            "entry {} has non-directory ancestor {} ({:?})",
                            path.as_str(),
                            anc.as_str(),
                            anc_meta.kind
                        ));
                    }
                }
            }
            match meta.kind {
                EntryKind::Dir => {
                    if self.blobs.contains_key(path) {
                        return Err(format!("directory {} unexpectedly has blob", path.as_str()));
                    }
                    if !self.dir_nodes.contains_key(path) {
                        return Err(format!("directory {} missing DirNode", path.as_str()));
                    }
                }
                EntryKind::File | EntryKind::Symlink => {
                    if self.dir_nodes.contains_key(path) {
                        return Err(format!("non-directory {} has ghost DirNode", path.as_str()));
                    }
                    if check_blobs {
                        let Some(bytes) = self.blobs.get(path) else {
                            return Err(format!("missing blob for {}", path.as_str()));
                        };
                        if bytes.len() as u64 != meta.size {
                            return Err(format!(
                                "blob size mismatch at {}: meta={} blob={}",
                                path.as_str(),
                                meta.size,
                                bytes.len()
                            ));
                        }
                        if hash_bytes(bytes) != meta.content_hash {
                            return Err(format!("blob hash mismatch at {}", path.as_str()));
                        }
                    }
                }
            }
        }
        if check_blobs {
            for path in self.blobs.keys() {
                if !self
                    .meta
                    .get(path)
                    .is_some_and(|m| m.kind != EntryKind::Dir)
                {
                    return Err(format!("orphan blob at {}", path.as_str()));
                }
            }
        }

        // Bottom-up fresh Merkle recompute check for every recorded DirNode.
        let mut dirs: Vec<CanonicalPath> = self.dir_nodes.keys().cloned().collect();
        dirs.sort_by_key(|p| std::cmp::Reverse(p.depth()));
        let mut fresh: BTreeMap<CanonicalPath, DirNode> = BTreeMap::new();
        for dir in dirs {
            if dir.as_str() != "/"
                && !self
                    .meta
                    .get(&dir)
                    .is_some_and(|m| m.kind == EntryKind::Dir)
                && !self.has_children(&dir)
            {
                return Err(format!("ghost DirNode at {}", dir.as_str()));
            }
            let mut kids = Vec::new();
            for (path, meta) in &self.meta {
                if path == &dir || path.parent().as_ref() != Some(&dir) {
                    continue;
                }
                let name = EntryName::parse(path.name())
                    .map_err(|e| format!("bad name {}: {e}", path.as_str()))?;
                kids.push(match meta.kind {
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
                        node: fresh.get(path).copied().unwrap_or_else(empty_dir_node),
                    },
                });
            }
            let expected = dir_node(&kids);
            let stored = self.dir_nodes.get(&dir).copied();
            if stored != Some(expected) {
                return Err(format!(
                    "DirNode mismatch at {}: stored={stored:?} expected={expected:?}",
                    dir.as_str()
                ));
            }
            fresh.insert(dir, expected);
        }
        Ok(())
    }

    /// Compare the visible subtree under `prefix` between two trees.
    ///
    /// Regular files and symlinks must match identically in full [`FileMetadata`]
    /// (`kind`, `size`, `mtime_ns`, `mode`, `content_hash`) AND raw bytes.
    /// Directories must match in existence, `EntryKind::Dir`, and Merkle [`DirNode`]
    /// (directory `mtime_ns` is intentionally excluded from `DirNode` per `doc/spec.md` §5
    /// because POSIX mutates parent directory `mtime` on every child create/delete).
    pub fn subtree_equals(&self, other: &Self, prefix: &CanonicalPath) -> Result<(), String> {
        type EntryView<'a> = (
            EntryKind,
            Option<&'a FileMetadata>,
            Option<DirNode>,
            Option<&'a [u8]>,
        );
        fn project<'a>(
            tree: &'a MerkleTree,
            prefix: &CanonicalPath,
        ) -> BTreeMap<CanonicalPath, EntryView<'a>> {
            tree.meta
                .iter()
                .filter(|(p, _)| prefix.covers(p) && *p != prefix)
                .map(|(p, m)| {
                    if m.kind == EntryKind::Dir {
                        (
                            p.clone(),
                            (EntryKind::Dir, None, tree.dir_nodes.get(p).copied(), None),
                        )
                    } else {
                        (
                            p.clone(),
                            (
                                m.kind,
                                Some(m),
                                None,
                                tree.blobs.get(p).map(Vec::as_slice),
                            ),
                        )
                    }
                })
                .collect()
        }
        let mine = project(self, prefix);
        let theirs = project(other, prefix);
        if mine != theirs {
            return Err(format!(
                "subtree mismatch under {}: left has {} entries, right has {} entries",
                prefix.as_str(),
                mine.len(),
                theirs.len()
            ));
        }
        // Also check non-root file checkout root if applicable.
        if prefix.as_str() != "/" {
            let l_file = self.meta.get(prefix).filter(|m| m.kind != EntryKind::Dir);
            let r_file = other.meta.get(prefix).filter(|m| m.kind != EntryKind::Dir);
            if l_file != r_file {
                return Err(format!(
                    "checkout root file mismatch at {}",
                    prefix.as_str()
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn remap_path(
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

/// Construct a valid regular file [`FileMetadata`] from raw bytes.
pub fn file_meta(bytes: &[u8], mtime_ns: i64, mode: u32) -> FileMetadata {
    FileMetadata::file(bytes.len() as u64, mtime_ns, mode, hash_bytes(bytes))
}

/// Construct a valid symlink [`FileMetadata`] from target bytes.
pub fn symlink_meta(target: &[u8], mtime_ns: i64) -> FileMetadata {
    FileMetadata::symlink(target.len() as u64, mtime_ns, 0o120777, hash_bytes(target))
}

/// Construct a valid directory [`FileMetadata`].
pub fn dir_meta(mtime_ns: i64, mode: u32) -> FileMetadata {
    FileMetadata::directory(mtime_ns, mode)
}

/// Helper: check if `bytes` has a specific content hash.
pub fn content_hash_of(bytes: &[u8]) -> ContentHash {
    hash_bytes(bytes)
}
