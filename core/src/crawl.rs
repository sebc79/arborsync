use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

use crate::hashing::{HashKey, HashNeed};
use crate::merkle::DirChild;
use crate::meta::{self, FileMetadata, Inspected};
use crate::path::{
    CanonicalPath, EntryName, PathError, canonical_to_host, join_central, strip_central,
};
use crate::protocol::ProtocolMessage;
use crate::storage::{CheckoutId, IndexedMeta};

pub(crate) enum Walked {
    Ready(CanonicalPath, FileMetadata, Option<FileMetadata>),
    Needs(HashNeed),
    Skipped(CanonicalPath),
}

pub(crate) struct RescanEntry {
    pub meta: FileMetadata,
    pub expected: Option<FileMetadata>,
}

pub(crate) const STEP_BUDGET: usize = 64;

pub(crate) enum WalkError<E> {
    Io { path: PathBuf, source: io::Error },
    Index(E),
    Path(PathError),
}

#[derive(Default)]
pub(crate) struct Crawl {
    next_walk_id: u64,
    rescans: VecDeque<RescanWalk>,
    pages: VecDeque<DirListPage>,
}

pub(crate) struct RescanWalk {
    pub id: u64,
    pub checkout_id: String,
    pub ck: CheckoutId,
    pub local: PathBuf,
    pub central: CanonicalPath,
    pending: Vec<CanonicalPath>,
    open: Option<OpenDir>,
    inflight_stat: usize,
    pub found: BTreeMap<CanonicalPath, RescanEntry>,
    pub awaiting_hash: HashSet<CanonicalPath>,
}

struct OpenDir {
    rel: CanonicalPath,
    remaining: Vec<String>,
}

pub struct RescanStat {
    walk_id: u64,
    checkout_id: String,
    local_root: PathBuf,
    child: CanonicalPath,
    rel_child: CanonicalPath,
    prior: Option<FileMetadata>,
    force_rehash: bool,
}

pub struct RescanStated {
    stat: RescanStat,
    result: Result<Inspected, io::Error>,
}

impl RescanStat {
    pub fn host(&self) -> PathBuf {
        canonical_to_host(&self.local_root, &self.rel_child)
    }

    pub fn checkout_id(&self) -> &str {
        &self.checkout_id
    }

    pub fn inspect(self) -> RescanStated {
        let hint = if self.force_rehash {
            None
        } else {
            self.prior.as_ref()
        };
        let result = meta::RootedFs::at_root(&self.local_root)
            .inspect_for_hash_cached(&self.rel_child, hint)
            .map_err(|err| match err {
                meta::RootedFsError::Io { source, .. } => source,
                meta::RootedFsError::Path(path_err) => io::Error::other(path_err),
            });
        RescanStated { stat: self, result }
    }
}

impl RescanStated {
    pub fn checkout_id(&self) -> &str {
        self.stat.checkout_id()
    }

    pub(crate) fn walk_id(&self) -> u64 {
        self.stat.walk_id
    }
}

pub(crate) type DiffEntry = (String, (Option<DirChild>, Option<DirChild>));

pub(crate) struct DirListPage {
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub after: Option<EntryName>,
    pub more: bool,
    pub page_end: Option<String>,
    pub remaining: VecDeque<DiffEntry>,
}

impl Crawl {
    pub(crate) fn pending(&self) -> bool {
        !self.rescans.is_empty() || !self.pages.is_empty()
    }

    pub(crate) fn runnable(&self) -> bool {
        if self.has_pages() {
            return true;
        }
        let Some(walk) = self.rescans.front() else {
            return false;
        };
        walk.inflight_stat == 0 && (!walk.collect_done() || walk.awaiting_hash.is_empty())
    }

    pub(crate) fn has_rescan(&self) -> bool {
        !self.rescans.is_empty()
    }

    pub(crate) fn has_pages(&self) -> bool {
        !self.pages.is_empty()
    }

    pub(crate) fn rescanning(&self, checkout_id: &str) -> bool {
        self.rescans
            .iter()
            .any(|walk| walk.checkout_id == checkout_id)
    }

    pub(crate) fn push_rescan(&mut self, mut walk: RescanWalk) {
        if self.rescanning(&walk.checkout_id) {
            return;
        }
        self.next_walk_id = self.next_walk_id.wrapping_add(1);
        walk.id = self.next_walk_id;
        self.rescans.push_back(walk);
    }

    pub(crate) fn clear(&mut self) {
        self.rescans.clear();
        self.pages.clear();
    }

    pub(crate) fn drop_rescan(&mut self, checkout_id: &str) {
        self.rescans.retain(|walk| walk.checkout_id != checkout_id);
    }

    pub(crate) fn clear_awaiting_hash(&mut self, checkout_id: &str, path: &CanonicalPath) {
        for walk in &mut self.rescans {
            if walk.checkout_id == checkout_id {
                walk.awaiting_hash.remove(path);
            }
        }
    }

    pub(crate) fn clear_all_awaiting_hashes(&mut self) {
        for walk in &mut self.rescans {
            walk.awaiting_hash.clear();
        }
    }

    pub(crate) fn rescan_for_mut(&mut self, checkout_id: &str) -> Option<&mut RescanWalk> {
        self.rescans
            .iter_mut()
            .find(|walk| walk.checkout_id == checkout_id)
    }

    pub(crate) fn defer_to_hash(&mut self, checkout_id: &str, path: &CanonicalPath) {
        if let Some(walk) = self.rescan_for_mut(checkout_id) {
            if walk.central.covers(path) {
                walk.found.remove(path);
                walk.awaiting_hash.insert(path.clone());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn rescans(&self) -> impl Iterator<Item = &RescanWalk> {
        self.rescans.iter()
    }

    pub(crate) fn push_page(&mut self, page: DirListPage) {
        self.pages.push_back(page);
    }

    pub(crate) fn drop_checkout(&mut self, checkout_id: &str) {
        self.rescans.retain(|walk| walk.checkout_id != checkout_id);
        self.pages.retain(|page| page.checkout_id != checkout_id);
    }

    pub(crate) fn front_rescan(&self) -> Option<&RescanWalk> {
        self.rescans.front()
    }

    pub(crate) fn front_rescan_mut(&mut self) -> Option<&mut RescanWalk> {
        self.rescans.front_mut()
    }

    pub(crate) fn take_finished_rescan(&mut self) -> Option<RescanWalk> {
        let done = self
            .rescans
            .front()
            .is_some_and(|walk| walk.collect_done() && walk.awaiting_hash.is_empty());
        if done { self.rescans.pop_front() } else { None }
    }

    pub(crate) fn front_page_mut(&mut self) -> Option<&mut DirListPage> {
        self.pages.front_mut()
    }

    pub(crate) fn pop_page_if_empty(&mut self) {
        if self
            .pages
            .front()
            .is_some_and(|page| page.remaining.is_empty())
        {
            self.pages.pop_front();
        }
    }
}

impl RescanWalk {
    pub(crate) fn begin(
        checkout_id: String,
        ck: CheckoutId,
        local: PathBuf,
        central: CanonicalPath,
        start_rel: CanonicalPath,
        start_meta: Option<FileMetadata>,
        start_previous: Option<FileMetadata>,
    ) -> Result<Self, crate::path::PathError> {
        let mut found = BTreeMap::new();
        let mut pending = Vec::new();
        if let Some(meta) = start_meta {
            let start_path = if start_rel.as_str() == "/" {
                central.clone()
            } else {
                join_central(&central, start_rel.as_str().trim_start_matches('/'))?
            };
            found.insert(
                start_path,
                RescanEntry {
                    meta,
                    expected: start_previous,
                },
            );
            pending.push(start_rel);
        }
        Ok(Self {
            id: 0,
            checkout_id,
            ck,
            local,
            central,
            pending,
            open: None,
            inflight_stat: 0,
            found,
            awaiting_hash: HashSet::new(),
        })
    }

    pub(crate) fn collect_done(&self) -> bool {
        self.open.is_none() && self.pending.is_empty() && self.inflight_stat == 0
    }

    pub(crate) fn wants_stat(&self) -> bool {
        self.inflight_stat == 0
            && (self
                .open
                .as_ref()
                .is_some_and(|open| !open.remaining.is_empty())
                || !self.pending.is_empty())
    }

    pub(crate) fn take_unstated<E>(
        &mut self,
        budget: usize,
        mut lookup: impl FnMut(&CanonicalPath) -> Result<IndexedMeta, E>,
    ) -> Result<Vec<RescanStat>, WalkError<E>> {
        if self.inflight_stat > 0 {
            return Ok(Vec::new());
        }
        let mut needs = Vec::new();
        while needs.len() < budget {
            if let Some(open) = &mut self.open {
                if let Some(name) = open.remaining.pop() {
                    let rel_child = join_central(&open.rel, &name).map_err(WalkError::Path)?;
                    let child = join_central(
                        &self.central,
                        rel_child.as_str().trim_start_matches('/'),
                    )
                    .map_err(WalkError::Path)?;
                    let indexed = lookup(&child).map_err(WalkError::Index)?;
                    let force_rehash = indexed.needs_verification();
                    let prior = indexed.into_meta();
                    needs.push(RescanStat {
                        walk_id: self.id,
                        checkout_id: self.checkout_id.clone(),
                        local_root: self.local.clone(),
                        child,
                        rel_child,
                        prior,
                        force_rehash,
                    });
                    continue;
                }
                self.open = None;
            }
            let Some(rel_dir) = self.pending.pop() else {
                break;
            };
            let remaining = match meta::RootedFs::at_root(&self.local)
                .read_dir_names(&rel_dir, rel_dir.is_root())
            {
                Ok(meta::DirectoryListing::Entries(names)) => names,
                Ok(meta::DirectoryListing::Missing | meta::DirectoryListing::Obstructed(_)) => {
                    continue;
                }
                Ok(meta::DirectoryListing::Unreadable) => {
                    let host = canonical_to_host(&self.local, &rel_dir);
                    log::warn!("skipping {}: permission denied", host.display());
                    continue;
                }
                Err(meta::RootedFsError::Io { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(meta::RootedFsError::Io { path, source })
                    if source.kind() == io::ErrorKind::PermissionDenied =>
                {
                    log::warn!("skipping {}: permission denied", path.display());
                    continue;
                }
                Err(meta::RootedFsError::Io { path, source }) => {
                    return Err(WalkError::Io { path, source });
                }
                Err(meta::RootedFsError::Path(err)) => return Err(WalkError::Path(err)),
            };
            self.open = Some(OpenDir {
                rel: rel_dir,
                remaining,
            });
        }
        self.inflight_stat += needs.len();
        Ok(needs)
    }

    pub(crate) fn apply_stated(
        &mut self,
        stated: RescanStated,
    ) -> Result<Option<Walked>, WalkError<crate::storage::RedbStoreError>> {
        self.inflight_stat = self.inflight_stat.saturating_sub(1);
        let RescanStated { stat, result } = stated;
        let inspected = result.map_err(|source| WalkError::Io {
            path: stat.host(),
            source,
        })?;
        match inspected {
            Inspected::Ready(meta) => {
                if meta.is_dir() {
                    self.pending.push(stat.rel_child);
                }
                self.found.insert(
                    stat.child.clone(),
                    RescanEntry {
                        meta: meta.clone(),
                        expected: stat.prior.clone(),
                    },
                );
                Ok(Some(Walked::Ready(stat.child, meta, stat.prior)))
            }
            Inspected::NeedHash(target) => {
                self.awaiting_hash.insert(stat.child.clone());
                Ok(Some(Walked::Needs(HashNeed {
                    key: HashKey::Checkout {
                        id: stat.checkout_id,
                        path: stat.child,
                    },
                    target,
                    previous: stat.prior,
                    generation: 0,
                })))
            }
            Inspected::Absent | Inspected::Obstructed(_) => Ok(None),
            Inspected::Skipped => Ok(Some(Walked::Skipped(stat.child))),
        }
    }

    pub(crate) fn collect<E>(
        &mut self,
        budget: usize,
        mut lookup: impl FnMut(&CanonicalPath) -> Result<IndexedMeta, E>,
    ) -> Result<Vec<Walked>, WalkError<E>> {
        let mut newly = Vec::new();
        let mut used = 0;
        while used < budget {
            let needs = self.take_unstated(budget - used, &mut lookup)?;
            if needs.is_empty() {
                break;
            }
            let total = needs.len();
            for (i, need) in needs.into_iter().enumerate() {
                match self.apply_stated(need.inspect()) {
                    Ok(Some(row)) => newly.push(row),
                    Ok(None) => {}
                    Err(WalkError::Io { path, source }) => {
                        self.inflight_stat = self.inflight_stat.saturating_sub(total - i - 1);
                        return Err(WalkError::Io { path, source });
                    }
                    Err(WalkError::Index(_)) | Err(WalkError::Path(_)) => unreachable!(),
                }
                used += 1;
            }
        }
        Ok(newly)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_children<E>(
    root: &Path,
    central: &CanonicalPath,
    start: &CanonicalPath,
    skip_reserved_at_root: bool,
    skip_missing_or_not_dir: bool,
    skip_eperm: bool,
    mut on_io: impl FnMut(&Path, io::Error) -> E,
    mut on_path: impl FnMut(PathError) -> E,
    mut visit: impl FnMut(CanonicalPath) -> Result<bool, E>,
) -> Result<(), E> {
    let rooted = meta::RootedFs::at_root(root);
    let mut pending = vec![start.clone()];
    while let Some(dir) = pending.pop() {
        let rel = strip_central(central, &dir).map_err(&mut on_path)?;
        let host = canonical_to_host(root, &rel);
        let entries = match rooted.read_dir_names(&rel, skip_reserved_at_root && rel.is_root()) {
            Ok(meta::DirectoryListing::Entries(entries)) => entries,
            Ok(meta::DirectoryListing::Missing) => {
                if skip_missing_or_not_dir {
                    continue;
                }
                return Err(on_io(
                    &host,
                    io::Error::new(io::ErrorKind::NotFound, "directory vanished during walk"),
                ));
            }
            Ok(meta::DirectoryListing::Obstructed(_)) => {
                if skip_missing_or_not_dir {
                    continue;
                }
                return Err(on_io(
                    &host,
                    io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "directory obstructed during walk",
                    ),
                ));
            }
            Ok(meta::DirectoryListing::Unreadable) => {
                if skip_eperm {
                    log::warn!("skipping {}: permission denied", host.display());
                    continue;
                }
                return Err(on_io(
                    &host,
                    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
                ));
            }
            Err(meta::RootedFsError::Io { path, source })
                if skip_eperm && source.kind() == io::ErrorKind::PermissionDenied =>
            {
                log::warn!("skipping {}: permission denied", path.display());
                continue;
            }
            Err(meta::RootedFsError::Io { path, source }) => return Err(on_io(&path, source)),
            Err(meta::RootedFsError::Path(err)) => return Err(on_path(err)),
        };
        for name in entries {
            let child = join_central(&dir, &name).map_err(&mut on_path)?;
            if visit(child.clone())? {
                pending.push(child);
            }
        }
    }
    Ok(())
}

impl DirListPage {
    pub(crate) fn from_merge(
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        more: bool,
        page_end: Option<String>,
        by_name: BTreeMap<String, (Option<DirChild>, Option<DirChild>)>,
    ) -> Self {
        Self {
            checkout_id,
            path,
            after,
            more,
            page_end,
            remaining: by_name.into_iter().collect(),
        }
    }

    pub(crate) fn next_page_request(&self) -> Option<ProtocolMessage> {
        if !self.more {
            return None;
        }
        let last = self.page_end.as_ref()?;
        Some(ProtocolMessage::DirListRequest {
            checkout_id: self.checkout_id.clone(),
            path: self.path.clone(),
            after: EntryName::parse(last).ok(),
        })
    }
}
