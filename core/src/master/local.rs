use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index::{self, RenameHit, RenameLookup};
use crate::meta::{self, FileMetadata, Inspected, PathPresence, StatFingerprint};
use crate::path::{CanonicalPath, HostPath};
use crate::storage::{CheckoutId, MetaRow, RedbStorage, RedbStoreError};
use crate::watch::LocalEvent;

use super::roster::Origin;
use super::{Master, MasterError};

pub struct CentralWalk {
    pub ready: BTreeMap<CanonicalPath, FileMetadata>,
    pub needs: Vec<HashNeed>,
}

struct StagedLocal {
    path: CanonicalPath,
    new: Option<FileMetadata>,
    previous: Option<FileMetadata>,
    stat: Option<StatFingerprint>,
}

fn inspect_central_entry(
    store: &RedbStorage,
    root: &Path,
    path: &CanonicalPath,
    host: &HostPath,
    prev_row: Option<&MetaRow>,
    lookup: &mut RenameLookup,
) -> Result<(Inspected, Option<StatFingerprint>), MasterError> {
    let empty_skip = HashSet::new();
    let (ck, scope) = (CheckoutId::master(), CanonicalPath::root());
    let mut reused_stat = None;
    let inspected = meta::inspect_for_hash_or_rename(
        host,
        prev_row.map(|r| &r.meta),
        prev_row.and_then(MetaRow::stat_pair),
        |fp, mode| {
            let hit = lookup.find(store, &ck, &scope, path, fp, mode, &empty_skip, |p| {
                HostPath::resolve(root, p).ok()
            })?;
            reused_stat = Some(fp);
            Some(match hit {
                RenameHit::Moved { meta, .. } | RenameHit::Recreated(meta) => meta,
            })
        },
    )
    .map_err(MasterError::io(host))?;
    Ok((inspected, reused_stat))
}

#[allow(clippy::too_many_arguments)]
fn stage_central_entry(
    store: &RedbStorage,
    root: &Path,
    path: CanonicalPath,
    host: &HostPath,
    prev_row: Option<MetaRow>,
    lookup: &mut RenameLookup,
    staged_paths: &mut HashSet<CanonicalPath>,
    staged: &mut Vec<StagedLocal>,
    needs: &mut Vec<(CanonicalPath, HostPath, Option<FileMetadata>)>,
) -> Result<Option<bool>, MasterError> {
    let (inspected, reused_stat) =
        inspect_central_entry(store, root, &path, host, prev_row.as_ref(), lookup)?;
    match inspected {
        Inspected::Ready(found) => {
            let is_dir = found.is_dir();
            let previous = prev_row.map(|r| r.meta);
            if previous.as_ref() != Some(&found) {
                staged_paths.insert(path.clone());
                staged.push(StagedLocal {
                    path,
                    new: Some(found),
                    previous,
                    stat: reused_stat.or_else(|| StatFingerprint::from_path(host).ok().flatten()),
                });
            }
            Ok(Some(is_dir))
        }
        Inspected::NeedHash(h) => {
            needs.push((path, h, prev_row.map(|r| r.meta)));
            Ok(None)
        }
        Inspected::Absent => Ok(Some(false)),
        Inspected::Skipped => Ok(None),
    }
}

impl Master {
    pub fn plan_local(&mut self, event: LocalEvent) -> Result<HashPlan, MasterError> {
        self.plan_local_batch(std::iter::once(event))
    }

    pub fn note_local(&mut self, event: LocalEvent) -> Result<(), MasterError> {
        self.note_local_batch(std::iter::once(event))
    }

    pub fn plan_local_batch(
        &mut self,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<HashPlan, MasterError> {
        let mut changed: Vec<(CanonicalPath, bool)> = Vec::new();
        let mut removed: Vec<CanonicalPath> = Vec::new();
        let mut event_count = 0usize;
        for event in events {
            event_count += 1;
            let (path, recurse) = match event {
                LocalEvent::Changed(p) | LocalEvent::Removed(p) => (p, true),
                LocalEvent::Metadata(p) => (p, false),
            };
            if path.has_reserved_root_name() {
                continue;
            }
            if self.still_present_central(&path)? {
                changed.push((path, recurse));
            } else {
                removed.push(path);
            }
        }

        let mut lookup = RenameLookup::default();
        for path in &removed {
            lookup.add_gone(&self.store, &CheckoutId::master(), path).map_err(MasterError::index)?;
        }

        let mut plan = HashPlan::default();
        let mut staged: Vec<StagedLocal> = Vec::new();
        let mut staged_paths: HashSet<CanonicalPath> = HashSet::new();
        let mut walk_dirs: Vec<CanonicalPath> = Vec::new();
        let mut walked_dirs: HashSet<CanonicalPath> = HashSet::new();
        let mut pending_needs: Vec<(CanonicalPath, HostPath, Option<FileMetadata>)> = Vec::new();

        for (path, recurse_dirs) in changed {
            if staged_paths.contains(&path) {
                continue;
            }
            let Some(host) = self.central_host(&path) else {
                removed.push(path);
                continue;
            };
            let prev_row = self.meta_row(&path)?;
            let had_prev = prev_row.is_some();
            let prev_staged_len = staged.len();
            let prev_needs_len = pending_needs.len();
            match stage_central_entry(
                &self.store,
                &self.central_root,
                path.clone(),
                &host,
                prev_row,
                &mut lookup,
                &mut staged_paths,
                &mut staged,
                &mut pending_needs,
            )? {
                Some(true) if (recurse_dirs || !had_prev) && walked_dirs.insert(path.clone()) => {
                    walk_dirs.push(path);
                }
                Some(false) if staged.len() == prev_staged_len && pending_needs.len() == prev_needs_len && !self.still_present_central(&path)? => {
                    removed.push(path);
                }
                _ => {}
            }
        }

        let (root, store) = (self.central_root.clone(), self.store.clone());
        for dir in walk_dirs {
            crate::crawl::walk_children(
                &root,
                &CanonicalPath::root(),
                &dir,
                true,
                false,
                true,
                |p, err| MasterError::io(p)(err),
                MasterError::from,
                |child, host_child| {
                    if staged_paths.contains(&child) {
                        return Ok(false);
                    }
                    let prev_row = store.get_meta_row(&CheckoutId::master(), &child).map_err(MasterError::index)?;
                    Ok(stage_central_entry(
                        &store,
                        &root,
                        child,
                        &host_child,
                        prev_row,
                        &mut lookup,
                        &mut staged_paths,
                        &mut staged,
                        &mut pending_needs,
                    )? == Some(true))
                },
            )?;
        }
        for (path, host, prev) in pending_needs {
            plan.hash.push(self.enqueue_hash(path, host, prev));
        }

        for path in removed {
            if path.as_str() == "/" || path.has_reserved_root_name() || staged_paths.contains(&path) {
                continue;
            }
            if let Some(previous) = self.meta(&path)? {
                staged_paths.insert(path.clone());
                staged.push(StagedLocal { path, new: None, previous: Some(previous), stat: None });
            }
        }

        self.commit_staged_rows(staged, true)?;
        for _ in 0..event_count {
            self.status.local(None);
        }
        Ok(plan)
    }

    pub fn note_local_batch(
        &mut self,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<(), MasterError> {
        let plan = self.plan_local_batch(events)?;
        self.drain_plan(plan)
    }

    pub fn commit_hashed(&mut self, done: HashDone) -> Result<HashPlan, MasterError> {
        self.commit_hashed_batch([done])
    }

    pub fn commit_hashed_batch(
        &mut self,
        dones: impl IntoIterator<Item = HashDone>,
    ) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
        let mut staged: Vec<StagedLocal> = Vec::new();
        let mut staged_paths: HashSet<CanonicalPath> = HashSet::new();
        let mut recheck: Vec<CanonicalPath> = Vec::new();
        let mut recheck_seen: HashSet<CanonicalPath> = HashSet::new();

        for done in dones {
            if done.generation != 0 {
                if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                    continue;
                }
                self.active_hash_gen.remove(&done.key);
            }
            self.hashing.remove(&done.key);
            let HashKey::Central(path) = done.key else {
                continue;
            };
            if staged_paths.contains(&path) {
                if recheck_seen.insert(path.clone()) {
                    recheck.push(path);
                }
                continue;
            }
            match done.outcome {
                HashOutcome::File(found) => {
                    let current = self.meta(&path)?;
                    if current.as_ref() == Some(&found) {
                        continue;
                    }
                    if current.as_ref() != done.previous.as_ref() {
                        if recheck_seen.insert(path.clone()) {
                            recheck.push(path);
                        }
                        continue;
                    }
                    staged_paths.insert(path.clone());
                    staged.push(StagedLocal {
                        path,
                        new: Some(found),
                        previous: current,
                        stat: done.stat,
                    });
                }
                HashOutcome::Absent => {
                    if path.as_str() == "/" || path.has_reserved_root_name() {
                        continue;
                    }
                    let current = self.meta(&path)?;
                    if self.still_present_central(&path)? || current.as_ref() != done.previous.as_ref() {
                        if recheck_seen.insert(path.clone()) {
                            recheck.push(path);
                        }
                        continue;
                    }
                    let Some(previous) = current else {
                        continue;
                    };
                    staged_paths.insert(path.clone());
                    staged.push(StagedLocal {
                        path,
                        new: None,
                        previous: Some(previous),
                        stat: None,
                    });
                }
                HashOutcome::Skipped => {}
                HashOutcome::Io(kind) => log::warn!("hash {}: {kind}", path.as_str()),
            }
        }

        self.commit_staged_rows(staged, true)?;
        if !recheck.is_empty() {
            plan.append(self.plan_local_batch(recheck.into_iter().map(LocalEvent::Changed))?);
        }
        Ok(plan)
    }

    fn commit_staged_rows(
        &mut self,
        mut staged: Vec<StagedLocal>,
        ensure_ancestors: bool,
    ) -> Result<(), MasterError> {
        if staged.is_empty() {
            return Ok(());
        }
        staged.sort_by_key(|r| match r.new {
            Some(_) => (0u8, r.path.depth()),
            None => (1u8, usize::MAX - r.path.depth()),
        });
        let deleted: HashSet<CanonicalPath> = staged
            .iter()
            .filter(|r| r.new.is_none())
            .map(|r| r.path.clone())
            .collect();
        let mut filtered = Vec::with_capacity(staged.len());
        for row in staged {
            if row.new.is_some() && row.previous.is_none() {
                if let Some(existing) = self.find_case_collision(&row.path, &deleted)? {
                    if ensure_ancestors {
                        return Err(MasterError::CaseCollision { path: row.path, existing });
                    }
                    log::warn!(
                        "skipping local path {} during rescan: case-insensitive collision with {}",
                        row.path.as_str(),
                        existing.as_str()
                    );
                    continue;
                }
            }
            filtered.push(row);
        }
        staged = filtered;
        if staged.is_empty() {
            return Ok(());
        }

        let mut missing_ancestors: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        if ensure_ancestors {
            let mut seen: HashSet<CanonicalPath> = staged
                .iter()
                .filter(|r| r.new.is_some())
                .map(|r| r.path.clone())
                .collect();
            for row in staged.iter().filter(|r| r.new.is_some()) {
                for (dir, found) in self.collect_missing_ancestors(&row.path)? {
                    if seen.insert(dir.clone()) {
                        missing_ancestors.push((dir, found));
                    }
                }
            }
            missing_ancestors.sort_by_key(|(dir, _)| dir.depth());
        }

        let stats: HashMap<&CanonicalPath, StatFingerprint> = staged
            .iter()
            .filter_map(|r| r.stat.map(|fp| (&r.path, fp)))
            .collect();
        let mut changes: Vec<index::LeafChange<'_>> =
            Vec::with_capacity(missing_ancestors.len() + staged.len());
        for (dir, found) in &missing_ancestors {
            changes.push(index::LeafChange {
                path: dir,
                meta: Some(found),
                last_synced: index::LastSynced::AdoptLeaf,
            });
        }
        for row in &staged {
            changes.push(index::LeafChange {
                path: &row.path,
                meta: row.new.as_ref(),
                last_synced: index::LastSynced::AdoptLeaf,
            });
        }
        let root = self.central_root.clone();
        self.write_indexes_with_stats(changes, |path| {
            stats.get(path).copied().or_else(|| {
                let host = HostPath::resolve(&root, path).ok()?;
                StatFingerprint::from_path(&host).ok().flatten()
            })
        })?;
        let seq = self.master_seq()?;
        for row in staged {
            match (row.new, row.previous) {
                (Some(_), _) => self.notify_change(&Origin::Local, &row.path, false, seq),
                (None, Some(prev)) => self.notify_change(&Origin::Local, &row.path, prev.is_dir(), seq),
                (None, None) => {}
            }
        }
        Ok(())
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<(), MasterError> {
        let mut jobs = plan.hash;
        while !jobs.is_empty() {
            let dones: Vec<_> = jobs
                .into_iter()
                .map(|need| {
                    self.start_hashed(&need.key);
                    need.run()
                })
                .collect();
            jobs = self.commit_hashed_batch(dones)?.hash;
        }
        Ok(())
    }

    pub fn start_hashed(&mut self, key: &HashKey) {
        self.hashing.remove(key);
    }

    pub fn rescan(&mut self) -> Result<(), MasterError> {
        let walk = survey_central(&self.central_root, &self.store)?;
        let plan = self.adopt_survey(walk)?;
        self.drain_plan(plan)
    }

    /// Commit a survey taken without the session mutex.
    pub fn adopt_survey(&mut self, walk: CentralWalk) -> Result<HashPlan, MasterError> {
        self.apply_survey(&walk)?;
        let mut plan = HashPlan::default();
        for mut need in walk.needs {
            if let HashKey::Central(path) = &need.key {
                let current_row = self.meta_row(path)?;
                let Some(host) = self.central_host(path) else {
                    continue;
                };
                match meta::inspect_for_hash_with_stat(
                    &host,
                    current_row.as_ref().map(|r| &r.meta),
                    current_row.as_ref().and_then(MetaRow::stat_pair),
                )
                .map_err(MasterError::io(&host))?
                {
                    Inspected::NeedHash(_) => need.previous = current_row.map(|r| r.meta),
                    Inspected::Ready(_) | Inspected::Absent | Inspected::Skipped => continue,
                }
            }
            let generation = self.alloc_hash_gen();
            need.generation = generation;
            self.hashing.insert(need.key.clone());
            self.active_hash_gen.insert(need.key.clone(), generation);
            plan.hash.push(need);
        }
        self.status.rescan(None);
        Ok(plan)
    }

    fn apply_survey(&mut self, walk: &CentralWalk) -> Result<(), MasterError> {
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = self
            .store
            .begin_read()
            .map_err(MasterError::index)?
            .range_meta(&CheckoutId::master(), &CanonicalPath::root())
            .map_err(MasterError::index)?
            .into_iter()
            .collect();
        let hashing: HashSet<_> = walk
            .needs
            .iter()
            .filter_map(|need| match &need.key {
                HashKey::Central(path) => Some(path.clone()),
                HashKey::Checkout { .. } => None,
            })
            .collect();

        let mut staged: Vec<StagedLocal> = Vec::new();
        let mut removed_dirs: HashSet<CanonicalPath> = HashSet::new();
        let ancestor_removed = |path: &CanonicalPath, removed: &HashSet<CanonicalPath>| {
            !removed.is_empty() && path.ancestors().any(|anc| removed.contains(&anc))
        };

        for (path, found) in &walk.ready {
            let current = indexed.get(path);
            if current == Some(found) {
                continue;
            }
            let Some(host) = self.central_host(path) else {
                continue;
            };
            match meta::inspect_for_hash(&host, Some(found)).map_err(MasterError::io(&host))? {
                Inspected::Absent => {
                    if let Some(previous) = current {
                        if !ancestor_removed(path, &removed_dirs) {
                            if previous.is_dir() {
                                removed_dirs.insert(path.clone());
                            }
                            staged.push(StagedLocal {
                                path: path.clone(),
                                new: None,
                                previous: Some(previous.clone()),
                                stat: None,
                            });
                        }
                    }
                }
                Inspected::Ready(live) if &live == found => {
                    staged.push(StagedLocal {
                        path: path.clone(),
                        new: Some(live),
                        previous: current.cloned(),
                        stat: StatFingerprint::from_path(&host).ok().flatten(),
                    });
                }
                _ => {}
            }
        }

        for (path, previous) in &indexed {
            if walk.ready.contains_key(path)
                || hashing.contains(path)
                || ancestor_removed(path, &removed_dirs)
            {
                continue;
            }
            if let Some(host) = self.central_host(path) {
                if meta::probe_presence(&host).map_err(MasterError::io(&host))? != PathPresence::Gone {
                    continue;
                }
            }
            if previous.is_dir() {
                removed_dirs.insert(path.clone());
            }
            staged.push(StagedLocal {
                path: path.clone(),
                new: None,
                previous: Some(previous.clone()),
                stat: None,
            });
        }

        self.commit_staged_rows(staged, false)
    }

    fn enqueue_hash(
        &mut self,
        path: CanonicalPath,
        host: HostPath,
        previous: Option<FileMetadata>,
    ) -> HashNeed {
        let key = HashKey::Central(path);
        let generation = self.alloc_hash_gen();
        self.hashing.insert(key.clone());
        self.active_hash_gen.insert(key.clone(), generation);
        HashNeed { key, host, previous, generation }
    }
}

/// Rewrite master directory hashes that do not match indexed children.
pub fn recompute_index(store: &RedbStorage) -> Result<bool, RedbStoreError> {
    index::recompute_all(store, &CheckoutId::master())
}

/// Stat `central_root` and read index rows. Does not write.
pub fn survey_central(root: &Path, store: &RedbStorage) -> Result<CentralWalk, MasterError> {
    let mut ready = BTreeMap::new();
    let mut needs = Vec::new();
    let root_path = CanonicalPath::root();
    let existing: HashMap<CanonicalPath, MetaRow> = store
        .begin_read()
        .map_err(MasterError::index)?
        .range_meta_rows(&CheckoutId::master(), &root_path)
        .map_err(MasterError::index)?
        .into_iter()
        .collect();
    let mut lookup = RenameLookup::default();

    let mut visit = |path: CanonicalPath, host: &HostPath| -> Result<bool, MasterError> {
        let prev_row = existing.get(&path);
        match inspect_central_entry(store, root, &path, host, prev_row, &mut lookup)?.0 {
            Inspected::Ready(found) => {
                let is_dir = found.is_dir();
                ready.insert(path, found);
                Ok(is_dir)
            }
            Inspected::NeedHash(h) => {
                needs.push(HashNeed {
                    key: HashKey::Central(path),
                    host: h,
                    previous: prev_row.map(|r| r.meta.clone()),
                    generation: 0,
                });
                Ok(false)
            }
            Inspected::Absent | Inspected::Skipped => Ok(false),
        }
    };
    let root_host = HostPath::resolve(root, &root_path).expect("root resolves");
    let _ = visit(root_path.clone(), &root_host)?;
    crate::crawl::walk_children(
        root,
        &root_path,
        &root_path,
        true,
        false,
        true,
        |p, err| MasterError::io(p)(err),
        MasterError::from,
        |child, host_child| visit(child, &host_child),
    )?;
    Ok(CentralWalk { ready, needs })
}
