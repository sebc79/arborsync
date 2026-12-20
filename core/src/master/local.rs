use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index;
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

impl Master {
    pub fn plan_local(&mut self, event: LocalEvent) -> Result<HashPlan, MasterError> {
        let plan = match event {
            LocalEvent::Changed(path) => self.note_changed(path)?,
            LocalEvent::Metadata(path) => self.note_changed_inner(path, false)?,
            LocalEvent::Removed(path) => {
                if self.still_present_central(&path)? {
                    self.note_changed(path)?
                } else {
                    self.note_removed(&path)?;
                    HashPlan::default()
                }
            }
            LocalEvent::Renamed { from, to } => self.note_renamed(from, to)?,
        };
        self.status.local(None);
        Ok(plan)
    }

    pub fn note_local(&mut self, event: LocalEvent) -> Result<(), MasterError> {
        let plan = self.plan_local(event)?;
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
                    let present = self.still_present_central(&path)?;
                    if present || current.as_ref() != done.previous.as_ref() {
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
                HashOutcome::Io(kind) => {
                    log::warn!("hash {}: {kind}", path.as_str());
                }
            }
        }

        self.commit_staged_local(staged)?;
        for path in recheck {
            plan.append(self.note_changed(path)?);
        }
        Ok(plan)
    }

    fn commit_staged_local(&mut self, staged: Vec<StagedLocal>) -> Result<(), MasterError> {
        self.commit_staged_rows(staged, None, true)
    }

    fn commit_staged_rows(
        &mut self,
        mut staged: Vec<StagedLocal>,
        indexed: Option<&BTreeMap<CanonicalPath, FileMetadata>>,
        ensure_ancestors: bool,
    ) -> Result<(), MasterError> {
        if staged.is_empty() {
            return Ok(());
        }
        if ensure_ancestors {
            for row in &staged {
                if row.new.is_some() && row.previous.is_none() {
                    if let Some(existing) = self.find_case_collision(&row.path, None)? {
                        return Err(MasterError::CaseCollision {
                            path: row.path.clone(),
                            existing,
                        });
                    }
                }
            }
        } else {
            let mut filtered = Vec::with_capacity(staged.len());
            for row in staged {
                if row.new.is_some() && row.previous.is_none() {
                    if let Some(existing) = self.find_case_collision(&row.path, None)? {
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
        }
        let _ = indexed;
        for row in &staged {
            if row.new.is_some() && ensure_ancestors {
                self.index_ancestors(&row.path)?;
            }
        }
        let stats: std::collections::HashMap<&CanonicalPath, StatFingerprint> = staged
            .iter()
            .filter_map(|row| row.stat.map(|fp| (&row.path, fp)))
            .collect();
        let changes: Vec<index::LeafChange<'_>> = staged
            .iter()
            .map(|row| index::LeafChange {
                path: &row.path,
                meta: row.new.as_ref(),
                last_synced: index::LastSynced::AdoptLeaf,
            })
            .collect();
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
                (Some(_), _) => {
                    self.notify_change(&Origin::Local, &row.path, false, seq);
                }
                (None, Some(previous)) => {
                    self.notify_change(&Origin::Local, &row.path, previous.is_dir(), seq);
                }
                (None, None) => {}
            }
        }
        Ok(())
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<(), MasterError> {
        let mut jobs = plan.hash;
        while !jobs.is_empty() {
            let mut dones = Vec::with_capacity(jobs.len());
            for need in jobs {
                self.start_hashed(&need.key);
                dones.push(need.run());
            }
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
        self.drain_plan(plan)?;
        Ok(())
    }

    /// Commit a survey taken without the session mutex.
    ///
    /// A row is removed only when the path is still missing. A surveyed row is
    /// written only when a fresh stat still matches it. A file that appeared
    /// or changed while the walk ran is left for the session that wrote it.
    pub fn adopt_survey(&mut self, walk: CentralWalk) -> Result<HashPlan, MasterError> {
        self.apply_survey(&walk)?;
        let mut plan = HashPlan::default();
        for mut need in walk.needs {
            if let HashKey::Central(path) = &need.key {
                let current_row = self.meta_row(path)?;
                let current_meta = current_row.as_ref().map(|r| &r.meta);
                let current_stat = current_row.as_ref().and_then(MetaRow::stat_pair);
                let Some(host) = self.central_host(path) else {
                    continue;
                };
                match meta::inspect_for_hash_with_stat(&host, current_meta, current_stat)
                    .map_err(MasterError::io(&host))?
                {
                    Inspected::NeedHash(_) => {
                        need.previous = current_row.map(|r| r.meta);
                    }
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
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = {
            let read_txn = self.store.begin_read().map_err(MasterError::index)?;
            read_txn
                .range_meta(&CheckoutId::master(), &CanonicalPath::root())
                .map_err(MasterError::index)?
                .into_iter()
                .collect()
        };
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

        for (path, found) in &walk.ready {
            let current = indexed.get(path);
            if current == Some(found) {
                continue;
            }
            let (inspected, host) = match self.central_host(path) {
                Some(host) => (
                    meta::inspect_for_hash(&host, Some(found)).map_err(MasterError::io(&host))?,
                    Some(host),
                ),
                None => (Inspected::Absent, None),
            };
            match (inspected, host) {
                (Inspected::Absent, _) => {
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
                (Inspected::Ready(live), Some(host)) if &live == found => {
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

        self.commit_staged_rows(staged, Some(&indexed), false)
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
        HashNeed {
            key,
            host,
            previous,
            generation,
        }
    }

    pub(super) fn note_changed(&mut self, path: CanonicalPath) -> Result<HashPlan, MasterError> {
        self.note_changed_inner(path, true)
    }

    fn note_changed_inner(
        &mut self,
        path: CanonicalPath,
        recurse_dirs: bool,
    ) -> Result<HashPlan, MasterError> {
        if path.has_reserved_root_name() {
            return Ok(HashPlan::default());
        }
        let Some(host) = self.central_host(&path) else {
            self.note_removed(&path)?;
            return Ok(HashPlan::default());
        };
        let prev_row = self.meta_row(&path)?;
        let prev_meta = prev_row.as_ref().map(|r| &r.meta);
        let prev_stat = prev_row.as_ref().and_then(MetaRow::stat_pair);
        match meta::inspect_for_hash_with_stat(&host, prev_meta, prev_stat)
            .map_err(MasterError::io(&host))?
        {
            Inspected::Ready(found) => {
                let walk = found.is_dir() && (recurse_dirs || prev_row.is_none());
                self.note_present(path.clone(), found)?;
                if walk {
                    self.plan_existing_children(&path)
                } else {
                    Ok(HashPlan::default())
                }
            }
            Inspected::Absent => {
                self.note_removed(&path)?;
                Ok(HashPlan::default())
            }
            Inspected::Skipped => Ok(HashPlan::default()),
            Inspected::NeedHash(host) => Ok(HashPlan {
                send: Vec::new(),
                hash: vec![self.enqueue_hash(path, host, prev_row.map(|r| r.meta))],
            }),
        }
    }

    pub(super) fn plan_existing_children(
        &mut self,
        dir: &CanonicalPath,
    ) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
        let mut staged: Vec<StagedLocal> = Vec::new();
        let root = self.central_root.clone();
        crate::crawl::walk_children(
            &root,
            &CanonicalPath::root(),
            dir,
            true,
            false,
            true,
            |p, err| MasterError::io(p)(err),
            MasterError::from,
            |child, host_child| {
                let prev_row = self.meta_row(&child)?;
                let prev_meta = prev_row.as_ref().map(|r| &r.meta);
                let prev_stat = prev_row.as_ref().and_then(MetaRow::stat_pair);
                match meta::inspect_for_hash_with_stat(&host_child, prev_meta, prev_stat)
                    .map_err(MasterError::io(&host_child))?
                {
                    Inspected::Ready(found) => {
                        let is_dir = found.is_dir();
                        let previous = prev_row.map(|r| r.meta);
                        if previous.as_ref() != Some(&found) {
                            staged.push(StagedLocal {
                                path: child,
                                new: Some(found),
                                previous,
                                stat: StatFingerprint::from_path(&host_child).ok().flatten(),
                            });
                        }
                        Ok(is_dir)
                    }
                    Inspected::NeedHash(host) => {
                        plan.hash
                            .push(self.enqueue_hash(child, host, prev_row.map(|r| r.meta)));
                        Ok(false)
                    }
                    Inspected::Absent | Inspected::Skipped => Ok(false),
                }
            },
        )?;
        self.commit_staged_local(staged)?;
        Ok(plan)
    }

    pub(super) fn note_present(
        &mut self,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<(), MasterError> {
        let current = self.meta(&path)?;
        if current.as_ref() == Some(&found) {
            return Ok(());
        }
        if current.is_none() {
            if let Some(existing) = self.find_case_collision(&path, None)? {
                return Err(MasterError::CaseCollision { path, existing });
            }
        }
        self.index_ancestors(&path)?;
        self.commit(&Origin::Local, &path, Some(&found), current.as_ref())
    }

    pub(super) fn note_removed(&mut self, path: &CanonicalPath) -> Result<(), MasterError> {
        if path.as_str() == "/" || path.has_reserved_root_name() {
            return Ok(());
        }
        let Some(previous) = self.meta(path)? else {
            return Ok(());
        };
        self.commit(&Origin::Local, path, None, Some(&previous))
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
    let ck = CheckoutId::master();
    let read_txn = store.begin_read().map_err(MasterError::index)?;
    let root_prev = read_txn
        .get_meta_row(&ck, &root_path)
        .map_err(MasterError::index)?;
    let root_host = HostPath::resolve(root, &root_path).expect("root resolves");
    match meta::inspect_for_hash_with_stat(
        &root_host,
        root_prev.as_ref().map(|r| &r.meta),
        root_prev.as_ref().and_then(MetaRow::stat_pair),
    )
    .map_err(MasterError::io(root))?
    {
        Inspected::Ready(found) => {
            ready.insert(root_path.clone(), found);
        }
        Inspected::NeedHash(host) => needs.push(HashNeed {
            key: HashKey::Central(root_path.clone()),
            host,
            previous: root_prev.map(|r| r.meta),
            generation: 0,
        }),
        Inspected::Absent | Inspected::Skipped => {}
    }
    crate::crawl::walk_children(
        root,
        &root_path,
        &root_path,
        true,
        false,
        true,
        |p, err| MasterError::io(p)(err),
        MasterError::from,
        |child, host_child| {
            let prev_row = read_txn
                .get_meta_row(&ck, &child)
                .map_err(MasterError::index)?;
            match meta::inspect_for_hash_with_stat(
                &host_child,
                prev_row.as_ref().map(|r| &r.meta),
                prev_row.as_ref().and_then(MetaRow::stat_pair),
            )
            .map_err(MasterError::io(&host_child))?
            {
                Inspected::Ready(found) => {
                    let is_dir = found.is_dir();
                    ready.insert(child, found);
                    Ok(is_dir)
                }
                Inspected::NeedHash(host) => {
                    needs.push(HashNeed {
                        key: HashKey::Central(child),
                        host,
                        previous: prev_row.map(|r| r.meta),
                        generation: 0,
                    });
                    Ok(false)
                }
                Inspected::Absent | Inspected::Skipped => Ok(false),
            }
        },
    )?;
    Ok(CentralWalk { ready, needs })
}
