use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;

use crate::hashing::{HashDone, HashKey, HashNeed, HashPlan, VerifiedHash};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Inspected, PathPresence, RootedTarget};
use crate::path::CanonicalPath;
use crate::storage::{
    CheckoutId, RedbStorage, RedbStoreError, VerificationBatch, VerificationPolicy,
    VerificationScopes,
};
use crate::watch::LocalEvent;

use super::roster::Origin;
use super::{Fanout, Master, MasterError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurveyEntry {
    pub found: FileMetadata,
    pub previous: Option<FileMetadata>,
}

pub struct CentralWalk {
    pub ready: BTreeMap<CanonicalPath, SurveyEntry>,
    pub needs: Vec<HashNeed>,
    pub skipped: Vec<CanonicalPath>,
}

struct StagedLocal {
    path: CanonicalPath,
    new: Option<FileMetadata>,
    previous: Option<FileMetadata>,
}

impl Master {
    pub fn plan_local(&mut self, event: LocalEvent) -> Result<HashPlan, MasterError> {
        self.plan_local_batch(std::iter::once(event))
    }

    pub fn plan_local_batch(
        &mut self,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<HashPlan, MasterError> {
        // Stage 1: Normalize the complete event batch into `renames` and `dirty` (infallible).
        let mut renames: Vec<(CanonicalPath, CanonicalPath)> = Vec::new();
        let mut dirty: BTreeMap<(usize, CanonicalPath), (bool, bool)> = BTreeMap::new();
        let mut count = 0usize;
        for event in events {
            count += 1;
            match &event {
                LocalEvent::Changed(path)
                | LocalEvent::Removed(path)
                | LocalEvent::Metadata(path) => self.note_central_change(path),
                LocalEvent::Renamed { from, to } => {
                    self.note_central_change(from);
                    self.note_central_change(to);
                }
            }
            if self.event_under_active_recovery(&event) {
                continue;
            }
            match event {
                LocalEvent::Changed(path) | LocalEvent::Removed(path) => {
                    let key = (path.depth(), path);
                    dirty
                        .entry(key)
                        .and_modify(|(recurse, force)| {
                            *recurse = true;
                            *force = true;
                        })
                        .or_insert((true, true));
                }
                LocalEvent::Metadata(path) => {
                    let key = (path.depth(), path);
                    dirty.entry(key).or_insert((false, false));
                }
                LocalEvent::Renamed { from, to } => {
                    renames.push((from, to));
                }
            }
        }

        // Stage 2: Durably record `UNVERIFIED_HASHES` marks for every already-indexed
        // cached regular file covered by forced `dirty` entries and every indexed
        // regular file / descendant under `renames` in ONE read txn + ONE write txn
        // BEFORE inspecting any path on disk, deduplicating duplicate/overlapping
        // prefixes via `VerificationScopes`.
        let mut scopes = VerificationScopes::default();
        for ((_, path), (_, force_rehash)) in &dirty {
            if *force_rehash && !path.has_reserved_root_name() {
                scopes.add_entry(path.clone());
            }
        }
        for (from, to) in &renames {
            if !from.has_reserved_root_name() {
                scopes.add_subtree(from.clone());
            }
            if !to.has_reserved_root_name() {
                scopes.add_subtree(to.clone());
            }
        }
        let mut policy = VerificationPolicy::for_root(CanonicalPath::root());
        for prefix in self.recovery.active_recovering_prefixes() {
            policy.exclude_prefix(prefix);
        }
        let receipt = scopes
            .persist_for_checkout(&self.store, &CheckoutId::master(), policy)
            .map_err(MasterError::index)?;

        // Stage 3: Execute fallible filesystem inspection and plan construction.
        let mut unverified = VerificationBatch::default();
        let mut plan = HashPlan::default();
        let res = (|| -> Result<(), MasterError> {
            for (from, to) in renames {
                plan.append(self.note_renamed(
                    from,
                    to,
                    Some(receipt.newly_marked()),
                    &mut unverified,
                )?);
            }
            for ((_, path), (recurse_dirs, force_rehash)) in dirty {
                plan.append(self.note_changed_inner(
                    path,
                    recurse_dirs,
                    force_rehash,
                    false,
                    &mut unverified,
                )?);
            }
            unverified
                .commit_marks(&self.store)
                .map_err(MasterError::index)?;
            unverified
                .commit_clears(&self.store)
                .map_err(MasterError::index)?;
            Ok(())
        })();
        if let Err(err) = res {
            if unverified.has_marks() {
                if let Err(mark_err) = unverified.commit_marks(&self.store) {
                    log::warn!(
                        "persist master unresolved hashes on plan_local_batch error: {mark_err}"
                    );
                }
            }
            self.retire_unpublished_plan(plan);
            return Err(err);
        }
        plan.hash
            .retain(|need| self.active_hash_gen.get(&need.key) == Some(&need.generation));
        for _ in 0..count {
            self.status.local(None);
        }
        Ok(plan)
    }

    pub fn note_local(&mut self, event: LocalEvent) -> Result<(), MasterError> {
        let plan = self.plan_local(event)?;
        self.drain_plan(plan)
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
        let mut recheck: VecDeque<CanonicalPath> = VecDeque::new();
        let mut recheck_seen: HashSet<CanonicalPath> = HashSet::new();
        let mut dirs_to_scan: Vec<CanonicalPath> = Vec::new();
        let mut dirs_to_scan_seen: HashSet<CanonicalPath> = HashSet::new();
        let mut unverified = VerificationBatch::default();
        let mut dones = dones.into_iter();
        let mut current_in_progress: Option<CanonicalPath> = None;
        let mut current_recheck: Option<CanonicalPath> = None;
        let mut staged_committed = false;

        let res = (|| -> Result<(), MasterError> {
            for done in &mut dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                let HashKey::Central(path) = &done.key else {
                    continue;
                };
                let path = path.clone();
                self.note_central_change(&path);
                if self.path_under_active_recovery(&path) {
                    continue;
                }
                if staged_paths.contains(&path) {
                    if recheck_seen.insert(path.clone()) {
                        recheck.push_back(path);
                    }
                    continue;
                }
                current_in_progress = Some(path.clone());
                let verified = done.verify_at(self.central_fs(), &path);
                match verified {
                    VerifiedHash::Rediscover => {
                        if recheck_seen.insert(path.clone()) {
                            recheck.push_back(path);
                        }
                    }
                    VerifiedHash::Unresolved { io_error } => {
                        unverified.mark(CheckoutId::master(), path.clone());
                        if let Some(kind) = io_error {
                            log::warn!("hash {}: {kind}", path.as_str());
                        }
                    }
                    VerifiedHash::Present(found) => {
                        let is_dir = found.is_dir();
                        let current = self.meta(&path)?;
                        if current.as_ref() == Some(&found) {
                            unverified.clear_for_meta(CheckoutId::master(), path.clone(), is_dir);
                            if is_dir && dirs_to_scan_seen.insert(path.clone()) {
                                dirs_to_scan.push(path);
                            }
                            current_in_progress = None;
                            continue;
                        }
                        if current.as_ref() != done.previous.as_ref() {
                            if recheck_seen.insert(path.clone()) {
                                recheck.push_back(path);
                            }
                            current_in_progress = None;
                            continue;
                        }
                        if is_dir && dirs_to_scan_seen.insert(path.clone()) {
                            dirs_to_scan.push(path.clone());
                        }
                        staged_paths.insert(path.clone());
                        staged.push(StagedLocal {
                            path,
                            new: Some(found),
                            previous: current,
                        });
                    }
                    VerifiedHash::Absent | VerifiedHash::Obstructed(_) => {
                        if let VerifiedHash::Obstructed(obstructing_ancestor) = verified {
                            if obstructing_ancestor != path
                                && obstructing_ancestor.as_str() != "/"
                                && !obstructing_ancestor.has_reserved_root_name()
                                && !self.path_under_active_recovery(&obstructing_ancestor)
                                && recheck_seen.insert(obstructing_ancestor.clone())
                            {
                                recheck.push_back(obstructing_ancestor);
                            }
                        }
                        if path.as_str() == "/" || path.has_reserved_root_name() {
                            current_in_progress = None;
                            continue;
                        }
                        let current = self.meta(&path)?;
                        if current.as_ref() != done.previous.as_ref() {
                            if recheck_seen.insert(path.clone()) {
                                recheck.push_back(path);
                            }
                            current_in_progress = None;
                            continue;
                        }
                        let Some(previous) = current else {
                            unverified.clear_prefix(CheckoutId::master(), path);
                            current_in_progress = None;
                            continue;
                        };
                        staged_paths.insert(path.clone());
                        staged.push(StagedLocal {
                            path,
                            new: None,
                            previous: Some(previous),
                        });
                    }
                }
                current_in_progress = None;
            }

            unverified
                .commit_marks(&self.store)
                .map_err(MasterError::index)?;
            self.commit_staged_local(staged)?;
            staged_committed = true;
            unverified
                .commit_clears(&self.store)
                .map_err(MasterError::index)?;
            for dir in dirs_to_scan {
                if !recheck_seen.contains(&dir) && !self.path_under_active_recovery(&dir) {
                    plan.append(self.plan_existing_children(&dir, true, &mut unverified)?);
                }
            }
            while let Some(path) = recheck.pop_front() {
                if !self.path_under_active_recovery(&path) {
                    current_recheck = Some(path.clone());
                    plan.append(self.note_forced_subtree(path, &mut unverified)?);
                    current_recheck = None;
                }
            }
            unverified
                .commit_marks(&self.store)
                .map_err(MasterError::index)?;
            unverified
                .commit_clears(&self.store)
                .map_err(MasterError::index)?;
            plan.hash
                .retain(|need| self.active_hash_gen.get(&need.key) == Some(&need.generation));
            Ok(())
        })();

        if let Err(err) = res {
            let ck = CheckoutId::master();
            if !staged_committed {
                unverified.extend_marks(staged_paths.into_iter().map(|path| (ck.clone(), path)));
            }
            if let Some(path) = current_in_progress {
                unverified.mark(ck.clone(), path);
            }
            if let Some(path) = current_recheck {
                unverified.mark(ck.clone(), path);
            }
            unverified.extend_marks(recheck.into_iter().map(|path| (ck.clone(), path)));
            for done in dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                if let HashKey::Central(path) = done.key {
                    unverified.mark(ck.clone(), path);
                }
            }
            if unverified.has_marks() {
                if let Err(mark_err) = unverified.commit_marks(&self.store) {
                    log::warn!(
                        "persist master unresolved hashes on batch error cleanup: {mark_err}"
                    );
                }
            }
            self.retire_unpublished_plan(plan);
            return Err(err);
        }
        Ok(plan)
    }

    fn commit_staged_local(&mut self, staged: Vec<StagedLocal>) -> Result<(), MasterError> {
        self.commit_staged_rows(staged, None, true)
    }

    fn commit_staged_rows(
        &mut self,
        staged: Vec<StagedLocal>,
        indexed: Option<&BTreeMap<CanonicalPath, FileMetadata>>,
        ensure_ancestors: bool,
    ) -> Result<(), MasterError> {
        if staged.is_empty() {
            return Ok(());
        }
        let mut dir_descendants: Vec<Option<Vec<(CanonicalPath, FileMetadata)>>> =
            Vec::with_capacity(staged.len());
        for row in &staged {
            if row.new.is_some() {
                if ensure_ancestors {
                    self.index_ancestors(&row.path)?;
                }
                dir_descendants.push(None);
            } else {
                self.drop_pending_under(&row.path);
                let is_dir = row.previous.as_ref().is_some_and(FileMetadata::is_dir);
                if is_dir && self.has_descendant_delete_interest(&Origin::Local, &row.path) {
                    let mut entries = match indexed {
                        Some(map) => map
                            .iter()
                            .filter(|(p, _)| row.path.covers(p))
                            .map(|(p, m)| (p.clone(), m.clone()))
                            .collect(),
                        None => self
                            .store
                            .range_meta(&CheckoutId::master(), &row.path)
                            .map_err(MasterError::index)?,
                    };
                    entries.sort_by(|(a, _), (b, _)| {
                        b.depth().cmp(&a.depth()).then_with(|| a.cmp(b))
                    });
                    dir_descendants.push(Some(entries));
                } else {
                    dir_descendants.push(None);
                }
            }
        }
        let changes: Vec<index::LeafChange<'_>> = staged
            .iter()
            .map(|row| index::LeafChange {
                path: &row.path,
                meta: row.new.as_ref(),
                last_synced: index::LastSynced::AdoptLeaf,
            })
            .collect();
        self.write_indexes(changes)?;
        for (row, descendants) in staged.into_iter().zip(dir_descendants) {
            self.note_central_change(&row.path);
            match (row.new, row.previous) {
                (Some(new), previous) => {
                    let payload = Fanout::Announce {
                        new,
                        basis: previous.as_ref().map(file_node),
                    };
                    self.fanout(&Origin::Local, &row.path, &payload);
                }
                (None, Some(previous)) => {
                    let keys = self.delete_interest_keys(&row.path, previous.is_dir());
                    let desc = descendants.as_deref().unwrap_or(&[]);
                    self.fanout_remove(&Origin::Local, &row.path, &previous, &keys, desc);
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
        let walk = survey_central_handle(&self.central_root_handle, &self.store)?;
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
        self.central_fs().ensure_live_root()?;
        let skipped_to_mark: Vec<&CanonicalPath> = walk
            .skipped
            .iter()
            .filter(|path| !self.path_under_active_recovery(path))
            .collect();
        self.store
            .mark_hashes_unverified(&CheckoutId::master(), skipped_to_mark)
            .map_err(MasterError::index)?;
        self.apply_survey(&walk)?;
        self.store
            .repair_legacy_meta_if_seen()
            .map_err(MasterError::index)?;
        let mut plan = HashPlan::default();
        let mut unverified_batch = VerificationBatch::default();
        let plan_res = (|| -> Result<(), MasterError> {
            let mut walk_needs = walk.needs;
            let mut need_paths: HashSet<CanonicalPath> = walk_needs
                .iter()
                .filter_map(|need| match &need.key {
                    HashKey::Central(path) => Some(path.clone()),
                    HashKey::Checkout { .. } => None,
                })
                .collect();
            let unverified = self
                .store
                .list_unverified_hashes(&CheckoutId::master())
                .map_err(MasterError::index)?;
            for path in unverified {
                if need_paths.contains(&path)
                    || self.path_under_active_recovery(&path)
                    || path.has_reserved_root_name()
                {
                    continue;
                }
                match self.central_fs().inspect_for_hash_cached(&path, None) {
                    Ok(Inspected::NeedHash(target)) => {
                        let previous = self.meta(&path)?;
                        need_paths.insert(path.clone());
                        walk_needs.push(HashNeed {
                            key: HashKey::Central(path),
                            target,
                            previous,
                            generation: 0,
                        });
                    }
                    Ok(Inspected::Ready(live)) => {
                        let is_dir = live.is_dir();
                        self.note_present(path.clone(), live)?;
                        unverified_batch.clear_for_meta(
                            CheckoutId::master(),
                            path.clone(),
                            is_dir,
                        );
                        if is_dir {
                            plan.append(self.plan_existing_children(
                                &path,
                                true,
                                &mut unverified_batch,
                            )?);
                        }
                    }
                    Ok(Inspected::Absent) => {
                        self.note_removed(&path)?;
                        unverified_batch.clear_prefix(CheckoutId::master(), path);
                    }
                    Ok(Inspected::Obstructed(obstructing_ancestor)) => {
                        self.note_removed(&path)?;
                        unverified_batch.clear_prefix(CheckoutId::master(), path.clone());
                        if obstructing_ancestor != path
                            && obstructing_ancestor.as_str() != "/"
                            && !obstructing_ancestor.has_reserved_root_name()
                            && !self.path_under_active_recovery(&obstructing_ancestor)
                        {
                            plan.append(self.note_changed_inner(
                                obstructing_ancestor,
                                true,
                                true,
                                true,
                                &mut unverified_batch,
                            )?);
                        }
                    }
                    Ok(Inspected::Skipped) => {}
                    Err(err) => {
                        log::warn!("rescan unresolved {}: {err}", path.as_str());
                    }
                }
            }
            for mut need in walk_needs {
                if let HashKey::Central(path) = &need.key {
                    if self.path_under_active_recovery(path) {
                        continue;
                    }
                    let indexed = self.indexed_meta(path)?;
                    match self
                        .central_fs()
                        .inspect_for_hash_cached(path, indexed.cache_hint())
                    {
                        Ok(Inspected::NeedHash(_)) => {
                            need.previous = indexed.into_meta();
                        }
                        Ok(Inspected::Ready(_))
                        | Ok(Inspected::Absent | Inspected::Obstructed(_)) => continue,
                        Ok(Inspected::Skipped) => {
                            unverified_batch.mark(CheckoutId::master(), path.clone());
                            continue;
                        }
                        Err(err) => {
                            if indexed.needs_verification() || self.is_unresolved(path)? {
                                log::warn!("rescan unresolved {}: {err}", path.as_str());
                                continue;
                            }
                            return Err(err.into());
                        }
                    }
                }
                let generation = self.alloc_hash_gen();
                need.generation = generation;
                self.hashing.insert(need.key.clone());
                self.active_hash_gen.insert(need.key.clone(), generation);
                plan.hash.push(need);
            }
            unverified_batch
                .commit_marks(&self.store)
                .map_err(MasterError::index)?;
            unverified_batch
                .commit_clears(&self.store)
                .map_err(MasterError::index)?;
            Ok(())
        })();
        if let Err(err) = plan_res {
            if unverified_batch.has_marks() {
                if let Err(mark_err) = unverified_batch.commit_marks(&self.store) {
                    log::warn!(
                        "persist master unresolved hashes on adopt_survey error: {mark_err}"
                    );
                }
            }
            self.retire_unpublished_plan(plan);
            return Err(err);
        }
        plan.hash
            .retain(|need| self.active_hash_gen.get(&need.key) == Some(&need.generation));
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
            if self.central_fs().probe_presence(path)? != PathPresence::Gone {
                continue;
            }
            if self.path_under_active_recovery(path) {
                continue;
            }
            if previous.is_dir() {
                removed_dirs.insert(path.clone());
            }
            staged.push(StagedLocal {
                path: path.clone(),
                new: None,
                previous: Some(previous.clone()),
            });
        }

        let mut skipped_to_mark: Vec<&CanonicalPath> = Vec::new();
        for (path, entry) in &walk.ready {
            let found = &entry.found;
            if found.is_file() && self.is_unresolved(path)? {
                continue;
            }
            let current = indexed.get(path);
            if current == Some(found) {
                continue;
            }
            if current != entry.previous.as_ref() {
                continue;
            }
            if self.path_under_active_recovery(path) {
                continue;
            }
            match self.central_fs().inspect_for_hash_cached(path, Some(found))? {
                Inspected::Absent | Inspected::Obstructed(_) => {
                    if let Some(previous) = current {
                        if !ancestor_removed(path, &removed_dirs) {
                            if previous.is_dir() {
                                removed_dirs.insert(path.clone());
                            }
                            staged.push(StagedLocal {
                                path: path.clone(),
                                new: None,
                                previous: Some(previous.clone()),
                            });
                        }
                    }
                }
                Inspected::Ready(live) if &live == found => {
                    staged.push(StagedLocal {
                        path: path.clone(),
                        new: Some(live),
                        previous: current.cloned(),
                    });
                }
                Inspected::Skipped => {
                    skipped_to_mark.push(path);
                }
                Inspected::Ready(_) | Inspected::NeedHash(_) => {}
            }
        }

        self.store
            .mark_hashes_unverified(&CheckoutId::master(), skipped_to_mark)
            .map_err(MasterError::index)?;
        self.commit_staged_rows(staged, Some(&indexed), false)?;
        self.observe_recovery_survey(walk)
    }

    fn observe_recovery_survey(&mut self, walk: &CentralWalk) -> Result<(), MasterError> {
        let prefixes = self.recovery.active_recovering_prefixes();
        if prefixes.is_empty() {
            return Ok(());
        }
        let need_paths: HashSet<&CanonicalPath> = walk
            .needs
            .iter()
            .filter_map(|need| match &need.key {
                HashKey::Central(path) => Some(path),
                HashKey::Checkout { .. } => None,
            })
            .collect();

        for prefix in prefixes {
            let mut live = super::recovery::ObservedTree::new();
            let prev_map = self.recovery.last_observed_for(&prefix);
            let central_fs = meta::RootedFs::at_handle(&self.central_root_handle);

            // 1. Entries observed in `walk.ready` under `prefix` (prefix-bounded).
            let mut observe_ready =
                |path: &CanonicalPath, found: &FileMetadata| -> Result<(), MasterError> {
                    if path.has_reserved_root_name() {
                        return Ok(());
                    }
                    let prev = prev_map.and_then(|m| m.get(path));
                    if prev.is_some_and(|p| super::recovery::recovery_meta_equivalent(p, found)) {
                        live.insert(path.clone(), found.clone());
                        return Ok(());
                    }
                    // `found` appears new or modified vs `last_observed`. Re-inspect
                    // live disk so a stale off-lock survey cannot invalidate a newer
                    // recovery write.
                    if let Some(p) = prev {
                        if let Inspected::Ready(cur) =
                            central_fs.inspect_for_hash_cached(path, Some(p))?
                        {
                            if super::recovery::recovery_meta_equivalent(p, &cur) {
                                live.insert(path.clone(), cur);
                                return Ok(());
                            }
                        }
                    }
                    match central_fs.inspect_for_hash_cached(path, Some(found))? {
                        Inspected::Ready(cur) => {
                            live.insert(path.clone(), cur);
                        }
                        Inspected::NeedHash(target) => {
                            if let Some(cur) = target
                                .stat_for_recovery()
                                .map_err(|err| MasterError::io(&target.display_path())(err))?
                            {
                                live.insert(path.clone(), cur);
                            }
                        }
                        Inspected::Absent | Inspected::Obstructed(_) | Inspected::Skipped => {}
                    }
                    Ok(())
                };
            if let Some(entry) = walk.ready.get(&prefix) {
                observe_ready(&prefix, &entry.found)?;
            }
            prefix.with_strict_descendant_bounds(|lo, hi| -> Result<(), MasterError> {
                for (path, entry) in walk.ready.range::<str, _>((lo, hi)) {
                    observe_ready(path, &entry.found)?;
                }
                Ok(())
            })?;

            // 2. Entries in `walk.needs` under `prefix` (unindexed or changed regular
            //    files whose stat missed the suppressed index during `survey_central`).
            for path in &need_paths {
                if !prefix.covers(path) || path.has_reserved_root_name() || live.contains_key(path)
                {
                    continue;
                }
                let prev = prev_map.and_then(|m| m.get(path));
                match central_fs.inspect_for_hash_cached(path, prev)? {
                    Inspected::Ready(cur) => {
                        live.insert((*path).clone(), cur);
                    }
                    Inspected::NeedHash(target) => {
                        if let Some(cur) = target
                            .stat_for_recovery()
                            .map_err(|err| MasterError::io(&target.display_path())(err))?
                        {
                            live.insert((*path).clone(), cur);
                        }
                    }
                    Inspected::Absent | Inspected::Obstructed(_) | Inspected::Skipped => {}
                }
            }

            // 3. Previously observed entries absent from both `walk.ready` and
            //    `walk.needs`. Only drop them when live disk confirms `Gone`, so
            //    partial or stale off-lock walks cannot trigger false deltas.
            if let Some(prev_map) = prev_map {
                for (path, prev_meta) in prev_map {
                    if live.contains_key(path)
                        || walk.ready.contains_key(path)
                        || need_paths.contains(path)
                    {
                        continue;
                    }
                    if central_fs.probe_presence(path)? != PathPresence::Gone {
                        live.insert(path.clone(), prev_meta.clone());
                    }
                }
            }

            self.recovery.observe_survey(&prefix, live, true);
        }
        Ok(())
    }

    fn enqueue_hash(
        &mut self,
        path: CanonicalPath,
        target: RootedTarget,
        previous: Option<FileMetadata>,
    ) -> HashNeed {
        let key = HashKey::Central(path);
        let generation = self.alloc_hash_gen();
        self.hashing.insert(key.clone());
        self.active_hash_gen.insert(key.clone(), generation);
        HashNeed {
            key,
            target,
            previous,
            generation,
        }
    }

    fn event_under_active_recovery(&self, event: &LocalEvent) -> bool {
        match event {
            LocalEvent::Changed(path) | LocalEvent::Metadata(path) | LocalEvent::Removed(path) => {
                self.path_under_active_recovery(path)
            }
            LocalEvent::Renamed { from, to } => {
                self.path_under_active_recovery(from) || self.path_under_active_recovery(to)
            }
        }
    }

    /// Unwind every `HashNeed` in an unpublished `HashPlan` after a planning
    /// error: remove its matching generation from `active_hash_gen`, clear
    /// `hashing`, and persist all retired paths into `UNVERIFIED_HASHES` in a
    /// single atomic `redb` batch.
    pub(super) fn retire_unpublished_plan(&mut self, plan: HashPlan) {
        if plan.hash.is_empty() {
            return;
        }
        let mut to_mark: Vec<CanonicalPath> = Vec::new();
        for need in plan.hash {
            if need.generation != 0 {
                if self.active_hash_gen.get(&need.key) != Some(&need.generation) {
                    continue;
                }
                self.active_hash_gen.remove(&need.key);
            }
            self.hashing.remove(&need.key);
            if let HashKey::Central(path) = need.key {
                to_mark.push(path);
            }
        }
        if !to_mark.is_empty() {
            if let Err(err) = self
                .store
                .mark_hashes_unverified(&CheckoutId::master(), to_mark.iter())
            {
                log::warn!("persist unresolved hashes on unpublished master plan unwind: {err}");
            }
        }
    }

    pub(super) fn note_forced_subtree(
        &mut self,
        path: CanonicalPath,
        unverified: &mut VerificationBatch,
    ) -> Result<HashPlan, MasterError> {
        self.note_changed_inner(path, true, true, true, unverified)
    }

    fn note_changed_inner(
        &mut self,
        path: CanonicalPath,
        recurse_dirs: bool,
        force_rehash: bool,
        force_subtree: bool,
        unverified: &mut VerificationBatch,
    ) -> Result<HashPlan, MasterError> {
        if path.has_reserved_root_name() || self.path_under_active_recovery(&path) {
            return Ok(HashPlan::default());
        }
        let indexed = self.indexed_meta(&path)?;
        let force = force_rehash || indexed.needs_verification();
        let (raw_inspected, same_stat_forced) =
            self.central_fs()
                .inspect_for_hash(&path, indexed.meta(), force)?;
        if same_stat_forced && !indexed.needs_verification() {
            unverified.mark(CheckoutId::master(), path.clone());
        }
        let previous = indexed.into_meta();
        let inspected = match raw_inspected {
            Inspected::Ready(found)
                if found.is_file()
                    && previous.as_ref() != Some(&found)
                    && self
                        .active_hash_gen
                        .contains_key(&HashKey::Central(path.clone())) =>
            {
                Inspected::NeedHash(self.central_fs().target(&path)?)
            }
            other => other,
        };
        match inspected {
            Inspected::Ready(found) => {
                let is_dir = found.is_dir();
                let is_symlink = found.is_symlink();
                let walk = is_dir && (recurse_dirs || previous.is_none());
                self.note_present(path.clone(), found)?;
                if is_dir {
                    unverified.clear_exact(CheckoutId::master(), path.clone());
                } else if is_symlink {
                    unverified.clear_prefix(CheckoutId::master(), path.clone());
                }
                if walk {
                    self.plan_existing_children(&path, force_subtree, unverified)
                } else {
                    Ok(HashPlan::default())
                }
            }
            Inspected::Absent => {
                self.note_removed(&path)?;
                unverified.clear_prefix(CheckoutId::master(), path);
                Ok(HashPlan::default())
            }
            Inspected::Obstructed(obstructing_ancestor) => {
                self.note_removed(&path)?;
                unverified.clear_prefix(CheckoutId::master(), path.clone());
                if obstructing_ancestor != path
                    && obstructing_ancestor.as_str() != "/"
                    && !obstructing_ancestor.has_reserved_root_name()
                    && !self.path_under_active_recovery(&obstructing_ancestor)
                {
                    self.note_changed_inner(obstructing_ancestor, true, true, true, unverified)
                } else {
                    Ok(HashPlan::default())
                }
            }
            Inspected::Skipped => {
                unverified.mark(CheckoutId::master(), path);
                Ok(HashPlan::default())
            }
            Inspected::NeedHash(target) => Ok(HashPlan {
                send: Vec::new(),
                hash: vec![self.enqueue_hash(path, target, previous)],
            }),
        }
    }

    pub(super) fn plan_existing_children(
        &mut self,
        dir: &CanonicalPath,
        force_subtree: bool,
        unverified: &mut VerificationBatch,
    ) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
        let mut staged: Vec<StagedLocal> = Vec::new();
        let mut walked_dirs: Vec<CanonicalPath> = if force_subtree {
            vec![dir.clone()]
        } else {
            Vec::new()
        };
        let mut seen_children: HashSet<CanonicalPath> = HashSet::new();
        let root_handle = self.central_root_handle.clone();
        let walk_fs = meta::RootedFs::at_handle(&root_handle);
        let res = (|| -> Result<(), MasterError> {
            crate::crawl::walk_children(
                walk_fs,
                dir,
                true,
                true,
                true,
                |p, err| MasterError::io(p)(err),
                MasterError::from,
                |child| {
                    if self.path_under_active_recovery(&child) {
                        return Ok(false);
                    }
                    let indexed = self.indexed_meta(&child)?;
                    let force = force_subtree || indexed.needs_verification();
                    let (raw_inspected, same_stat_forced) =
                        self.central_fs()
                            .inspect_for_hash(&child, indexed.meta(), force)?;
                    if same_stat_forced && !indexed.needs_verification() {
                        unverified.mark(CheckoutId::master(), child.clone());
                    }
                    let previous = indexed.into_meta();
                    match raw_inspected {
                        Inspected::Ready(found)
                            if found.is_file()
                                && previous.as_ref() != Some(&found)
                                && self
                                    .active_hash_gen
                                    .contains_key(&HashKey::Central(child.clone())) =>
                        {
                            if force_subtree {
                                seen_children.insert(child.clone());
                            }
                            let target = self.central_fs().target(&child)?;
                            plan.hash
                                .push(self.enqueue_hash(child, target, previous));
                            Ok(false)
                        }
                        Inspected::Ready(found) => {
                            let is_dir = found.is_dir();
                            let is_symlink = found.is_symlink();
                            if force_subtree {
                                seen_children.insert(child.clone());
                                if is_dir {
                                    walked_dirs.push(child.clone());
                                }
                            }
                            if previous.as_ref() != Some(&found) {
                                staged.push(StagedLocal {
                                    path: child,
                                    new: Some(found),
                                    previous,
                                });
                            } else if is_dir {
                                unverified.clear_exact(CheckoutId::master(), child);
                            } else if is_symlink {
                                unverified.clear_prefix(CheckoutId::master(), child);
                            }
                            Ok(is_dir)
                        }
                        Inspected::NeedHash(target) => {
                            if force_subtree {
                                seen_children.insert(child.clone());
                            }
                            plan.hash.push(self.enqueue_hash(child, target, previous));
                            Ok(false)
                        }
                        Inspected::Absent | Inspected::Obstructed(_) => {
                            unverified.clear_prefix(CheckoutId::master(), child);
                            Ok(false)
                        }
                        Inspected::Skipped => {
                            unverified.mark(CheckoutId::master(), child);
                            Ok(false)
                        }
                    }
                },
            )?;
            if force_subtree {
                let ck = CheckoutId::master();
                for walked_dir in walked_dirs {
                    for entry in index::list_children(&self.store, &ck, &walked_dir)
                        .map_err(MasterError::index)?
                    {
                        let child = crate::path::join_central(&walked_dir, entry.name().as_str())?;
                        if seen_children.contains(&child)
                            || child.has_reserved_root_name()
                            || self.path_under_active_recovery(&child)
                        {
                            continue;
                        }
                        if self.central_fs().probe_presence(&child)? != PathPresence::Gone {
                            continue;
                        }
                        if let Some(previous) = self.meta(&child)? {
                            staged.push(StagedLocal {
                                path: child,
                                new: None,
                                previous: Some(previous),
                            });
                        }
                    }
                }
            }
            self.commit_staged_local(staged)?;
            Ok(())
        })();
        if let Err(err) = res {
            self.retire_unpublished_plan(plan);
            return Err(err);
        }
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
    let root_handle = meta::RootHandle::open(root).map_err(MasterError::io(root))?;
    survey_central_handle(&root_handle, store)
}

/// Stat a pinned [`meta::RootHandle`] and read index rows. Does not write.
pub fn survey_central_handle(
    root_handle: &meta::RootHandle,
    store: &RedbStorage,
) -> Result<CentralWalk, MasterError> {
    let mut ready = BTreeMap::new();
    let mut needs = Vec::new();
    let mut skipped = Vec::new();
    let root_path = CanonicalPath::root();
    let ck = CheckoutId::master();
    let read_txn = store.begin_read().map_err(MasterError::index)?;
    let root_indexed = read_txn
        .get_indexed_meta(&ck, &root_path)
        .map_err(MasterError::index)?;
    let fs = meta::RootedFs::at_handle(root_handle);
    match fs.inspect_for_hash_cached(&root_path, root_indexed.cache_hint())? {
        Inspected::Ready(found) => {
            ready.insert(
                root_path.clone(),
                SurveyEntry {
                    found,
                    previous: root_indexed.into_meta(),
                },
            );
        }
        Inspected::NeedHash(target) => needs.push(HashNeed {
            key: HashKey::Central(root_path.clone()),
            target,
            previous: root_indexed.into_meta(),
            generation: 0,
        }),
        Inspected::Absent | Inspected::Obstructed(_) => {}
        Inspected::Skipped => skipped.push(root_path.clone()),
    }
    crate::crawl::walk_children(
        fs,
        &root_path,
        true,
        true,
        true,
        |p, err| MasterError::io(p)(err),
        MasterError::from,
        |child| {
            let indexed = read_txn
                .get_indexed_meta(&ck, &child)
                .map_err(MasterError::index)?;
            match fs.inspect_for_hash_cached(&child, indexed.cache_hint())? {
                Inspected::Ready(found) => {
                    let is_dir = found.is_dir();
                    ready.insert(
                        child,
                        SurveyEntry {
                            found,
                            previous: indexed.into_meta(),
                        },
                    );
                    Ok(is_dir)
                }
                Inspected::NeedHash(target) => {
                    needs.push(HashNeed {
                        key: HashKey::Central(child),
                        target,
                        previous: indexed.into_meta(),
                        generation: 0,
                    });
                    Ok(false)
                }
                Inspected::Absent | Inspected::Obstructed(_) => Ok(false),
                Inspected::Skipped => {
                    skipped.push(child);
                    Ok(false)
                }
            }
        },
    )?;
    Ok(CentralWalk {
        ready,
        needs,
        skipped,
    })
}
