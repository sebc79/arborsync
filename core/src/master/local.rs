use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Instant;

use crate::apply::ContentHook;
use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index;
use crate::meta::{self, EntryKind, FileMetadata, Inspected, PathPresence};
use crate::path::{CanonicalPath, canonical_to_host};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};
use crate::watch::LocalEvent;

use super::roster::Origin;
use super::{Master, MasterError};

pub struct CentralWalk {
    pub ready: BTreeMap<CanonicalPath, FileMetadata>,
    pub needs: Vec<HashNeed>,
}

impl<C: ContentHook> Master<C> {
    pub fn plan_local(&mut self, event: LocalEvent) -> Result<HashPlan, MasterError> {
        if self.event_inside_wipe(&event) {
            self.status.local(None);
            return Ok(HashPlan::default());
        }
        let plan = match event {
            LocalEvent::Changed(path) | LocalEvent::Metadata(path) => self.note_changed(path)?,
            LocalEvent::Removed(path) => {
                let host = canonical_to_host(&self.central_root, &path);
                if meta::still_present(&host).map_err(MasterError::io(&host))? {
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
        self.hashing.remove(&done.key);
        let HashKey::Central(path) = done.key else {
            return Ok(HashPlan::default());
        };
        if self.inside_wipe(&path) {
            return Ok(HashPlan::default());
        }
        match done.outcome {
            HashOutcome::File(found) => {
                if self.meta(&path)?.as_ref() == Some(&found) {
                    return Ok(HashPlan::default());
                }
                let current = self.meta(&path)?;
                if current.as_ref() != done.previous.as_ref() {
                    return self.note_changed(path);
                }
                self.note_present(path, found)?;
                Ok(HashPlan::default())
            }
            HashOutcome::Absent => {
                self.note_removed(&path)?;
                Ok(HashPlan::default())
            }
            HashOutcome::Skipped => Ok(HashPlan::default()),
            HashOutcome::Io(kind) => {
                log::warn!("hash {}: {kind}", path.as_str());
                Ok(HashPlan::default())
            }
        }
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<(), MasterError> {
        for need in plan.hash {
            self.hashing.remove(&need.key);
            let next = self.commit_hashed(need.run())?;
            self.drain_plan(next)?;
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
        self.repair_dir_nodes()?;
        Ok(())
    }

    fn repair_dir_nodes(&mut self) -> Result<(), MasterError> {
        let changed =
            index::repair_dir_nodes(&self.store, &CheckoutId::master(), &CanonicalPath::root())
                .map_err(MasterError::index)?;
        if changed {
            self.dirs = index::DirChildren::default();
        }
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
        for need in walk.needs {
            if !self.still_needs_hash(&need)? {
                continue;
            }
            self.hashing.insert(need.key.clone(), (), Instant::now());
            plan.hash.push(need);
        }
        self.status.rescan(None);
        Ok(plan)
    }

    fn apply_survey(&mut self, walk: &CentralWalk) -> Result<(), MasterError> {
        let indexed = self
            .store
            .range_meta(&CheckoutId::master(), &CanonicalPath::root())
            .map_err(MasterError::index)?;
        let hashing: HashSet<_> = walk
            .needs
            .iter()
            .filter_map(|need| match &need.key {
                HashKey::Central(path) => Some(path.clone()),
                HashKey::Checkout { .. } => None,
            })
            .collect();
        for (path, previous) in indexed {
            if self.inside_wipe(&path) || walk.ready.contains_key(&path) || hashing.contains(&path)
            {
                continue;
            }
            let host = canonical_to_host(&self.central_root, &path);
            if meta::probe_presence(&host).map_err(MasterError::io(&host))? != PathPresence::Gone {
                continue;
            }
            if self.meta(&path)?.is_none() {
                continue;
            }
            self.commit(&Origin::Local, &path, None, Some(&previous))?;
        }
        for (path, found) in &walk.ready {
            if self.inside_wipe(path) {
                continue;
            }
            let host = canonical_to_host(&self.central_root, path);
            match meta::probe_presence(&host).map_err(MasterError::io(&host))? {
                PathPresence::Gone => {
                    if let Some(previous) = self.meta(path)? {
                        self.commit(&Origin::Local, path, None, Some(&previous))?;
                    }
                    continue;
                }
                PathPresence::Unreadable => continue,
                PathPresence::Here => {}
            }
            let Inspected::Ready(live) =
                meta::inspect_for_hash(&host, Some(found)).map_err(MasterError::io(&host))?
            else {
                continue;
            };
            if &live != found {
                continue;
            }
            let current = self.meta(path)?;
            if current.as_ref() == Some(&live) {
                continue;
            }
            self.commit(&Origin::Local, path, Some(&live), current.as_ref())?;
        }
        Ok(())
    }

    fn still_needs_hash(&self, need: &HashNeed) -> Result<bool, MasterError> {
        let HashKey::Central(path) = &need.key else {
            return Ok(true);
        };
        if self.inside_wipe(path) {
            return Ok(false);
        }
        let host = canonical_to_host(&self.central_root, path);
        if meta::probe_presence(&host).map_err(MasterError::io(&host))? != PathPresence::Here {
            return Ok(false);
        }
        match meta::inspect_for_hash(&host, need.previous.as_ref())
            .map_err(MasterError::io(&host))?
        {
            Inspected::NeedHash(_) => Ok(true),
            Inspected::Ready(_) | Inspected::Absent | Inspected::Skipped => Ok(false),
        }
    }

    fn note_changed(&mut self, path: CanonicalPath) -> Result<HashPlan, MasterError> {
        if path.has_reserved_root_name() {
            return Ok(HashPlan::default());
        }
        let host = canonical_to_host(&self.central_root, &path);
        let previous = self.meta(&path)?;
        match meta::inspect_for_hash(&host, previous.as_ref()).map_err(MasterError::io(&host))? {
            Inspected::Ready(found) => {
                let walk = found.kind == EntryKind::Dir;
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
            Inspected::NeedHash(host) => {
                let key = HashKey::Central(path);
                self.hashing.insert(key.clone(), (), Instant::now());
                Ok(HashPlan {
                    send: Vec::new(),
                    hash: vec![HashNeed {
                        key,
                        host,
                        previous,
                    }],
                })
            }
        }
    }

    fn plan_existing_children(&mut self, dir: &CanonicalPath) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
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
                let previous = self.meta(&child)?;
                match meta::inspect_for_hash(&host_child, previous.as_ref())
                    .map_err(MasterError::io(&host_child))?
                {
                    Inspected::Ready(found) => {
                        let is_dir = found.kind == EntryKind::Dir;
                        self.note_present(child, found)?;
                        Ok(is_dir)
                    }
                    Inspected::NeedHash(host) => {
                        let key = HashKey::Central(child);
                        self.hashing.insert(key.clone(), (), Instant::now());
                        plan.hash.push(HashNeed {
                            key,
                            host,
                            previous,
                        });
                        Ok(false)
                    }
                    Inspected::Absent | Inspected::Skipped => Ok(false),
                }
            },
        )?;
        Ok(plan)
    }

    pub(super) fn note_present(
        &mut self,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<(), MasterError> {
        if self.inflight.consume_if_echo(&path, &found.content_hash) {
            return Ok(());
        }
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
        if self.inflight.is_armed(path) {
            return Ok(());
        }
        let Some(previous) = self.meta(path)? else {
            return Ok(());
        };
        self.commit(&Origin::Local, path, None, Some(&previous))
    }

    pub(super) fn walk_prefix(
        &self,
        start: &CanonicalPath,
    ) -> Result<BTreeMap<CanonicalPath, FileMetadata>, MasterError> {
        let mut found = BTreeMap::new();
        let start_prev = self.meta(start)?;
        let start_host = canonical_to_host(&self.central_root, start);
        if let Some(root) = meta::collect_for_rescan(&start_host, start_prev.as_ref())
            .map_err(MasterError::io(&start_host))?
        {
            found.insert(start.clone(), root);
        }
        crate::crawl::walk_children(
            &self.central_root,
            &CanonicalPath::root(),
            start,
            true,
            false,
            true,
            |p, err| MasterError::io(p)(err),
            MasterError::from,
            |child, host_child| {
                let previous = self.meta(&child)?;
                let Some(meta) = meta::collect_for_rescan(&host_child, previous.as_ref())
                    .map_err(MasterError::io(&host_child))?
                else {
                    return Ok(false);
                };
                let is_dir = meta.kind == EntryKind::Dir;
                found.insert(child, meta);
                Ok(is_dir)
            },
        )?;
        Ok(found)
    }
}

/// Rewrite master directory hashes that do not match indexed children.
pub fn recompute_index(store: &RedbStorage) -> Result<bool, RedbStoreError> {
    index::repair_dir_nodes(store, &CheckoutId::master(), &CanonicalPath::root())
}

/// Stat `central_root` and read index rows. Does not write.
pub fn survey_central(root: &Path, store: &RedbStorage) -> Result<CentralWalk, MasterError> {
    let mut ready = BTreeMap::new();
    let mut needs = Vec::new();
    let root_path = CanonicalPath::root();
    let ck = CheckoutId::master();
    let read_txn = store.begin_read().map_err(MasterError::index)?;
    let root_prev = read_txn
        .get_meta(&ck, &root_path)
        .map_err(MasterError::index)?;
    match meta::inspect_for_hash(root, root_prev.as_ref()).map_err(MasterError::io(root))? {
        Inspected::Ready(found) => {
            ready.insert(root_path.clone(), found);
        }
        Inspected::NeedHash(host) => needs.push(HashNeed {
            key: HashKey::Central(root_path.clone()),
            host,
            previous: root_prev,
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
            let previous = read_txn
                .get_meta(&ck, &child)
                .map_err(MasterError::index)?;
            match meta::inspect_for_hash(&host_child, previous.as_ref())
                .map_err(MasterError::io(&host_child))?
            {
                Inspected::Ready(found) => {
                    let is_dir = found.kind == EntryKind::Dir;
                    ready.insert(child, found);
                    Ok(is_dir)
                }
                Inspected::NeedHash(host) => {
                    needs.push(HashNeed {
                        key: HashKey::Central(child),
                        host,
                        previous,
                    });
                    Ok(false)
                }
                Inspected::Absent | Inspected::Skipped => Ok(false),
            }
        },
    )?;
    Ok(CentralWalk { ready, needs })
}
