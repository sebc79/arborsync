use std::collections::{HashMap, HashSet};

use crate::hashing::{HashDone, HashNeed, HashPlan};
use crate::index;
use crate::meta::{FileMetadata, StatFingerprint};
use crate::observe::{Observation, ObservationOutcome, RescanStat, RescanStated, STEP_BUDGET};
use crate::path::{CanonicalPath, HostPath};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};
use crate::watch::LocalEvent;

use super::roster::Origin;
use super::{Master, MasterError};

struct StagedLocal {
    path: CanonicalPath,
    new: Option<FileMetadata>,
    previous: Option<FileMetadata>,
    stat: Option<StatFingerprint>,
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
        let events: Vec<LocalEvent> = events.into_iter().collect();
        let event_count = events.len();
        let (observations, hash) = self.observer.observe_events(&self.store, events)?;
        let staged = self.stage_observations(observations, None)?;
        self.commit_staged_rows(staged, true)?;
        for _ in 0..event_count {
            self.status.local(None);
        }
        Ok(HashPlan {
            send: Vec::new(),
            hash,
        })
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
        let (observations, requeue) = self.observer.accept_hashes(dones)?;
        let mut recheck = Vec::new();
        let staged = self.stage_observations(observations, Some(&mut recheck))?;
        self.commit_staged_rows(staged, true)?;
        let mut plan = HashPlan {
            send: Vec::new(),
            hash: requeue,
        };
        if !recheck.is_empty() {
            plan.append(self.plan_local_batch(recheck.into_iter().map(LocalEvent::Changed))?);
        }
        Ok(plan)
    }

    pub fn start_rescan(&mut self) -> Result<(), MasterError> {
        self.observer.start_rescan(&self.store)?;
        Ok(())
    }

    pub fn take_rescan_stats(&mut self) -> Result<Vec<RescanStat>, MasterError> {
        Ok(self.observer.take_rescan_stats(&self.store, STEP_BUDGET)?)
    }

    pub fn apply_rescan_stats(&mut self, done: Vec<RescanStated>) -> Result<HashPlan, MasterError> {
        let (observations, hash) = match self.observer.apply_rescan_stats(&self.store, done) {
            Ok(pair) => pair,
            Err(err) => {
                self.observer.abort_rescan();
                return Err(err.into());
            }
        };
        let staged = self.stage_observations(observations, None)?;
        self.commit_staged_rows(staged, false)?;
        Ok(HashPlan {
            send: Vec::new(),
            hash,
        })
    }

    pub fn finish_rescan(&mut self) -> Result<(), MasterError> {
        if !self.observer.rescan_collect_done() {
            return Ok(());
        }
        let observations = self.observer.finish_rescan(&self.store)?;
        let staged = self.stage_observations(observations, None)?;
        self.commit_staged_rows(staged, false)?;
        self.status.rescan(None);
        Ok(())
    }

    pub fn rescan(&mut self) -> Result<(), MasterError> {
        self.start_rescan()?;
        let (observations, hash) = match self.observer.step_rescan(&self.store, usize::MAX) {
            Ok(pair) => pair,
            Err(err) => {
                self.observer.abort_rescan();
                return Err(err.into());
            }
        };
        let staged = self.stage_observations(observations, None)?;
        self.commit_staged_rows(staged, false)?;
        self.finish_rescan()?;
        self.drain_plan(HashPlan { send: Vec::new(), hash })
    }

    fn stage_observations(
        &self,
        observations: Vec<Observation>,
        mut recheck_dirs: Option<&mut Vec<CanonicalPath>>,
    ) -> Result<Vec<StagedLocal>, MasterError> {
        let mut staged = Vec::new();
        for obs in observations {
            match obs.outcome {
                ObservationOutcome::Present { meta, stat, .. } => {
                    if meta.is_dir() {
                        if let Some(recheck) = recheck_dirs.as_deref_mut() {
                            recheck.push(obs.path);
                            continue;
                        }
                    }
                    let previous = self.meta(&obs.path)?;
                    if previous.as_ref() != Some(&meta) {
                        staged.push(StagedLocal {
                            path: obs.path,
                            new: Some(meta),
                            previous,
                            stat: Some(stat),
                        });
                    }
                }
                ObservationOutcome::Absent => {
                    if obs.path.as_str() == "/" || obs.path.has_reserved_root_name() {
                        continue;
                    }
                    if let Some(previous) = self.meta(&obs.path)? {
                        staged.push(StagedLocal {
                            path: obs.path,
                            new: None,
                            previous: Some(previous),
                            stat: None,
                        });
                    }
                }
                ObservationOutcome::Unreadable => {}
            }
        }
        Ok(staged)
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
                        return Err(MasterError::CaseCollision {
                            path: row.path,
                            existing,
                        });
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
                (None, Some(prev)) => {
                    self.notify_change(&Origin::Local, &row.path, prev.is_dir(), seq)
                }
                (None, None) => {}
            }
        }
        Ok(())
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<(), MasterError> {
        let mut jobs = plan.hash;
        while !jobs.is_empty() {
            let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
            jobs = self.commit_hashed_batch(dones)?.hash;
        }
        Ok(())
    }
}

/// Rewrite master directory hashes that do not match indexed children.
pub fn recompute_index(store: &RedbStorage) -> Result<bool, RedbStoreError> {
    index::recompute_all(store, &CheckoutId::master())
}
