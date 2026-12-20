use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;

use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::index::{RenameHit, RenameLookup};
use crate::meta::{self, FileMetadata, Inspected, StatFingerprint};
use crate::path::CanonicalPath;
use crate::protocol::TransferId;
use crate::watch::LocalEvent;

use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DirtyMode {
    pub(super) recurse_dirs: bool,
    pub(super) skip_unchanged: bool,
    pub(super) force_rehash: bool,
    pub(super) force_offer: bool,
}

impl DirtyMode {
    const fn new(recurse_dirs: bool, skip_unchanged: bool, force_rehash: bool, force_offer: bool) -> Self {
        Self { recurse_dirs, skip_unchanged, force_rehash, force_offer }
    }

    pub(super) const CHANGED: Self = Self::new(true, false, false, false);
    pub(super) const METADATA: Self = Self::new(false, true, false, false);
    pub(super) const CHILD_SCAN: Self = Self::new(true, true, false, false);
    pub(super) const SINGLE_ENTRY: Self = Self::new(false, false, false, false);
    pub(super) const FORCE_OFFER: Self = Self::new(false, false, false, true);

    pub(super) fn merge(self, other: Self) -> Self {
        Self {
            recurse_dirs: self.recurse_dirs || other.recurse_dirs,
            skip_unchanged: self.skip_unchanged && other.skip_unchanged,
            force_rehash: self.force_rehash || other.force_rehash,
            force_offer: self.force_offer || other.force_offer,
        }
    }
}

/// One op inside an in-flight outbound `Commit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InFlightEntry {
    Put { path: CanonicalPath, sent: FileMetadata },
    Delete { path: CanonicalPath, had_base_seq: bool },
}

impl InFlightEntry {
    pub(super) fn path(&self) -> &CanonicalPath {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => path,
        }
    }
}

/// Outbound `Commit` currently awaiting `TransferResult` from the master.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InFlightCommit {
    pub(super) ops: Vec<InFlightEntry>,
    pub(super) structural_root: Option<CanonicalPath>,
}

/// Per-checkout batched sync cycle state (`Observe -> Diff -> Transfer/Commit -> Apply`).
#[derive(Default)]
pub(super) struct CheckoutCycle {
    dirty: BTreeMap<(usize, CanonicalPath), DirtyMode>,
    hashing: HashSet<CanonicalPath>,
    in_flight: HashMap<TransferId, InFlightCommit>,
    busy_paths: BTreeMap<String, u32>,
    non_dir_busy: BTreeMap<String, u32>,
    structural_roots: BTreeMap<String, u32>,
}

impl CheckoutCycle {
    pub(super) fn has_pending_work(&self) -> bool {
        !self.dirty.is_empty()
    }

    pub(super) fn is_active(&self) -> bool {
        self.has_pending_work() || !self.hashing.is_empty() || !self.in_flight.is_empty()
    }

    pub(super) fn mark_dirty(&mut self, path: CanonicalPath, mode: DirtyMode) {
        self.dirty
            .entry((path.depth(), path))
            .and_modify(|existing| *existing = existing.merge(mode))
            .or_insert(mode);
    }

    fn pop_dirty(&mut self) -> Option<(CanonicalPath, DirtyMode)> {
        self.dirty.pop_first().map(|((_, path), mode)| (path, mode))
    }

    pub(super) fn begin_hashing(&mut self, path: CanonicalPath) -> bool {
        if !self.hashing.insert(path.clone()) {
            return false;
        }
        inc_btree(&mut self.busy_paths, path.as_str());
        inc_btree(&mut self.non_dir_busy, path.as_str());
        true
    }

    pub(super) fn is_hashing(&self, path: &CanonicalPath) -> bool {
        self.hashing.contains(path)
    }

    pub(super) fn end_hashing(&mut self, path: &CanonicalPath) {
        if self.hashing.remove(path) {
            dec_btree(&mut self.busy_paths, path.as_str());
            dec_btree(&mut self.non_dir_busy, path.as_str());
        }
    }

    pub(super) fn record_commit(
        &mut self,
        id: TransferId,
        ops: Vec<InFlightEntry>,
        structural_root: Option<CanonicalPath>,
    ) {
        if let Some(ref root) = structural_root {
            inc_btree(&mut self.busy_paths, root.as_str());
            inc_btree(&mut self.non_dir_busy, root.as_str());
            inc_btree(&mut self.structural_roots, root.as_str());
        } else {
            for entry in &ops {
                let s = entry.path().as_str();
                inc_btree(&mut self.busy_paths, s);
                if !matches!(entry, InFlightEntry::Put { sent, .. } if sent.is_dir()) {
                    inc_btree(&mut self.non_dir_busy, s);
                }
            }
        }
        self.in_flight.insert(id, InFlightCommit { ops, structural_root });
    }

    pub(super) fn add_inbound(&mut self, path: &CanonicalPath) {
        inc_btree(&mut self.busy_paths, path.as_str());
        inc_btree(&mut self.non_dir_busy, path.as_str());
    }

    pub(super) fn remove_inbound(&mut self, path: &CanonicalPath) {
        dec_btree(&mut self.busy_paths, path.as_str());
        dec_btree(&mut self.non_dir_busy, path.as_str());
    }

    pub(super) fn take_in_flight(&mut self, id: TransferId) -> Option<InFlightCommit> {
        let commit = self.in_flight.remove(&id)?;
        if let Some(ref root) = commit.structural_root {
            dec_btree(&mut self.busy_paths, root.as_str());
            dec_btree(&mut self.non_dir_busy, root.as_str());
            dec_btree(&mut self.structural_roots, root.as_str());
        } else {
            for entry in &commit.ops {
                let s = entry.path().as_str();
                dec_btree(&mut self.busy_paths, s);
                if !matches!(entry, InFlightEntry::Put { sent, .. } if sent.is_dir()) {
                    dec_btree(&mut self.non_dir_busy, s);
                }
            }
        }
        Some(commit)
    }

    pub(super) fn is_busy(&self, path: &CanonicalPath, needs_subtree: bool) -> bool {
        let s = path.as_str();
        if self.busy_paths.contains_key(s) {
            return true;
        }
        if !self.non_dir_busy.is_empty()
            && ancestor_strs(s).skip(1).any(|anc| self.non_dir_busy.contains_key(anc))
        {
            return true;
        }
        if !self.structural_roots.is_empty()
            && (ancestor_strs(s).any(|anc| self.structural_roots.contains_key(anc))
                || (needs_subtree && has_strict_descendant(&self.structural_roots, s)))
        {
            return true;
        }
        needs_subtree && has_strict_descendant(&self.busy_paths, s)
    }

    pub(super) fn has_structural_cover(&self, path: &CanonicalPath) -> bool {
        !self.structural_roots.is_empty()
            && ancestor_strs(path.as_str()).any(|anc| self.structural_roots.contains_key(anc))
    }

    pub(super) fn clear_dirty(&mut self, path: &CanonicalPath, keep_strict_descendants: bool) {
        if !self.dirty.is_empty() {
            self.dirty.retain(|(_, p), _| if keep_strict_descendants { p != path } else { !path.covers(p) });
        }
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

fn inc_btree(map: &mut BTreeMap<String, u32>, key: &str) {
    *map.entry(key.to_string()).or_default() += 1;
}

fn dec_btree(map: &mut BTreeMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        if *count <= 1 {
            map.remove(key);
        } else {
            *count -= 1;
        }
    }
}

fn ancestor_strs(path: &str) -> impl Iterator<Item = &str> {
    let mut cur = Some(path);
    std::iter::from_fn(move || {
        let s = cur?;
        cur = if s == "/" {
            None
        } else {
            match s.rfind('/') {
                Some(0) => Some("/"),
                Some(i) => Some(&s[..i]),
                None => None,
            }
        };
        Some(s)
    })
}

fn has_strict_descendant(map: &BTreeMap<String, u32>, path: &str) -> bool {
    if map.is_empty() {
        return false;
    }
    if path == "/" {
        return map.range::<str, _>((Bound::Excluded("/"), Bound::Unbounded)).next().is_some();
    }
    let prefix = format!("{path}/");
    map.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
        .next()
        .is_some_and(|(k, _)| k.starts_with(prefix.as_str()))
}

impl Slave {
    pub fn plan_local_batch(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<HashPlan, SlaveError> {
        let _ = self.checkout(checkout_id)?;
        let mut count = 0usize;
        for event in events {
            let (path, mode) = match event {
                LocalEvent::Changed(p) | LocalEvent::Removed(p) => (p, DirtyMode::CHANGED),
                LocalEvent::Metadata(p) => (p, DirtyMode::METADATA),
            };
            self.mark_dirty(checkout_id, path, mode);
            count += 1;
        }
        let plan = self.advance_cycles()?;
        for _ in 0..count {
            self.status.local(None);
        }
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan)
    }

    pub fn note_local_batch(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<Vec<crate::protocol::ProtocolMessage>, SlaveError> {
        let plan = self.plan_local_batch(checkout_id, events)?;
        self.drain_plan(plan)
    }

    pub(super) fn mark_dirty(&mut self, checkout_id: &str, path: CanonicalPath, mode: DirtyMode) {
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.cycle.mark_dirty(path, mode);
        }
    }

    pub(super) fn clear_dirty_for_path(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        keep_strict_descendants: bool,
    ) {
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.cycle.clear_dirty(path, keep_strict_descendants);
        }
    }

    pub(super) fn is_path_busy(&self, checkout_id: &str, path: &CanonicalPath, needs_subtree: bool) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| ck.cycle.is_busy(path, needs_subtree))
    }

    pub(super) fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| ck.cycle.has_structural_cover(path))
    }

    pub(super) fn is_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| ck.cycle.is_hashing(path))
    }

    pub(super) fn take_in_flight_op(&mut self, hint_checkout: &str, id: TransferId) -> Option<(String, InFlightCommit)> {
        if let Some(ck) = self.checkouts.get_mut(hint_checkout) {
            if let Some(commit) = ck.cycle.take_in_flight(id) {
                return Some((hint_checkout.to_string(), commit));
            }
        }
        for (ck_id, ck) in &mut self.checkouts {
            if ck_id != hint_checkout {
                if let Some(commit) = ck.cycle.take_in_flight(id) {
                    return Some((ck_id.clone(), commit));
                }
            }
        }
        None
    }

    pub(super) fn advance_cycles_to_pending(&mut self) -> Result<Vec<crate::protocol::ProtocolMessage>, SlaveError> {
        let plan = self.advance_cycles()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn advance_cycles(&mut self) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        for id in self.sorted_checkout_ids() {
            if self.checkouts.get(&id).is_some_and(|ck| ck.cycle.has_pending_work() && !ck.is_catching_up()) {
                self.run_checkout_cycle(&id, &mut plan)?;
            }
        }
        Ok(plan)
    }

    fn run_checkout_cycle(&mut self, checkout_id: &str, plan: &mut HashPlan) -> Result<(), SlaveError> {
        let mut deferred = Vec::new();
        let mut staged: Vec<StagedAnnounce> = Vec::new();
        let mut staged_exact: HashSet<CanonicalPath> = HashSet::new();
        let mut staged_non_dirs: HashSet<CanonicalPath> = HashSet::new();
        let mut absent_paths: Vec<CanonicalPath> = Vec::new();
        let mut absent_seen: HashSet<CanonicalPath> = HashSet::new();
        let mut lookup = RenameLookup::default();
        let mut claimed_sources: HashSet<CanonicalPath> = HashSet::new();

        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        let res = (|| -> Result<(), SlaveError> {
            while let Some((path, mode)) = self
                .checkouts
                .get_mut(checkout_id)
                .and_then(|ck| ck.cycle.pop_dirty())
            {
                let blocked_by_staged = staged_exact.contains(&path)
                    || (!staged_non_dirs.is_empty() && path.ancestors().any(|anc| staged_non_dirs.contains(&anc)));
                if blocked_by_staged || self.is_path_busy(checkout_id, &path, false) {
                    deferred.push((path, mode));
                    continue;
                }
                if is_reserved(&central, &path) {
                    continue;
                }
                let prev_row = self.meta_row(checkout_id, &path)?;
                let mut rename_from: Option<(CanonicalPath, StatFingerprint)> = None;
                let mut rename_stat: Option<StatFingerprint> = None;
                let inspected = match self.resolve_present_host(checkout_id, &path)? {
                    Some(host) => match meta::inspect_for_hash_or_rename(
                        &host,
                        prev_row.as_ref().map(|r| &r.meta),
                        prev_row.as_ref().and_then(crate::storage::MetaRow::stat_pair),
                        |fp, file_mode| {
                            if mode.force_rehash {
                                return None;
                            }
                            let hit = lookup.find(
                                &self.store,
                                &ck_id,
                                &central,
                                &path,
                                fp,
                                file_mode,
                                &claimed_sources,
                                |p| self.resolve_present_host(checkout_id, p).ok().flatten(),
                            )?;
                            rename_stat = Some(fp);
                            match hit {
                                RenameHit::Moved { from, meta } => {
                                    rename_from = Some((from, fp));
                                    Some(meta)
                                }
                                RenameHit::Recreated(meta) => Some(meta),
                            }
                        },
                    )
                    .map_err(SlaveError::io(&host))?
                    {
                        Inspected::Ready(found) if mode.force_rehash && found.is_file() => {
                            Inspected::NeedHash(host)
                        }
                        other => other,
                    },
                    None => Inspected::Absent,
                };

                let mut takeover_from = None;
                if let Some((ref from, _)) = rename_from {
                    if self.is_path_busy(checkout_id, from, false) {
                        let hash = match &inspected {
                            Inspected::Ready(m) => m.content_hash(),
                            _ => crate::hash::ContentHash::ZERO,
                        };
                        if self.last_synced_row(checkout_id, from)?.is_none()
                            && self.has_pending_upload(checkout_id, from, hash)
                        {
                            takeover_from = Some(from.clone());
                        } else {
                            deferred.push((path, mode));
                            continue;
                        }
                    }
                }

                let previous = prev_row.map(|r| r.meta);
                let needs_subtree = !matches!(&inspected, Inspected::Skipped)
                    && !matches!(&inspected, Inspected::Ready(m) if m.is_dir());
                if needs_subtree && self.is_path_busy(checkout_id, &path, true) {
                    deferred.push((path, mode));
                    continue;
                }

                match inspected {
                    Inspected::Ready(found) => {
                        let recurse = found.is_dir() && mode.recurse_dirs;
                        if !mode.skip_unchanged || previous.as_ref() != Some(&found) || mode.force_offer {
                            if let Some(mut row) = self.stage_announce(checkout_id, path.clone(), found.clone())? {
                                row.force_offer = mode.force_offer;
                                row.stat = rename_stat;
                                if let Some(from) = takeover_from {
                                    claimed_sources.insert(from.clone());
                                    row.takeover_upload = Some(from);
                                } else if let Some((from, _)) = rename_from {
                                    claimed_sources.insert(from.clone());
                                    match self.last_synced_row(checkout_id, &from)? {
                                        Some(ls) if ls.base_seq.is_some() && ls.content_hash == Some(found.content_hash()) => {
                                            row.paired_delete = Some((from, ls.base_seq.unwrap(), ls.meta));
                                        }
                                        _ => row.drop_unsynced_source = Some(from),
                                    }
                                }
                                if !row.found.is_dir() {
                                    staged_non_dirs.insert(row.path.clone());
                                }
                                staged_exact.insert(row.path.clone());
                                staged.push(row);
                            }
                        }
                        if recurse {
                            self.mark_existing_children_dirty(checkout_id, &path)?;
                        }
                    }
                    Inspected::NeedHash(host) => {
                        plan.append(self.enqueue_hash(HashNeed {
                            key: HashKey::Checkout { id: checkout_id.into(), path },
                            host,
                            previous,
                            generation: 0,
                        }));
                    }
                    Inspected::Absent => {
                        if absent_seen.insert(path.clone()) {
                            lookup.add_gone(&self.store, &ck_id, &path).map_err(SlaveError::index)?;
                            absent_paths.push(path);
                        }
                    }
                    Inspected::Skipped => {}
                }
            }

            if !staged.is_empty() {
                staged.sort_by_key(|r| (r.base_seq.is_some(), r.path.depth()));
                plan.send.extend(self.commit_staged(staged)?);
            }
            for path in absent_paths {
                if claimed_sources.contains(&path) {
                    continue;
                }
                if self.is_path_busy(checkout_id, &path, true) {
                    deferred.push((path, DirtyMode::CHANGED));
                    continue;
                }
                plan.send.extend(self.note_removed(checkout_id, &path)?);
            }
            Ok(())
        })();
        for (path, mode) in deferred {
            self.mark_dirty(checkout_id, path, mode);
        }
        res
    }

    pub(super) fn mark_existing_children_dirty(&mut self, checkout_id: &str, dir: &CanonicalPath) -> Result<(), SlaveError> {
        let (local, central) = {
            let ck = self.checkout(checkout_id)?;
            (ck.local.clone(), ck.central.clone())
        };
        crate::crawl::walk_children(
            &local,
            &central,
            dir,
            true,
            true,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child, _| {
                self.mark_dirty(checkout_id, child, DirtyMode::CHILD_SCAN);
                Ok(false)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    #[test]
    fn dirty_pop_yields_parents_before_children() {
        let mut cycle = CheckoutCycle::default();
        cycle.mark_dirty(p("/src/d/child"), DirtyMode::CHANGED);
        cycle.mark_dirty(p("/src"), DirtyMode::METADATA);
        cycle.mark_dirty(p("/src/d"), DirtyMode::CHANGED);
        let order: Vec<_> = std::iter::from_fn(|| cycle.pop_dirty().map(|(path, _)| path)).collect();
        assert_eq!(order, vec![p("/src"), p("/src/d"), p("/src/d/child")]);
    }

    #[test]
    fn dirty_mode_merge_is_commutative_associative_and_idempotent() {
        let modes = [
            DirtyMode::CHANGED,
            DirtyMode::METADATA,
            DirtyMode::CHILD_SCAN,
            DirtyMode::SINGLE_ENTRY,
            DirtyMode::FORCE_OFFER,
        ];
        for &a in &modes {
            assert_eq!(a.merge(a), a);
            for &b in &modes {
                assert_eq!(a.merge(b), b.merge(a));
                for &c in &modes {
                    assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
                }
            }
        }
    }

    #[test]
    fn dir_announce_pipelines_children_while_blocking_duplicate_and_subtree_ops() {
        let mut cycle = CheckoutCycle::default();
        let id = TransferId(1);
        let dir = FileMetadata::directory(1, 0o040755);
        cycle.record_commit(id, vec![InFlightEntry::Put { path: p("/src/d"), sent: dir.clone() }], None);

        assert!(cycle.is_busy(&p("/src/d"), false));
        assert!(cycle.is_busy(&p("/src/d"), true));
        assert!(cycle.is_busy(&p("/src"), true));
        assert!(!cycle.is_busy(&p("/src/d/a.txt"), false));
        assert!(!cycle.is_busy(&p("/src/d/a.txt"), true));

        assert_eq!(
            cycle.take_in_flight(id),
            Some(InFlightCommit { ops: vec![InFlightEntry::Put { path: p("/src/d"), sent: dir }], structural_root: None })
        );
        assert!(!cycle.is_busy(&p("/src/d"), false));
    }

    #[test]
    fn delete_protects_subtree_until_all_transfers_settle() {
        let mut cycle = CheckoutCycle::default();
        let (id_a, id_b, id_d) = (TransferId(10), TransferId(11), TransferId(12));
        for (id, path) in [(id_a, "/src/d/a"), (id_b, "/src/d/b"), (id_d, "/src/d")] {
            cycle.record_commit(
                id,
                vec![InFlightEntry::Delete { path: p(path), had_base_seq: true }],
                Some(p("/src/d")),
            );
        }
        assert!(cycle.has_structural_cover(&p("/src/d/new")));
        assert!(cycle.is_busy(&p("/src/d/new"), false));

        assert!(cycle.take_in_flight(id_a).is_some());
        assert!(cycle.is_busy(&p("/src/d/new"), false));
        assert!(cycle.take_in_flight(id_b).is_some());
        assert!(cycle.is_busy(&p("/src/d/new"), false));
        assert!(cycle.take_in_flight(id_d).is_some());
        assert!(!cycle.has_structural_cover(&p("/src/d/new")));
        assert!(!cycle.is_busy(&p("/src/d/new"), false));
    }
}
