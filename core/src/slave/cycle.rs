use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;

use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::meta::{self, FileMetadata, Inspected};
use crate::path::CanonicalPath;
use crate::protocol::TransferId;
use crate::watch::LocalEvent;

use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DirtyMode {
    pub(super) recurse_dirs: bool,
    pub(super) skip_unchanged: bool,
    pub(super) force_rehash: bool,
}

impl DirtyMode {
    const fn new(recurse_dirs: bool, skip_unchanged: bool, force_rehash: bool) -> Self {
        Self {
            recurse_dirs,
            skip_unchanged,
            force_rehash,
        }
    }

    pub(super) const CHANGED: Self = Self::new(true, false, false);
    pub(super) const METADATA: Self = Self::new(false, true, false);
    pub(super) const CHILD_SCAN: Self = Self::new(true, true, false);
    pub(super) const SINGLE_ENTRY: Self = Self::new(false, false, false);

    pub(super) fn merge(self, other: Self) -> Self {
        Self {
            recurse_dirs: self.recurse_dirs || other.recurse_dirs,
            skip_unchanged: self.skip_unchanged && other.skip_unchanged,
            force_rehash: self.force_rehash || other.force_rehash,
        }
    }
}

/// Outbound commit currently awaiting `TransferResult` from the master.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InFlightOp {
    Announce {
        path: CanonicalPath,
        sent: FileMetadata,
    },
    Delete {
        root: CanonicalPath,
        path: CanonicalPath,
        had_base_seq: bool,
    },
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
    },
}

/// Per-checkout batched sync cycle state.
///
/// Watcher events accumulate into `dirty` (ordered parent-before-child by
/// `(depth, path)`) and `rename_hints`. When a cycle runs for this checkout:
/// - Phase 1 (Observe): unblocked dirty paths are stat'd and any files needing
///   hashing are fanned out off-actor in parallel (`hashing`).
/// - Phase 2 & 3 (Diff, Transfer & Commit): observed changes are diffed against
///   the local index / `last_synced`, uploaded via content-addressed blobs, and
///   committed in deterministic order (`in_flight`).
/// - Phase 4 (Apply & Settle): `TransferResult` and inbound applies settle
///   in-flight entries and immediately start the next cycle if more dirty paths
///   accumulated while the cycle was running.
#[derive(Default)]
pub(super) struct CheckoutCycle {
    dirty: BTreeMap<(usize, CanonicalPath), DirtyMode>,
    rename_hints: VecDeque<(CanonicalPath, CanonicalPath)>,
    hashing: HashSet<CanonicalPath>,
    in_flight: HashMap<TransferId, InFlightOp>,
    /// Reference-counted set of all busy paths in this checkout (hashing,
    /// in-flight outbound ops, inbound downloads/pulls). Keyed by canonical
    /// path string for O(log N) subtree descendant queries.
    busy_paths: BTreeMap<String, u32>,
    /// Reference-counted set of non-directory busy paths (blocks descendants).
    non_dir_busy: HashMap<String, u32>,
    /// Reference-counted structural roots (in-flight deletes/renames and queued
    /// rename hints) whose subtrees are protected from concurrent ops.
    structural_roots: BTreeMap<String, u32>,
    in_flight_renames: usize,
}

impl CheckoutCycle {
    pub(super) fn has_pending_work(&self) -> bool {
        !self.dirty.is_empty() || !self.rename_hints.is_empty()
    }

    pub(super) fn is_active(&self) -> bool {
        self.has_pending_work() || !self.hashing.is_empty() || !self.in_flight.is_empty()
    }

    pub(super) fn in_flight_renames(&self) -> usize {
        self.in_flight_renames
    }

    pub(super) fn mark_dirty(&mut self, path: CanonicalPath, mode: DirtyMode) {
        let key = (path.depth(), path);
        self.dirty
            .entry(key)
            .and_modify(|existing| *existing = existing.merge(mode))
            .or_insert(mode);
    }

    fn pop_dirty(&mut self) -> Option<(CanonicalPath, DirtyMode)> {
        let ((_, path), mode) = self.dirty.pop_first()?;
        Some((path, mode))
    }

    pub(super) fn push_rename_hint(&mut self, from: CanonicalPath, to: CanonicalPath) {
        if self.rename_hints.back() != Some(&(from.clone(), to.clone())) {
            inc_btree(&mut self.structural_roots, from.as_str());
            inc_btree(&mut self.structural_roots, to.as_str());
            self.rename_hints.push_back((from, to));
        }
    }

    fn take_rename_hints(&mut self) -> VecDeque<(CanonicalPath, CanonicalPath)> {
        let hints = std::mem::take(&mut self.rename_hints);
        for (from, to) in &hints {
            dec_btree(&mut self.structural_roots, from.as_str());
            dec_btree(&mut self.structural_roots, to.as_str());
        }
        hints
    }

    pub(super) fn begin_hashing(&mut self, path: CanonicalPath) -> bool {
        if !self.hashing.insert(path.clone()) {
            return false;
        }
        inc_btree(&mut self.busy_paths, path.as_str());
        inc_hash(&mut self.non_dir_busy, path.as_str());
        true
    }

    pub(super) fn is_hashing(&self, path: &CanonicalPath) -> bool {
        self.hashing.contains(path)
    }

    pub(super) fn end_hashing(&mut self, path: &CanonicalPath) {
        if self.hashing.remove(path) {
            dec_btree(&mut self.busy_paths, path.as_str());
            dec_hash(&mut self.non_dir_busy, path.as_str());
        }
    }

    pub(super) fn record_announce(
        &mut self,
        id: TransferId,
        path: CanonicalPath,
        sent: FileMetadata,
    ) {
        inc_btree(&mut self.busy_paths, path.as_str());
        if !sent.is_dir() {
            inc_hash(&mut self.non_dir_busy, path.as_str());
        }
        self.in_flight.insert(id, InFlightOp::Announce { path, sent });
    }

    pub(super) fn record_delete(
        &mut self,
        id: TransferId,
        root: CanonicalPath,
        path: CanonicalPath,
        had_base_seq: bool,
    ) {
        inc_btree(&mut self.busy_paths, root.as_str());
        inc_hash(&mut self.non_dir_busy, root.as_str());
        inc_btree(&mut self.structural_roots, root.as_str());
        self.in_flight.insert(
            id,
            InFlightOp::Delete {
                root,
                path,
                had_base_seq,
            },
        );
    }

    pub(super) fn record_rename(
        &mut self,
        id: TransferId,
        from: CanonicalPath,
        to: CanonicalPath,
    ) {
        for p in [&from, &to] {
            inc_btree(&mut self.busy_paths, p.as_str());
            inc_hash(&mut self.non_dir_busy, p.as_str());
            inc_btree(&mut self.structural_roots, p.as_str());
        }
        self.in_flight_renames += 1;
        self.in_flight.insert(id, InFlightOp::Rename { from, to });
    }

    pub(super) fn add_inbound(&mut self, path: &CanonicalPath) {
        inc_btree(&mut self.busy_paths, path.as_str());
        inc_hash(&mut self.non_dir_busy, path.as_str());
    }

    pub(super) fn remove_inbound(&mut self, path: &CanonicalPath) {
        dec_btree(&mut self.busy_paths, path.as_str());
        dec_hash(&mut self.non_dir_busy, path.as_str());
    }

    pub(super) fn take_in_flight(&mut self, id: TransferId) -> Option<InFlightOp> {
        let op = self.in_flight.remove(&id)?;
        match &op {
            InFlightOp::Announce { path, sent } => {
                dec_btree(&mut self.busy_paths, path.as_str());
                if !sent.is_dir() {
                    dec_hash(&mut self.non_dir_busy, path.as_str());
                }
            }
            InFlightOp::Delete { root, .. } => {
                dec_btree(&mut self.busy_paths, root.as_str());
                dec_hash(&mut self.non_dir_busy, root.as_str());
                dec_btree(&mut self.structural_roots, root.as_str());
            }
            InFlightOp::Rename { from, to } => {
                for p in [from, to] {
                    dec_btree(&mut self.busy_paths, p.as_str());
                    dec_hash(&mut self.non_dir_busy, p.as_str());
                    dec_btree(&mut self.structural_roots, p.as_str());
                }
                self.in_flight_renames = self.in_flight_renames.saturating_sub(1);
            }
        }
        Some(op)
    }

    pub(super) fn is_busy(&self, path: &CanonicalPath, needs_subtree: bool) -> bool {
        let s = path.as_str();
        if self.busy_paths.contains_key(s) {
            return true;
        }
        if !self.non_dir_busy.is_empty()
            && ancestor_strs(s)
                .skip(1)
                .any(|anc| self.non_dir_busy.contains_key(anc))
        {
            return true;
        }
        if !self.structural_roots.is_empty() {
            if ancestor_strs(s).any(|anc| self.structural_roots.contains_key(anc)) {
                return true;
            }
            if needs_subtree && has_strict_descendant(&self.structural_roots, s) {
                return true;
            }
        }
        needs_subtree && has_strict_descendant(&self.busy_paths, s)
    }

    pub(super) fn has_structural_cover(&self, path: &CanonicalPath) -> bool {
        !self.structural_roots.is_empty()
            && ancestor_strs(path.as_str()).any(|anc| self.structural_roots.contains_key(anc))
    }

    pub(super) fn clear_dirty(&mut self, path: &CanonicalPath, keep_strict_descendants: bool) {
        let superseded = |p: &CanonicalPath| {
            if keep_strict_descendants {
                p == path
            } else {
                path.covers(p)
            }
        };
        if !self.dirty.is_empty() {
            self.dirty.retain(|(_, p), _| !superseded(p));
        }
        if !self.rename_hints.is_empty() {
            let structural = &mut self.structural_roots;
            self.rename_hints.retain(|(from, to)| {
                if superseded(from) || superseded(to) {
                    dec_btree(structural, from.as_str());
                    dec_btree(structural, to.as_str());
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn clear(&mut self) {
        self.dirty.clear();
        self.rename_hints.clear();
        self.hashing.clear();
        self.in_flight.clear();
        self.busy_paths.clear();
        self.non_dir_busy.clear();
        self.structural_roots.clear();
        self.in_flight_renames = 0;
    }
}

fn inc_btree(map: &mut BTreeMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count += 1;
    } else {
        map.insert(key.to_string(), 1);
    }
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

fn inc_hash(map: &mut HashMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count += 1;
    } else {
        map.insert(key.to_string(), 1);
    }
}

fn dec_hash(map: &mut HashMap<String, u32>, key: &str) {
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
        return map
            .range::<str, _>((Bound::Excluded("/"), Bound::Unbounded))
            .next()
            .is_some();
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
            match event {
                LocalEvent::Changed(path) | LocalEvent::Removed(path) => {
                    self.mark_dirty(checkout_id, path, DirtyMode::CHANGED);
                }
                LocalEvent::Metadata(path) => {
                    self.mark_dirty(checkout_id, path, DirtyMode::METADATA);
                }
                LocalEvent::Renamed { from, to } => {
                    if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                        ck.cycle.push_rename_hint(from, to);
                    }
                }
            }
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

    pub(super) fn is_path_busy(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        needs_subtree: bool,
    ) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.cycle.is_busy(path, needs_subtree))
    }

    pub(super) fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.cycle.has_structural_cover(path))
    }

    pub(super) fn is_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.cycle.is_hashing(path))
    }

    pub(super) fn take_in_flight_op(
        &mut self,
        hint_checkout: &str,
        id: TransferId,
    ) -> Option<(String, InFlightOp)> {
        if let Some(ck) = self.checkouts.get_mut(hint_checkout) {
            if let Some(op) = ck.cycle.take_in_flight(id) {
                return Some((hint_checkout.to_string(), op));
            }
        }
        for (ck_id, ck) in &mut self.checkouts {
            if ck_id != hint_checkout {
                if let Some(op) = ck.cycle.take_in_flight(id) {
                    return Some((ck_id.clone(), op));
                }
            }
        }
        None
    }

    pub(super) fn advance_cycles_to_pending(
        &mut self,
    ) -> Result<Vec<crate::protocol::ProtocolMessage>, SlaveError> {
        let plan = self.advance_cycles()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn advance_cycles(&mut self) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        for id in self.sorted_checkout_ids() {
            if self
                .checkouts
                .get(&id)
                .is_some_and(|ck| ck.cycle.has_pending_work())
            {
                self.run_checkout_cycle(&id, &mut plan)?;
            }
        }
        Ok(plan)
    }

    fn run_checkout_cycle(
        &mut self,
        checkout_id: &str,
        plan: &mut HashPlan,
    ) -> Result<(), SlaveError> {
        // 1. Drain queued rename hints before dirty paths so same-window
        //    `mv old old.bak; mkdir old` records the rename first.
        let hints = self
            .checkouts
            .get_mut(checkout_id)
            .map(|ck| ck.cycle.take_rename_hints())
            .unwrap_or_default();
        for (from, to) in hints {
            if self.is_path_busy(checkout_id, &from, true)
                || self.is_path_busy(checkout_id, &to, true)
            {
                if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                    ck.cycle.push_rename_hint(from, to);
                }
                continue;
            }
            plan.send
                .extend(self.dispatch_rename(checkout_id, from, to)?);
        }

        // 2. Phase 1 (Observe) & Phase 2/3 (Stage + Commit) for dirty paths in
        //    parent-before-child order.
        let mut deferred = Vec::new();
        let mut staged: Vec<StagedAnnounce> = Vec::new();
        let mut staged_exact: HashSet<CanonicalPath> = HashSet::new();
        let mut staged_non_dirs: HashSet<CanonicalPath> = HashSet::new();
        let res = (|| -> Result<(), SlaveError> {
            while let Some((path, mode)) = self
                .checkouts
                .get_mut(checkout_id)
                .and_then(|ck| ck.cycle.pop_dirty())
            {
                let blocked_by_staged = staged_exact.contains(&path)
                    || (!staged_non_dirs.is_empty()
                        && path.ancestors().any(|anc| staged_non_dirs.contains(&anc)));
                if blocked_by_staged || self.is_path_busy(checkout_id, &path, false) {
                    deferred.push((path, mode));
                    continue;
                }
                let central = self.checkout(checkout_id)?.central.clone();
                if is_reserved(&central, &path) {
                    continue;
                }
                let host = self.host_for(checkout_id, &path)?;
                let prev_row = self.meta_row(checkout_id, &path)?;
                let inspected = match meta::inspect_for_hash_with_stat(
                    &host,
                    prev_row.as_ref().map(|r| &r.meta),
                    prev_row.as_ref().and_then(crate::storage::MetaRow::stat_pair),
                )
                .map_err(SlaveError::io(&host))?
                {
                    Inspected::Ready(found) if mode.force_rehash && found.is_file() => {
                        Inspected::NeedHash(host)
                    }
                    other => other,
                };
                let previous = prev_row.map(|r| r.meta);
                let needs_subtree = !matches!(&inspected, Inspected::Skipped)
                    && !matches!(&inspected, Inspected::Ready(m) if m.is_dir());
                if needs_subtree && self.is_path_busy(checkout_id, &path, true) {
                    deferred.push((path, mode));
                    continue;
                }
                let prev_len = staged.len();
                let (step, _) = self.apply_inspected_dirty(
                    checkout_id,
                    path,
                    mode,
                    previous,
                    inspected,
                    &mut staged,
                )?;
                if staged.len() < prev_len {
                    // `apply_inspected_dirty` flushed `staged` before a delete.
                    staged_exact.clear();
                    staged_non_dirs.clear();
                } else {
                    for row in &staged[prev_len..] {
                        if !row.found.is_dir() {
                            staged_non_dirs.insert(row.path.clone());
                        }
                        staged_exact.insert(row.path.clone());
                    }
                }
                plan.append(step);
            }
            if !staged.is_empty() {
                plan.send.extend(self.commit_staged(staged)?);
            }
            Ok(())
        })();
        for (path, mode) in deferred {
            self.mark_dirty(checkout_id, path, mode);
        }
        res
    }

    pub(super) fn apply_inspected_dirty(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        mode: DirtyMode,
        previous: Option<FileMetadata>,
        inspected: Inspected,
        staged: &mut Vec<StagedAnnounce>,
    ) -> Result<(HashPlan, bool), SlaveError> {
        match inspected {
            Inspected::Ready(found) => {
                let recurse = found.is_dir() && mode.recurse_dirs;
                if !mode.skip_unchanged || previous.as_ref() != Some(&found) {
                    if let Some(row) = self.stage_announce(checkout_id, path.clone(), found)? {
                        staged.push(row);
                    }
                }
                if recurse {
                    self.mark_existing_children_dirty(checkout_id, &path)?;
                }
                Ok((HashPlan::default(), recurse))
            }
            Inspected::NeedHash(host) => Ok((
                self.enqueue_hash(HashNeed {
                    key: HashKey::Checkout {
                        id: checkout_id.into(),
                        path,
                    },
                    host,
                    previous,
                    generation: 0,
                }),
                false,
            )),
            Inspected::Absent => {
                let mut send = if !staged.is_empty() {
                    self.commit_staged(std::mem::take(staged))?
                } else {
                    Vec::new()
                };
                send.extend(self.note_removed(checkout_id, &path)?);
                Ok((HashPlan::send(send), false))
            }
            Inspected::Skipped => Ok((HashPlan::default(), false)),
        }
    }

    pub(super) fn mark_existing_children_dirty(
        &mut self,
        checkout_id: &str,
        dir: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let (local, central) = {
            let checkout = self.checkout(checkout_id)?;
            (checkout.local.clone(), checkout.central.clone())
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
        cycle.record_announce(id, p("/src/d"), dir.clone());

        assert!(cycle.is_busy(&p("/src/d"), false));
        assert!(cycle.is_busy(&p("/src/d"), true));
        assert!(cycle.is_busy(&p("/src"), true));
        assert!(!cycle.is_busy(&p("/src/d/a.txt"), false));
        assert!(!cycle.is_busy(&p("/src/d/a.txt"), true));

        assert_eq!(
            cycle.take_in_flight(id),
            Some(InFlightOp::Announce {
                path: p("/src/d"),
                sent: dir,
            })
        );
        assert!(!cycle.is_busy(&p("/src/d"), false));
    }

    #[test]
    fn delete_and_rename_protect_subtrees_until_all_transfers_settle() {
        let mut cycle = CheckoutCycle::default();
        let (id_a, id_b, id_d) = (TransferId(10), TransferId(11), TransferId(12));
        cycle.record_delete(id_a, p("/src/d"), p("/src/d/a"), true);
        cycle.record_delete(id_b, p("/src/d"), p("/src/d/b"), true);
        cycle.record_delete(id_d, p("/src/d"), p("/src/d"), true);
        assert!(cycle.has_structural_cover(&p("/src/d/new")));
        assert!(cycle.is_busy(&p("/src/d/new"), false));

        assert!(cycle.take_in_flight(id_a).is_some());
        assert!(cycle.is_busy(&p("/src/d/new"), false));
        assert!(cycle.take_in_flight(id_b).is_some());
        assert!(cycle.is_busy(&p("/src/d/new"), false));
        assert!(cycle.take_in_flight(id_d).is_some());
        assert!(!cycle.has_structural_cover(&p("/src/d/new")));
        assert!(!cycle.is_busy(&p("/src/d/new"), false));

        let rid = TransferId(20);
        cycle.record_rename(rid, p("/src/a"), p("/src/b"));
        assert_eq!(cycle.in_flight_renames(), 1);
        assert!(cycle.has_structural_cover(&p("/src/a/child")));
        assert!(cycle.has_structural_cover(&p("/src/b/child")));
        assert!(cycle.take_in_flight(rid).is_some());
        assert_eq!(cycle.in_flight_renames(), 0);
        assert!(!cycle.has_structural_cover(&p("/src/a/child")));
        assert!(!cycle.has_structural_cover(&p("/src/b/child")));
    }
}
