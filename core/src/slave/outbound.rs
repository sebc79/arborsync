use std::collections::{BTreeMap, HashSet, VecDeque};

use crate::hash::ContentHash;
use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::meta::{self, EntryKind, Inspected};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;
use crate::recovery::prefixes_overlap;
use crate::watch::LocalEvent;

use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

struct RenamesDrained(());

impl RenamesDrained {
    fn after_hints() -> Self {
        Self(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ParentsBeforeChildren {
    checkout_id: String,
    depth: usize,
    path: CanonicalPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DirtyMode {
    pub(super) recurse_dirs: bool,
    pub(super) skip_unchanged: bool,
    pub(super) force_rehash: bool,
}

impl DirtyMode {
    pub(super) const CHANGED: Self = Self {
        recurse_dirs: true,
        skip_unchanged: false,
        force_rehash: false,
    };

    pub(super) const METADATA: Self = Self {
        recurse_dirs: false,
        skip_unchanged: true,
        force_rehash: false,
    };

    pub(super) const CHILD_SCAN: Self = Self {
        recurse_dirs: true,
        skip_unchanged: true,
        force_rehash: false,
    };

    pub(super) const FORCE_REHASH: Self = Self {
        recurse_dirs: true,
        skip_unchanged: false,
        force_rehash: true,
    };

    pub(super) const SINGLE_ENTRY: Self = Self {
        recurse_dirs: false,
        skip_unchanged: false,
        force_rehash: false,
    };

    pub(super) fn merge(self, other: Self) -> Self {
        Self {
            recurse_dirs: self.recurse_dirs || other.recurse_dirs,
            skip_unchanged: self.skip_unchanged && other.skip_unchanged,
            force_rehash: self.force_rehash || other.force_rehash,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RenameHint {
    pub(super) checkout_id: String,
    pub(super) from: CanonicalPath,
    pub(super) to: CanonicalPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockKind {
    Point,
    Subtree,
}

pub(super) fn locks_conflict(
    a_path: &CanonicalPath,
    a_kind: LockKind,
    b_path: &CanonicalPath,
    b_kind: LockKind,
) -> bool {
    match (a_kind, b_kind) {
        (LockKind::Point, LockKind::Point) => a_path == b_path,
        (LockKind::Point, LockKind::Subtree) => b_path.covers(a_path),
        (LockKind::Subtree, LockKind::Point) => a_path.covers(b_path),
        (LockKind::Subtree, LockKind::Subtree) => prefixes_overlap(a_path, b_path),
    }
}

fn staged_conflicts(
    staged: &[StagedAnnounce],
    checkout_id: &str,
    path: &CanonicalPath,
    lock: LockKind,
) -> bool {
    staged.iter().any(|row| {
        row.checkout_id == checkout_id && {
            let row_lock = if row.found.kind == EntryKind::Dir {
                LockKind::Point
            } else {
                LockKind::Subtree
            };
            locks_conflict(&row.path, row_lock, path, lock)
        }
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OutboundOp {
    Hashing {
        path: CanonicalPath,
    },
    Announce {
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    },
    Delete {
        root: CanonicalPath,
        remaining: HashSet<CanonicalPath>,
    },
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
        from_accepted: bool,
        to_accepted: bool,
    },
}

impl OutboundOp {
    fn conflicts_with(&self, path: &CanonicalPath, lock: LockKind) -> bool {
        match self {
            Self::Hashing { path: p } => locks_conflict(p, LockKind::Subtree, path, lock),
            Self::Announce {
                path: p,
                kind: EntryKind::Dir,
                ..
            } => locks_conflict(p, LockKind::Point, path, lock),
            Self::Announce { path: p, .. } => locks_conflict(p, LockKind::Subtree, path, lock),
            Self::Delete { root, .. } => locks_conflict(root, LockKind::Subtree, path, lock),
            Self::Rename { from, to, .. } => {
                locks_conflict(from, LockKind::Subtree, path, lock)
                    || locks_conflict(to, LockKind::Subtree, path, lock)
            }
        }
    }

    fn overlaps_prefix(&self, prefix: &CanonicalPath) -> bool {
        self.conflicts_with(prefix, LockKind::Subtree)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RejectedClaim {
    None,
    Announce,
    Delete,
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
    },
}

pub(super) struct OutboundState {
    next_id: u64,
    claims: BTreeMap<u64, (String, OutboundOp)>,
    dirty: BTreeMap<ParentsBeforeChildren, DirtyMode>,
    rename_hints: VecDeque<RenameHint>,
}

impl OutboundState {
    pub(super) fn new() -> Self {
        Self {
            next_id: 1,
            claims: BTreeMap::new(),
            dirty: BTreeMap::new(),
            rename_hints: VecDeque::new(),
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn rename_count(&self) -> usize {
        self.claims
            .values()
            .filter(|(_, op)| matches!(op, OutboundOp::Rename { .. }))
            .count()
    }

    pub(super) fn mark_dirty(&mut self, checkout_id: &str, path: CanonicalPath, mode: DirtyMode) {
        let key = ParentsBeforeChildren {
            checkout_id: checkout_id.to_string(),
            depth: path.depth(),
            path,
        };
        self.dirty
            .entry(key)
            .and_modify(|existing| *existing = existing.merge(mode))
            .or_insert(mode);
    }

    pub(super) fn pop_dirty(&mut self) -> Option<(String, CanonicalPath, DirtyMode)> {
        let (key, mode) = self.dirty.pop_first()?;
        Some((key.checkout_id, key.path, mode))
    }

    pub(super) fn push_rename_hint(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) {
        let hint = RenameHint {
            checkout_id: checkout_id.to_string(),
            from,
            to,
        };
        if self.rename_hints.back() != Some(&hint) {
            self.rename_hints.push_back(hint);
        }
    }

    pub(super) fn record_hashing(&mut self, checkout_id: &str, path: CanonicalPath) -> bool {
        if self.has_hashing(checkout_id, &path) {
            return false;
        }
        let id = self.alloc_id();
        self.claims
            .insert(id, (checkout_id.to_string(), OutboundOp::Hashing { path }));
        true
    }

    pub(super) fn has_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.claims.values().any(|(ck, op)| {
            ck == checkout_id && matches!(op, OutboundOp::Hashing { path: p } if p == path)
        })
    }

    pub(super) fn release_hashing(&mut self, checkout_id: &str, path: &CanonicalPath) {
        let id = self.claims.iter().find_map(|(&id, (ck, op))| {
            (ck == checkout_id && matches!(op, OutboundOp::Hashing { path: p } if p == path))
                .then_some(id)
        });
        if let Some(id) = id {
            self.claims.remove(&id);
        }
    }

    pub(super) fn record_announce(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) {
        for (ck, op) in self.claims.values_mut() {
            if ck == checkout_id {
                if let OutboundOp::Announce {
                    path: p,
                    kind: existing_kind,
                    content_hash: existing_hash,
                } = op
                {
                    if p == &path {
                        *existing_kind = kind;
                        *existing_hash = content_hash;
                        return;
                    }
                }
            }
        }
        let id = self.alloc_id();
        self.claims.insert(
            id,
            (
                checkout_id.to_string(),
                OutboundOp::Announce {
                    path,
                    kind,
                    content_hash,
                },
            ),
        );
    }

    pub(super) fn record_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashSet<CanonicalPath>,
    ) {
        if remaining.is_empty() {
            return;
        }
        let id = self.alloc_id();
        self.claims.insert(
            id,
            (
                checkout_id.to_string(),
                OutboundOp::Delete { root, remaining },
            ),
        );
    }

    pub(super) fn record_rename(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) {
        let id = self.alloc_id();
        self.claims.insert(
            id,
            (
                checkout_id.to_string(),
                OutboundOp::Rename {
                    from,
                    to,
                    from_accepted: false,
                    to_accepted: false,
                },
            ),
        );
    }

    pub(super) fn is_blocked_by_claims(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.claims
            .values()
            .any(|(ck, op)| ck == checkout_id && op.conflicts_with(path, lock))
    }

    pub(super) fn is_blocked_by_hints(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.rename_hints.iter().any(|hint| {
            hint.checkout_id == checkout_id
                && (locks_conflict(&hint.from, LockKind::Subtree, path, lock)
                    || locks_conflict(&hint.to, LockKind::Subtree, path, lock))
        })
    }

    pub(super) fn is_blocked(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.is_blocked_by_claims(checkout_id, path, lock)
            || self.is_blocked_by_hints(checkout_id, path, lock)
    }

    pub(super) fn has_subtree_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        let claim_blocks = self.claims.values().any(|(ck, op)| {
            ck == checkout_id
                && match op {
                    OutboundOp::Rename { from, to, .. } => from.covers(path) || to.covers(path),
                    OutboundOp::Delete { root, .. } => root.covers(path),
                    OutboundOp::Announce { .. } | OutboundOp::Hashing { .. } => false,
                }
        });
        claim_blocks
            || self.rename_hints.iter().any(|hint| {
                hint.checkout_id == checkout_id && (hint.from.covers(path) || hint.to.covers(path))
            })
    }

    pub(super) fn on_cas_accept(&mut self, checkout_id: &str, path: &CanonicalPath, is_some: bool) {
        let mut remove_id = None;
        for (&id, (ck, op)) in &mut self.claims {
            if ck != checkout_id {
                continue;
            }
            match op {
                OutboundOp::Rename {
                    from,
                    from_accepted,
                    to_accepted,
                    ..
                } if !is_some && from == path && !*from_accepted => {
                    *from_accepted = true;
                    if *from_accepted && *to_accepted {
                        remove_id = Some(id);
                    }
                    break;
                }
                OutboundOp::Rename {
                    to,
                    from_accepted,
                    to_accepted,
                    ..
                } if is_some && to == path && !*to_accepted => {
                    *to_accepted = true;
                    if *from_accepted && *to_accepted {
                        remove_id = Some(id);
                    }
                    break;
                }
                OutboundOp::Delete { remaining, .. } if !is_some && remaining.contains(path) => {
                    remaining.remove(path);
                    if remaining.is_empty() {
                        remove_id = Some(id);
                    }
                    break;
                }
                OutboundOp::Announce { path: p, .. } if is_some && p == path => {
                    remove_id = Some(id);
                    break;
                }
                _ => {}
            }
        }
        if let Some(id) = remove_id {
            self.claims.remove(&id);
        }
    }

    pub(super) fn on_cas_reject(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> RejectedClaim {
        let mut matched: Option<(u64, RejectedClaim, bool)> = None;
        for (&id, (ck, op)) in &mut self.claims {
            if ck != checkout_id {
                continue;
            }
            match op {
                OutboundOp::Rename { from, to, .. } if from == path || to == path => {
                    matched = Some((
                        id,
                        RejectedClaim::Rename {
                            from: from.clone(),
                            to: to.clone(),
                        },
                        true,
                    ));
                    break;
                }
                OutboundOp::Delete { remaining, .. } if remaining.contains(path) => {
                    remaining.remove(path);
                    matched = Some((id, RejectedClaim::Delete, remaining.is_empty()));
                    break;
                }
                OutboundOp::Announce { path: p, .. } if p == path => {
                    matched = Some((id, RejectedClaim::Announce, true));
                    break;
                }
                _ => {}
            }
        }
        let Some((id, kind, remove_claim)) = matched else {
            return RejectedClaim::None;
        };
        if remove_claim {
            self.claims.remove(&id);
        }
        kind
    }

    pub(super) fn release_announce_with_hash(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> bool {
        let id = self.claims.iter().find_map(|(&id, (ck, op))| {
            (ck == checkout_id
                && matches!(
                    op,
                    OutboundOp::Announce {
                        path: p,
                        content_hash,
                        ..
                    } if p == path && *content_hash == want_hash
                ))
            .then_some(id)
        });
        if let Some(id) = id {
            self.claims.remove(&id);
            true
        } else {
            false
        }
    }

    pub(super) fn clear_all(&mut self) {
        self.claims.clear();
        self.dirty.clear();
        self.rename_hints.clear();
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) {
        let dropped: Vec<u64> = self
            .claims
            .iter()
            .filter_map(|(&id, (ck, _))| (ck == checkout_id).then_some(id))
            .collect();
        for id in dropped {
            self.claims.remove(&id);
        }
        self.dirty.retain(|key, _| key.checkout_id != checkout_id);
        self.rename_hints.retain(|h| h.checkout_id != checkout_id);
    }

    pub(super) fn clear_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        let dropped: Vec<u64> = self
            .claims
            .iter()
            .filter_map(|(&id, (ck, op))| {
                (ck == checkout_id && op.overlaps_prefix(prefix)).then_some(id)
            })
            .collect();
        for id in dropped {
            self.claims.remove(&id);
        }
        self.dirty.retain(|key, _| {
            !(key.checkout_id == checkout_id && prefixes_overlap(prefix, &key.path))
        });
        self.rename_hints.retain(|h| {
            !(h.checkout_id == checkout_id
                && (prefixes_overlap(prefix, &h.from) || prefixes_overlap(prefix, &h.to)))
        });
    }

    pub(super) fn clear_claims_for_path(&mut self, path: &CanonicalPath) {
        let mut remove_ids = Vec::new();
        for (&id, (_, op)) in &mut self.claims {
            match op {
                OutboundOp::Announce { path: p, .. } if p == path => remove_ids.push(id),
                OutboundOp::Rename { from, to, .. } if from == path || to == path => {
                    remove_ids.push(id);
                }
                OutboundOp::Delete { remaining, .. } => {
                    remaining.remove(path);
                    if remaining.is_empty() {
                        remove_ids.push(id);
                    }
                }
                _ => {}
            }
        }
        for id in remove_ids {
            self.claims.remove(&id);
        }
    }

    pub(super) fn clear_renames(&mut self) {
        let dropped: Vec<u64> = self
            .claims
            .iter()
            .filter_map(|(&id, (_, op))| matches!(op, OutboundOp::Rename { .. }).then_some(id))
            .collect();
        for id in dropped {
            self.claims.remove(&id);
        }
        self.rename_hints.clear();
    }

    pub(super) fn clear_dirty_for_path(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        keep_strict_descendants: bool,
    ) {
        let superseded = |p: &CanonicalPath| {
            if keep_strict_descendants {
                p == path
            } else {
                path.covers(p)
            }
        };
        self.dirty
            .retain(|key, _| !(key.checkout_id == checkout_id && superseded(&key.path)));
        self.rename_hints.retain(|h| {
            !(h.checkout_id == checkout_id && (superseded(&h.from) || superseded(&h.to)))
        });
    }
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
            self.ingest_local_event(checkout_id, event);
            count += 1;
        }
        let plan = self.pump_outbound()?;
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
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.plan_local_batch(checkout_id, events)?;
        self.drain_plan(plan)
    }

    /// Notify the slave that fulfilling a master `SignatureRequest` for
    /// `(checkout_id, path, want_hash)` aborted with `missing_hash` (e.g. the
    /// live file changed or vanished before the bulk read). Releases the
    /// matching in-flight announce claim, marks `path` for forced re-inspection,
    /// and pumps any newly unblocked outbound work.
    pub fn on_outbound_fulfill_aborted(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if !self.checkouts.contains_key(checkout_id) {
            return Ok(Vec::new());
        }
        let msgs = self.on_outbound_fulfill_aborted_inner(checkout_id, path, want_hash)?;
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        Ok(msgs)
    }

    pub(super) fn on_outbound_fulfill_aborted_inner(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let _ = self
            .outbound
            .release_announce_with_hash(checkout_id, path, want_hash);
        self.outbound
            .mark_dirty(checkout_id, path.clone(), DirtyMode::FORCE_REHASH);
        self.pump_outbound_to_pending()
    }

    pub(super) fn ingest_local_event(&mut self, checkout_id: &str, event: LocalEvent) {
        match event {
            LocalEvent::Changed(path) | LocalEvent::Removed(path) => {
                self.outbound
                    .mark_dirty(checkout_id, path, DirtyMode::CHANGED);
            }
            LocalEvent::Metadata(path) => {
                self.outbound
                    .mark_dirty(checkout_id, path, DirtyMode::METADATA);
            }
            LocalEvent::Renamed { from, to } => {
                self.outbound.push_rename_hint(checkout_id, from, to);
            }
        }
    }

    pub(super) fn has_inbound_pending(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.pending.keys().any(|(ck, pending_path)| {
            ck == checkout_id && locks_conflict(pending_path, LockKind::Subtree, path, lock)
        })
    }

    pub(super) fn pump_outbound_to_pending(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.pump_outbound()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn pump_outbound(&mut self) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        let renames_drained = self.drain_rename_hints(&mut plan)?;
        self.drain_dirty_paths(renames_drained, &mut plan)?;
        Ok(plan)
    }

    fn drain_rename_hints(&mut self, plan: &mut HashPlan) -> Result<RenamesDrained, SlaveError> {
        let hints = std::mem::take(&mut self.outbound.rename_hints);
        let mut remaining_hints: VecDeque<RenameHint> = VecDeque::new();
        for hint in hints {
            if !self.checkouts.contains_key(&hint.checkout_id) {
                continue;
            }
            let blocked_by_earlier = remaining_hints.iter().any(|earlier| {
                earlier.checkout_id == hint.checkout_id
                    && (prefixes_overlap(&earlier.from, &hint.from)
                        || prefixes_overlap(&earlier.from, &hint.to)
                        || prefixes_overlap(&earlier.to, &hint.from)
                        || prefixes_overlap(&earlier.to, &hint.to))
            });
            let blocked = blocked_by_earlier
                || self.outbound.is_blocked_by_claims(
                    &hint.checkout_id,
                    &hint.from,
                    LockKind::Subtree,
                )
                || self.outbound.is_blocked_by_claims(
                    &hint.checkout_id,
                    &hint.to,
                    LockKind::Subtree,
                )
                || self.has_inbound_pending(&hint.checkout_id, &hint.from, LockKind::Subtree)
                || self.has_inbound_pending(&hint.checkout_id, &hint.to, LockKind::Subtree);
            if blocked {
                remaining_hints.push_back(hint);
                continue;
            }
            plan.send
                .extend(self.dispatch_rename(&hint.checkout_id, hint.from, hint.to)?);
        }
        self.outbound.rename_hints = remaining_hints;
        Ok(RenamesDrained::after_hints())
    }

    fn drain_dirty_paths(
        &mut self,
        _renames_drained: RenamesDrained,
        plan: &mut HashPlan,
    ) -> Result<(), SlaveError> {
        let mut blocked_dirty: Vec<(String, CanonicalPath, DirtyMode)> = Vec::new();
        let mut staged: Vec<StagedAnnounce> = Vec::new();
        while let Some((checkout_id, path, mode)) = self.outbound.pop_dirty() {
            if !self.checkouts.contains_key(&checkout_id) {
                continue;
            }
            if self
                .outbound
                .is_blocked(&checkout_id, &path, LockKind::Point)
                || self.has_inbound_pending(&checkout_id, &path, LockKind::Point)
                || staged_conflicts(&staged, &checkout_id, &path, LockKind::Point)
            {
                blocked_dirty.push((checkout_id, path, mode));
                continue;
            }
            let central = self.checkout(&checkout_id)?.central.clone();
            if is_reserved(&central, &path) {
                continue;
            }
            let host = self.host_for(&checkout_id, &path)?;
            let previous = self.meta(&checkout_id, &path)?;
            let inspected = match meta::inspect_for_hash(&host, previous.as_ref())
                .map_err(SlaveError::io(&host))?
            {
                Inspected::Ready(found) if mode.force_rehash && found.kind == EntryKind::File => {
                    Inspected::NeedHash(host)
                }
                other => other,
            };
            match inspected {
                Inspected::Ready(found) if found.kind == EntryKind::Dir => {
                    if !mode.skip_unchanged || previous.as_ref() != Some(&found) {
                        if let Some(row) = self.stage_announce(&checkout_id, path.clone(), found)? {
                            staged.push(row);
                        }
                    }
                    if mode.recurse_dirs {
                        self.mark_existing_children_dirty(&checkout_id, &path)?;
                    }
                }
                Inspected::Ready(found) => {
                    if self
                        .outbound
                        .is_blocked(&checkout_id, &path, LockKind::Subtree)
                        || self.has_inbound_pending(&checkout_id, &path, LockKind::Subtree)
                        || staged_conflicts(&staged, &checkout_id, &path, LockKind::Subtree)
                    {
                        blocked_dirty.push((checkout_id, path, mode));
                        continue;
                    }
                    if !mode.skip_unchanged || previous.as_ref() != Some(&found) {
                        if let Some(row) = self.stage_announce(&checkout_id, path.clone(), found)? {
                            staged.push(row);
                        }
                    }
                }
                Inspected::NeedHash(host) => {
                    if self
                        .outbound
                        .is_blocked(&checkout_id, &path, LockKind::Subtree)
                        || self.has_inbound_pending(&checkout_id, &path, LockKind::Subtree)
                        || staged_conflicts(&staged, &checkout_id, &path, LockKind::Subtree)
                    {
                        blocked_dirty.push((checkout_id, path, mode));
                        continue;
                    }
                    plan.append(self.enqueue_hash(HashNeed {
                        key: HashKey::Checkout {
                            id: checkout_id,
                            path,
                        },
                        host,
                        previous,
                    }));
                }
                Inspected::Absent => {
                    if self
                        .outbound
                        .is_blocked(&checkout_id, &path, LockKind::Subtree)
                        || self.has_inbound_pending(&checkout_id, &path, LockKind::Subtree)
                        || staged_conflicts(&staged, &checkout_id, &path, LockKind::Subtree)
                    {
                        blocked_dirty.push((checkout_id, path, mode));
                        continue;
                    }
                    if !staged.is_empty() {
                        plan.send
                            .extend(self.commit_staged(std::mem::take(&mut staged))?);
                    }
                    plan.send.extend(self.note_removed(&checkout_id, &path)?);
                }
                Inspected::Skipped => {}
            }
        }
        if !staged.is_empty() {
            plan.send.extend(self.commit_staged(staged)?);
        }
        for (checkout_id, path, mode) in blocked_dirty {
            self.outbound.mark_dirty(&checkout_id, path, mode);
        }
        Ok(())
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
            |child, _host_child| {
                self.outbound
                    .mark_dirty(checkout_id, child, DirtyMode::CHILD_SCAN);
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
        let mut state = OutboundState::new();
        state.mark_dirty("src", p("/src/d/child"), DirtyMode::CHANGED);
        state.mark_dirty("src", p("/src"), DirtyMode::METADATA);
        state.mark_dirty("src", p("/src/d"), DirtyMode::CHANGED);
        let order: Vec<_> =
            std::iter::from_fn(|| state.pop_dirty().map(|(_, path, _)| path)).collect();
        assert_eq!(order, vec![p("/src"), p("/src/d"), p("/src/d/child")]);
    }

    #[test]
    fn dirty_mode_merge_is_commutative_associative_and_idempotent() {
        let modes = [
            DirtyMode::CHANGED,
            DirtyMode::METADATA,
            DirtyMode::CHILD_SCAN,
            DirtyMode::FORCE_REHASH,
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
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::CHANGED),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::CHANGED),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::METADATA),
            DirtyMode::CHILD_SCAN
        );
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::FORCE_REHASH),
            DirtyMode::FORCE_REHASH
        );
    }

    #[test]
    fn hierarchical_lock_matrix() {
        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Point
        ));
        assert!(!locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d/child"),
            LockKind::Point
        ));
        assert!(!locks_conflict(
            &p("/src/d/child"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Point
        ));

        assert!(locks_conflict(
            &p("/src/d/child"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d/child"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d/child"),
            LockKind::Subtree,
            &p("/src/d"),
            LockKind::Point
        ));

        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Subtree,
            &p("/src/d/child"),
            LockKind::Subtree
        ));
        assert!(locks_conflict(
            &p("/src/d/child"),
            LockKind::Subtree,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d1"),
            LockKind::Subtree,
            &p("/src/d2"),
            LockKind::Subtree
        ));
    }

    #[test]
    fn dir_announce_point_lock_pipelines_children_but_blocks_duplicate_and_subtree_ops() {
        let mut state = OutboundState::new();
        state.record_announce("src", p("/src/d"), EntryKind::Dir, ContentHash::ZERO);

        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Subtree));
        assert!(state.is_blocked("src", &p("/src"), LockKind::Subtree));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Subtree));

        state.on_cas_accept("src", &p("/src/d"), true);
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn rename_claim_waits_for_both_accepts() {
        let mut state = OutboundState::new();
        state.record_rename("src", p("/src/a"), p("/src/b"));
        assert_eq!(state.rename_count(), 1);
        assert!(state.is_blocked("src", &p("/src/a/child"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/b/child"), LockKind::Point));

        state.on_cas_accept("src", &p("/src/a"), false);
        assert_eq!(state.rename_count(), 1);
        assert!(state.is_blocked("src", &p("/src/a"), LockKind::Point));

        state.on_cas_accept("src", &p("/src/b"), true);
        assert_eq!(state.rename_count(), 0);
        assert!(!state.is_blocked("src", &p("/src/a"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/b"), LockKind::Point));
    }

    #[test]
    fn delete_claim_stays_locked_until_all_remaining_paths_resolve() {
        let mut state = OutboundState::new();
        state.record_delete(
            "src",
            p("/src/d"),
            HashSet::from([p("/src/d/a"), p("/src/d/b"), p("/src/d")]),
        );
        assert!(state.is_blocked("src", &p("/src/d/new"), LockKind::Point));

        assert_eq!(
            state.on_cas_reject("src", &p("/src/d/a")),
            RejectedClaim::Delete
        );
        assert!(
            state.is_blocked("src", &p("/src/d/b"), LockKind::Point),
            "remaining deletes under /src/d must keep the subtree locked"
        );

        state.on_cas_accept("src", &p("/src/d/b"), false);
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));

        state.on_cas_accept("src", &p("/src/d"), false);
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn release_announce_with_hash_matches_exact_hash_only() {
        let mut state = OutboundState::new();
        let h1 = crate::meta::hash_bytes(b"v1");
        let h2 = crate::meta::hash_bytes(b"v2");
        state.record_announce("src", p("/src/f.txt"), EntryKind::File, h1);

        assert!(!state.release_announce_with_hash("src", &p("/src/f.txt"), h2));
        assert!(state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));

        assert!(state.release_announce_with_hash("src", &p("/src/f.txt"), h1));
        assert!(!state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
    }
}
