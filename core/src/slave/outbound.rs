use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::hash::{ContentHash, FileNode};
use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::meta::{self, EntryKind, FileMetadata, Inspected};
use crate::path::CanonicalPath;
use crate::protocol::{ProtocolMessage, TransferId};
use crate::recovery::prefixes_overlap;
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
    pub(super) const FORCE_REHASH: Self = Self::new(true, false, true);
    pub(super) const SINGLE_ENTRY: Self = Self::new(false, false, false);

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

fn announce_lock(kind: EntryKind) -> LockKind {
    if kind == EntryKind::Dir {
        LockKind::Point
    } else {
        LockKind::Subtree
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DirCasBasis {
    pub(super) basis: FileNode,
    pub(super) mode: u32,
    pub(super) retried: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OutboundOp {
    Hashing {
        path: CanonicalPath,
    },
    Announce {
        id: TransferId,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    },
    Delete {
        root: CanonicalPath,
        remaining: HashMap<TransferId, CanonicalPath>,
        dir_bases: HashMap<CanonicalPath, DirCasBasis>,
    },
    Rename {
        id: TransferId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
}

impl OutboundOp {
    fn conflicts_with(&self, path: &CanonicalPath, lock: LockKind) -> bool {
        match self {
            Self::Announce { path: p, kind, .. } => locks_conflict(p, announce_lock(*kind), path, lock),
            Self::Hashing { path: p } | Self::Delete { root: p, .. } => {
                locks_conflict(p, LockKind::Subtree, path, lock)
            }
            Self::Rename { from, to, .. } => {
                locks_conflict(from, LockKind::Subtree, path, lock)
                    || locks_conflict(to, LockKind::Subtree, path, lock)
            }
        }
    }
}

struct Claim {
    checkout_id: String,
    op: OutboundOp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResolvedClaim {
    None,
    Announce {
        checkout_id: String,
        path: CanonicalPath,
    },
    Delete {
        checkout_id: String,
        path: CanonicalPath,
        dir_basis: Option<DirCasBasis>,
    },
    Rename {
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
}

/// Outbound CAS scheduler state: FIFO in-flight claims, parents-before-children
/// dirty paths `(checkout_id, depth, path)`, and queued rename hints.
pub(super) struct OutboundState {
    claims: Vec<Claim>,
    dirty: BTreeMap<(String, usize, CanonicalPath), DirtyMode>,
    rename_hints: VecDeque<RenameHint>,
}

impl OutboundState {
    pub(super) fn new() -> Self {
        Self {
            claims: Vec::new(),
            dirty: BTreeMap::new(),
            rename_hints: VecDeque::new(),
        }
    }

    fn push_claim(&mut self, checkout_id: &str, op: OutboundOp) {
        self.claims.push(Claim {
            checkout_id: checkout_id.to_string(),
            op,
        });
    }

    pub(super) fn rename_count(&self) -> usize {
        self.claims
            .iter()
            .filter(|c| matches!(c.op, OutboundOp::Rename { .. }))
            .count()
    }

    pub(super) fn mark_dirty(&mut self, checkout_id: &str, path: CanonicalPath, mode: DirtyMode) {
        let key = (checkout_id.to_string(), path.depth(), path);
        self.dirty
            .entry(key)
            .and_modify(|existing| *existing = existing.merge(mode))
            .or_insert(mode);
    }

    pub(super) fn pop_dirty(&mut self) -> Option<(String, CanonicalPath, DirtyMode)> {
        let ((checkout_id, _, path), mode) = self.dirty.pop_first()?;
        Some((checkout_id, path, mode))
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
        self.push_claim(checkout_id, OutboundOp::Hashing { path });
        true
    }

    fn remove_first(&mut self, pred: impl Fn(&Claim) -> bool) -> bool {
        self.claims
            .iter()
            .position(pred)
            .map(|i| self.claims.remove(i))
            .is_some()
    }

    pub(super) fn has_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.claims.iter().any(|c| {
            c.checkout_id == checkout_id
                && matches!(&c.op, OutboundOp::Hashing { path: p } if p == path)
        })
    }

    pub(super) fn release_hashing(&mut self, checkout_id: &str, path: &CanonicalPath) {
        self.remove_first(|c| {
            c.checkout_id == checkout_id
                && matches!(&c.op, OutboundOp::Hashing { path: p } if p == path)
        });
    }

    pub(super) fn record_announce(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) {
        if let Some(OutboundOp::Announce {
            id: prev_id,
            kind: k,
            content_hash: h,
            ..
        }) = self.claims.iter_mut().find_map(|c| {
            (c.checkout_id == checkout_id
                && matches!(&c.op, OutboundOp::Announce { path: p, .. } if p == &path))
            .then_some(&mut c.op)
        }) {
            *prev_id = id;
            *k = kind;
            *h = content_hash;
            return;
        }
        self.push_claim(
            checkout_id,
            OutboundOp::Announce {
                id,
                path,
                kind,
                content_hash,
            },
        );
    }

    pub(super) fn record_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashMap<TransferId, CanonicalPath>,
        dir_bases: HashMap<CanonicalPath, DirCasBasis>,
    ) {
        if !remaining.is_empty() {
            self.push_claim(
                checkout_id,
                OutboundOp::Delete {
                    root,
                    remaining,
                    dir_bases,
                },
            );
        }
    }

    pub(super) fn record_delete_dir_retry(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        dir_basis: DirCasBasis,
    ) {
        for claim in &mut self.claims {
            if claim.checkout_id != checkout_id {
                continue;
            }
            if let OutboundOp::Delete {
                root,
                remaining,
                dir_bases,
            } = &mut claim.op
            {
                if root.covers(&path) {
                    remaining.insert(id, path.clone());
                    dir_bases.insert(path, dir_basis);
                    return;
                }
            }
        }
        let mut remaining = HashMap::with_capacity(1);
        remaining.insert(id, path.clone());
        let mut dir_bases = HashMap::with_capacity(1);
        dir_bases.insert(path.clone(), dir_basis);
        self.record_delete(checkout_id, path, remaining, dir_bases);
    }

    pub(super) fn record_rename(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) {
        self.push_claim(
            checkout_id,
            OutboundOp::Rename {
                id,
                from,
                to,
                from_dir,
            },
        );
    }

    pub(super) fn is_blocked(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.claims
            .iter()
            .any(|c| c.checkout_id == checkout_id && c.op.conflicts_with(path, lock))
            || self.rename_hints.iter().any(|h| {
                h.checkout_id == checkout_id
                    && (locks_conflict(&h.from, LockKind::Subtree, path, lock)
                        || locks_conflict(&h.to, LockKind::Subtree, path, lock))
            })
    }

    pub(super) fn has_subtree_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.claims.iter().any(|c| {
            c.checkout_id == checkout_id
                && match &c.op {
                    OutboundOp::Rename { from, to, .. } => from.covers(path) || to.covers(path),
                    OutboundOp::Delete { root, .. } => root.covers(path),
                    OutboundOp::Announce { .. } | OutboundOp::Hashing { .. } => false,
                }
        }) || self.rename_hints.iter().any(|h| {
            h.checkout_id == checkout_id && (h.from.covers(path) || h.to.covers(path))
        })
    }

    pub(super) fn take_claim_by_id(&mut self, id: TransferId) -> ResolvedClaim {
        if id.is_none() {
            return ResolvedClaim::None;
        }
        for (i, claim) in self.claims.iter_mut().enumerate() {
            match &mut claim.op {
                OutboundOp::Rename {
                    id: claim_id,
                    from,
                    to,
                    from_dir,
                } if *claim_id == id => {
                    let resolved = ResolvedClaim::Rename {
                        checkout_id: claim.checkout_id.clone(),
                        from: from.clone(),
                        to: to.clone(),
                        from_dir: from_dir.take(),
                    };
                    self.claims.remove(i);
                    return resolved;
                }
                OutboundOp::Delete {
                    remaining,
                    dir_bases,
                    ..
                } if remaining.contains_key(&id) => {
                    let path = remaining.remove(&id).expect("checked contains_key");
                    let dir_basis = dir_bases.remove(&path);
                    let checkout_id = claim.checkout_id.clone();
                    if remaining.is_empty() {
                        self.claims.remove(i);
                    }
                    return ResolvedClaim::Delete {
                        checkout_id,
                        path,
                        dir_basis,
                    };
                }
                OutboundOp::Announce {
                    id: claim_id, path, ..
                } if *claim_id == id => {
                    let resolved = ResolvedClaim::Announce {
                        checkout_id: claim.checkout_id.clone(),
                        path: path.clone(),
                    };
                    self.claims.remove(i);
                    return resolved;
                }
                _ => {}
            }
        }
        ResolvedClaim::None
    }

    pub(super) fn release_announce_by_id(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> bool {
        self.remove_first(|c| {
            c.checkout_id == checkout_id
                && matches!(
                    &c.op,
                    OutboundOp::Announce { id, path: p, content_hash, .. }
                        if *id == transfer_id && p == path && *content_hash == want_hash
                )
        })
    }

    pub(super) fn clear_all(&mut self) {
        self.claims.clear();
        self.dirty.clear();
        self.rename_hints.clear();
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) {
        self.claims.retain(|c| c.checkout_id != checkout_id);
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.retain(|h| h.checkout_id != checkout_id);
    }

    pub(super) fn clear_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.claims.retain(|c| {
            !(c.checkout_id == checkout_id && c.op.conflicts_with(prefix, LockKind::Subtree))
        });
        self.dirty
            .retain(|(ck, _, p), _| !(ck == checkout_id && prefixes_overlap(prefix, p)));
        self.rename_hints.retain(|h| {
            !(h.checkout_id == checkout_id
                && (prefixes_overlap(prefix, &h.from) || prefixes_overlap(prefix, &h.to)))
        });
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
            .retain(|(ck, _, p), _| !(ck == checkout_id && superseded(p)));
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
    /// `(transfer_id, checkout_id, path, want_hash)` aborted with `missing_hash`
    /// (e.g. the live file changed or vanished before the bulk read). Releases
    /// the matching in-flight announce claim, marks `path` for forced
    /// re-inspection, and pumps any newly unblocked outbound work.
    pub fn on_outbound_fulfill_aborted(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if !self.checkouts.contains_key(checkout_id) {
            return Ok(Vec::new());
        }
        let msgs =
            self.on_outbound_fulfill_aborted_inner(transfer_id, checkout_id, path, want_hash)?;
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        Ok(msgs)
    }

    pub(super) fn on_outbound_fulfill_aborted_inner(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let _ = self
            .outbound
            .release_announce_by_id(transfer_id, checkout_id, path, want_hash);
        let was_recovery = self.note_recovery_op_finished(checkout_id, transfer_id);
        self.outbound
            .mark_dirty(checkout_id, path.clone(), DirtyMode::FORCE_REHASH);
        let mut out = self.pump_outbound_to_pending()?;
        if was_recovery {
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(out)
    }

    pub(super) fn has_inbound_pending(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.pending.values().any(|entry| {
            entry.checkout_id == checkout_id
                && locks_conflict(&entry.path, LockKind::Subtree, path, lock)
        })
    }

    fn is_dirty_blocked(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
        staged: &[StagedAnnounce],
    ) -> bool {
        self.outbound.is_blocked(checkout_id, path, lock)
            || self.has_inbound_pending(checkout_id, path, lock)
            || staged.iter().any(|row| {
                row.checkout_id == checkout_id
                    && locks_conflict(&row.path, announce_lock(row.found.kind()), path, lock)
            })
    }

    pub(super) fn pump_outbound_to_pending(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.pump_outbound()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn pump_and_report(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = self.pump_outbound_to_pending()?;
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(out)
    }

    /// Always drain rename hints BEFORE shallower-first dirty paths so a
    /// same-window `mv old old.bak; mkdir old` records its Rename claim first
    /// and holds recreated paths until the Rename CAS settles.
    pub(super) fn pump_outbound(&mut self) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        self.drain_rename_hints(&mut plan)?;
        self.drain_dirty_paths(&mut plan)?;
        Ok(plan)
    }

    fn drain_rename_hints(&mut self, plan: &mut HashPlan) -> Result<(), SlaveError> {
        let hints = std::mem::take(&mut self.outbound.rename_hints);
        for hint in hints {
            if !self.checkouts.contains_key(&hint.checkout_id) {
                continue;
            }
            let blocked = [&hint.from, &hint.to].iter().any(|p| {
                self.outbound
                    .is_blocked(&hint.checkout_id, p, LockKind::Subtree)
                    || self.has_inbound_pending(&hint.checkout_id, p, LockKind::Subtree)
            });
            if blocked {
                self.outbound.rename_hints.push_back(hint);
                continue;
            }
            plan.send
                .extend(self.dispatch_rename(&hint.checkout_id, hint.from, hint.to)?);
        }
        Ok(())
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

    fn drain_dirty_paths(&mut self, plan: &mut HashPlan) -> Result<(), SlaveError> {
        let mut blocked_dirty = Vec::new();
        let mut staged = Vec::new();
        while let Some((checkout_id, path, mode)) = self.outbound.pop_dirty() {
            if !self.checkouts.contains_key(&checkout_id) {
                continue;
            }
            if self.is_dirty_blocked(&checkout_id, &path, LockKind::Point, &staged) {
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
                Inspected::Ready(found) if mode.force_rehash && found.is_file() => {
                    Inspected::NeedHash(host)
                }
                other => other,
            };
            // Directory announces only need a Point lock so children can pipeline;
            // files, symlinks, hashes, and deletes require a Subtree lock.
            let needs_subtree = !matches!(&inspected, Inspected::Skipped)
                && !matches!(&inspected, Inspected::Ready(m) if m.is_dir());
            if needs_subtree
                && self.is_dirty_blocked(&checkout_id, &path, LockKind::Subtree, &staged)
            {
                blocked_dirty.push((checkout_id, path, mode));
                continue;
            }
            let (step, _) = self.apply_inspected_dirty(
                &checkout_id,
                path,
                mode,
                previous,
                inspected,
                &mut staged,
            )?;
            plan.append(step);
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
            |child, _| {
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
        let id = TransferId(1);
        state.record_announce(id, "src", p("/src/d"), EntryKind::Dir, ContentHash::ZERO);

        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Subtree));
        assert!(state.is_blocked("src", &p("/src"), LockKind::Subtree));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Subtree));

        assert_eq!(
            state.take_claim_by_id(id),
            ResolvedClaim::Announce {
                checkout_id: "src".into(),
                path: p("/src/d"),
            }
        );
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn rename_claim_resolves_on_single_transfer_result() {
        let mut state = OutboundState::new();
        let id = TransferId(7);
        state.record_rename(id, "src", p("/src/a"), p("/src/b"), None);
        assert_eq!(state.rename_count(), 1);
        assert!(state.is_blocked("src", &p("/src/a/child"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/b/child"), LockKind::Point));

        assert_eq!(state.take_claim_by_id(TransferId(99)), ResolvedClaim::None);
        assert_eq!(state.rename_count(), 1);

        assert_eq!(
            state.take_claim_by_id(id),
            ResolvedClaim::Rename {
                checkout_id: "src".into(),
                from: p("/src/a"),
                to: p("/src/b"),
                from_dir: None,
            }
        );
        assert_eq!(state.rename_count(), 0);
        assert!(!state.is_blocked("src", &p("/src/a"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/b"), LockKind::Point));
    }

    #[test]
    fn delete_claim_stays_locked_until_all_remaining_paths_resolve() {
        let mut state = OutboundState::new();
        let (id_a, id_b, id_d) = (TransferId(10), TransferId(11), TransferId(12));
        state.record_delete(
            "src",
            p("/src/d"),
            HashMap::from([
                (id_a, p("/src/d/a")),
                (id_b, p("/src/d/b")),
                (id_d, p("/src/d")),
            ]),
            HashMap::new(),
        );
        assert!(state.is_blocked("src", &p("/src/d/new"), LockKind::Point));

        assert_eq!(
            state.take_claim_by_id(id_a),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/a"),
                dir_basis: None,
            }
        );
        assert!(
            state.is_blocked("src", &p("/src/d/b"), LockKind::Point),
            "remaining deletes under /src/d must keep the subtree locked"
        );

        assert_eq!(
            state.take_claim_by_id(id_b),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/b"),
                dir_basis: None,
            }
        );
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));

        assert_eq!(
            state.take_claim_by_id(id_d),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d"),
                dir_basis: None,
            }
        );
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn release_announce_by_id_matches_exact_id_and_hash_only() {
        let mut state = OutboundState::new();
        let h1 = crate::meta::hash_bytes(b"v1");
        let h2 = crate::meta::hash_bytes(b"v2");
        let id = TransferId(5);
        state.record_announce(id, "src", p("/src/f.txt"), EntryKind::File, h1);

        assert!(!state.release_announce_by_id(TransferId(6), "src", &p("/src/f.txt"), h1));
        assert!(!state.release_announce_by_id(id, "src", &p("/src/f.txt"), h2));
        assert!(state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));

        assert!(state.release_announce_by_id(id, "src", &p("/src/f.txt"), h1));
        assert!(!state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
    }
}
