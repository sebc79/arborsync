//! Shared pending bulk-apply tracking, retry, and verification state machine
//! used by both [`crate::master::Master`] and [`crate::slave::Slave`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Weak};
use std::time::Instant;

use crate::apply::{ActiveJobGuard, ApplyBulkOutcome, BulkJobId, PendingGen, VerifiedContent};
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome,
};

struct ActiveJobEntry {
    id: BulkJobId,
    live: Weak<()>,
}

impl ActiveJobEntry {
    fn is_live(&self) -> bool {
        self.live.strong_count() > 0
    }
}

pub(crate) struct PendingEntry<M> {
    pub entry_gen: PendingGen,
    pub transfer_id: TransferId,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub new: FileMetadata,
    pub extra: M,
    pub retried: bool,
    /// When the last `SignatureRequest` for this row went out. The origin-bytes
    /// wait keeps its original stamp; this clock only gates a re-ask.
    pub asked_at: Instant,
    /// Active off-actor reconstruction jobs currently in flight for this
    /// pending entry. Each job gets a unique non-zero [`BulkJobId`] paired with
    /// an RAII [`ActiveJobGuard`] liveness token from [`BulkApplyTracker::begin_job`],
    /// so dropping the job or its outcome immediately releases its active claim
    /// while live overlapping jobs keep the entry marked active.
    active_jobs: Vec<ActiveJobEntry>,
}

pub(crate) enum FinishDecision<K, M> {
    /// Verified bytes matched the pending entry's hash and announced size.
    /// The entry has been removed from the tracker.
    Commit {
        entry: PendingEntry<M>,
        verified: VerifiedContent,
    },
    /// No matching active pending entry (absent, cancelled job, stale entry
    /// generation, or mismatched transfer/checkout/path/hash) for either
    /// `Ready` or `Failed`. Caller consults its `CompletedTransferCache` via
    /// generation-scoped replay for this exact transfer identity, and otherwise
    /// replies with `UnknownTransfer`.
    NotPending {
        #[allow(dead_code)]
        key: K,
        entry_gen: PendingGen,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
    /// Reconstruction or hash check failed on first try; ask once for whole file.
    Retry(ProtocolMessage),
    /// Terminal failure for a matched pending entry (`SizeMismatch` or `KeepLive`,
    /// never `UnknownTransfer`). The entry has been removed from the tracker.
    Failed {
        entry: PendingEntry<M>,
        failure: TransferFailure,
    },
}

/// Derives the logical isolation scope for keys stored in [`BulkApplyTracker`]
/// (`()` on `Slave`, peer key `[u8; 32]` on `Master`).
pub(crate) trait PendingKeyScope {
    type Scope: Eq + Hash + Clone;

    fn scope(&self) -> Self::Scope;
}

impl PendingKeyScope for TransferId {
    type Scope = ();

    fn scope(&self) -> Self::Scope {}
}

impl PendingKeyScope for ([u8; 32], TransferId) {
    type Scope = [u8; 32];

    fn scope(&self) -> Self::Scope {
        self.0
    }
}

type SlotIndex<K> =
    HashMap<<K as PendingKeyScope>::Scope, HashMap<String, BTreeMap<CanonicalPath, HashSet<K>>>>;

pub(crate) struct BulkApplyTracker<K: PendingKeyScope, M> {
    waiting: HashMap<K, PendingEntry<M>>,
    /// Secondary index `scope -> checkout_id -> path -> keys`, kept in strict
    /// 1-to-1 consistency with `waiting`; empty inner collections are pruned.
    /// The innermost `BTreeMap` enables `O(log P + K log P)` prefix pruning in
    /// [`Self::remove_by_checkout_under`].
    by_slot: SlotIndex<K>,
    /// Secondary index `scope -> keys`, kept in strict 1-to-1 consistency with
    /// `waiting`; empty sets are pruned.
    by_scope: HashMap<K::Scope, HashSet<K>>,
    /// Secondary ordered index `path -> keys` across all scopes/checkouts, kept
    /// in strict 1-to-1 consistency with `waiting`; empty sets are pruned.
    /// Enables `O(log P + K log P)` prefix pruning in [`Self::remove_by_prefix`].
    by_path: BTreeMap<CanonicalPath, HashSet<K>>,
    /// Monotonically increasing allocator for non-zero [`PendingGen`]s across
    /// the lifetime of this tracker (never reset on clear/disconnect),
    /// separating reused `TransferId`s across disconnects, reconnects, or
    /// superseded announcements.
    next_entry_gen: u64,
    /// Monotonically increasing allocator for non-zero [`BulkJobId`]s across
    /// the lifetime of this tracker (never reset on clear/disconnect),
    /// preventing stale job cancellations or completions from colliding with
    /// superseded entries.
    next_job_id: u64,
}

fn unindex_slot_and_scope<K: PendingKeyScope + Eq + Hash>(
    by_slot: &mut SlotIndex<K>,
    by_scope: &mut HashMap<K::Scope, HashSet<K>>,
    key: &K,
    checkout_id: &str,
    path: &CanonicalPath,
) {
    let scope = key.scope();
    if let Some(checkouts) = by_slot.get_mut(&scope) {
        if let Some(paths) = checkouts.get_mut(checkout_id) {
            if let Some(keys) = paths.get_mut(path) {
                keys.remove(key);
                if keys.is_empty() {
                    paths.remove(path);
                }
            }
            if paths.is_empty() {
                checkouts.remove(checkout_id);
            }
        }
        if checkouts.is_empty() {
            by_slot.remove(&scope);
        }
    }
    if let Some(scope_keys) = by_scope.get_mut(&scope) {
        scope_keys.remove(key);
        if scope_keys.is_empty() {
            by_scope.remove(&scope);
        }
    }
}

fn unindex_from<K: PendingKeyScope + Eq + Hash>(
    by_slot: &mut SlotIndex<K>,
    by_scope: &mut HashMap<K::Scope, HashSet<K>>,
    by_path: &mut BTreeMap<CanonicalPath, HashSet<K>>,
    key: &K,
    checkout_id: &str,
    path: &CanonicalPath,
) {
    unindex_slot_and_scope(by_slot, by_scope, key, checkout_id, path);
    if let Some(path_keys) = by_path.get_mut(path) {
        path_keys.remove(key);
        if path_keys.is_empty() {
            by_path.remove(path);
        }
    }
}

impl<K: PendingKeyScope + Eq + Hash + Clone, M> BulkApplyTracker<K, M> {
    pub(crate) fn new() -> Self {
        Self {
            waiting: HashMap::new(),
            by_slot: HashMap::new(),
            by_scope: HashMap::new(),
            by_path: BTreeMap::new(),
            next_entry_gen: 1,
            next_job_id: 1,
        }
    }

    fn index_key(&mut self, key: &K, checkout_id: &str, path: &CanonicalPath) {
        let scope = key.scope();
        let checkouts = self.by_slot.entry(scope.clone()).or_default();
        if !checkouts.contains_key(checkout_id) {
            checkouts.insert(checkout_id.to_owned(), BTreeMap::new());
        }
        checkouts
            .get_mut(checkout_id)
            .expect("inserted checkout")
            .entry(path.clone())
            .or_default()
            .insert(key.clone());
        self.by_scope.entry(scope).or_default().insert(key.clone());
        self.by_path
            .entry(path.clone())
            .or_default()
            .insert(key.clone());
    }

    fn unindex_key(&mut self, key: &K, checkout_id: &str, path: &CanonicalPath) {
        unindex_from(
            &mut self.by_slot,
            &mut self.by_scope,
            &mut self.by_path,
            key,
            checkout_id,
            path,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn track(
        &mut self,
        key: K,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        extra: M,
        now: Instant,
    ) -> PendingGen {
        if let Some(old) = self.waiting.remove(&key) {
            self.unindex_key(&key, &old.checkout_id, &old.path);
        }
        let entry_gen = PendingGen::new(self.next_entry_gen);
        self.next_entry_gen = self
            .next_entry_gen
            .checked_add(1)
            .expect("PendingGen overflow");
        self.index_key(&key, &checkout_id, &path);
        self.waiting.insert(
            key,
            PendingEntry {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                new,
                extra,
                retried: false,
                asked_at: now,
                active_jobs: Vec::new(),
            },
        );
        entry_gen
    }

    pub(crate) fn begin_job(&mut self, key: &K) -> Option<ActiveJobGuard> {
        let entry = self.waiting.get_mut(key)?;
        entry.active_jobs.retain(ActiveJobEntry::is_live);
        let id = BulkJobId::new(self.next_job_id);
        self.next_job_id = self.next_job_id.checked_add(1).expect("BulkJobId overflow");
        let live = Arc::new(());
        entry.active_jobs.push(ActiveJobEntry {
            id,
            live: Arc::downgrade(&live),
        });
        Some(ActiveJobGuard::new(id, entry.entry_gen, live))
    }

    pub(crate) fn cancel_job(&mut self, key: &K, job_id: BulkJobId) -> bool {
        let Some(entry) = self.waiting.get_mut(key) else {
            return false;
        };
        let mut found = false;
        entry.active_jobs.retain(|job| {
            if job.id == job_id {
                found = true;
                false
            } else {
                job.is_live()
            }
        });
        found
    }

    pub(crate) fn prune_dead_jobs(&mut self, key: &K) {
        if let Some(entry) = self.waiting.get_mut(key) {
            entry.active_jobs.retain(ActiveJobEntry::is_live);
        }
    }

    pub(crate) fn has_active_jobs(&self, key: &K) -> bool {
        self.waiting
            .get(key)
            .is_some_and(|entry| entry.active_jobs.iter().any(ActiveJobEntry::is_live))
    }

    #[cfg(test)]
    pub(crate) fn active_job_count(&self, key: &K) -> usize {
        self.waiting.get(key).map_or(0, |entry| {
            entry.active_jobs.iter().filter(|j| j.is_live()).count()
        })
    }

    #[cfg(test)]
    pub(crate) fn total_active_jobs(&self) -> usize {
        self.waiting
            .values()
            .map(|entry| entry.active_jobs.iter().filter(|j| j.is_live()).count())
            .sum()
    }

    pub(crate) fn matching_pending(
        &self,
        key: &K,
        header: &BulkHeader,
    ) -> Option<&PendingEntry<M>> {
        self.waiting.get(key).filter(|entry| {
            entry.transfer_id == header.transfer_id
                && entry.checkout_id == header.checkout_id
                && entry.path == header.path
                && entry.new.content_hash() == header.want_hash
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn matching_active_job(
        &self,
        key: &K,
        entry_gen: PendingGen,
        job_id: BulkJobId,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Option<&PendingEntry<M>> {
        if entry_gen.is_none() || job_id.is_none() {
            return None;
        }
        self.waiting.get(key).filter(|pending| {
            pending.entry_gen == entry_gen
                && pending.transfer_id == transfer_id
                && pending.checkout_id == checkout_id
                && pending.path == *path
                && pending.new.content_hash() == want_hash
                && pending
                    .active_jobs
                    .iter()
                    .any(|job| job.id == job_id && job.is_live())
        })
    }

    pub(crate) fn finish(&mut self, outcome: ApplyBulkOutcome<K>) -> FinishDecision<K, M> {
        let entry_gen = outcome.entry_gen();
        let job_id = outcome.job_id();
        let (key, registration, transfer_id, checkout_id, path, want_hash, verified) =
            outcome.into_parts();

        let Some(pending) = self.matching_active_job(
            &key,
            entry_gen,
            job_id,
            transfer_id,
            &checkout_id,
            &path,
            want_hash,
        ) else {
            return FinishDecision::NotPending {
                key,
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            };
        };
        let retried = pending.retried;

        let decision = match verified {
            Some(verified) => {
                let entry = self.remove(&key).expect("pending");
                let want = entry.new.size();
                let got = verified.len();
                if got != want {
                    FinishDecision::Failed {
                        entry,
                        failure: TransferFailure::SizeMismatch { got, want },
                    }
                } else {
                    FinishDecision::Commit { entry, verified }
                }
            }
            None => {
                if retried {
                    let entry = self.remove(&key).expect("pending");
                    FinishDecision::Failed {
                        entry,
                        failure: TransferFailure::KeepLive,
                    }
                } else {
                    let pending = self.waiting.get_mut(&key).expect("pending");
                    pending
                        .active_jobs
                        .retain(|job| job.id != job_id && job.is_live());
                    pending.retried = true;
                    pending.asked_at = Instant::now();
                    FinishDecision::Retry(ProtocolMessage::SignatureRequest {
                        transfer_id: pending.transfer_id,
                        checkout_id: pending.checkout_id.clone(),
                        path: pending.path.clone(),
                        want_hash: pending.new.content_hash(),
                        signature: Vec::new(),
                    })
                }
            }
        };
        drop(registration);
        decision
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<PendingEntry<M>> {
        let entry = self.waiting.remove(key)?;
        self.unindex_key(key, &entry.checkout_id, &entry.path);
        Some(entry)
    }

    /// Conditionally settle a tracked pending bulk transfer from an inbound
    /// `TransferResult`.
    ///
    /// Only `TransferOutcome::Failed(_)` is a permitted terminal inbound
    /// settlement outcome; `Accepted(_)` and `Rejected(_)` are ignored without
    /// mutating the tracker. The tracked entry's `checkout_id` and `path` must
    /// match before removal so mismatched results never disturb live transfers
    /// or secondary indexes.
    pub(crate) fn settle_matching(
        &mut self,
        key: &K,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<PendingEntry<M>> {
        if !matches!(outcome, TransferOutcome::Failed(_)) {
            return None;
        }
        let matches = self
            .waiting
            .get(key)
            .is_some_and(|entry| entry.checkout_id == checkout_id && entry.path == *path);
        if matches {
            self.remove(key)
        } else {
            None
        }
    }

    pub(crate) fn remove_by_slot(
        &mut self,
        scope: &K::Scope,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Vec<K> {
        let Some(keys) = self.by_slot.get_mut(scope).and_then(|checkouts| {
            let keys = checkouts.get_mut(checkout_id)?.remove(path)?;
            if checkouts.get(checkout_id).is_some_and(BTreeMap::is_empty) {
                checkouts.remove(checkout_id);
            }
            Some(keys)
        }) else {
            return Vec::new();
        };
        if self.by_slot.get(scope).is_some_and(HashMap::is_empty) {
            self.by_slot.remove(scope);
        }
        let mut removed = Vec::with_capacity(keys.len());
        if let Some(scope_keys) = self.by_scope.get_mut(scope) {
            for key in keys {
                scope_keys.remove(&key);
                let entry = self.waiting.remove(&key);
                debug_assert!(entry.is_some());
                removed.push(key);
            }
            if scope_keys.is_empty() {
                self.by_scope.remove(scope);
            }
        } else {
            debug_assert!(keys.is_empty(), "by_slot had keys missing from by_scope");
        }
        if let Some(path_keys) = self.by_path.get_mut(path) {
            for key in &removed {
                path_keys.remove(key);
            }
            if path_keys.is_empty() {
                self.by_path.remove(path);
            }
        } else {
            debug_assert!(removed.is_empty(), "by_slot had keys missing from by_path");
        }
        removed
    }

    pub(crate) fn remove_by_checkout(
        &mut self,
        scope: &K::Scope,
        checkout_id: &str,
    ) -> Vec<(K, PendingEntry<M>)> {
        let Some(paths) = self
            .by_slot
            .get_mut(scope)
            .and_then(|checkouts| checkouts.remove(checkout_id))
        else {
            return Vec::new();
        };
        if self.by_slot.get(scope).is_some_and(HashMap::is_empty) {
            self.by_slot.remove(scope);
        }
        let mut removed = Vec::new();
        if let Some(scope_keys) = self.by_scope.get_mut(scope) {
            for (path, keys) in paths {
                if let Some(path_keys) = self.by_path.get_mut(&path) {
                    for key in &keys {
                        path_keys.remove(key);
                    }
                    if path_keys.is_empty() {
                        self.by_path.remove(&path);
                    }
                } else {
                    debug_assert!(keys.is_empty(), "by_slot had keys missing from by_path");
                }
                for key in keys {
                    scope_keys.remove(&key);
                    let entry = self.waiting.remove(&key);
                    debug_assert!(entry.is_some());
                    if let Some(entry) = entry {
                        removed.push((key, entry));
                    }
                }
            }
            if scope_keys.is_empty() {
                self.by_scope.remove(scope);
            }
        } else {
            debug_assert!(paths.is_empty(), "by_slot had checkout missing from by_scope");
        }
        removed
    }

    pub(crate) fn remove_by_checkout_under(
        &mut self,
        scope: &K::Scope,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Vec<(K, PendingEntry<M>)> {
        if prefix.is_root() {
            return self.remove_by_checkout(scope, checkout_id);
        }
        let Some(checkouts) = self.by_slot.get_mut(scope) else {
            return Vec::new();
        };
        let Some(paths) = checkouts.get_mut(checkout_id) else {
            return Vec::new();
        };
        let exact_keys = paths.remove(prefix);
        let desc_paths = prefix.with_strict_descendant_bounds(|lo, hi| {
            let mut iter = paths.range::<str, _>((lo, hi));
            let Some((first, _)) = iter.next() else {
                return Vec::new();
            };
            let mut keys = vec![first.clone()];
            keys.extend(iter.map(|(k, _)| k.clone()));
            keys
        });
        if exact_keys.is_none() && desc_paths.is_empty() {
            return Vec::new();
        }
        let mut removed_paths: Vec<(CanonicalPath, HashSet<K>)> =
            Vec::with_capacity(usize::from(exact_keys.is_some()) + desc_paths.len());
        if let Some(keys) = exact_keys {
            removed_paths.push((prefix.clone(), keys));
        }
        for desc_path in desc_paths {
            if let Some(keys) = paths.remove(&desc_path) {
                removed_paths.push((desc_path, keys));
            }
        }
        if paths.is_empty() {
            checkouts.remove(checkout_id);
            if checkouts.is_empty() {
                self.by_slot.remove(scope);
            }
        }
        let mut removed = Vec::new();
        let mut scope_keys = self.by_scope.get_mut(scope);
        for (path, keys) in removed_paths {
            if let Some(path_keys) = self.by_path.get_mut(&path) {
                for key in &keys {
                    path_keys.remove(key);
                }
                if path_keys.is_empty() {
                    self.by_path.remove(&path);
                }
            } else {
                debug_assert!(keys.is_empty(), "by_slot had keys missing from by_path");
            }
            for key in keys {
                if let Some(sk) = scope_keys.as_mut() {
                    sk.remove(&key);
                }
                let entry = self.waiting.remove(&key);
                debug_assert!(entry.is_some());
                if let Some(entry) = entry {
                    removed.push((key, entry));
                }
            }
        }
        if self.by_scope.get(scope).is_some_and(HashSet::is_empty) {
            self.by_scope.remove(scope);
        }
        removed
    }

    /// Remove every pending entry across all scopes/checkouts whose path is
    /// covered by `prefix` (`O(log P)` with zero heap allocations when `K = 0`,
    /// `O((K + 1) log P)` for `K` covered paths).
    pub(crate) fn remove_by_prefix(&mut self, prefix: &CanonicalPath) -> Vec<K> {
        if prefix.is_root() {
            let removed: Vec<K> = self.waiting.drain().map(|(k, _)| k).collect();
            self.by_slot.clear();
            self.by_scope.clear();
            self.by_path.clear();
            return removed;
        }
        let exact_keys = self.by_path.remove(prefix);
        let desc_paths = prefix.with_strict_descendant_bounds(|lo, hi| {
            let mut iter = self.by_path.range::<str, _>((lo, hi));
            let Some((first, _)) = iter.next() else {
                return Vec::new();
            };
            let mut keys = vec![first.clone()];
            keys.extend(iter.map(|(k, _)| k.clone()));
            keys
        });
        if exact_keys.is_none() && desc_paths.is_empty() {
            return Vec::new();
        }
        let mut removed = Vec::new();
        let mut drain_keys = |keys: HashSet<K>| {
            for key in keys {
                let entry = self.waiting.remove(&key);
                debug_assert!(entry.is_some());
                if let Some(entry) = entry {
                    unindex_slot_and_scope(
                        &mut self.by_slot,
                        &mut self.by_scope,
                        &key,
                        &entry.checkout_id,
                        &entry.path,
                    );
                }
                removed.push(key);
            }
        };
        if let Some(keys) = exact_keys {
            drain_keys(keys);
        }
        for desc_path in desc_paths {
            if let Some(keys) = self.by_path.remove(&desc_path) {
                drain_keys(keys);
            }
        }
        removed
    }

    pub(crate) fn remove_by_scope(&mut self, scope: &K::Scope) -> Vec<K> {
        self.by_slot.remove(scope);
        let Some(scope_keys) = self.by_scope.remove(scope) else {
            return Vec::new();
        };
        let mut removed = Vec::with_capacity(scope_keys.len());
        for key in scope_keys {
            let entry = self.waiting.remove(&key);
            debug_assert!(entry.is_some());
            if let Some(entry) = entry {
                if let Some(path_keys) = self.by_path.get_mut(&entry.path) {
                    path_keys.remove(&key);
                    if path_keys.is_empty() {
                        self.by_path.remove(&entry.path);
                    }
                } else {
                    debug_assert!(false, "by_scope had key missing from by_path");
                }
            }
            removed.push(key);
        }
        removed
    }

    pub(crate) fn get(&self, key: &K) -> Option<&PendingEntry<M>> {
        self.waiting.get(key)
    }

    pub(crate) fn has_slot(&self, scope: &K::Scope, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.by_slot
            .get(scope)
            .and_then(|checkouts| checkouts.get(checkout_id))
            .is_some_and(|paths| paths.contains_key(path))
    }

    pub(crate) fn slot_keys(
        &self,
        scope: &K::Scope,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> impl Iterator<Item = &K> {
        self.by_slot
            .get(scope)
            .and_then(|checkouts| checkouts.get(checkout_id))
            .and_then(|paths| paths.get(path))
            .into_iter()
            .flat_map(|keys| keys.iter())
    }

    pub(crate) fn touch_asked_at(&mut self, key: &K, now: Instant) -> Option<&PendingEntry<M>> {
        let entry = self.waiting.get_mut(key)?;
        entry.asked_at = now;
        Some(&*entry)
    }

    pub(crate) fn retain(
        &mut self,
        mut keep: impl FnMut(&K, &PendingEntry<M>) -> bool,
    ) -> Vec<K> {
        let mut removed = Vec::new();
        let by_slot = &mut self.by_slot;
        let by_scope = &mut self.by_scope;
        let by_path = &mut self.by_path;
        self.waiting.retain(|key, entry| {
            if keep(key, entry) {
                true
            } else {
                unindex_from(by_slot, by_scope, by_path, key, &entry.checkout_id, &entry.path);
                removed.push(key.clone());
                false
            }
        });
        removed
    }

    pub(crate) fn clear(&mut self) {
        self.waiting.clear();
        self.by_slot.clear();
        self.by_scope.clear();
        self.by_path.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.waiting.len()
    }

    pub(crate) fn has_checkout(&self, scope: &K::Scope, checkout_id: &str) -> bool {
        self.by_slot
            .get(scope)
            .is_some_and(|checkouts| checkouts.contains_key(checkout_id))
    }

    pub(crate) fn len_for_scope(&self, scope: &K::Scope) -> usize {
        self.by_scope.get(scope).map_or(0, HashSet::len)
    }

    pub(crate) fn keys_for_scope(&self, scope: &K::Scope) -> impl Iterator<Item = &K> {
        self.by_scope.get(scope).into_iter().flat_map(HashSet::iter)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &PendingEntry<M>> {
        self.waiting.values()
    }

    #[cfg(test)]
    pub(crate) fn assert_index_invariants(&self)
    where
        K: std::fmt::Debug,
        K::Scope: std::fmt::Debug,
    {
        let mut seen_gens: HashSet<PendingGen> = HashSet::new();
        let mut seen_jobs: HashSet<BulkJobId> = HashSet::new();
        for (key, entry) in &self.waiting {
            assert!(
                !entry.entry_gen.is_none(),
                "waiting key {key:?} holds PendingGen::NONE"
            );
            assert!(
                entry.entry_gen.raw() < self.next_entry_gen,
                "waiting key {key:?} holds out-of-range {:?} >= next_entry_gen {}",
                entry.entry_gen,
                self.next_entry_gen
            );
            assert!(
                seen_gens.insert(entry.entry_gen),
                "duplicate PendingGen {:?} in BulkApplyTracker",
                entry.entry_gen
            );
            for job in &entry.active_jobs {
                let job_id = job.id;
                assert!(
                    job_id.is_assigned(),
                    "waiting key {key:?} holds unassigned BulkJobId(0)"
                );
                assert!(
                    job_id.raw() < self.next_job_id,
                    "waiting key {key:?} holds out-of-range {job_id:?} >= next_job_id {}",
                    self.next_job_id
                );
                assert!(
                    seen_jobs.insert(job_id),
                    "duplicate active BulkJobId {job_id:?} in BulkApplyTracker"
                );
            }
            let scope = key.scope();
            let slot_keys = self
                .by_slot
                .get(&scope)
                .and_then(|checkouts| checkouts.get(&entry.checkout_id))
                .and_then(|paths| paths.get(&entry.path));
            assert!(
                slot_keys.is_some_and(|keys| keys.contains(key)),
                "waiting key {key:?} missing from by_slot for ({scope:?}, {}, {})",
                entry.checkout_id,
                entry.path.as_str()
            );
            let scope_keys = self.by_scope.get(&scope);
            assert!(
                scope_keys.is_some_and(|keys| keys.contains(key)),
                "waiting key {key:?} missing from by_scope for {scope:?}"
            );
            let path_keys = self.by_path.get(&entry.path);
            assert!(
                path_keys.is_some_and(|keys| keys.contains(key)),
                "waiting key {key:?} missing from by_path for {}",
                entry.path.as_str()
            );
        }

        let mut slot_total = 0usize;
        for (scope, checkouts) in &self.by_slot {
            assert!(
                !checkouts.is_empty(),
                "empty checkout map in by_slot for {scope:?}"
            );
            for (checkout_id, paths) in checkouts {
                assert!(
                    !paths.is_empty(),
                    "empty path map in by_slot for ({scope:?}, {checkout_id})"
                );
                for (path, keys) in paths {
                    assert!(
                        !keys.is_empty(),
                        "empty key set in by_slot for ({scope:?}, {checkout_id}, {})",
                        path.as_str()
                    );
                    for key in keys {
                        slot_total += 1;
                        assert_eq!(
                            &key.scope(),
                            scope,
                            "by_slot key {key:?} stored under wrong scope {scope:?}"
                        );
                        let entry = self.waiting.get(key).unwrap_or_else(|| {
                            panic!("by_slot key {key:?} missing from waiting")
                        });
                        assert_eq!(&entry.checkout_id, checkout_id);
                        assert_eq!(&entry.path, path);
                    }
                }
            }
        }
        assert_eq!(
            slot_total,
            self.waiting.len(),
            "by_slot total key count diverged from waiting"
        );

        let mut scope_total = 0usize;
        for (scope, keys) in &self.by_scope {
            assert!(!keys.is_empty(), "empty key set in by_scope for {scope:?}");
            for key in keys {
                scope_total += 1;
                assert_eq!(
                    &key.scope(),
                    scope,
                    "by_scope key {key:?} stored under wrong scope {scope:?}"
                );
                assert!(
                    self.waiting.contains_key(key),
                    "by_scope key {key:?} missing from waiting"
                );
            }
        }
        assert_eq!(
            scope_total,
            self.waiting.len(),
            "by_scope total key count diverged from waiting"
        );

        let mut path_total = 0usize;
        for (path, keys) in &self.by_path {
            assert!(
                !keys.is_empty(),
                "empty key set in by_path for {}",
                path.as_str()
            );
            for key in keys {
                path_total += 1;
                let entry = self
                    .waiting
                    .get(key)
                    .unwrap_or_else(|| panic!("by_path key {key:?} missing from waiting"));
                assert_eq!(
                    &entry.path,
                    path,
                    "by_path key {key:?} stored under wrong path {}",
                    path.as_str()
                );
            }
        }
        assert_eq!(
            path_total,
            self.waiting.len(),
            "by_path total key count diverged from waiting"
        );
    }
}

pub(crate) const DEFAULT_COMPLETED_CACHE_CAP: usize = 1024;

struct CompletedTransfer<R> {
    entry_gen: PendingGen,
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    outcome: R,
}

/// Bounded per-scope FIFO cache of terminal bulk transfer outcomes.
///
/// Replays an exact historical outcome only when the transfer key, checkout,
/// path, and `want_hash` all match a transfer that genuinely reached a
/// terminal decision in the current session/checkout lifetime. Outcome-based
/// replays additionally require matching the pending entry's monotonic
/// [`PendingGen`] via [`Self::lookup_for_gen`], preventing stale outcomes from
/// an earlier disconnected or superseded generation from replaying a newer
/// generation's result.
pub(crate) struct CompletedTransferCache<K: PendingKeyScope, R> {
    per_scope_cap: usize,
    entries: HashMap<K, CompletedTransfer<R>>,
    order: HashMap<K::Scope, VecDeque<K>>,
}

impl<K: PendingKeyScope + Eq + Hash + Clone, R> CompletedTransferCache<K, R> {
    pub(crate) fn new() -> Self {
        Self::with_capacity(DEFAULT_COMPLETED_CACHE_CAP)
    }

    pub(crate) fn with_capacity(per_scope_cap: usize) -> Self {
        Self {
            per_scope_cap,
            entries: HashMap::new(),
            order: HashMap::new(),
        }
    }

    pub(crate) fn record(
        &mut self,
        key: K,
        entry_gen: PendingGen,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        outcome: R,
    ) {
        debug_assert!(
            !entry_gen.is_none(),
            "CompletedTransfer entry_gen must be non-zero"
        );
        if self.per_scope_cap == 0 {
            return;
        }
        let value = CompletedTransfer {
            entry_gen,
            checkout_id,
            path,
            want_hash,
            outcome,
        };
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        let scope = key.scope();
        let queue = self.order.entry(scope).or_default();
        while queue.len() >= self.per_scope_cap {
            if let Some(evicted) = queue.pop_front() {
                let removed = self.entries.remove(&evicted);
                debug_assert!(removed.is_some());
            }
        }
        queue.push_back(key.clone());
        self.entries.insert(key, value);
    }

    pub(crate) fn lookup(
        &self,
        key: &K,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Option<&R> {
        self.entries.get(key).and_then(|entry| {
            (entry.checkout_id == checkout_id
                && entry.path == *path
                && entry.want_hash == want_hash)
                .then_some(&entry.outcome)
        })
    }

    pub(crate) fn lookup_for_gen(
        &self,
        key: &K,
        entry_gen: PendingGen,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Option<&R> {
        if entry_gen.is_none() {
            return None;
        }
        self.entries.get(key).and_then(|entry| {
            (entry.entry_gen == entry_gen
                && entry.checkout_id == checkout_id
                && entry.path == *path
                && entry.want_hash == want_hash)
                .then_some(&entry.outcome)
        })
    }

    pub(crate) fn remove(&mut self, key: &K) {
        if self.entries.remove(key).is_some() {
            let scope = key.scope();
            if let Some(queue) = self.order.get_mut(&scope) {
                queue.retain(|k| k != key);
                if queue.is_empty() {
                    self.order.remove(&scope);
                }
            }
        }
    }

    pub(crate) fn clear_scope(&mut self, scope: &K::Scope) {
        let Some(queue) = self.order.remove(scope) else {
            return;
        };
        for key in queue {
            let removed = self.entries.remove(&key);
            debug_assert!(removed.is_some());
        }
    }

    pub(crate) fn clear_checkout(&mut self, scope: &K::Scope, checkout_id: &str) {
        let Some(queue) = self.order.get_mut(scope) else {
            return;
        };
        let entries = &mut self.entries;
        queue.retain(|key| {
            let matches = entries
                .get(key)
                .is_some_and(|entry| entry.checkout_id == checkout_id);
            if matches {
                entries.remove(key);
                false
            } else {
                true
            }
        });
        if queue.is_empty() {
            self.order.remove(scope);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn len_for_scope(&self, scope: &K::Scope) -> usize {
        self.order.get(scope).map_or(0, VecDeque::len)
    }

    #[cfg(test)]
    pub(crate) fn assert_invariants(&self)
    where
        K: std::fmt::Debug,
        K::Scope: std::fmt::Debug,
    {
        for (key, entry) in &self.entries {
            assert!(
                !entry.entry_gen.is_none(),
                "completed cache key {key:?} holds PendingGen::NONE"
            );
            let scope = key.scope();
            assert!(
                self.order
                    .get(&scope)
                    .is_some_and(|queue| queue.iter().any(|k| k == key)),
                "completed cache key {key:?} missing from order queue for {scope:?}"
            );
        }

        let mut total = 0usize;
        for (scope, queue) in &self.order {
            assert!(
                !queue.is_empty(),
                "empty order queue left in completed cache for {scope:?}"
            );
            assert!(
                queue.len() <= self.per_scope_cap,
                "completed cache scope {scope:?} len {} exceeds cap {}",
                queue.len(),
                self.per_scope_cap
            );
            let mut seen = HashSet::with_capacity(queue.len());
            for key in queue {
                total += 1;
                assert!(
                    seen.insert(key),
                    "duplicate key {key:?} in completed cache order queue for {scope:?}"
                );
                assert_eq!(
                    &key.scope(),
                    scope,
                    "completed cache key {key:?} stored under wrong scope {scope:?}"
                );
                assert!(
                    self.entries.contains_key(key),
                    "completed cache order key {key:?} missing from entries"
                );
            }
        }
        assert_eq!(
            total,
            self.entries.len(),
            "completed cache order total diverged from entries"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::Instant;

    use super::*;
    use crate::apply::{ApplyBulkJob, BulkStage};
    use crate::meta::hash_bytes;
    use crate::protocol::BulkEncoding;

    fn p(s: &str) -> CanonicalPath {
        CanonicalPath::parse(s).unwrap()
    }

    #[test]
    fn tracker_commits_verified_content_matching_hash_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"hello-world";
        let hash = hash_bytes(body);
        let meta = FileMetadata::file(body.len() as u64, 100, 0o100644, hash);
        let id = TransferId(1);

        let mut tracker: BulkApplyTracker<TransferId, u32> = BulkApplyTracker::new();
        tracker.assert_index_invariants();
        tracker.track(id, id, "src".into(), p("/src/a.txt"), meta, 7, Instant::now());
        tracker.assert_index_invariants();

        let header = BulkHeader {
            transfer_id: id,
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        assert!(tracker.matching_pending(&id, &header).is_some());

        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(body).unwrap();
        let verified = stage.finish(hash).unwrap();
        assert_eq!(verified.len(), body.len() as u64);

        let guard = tracker.begin_job(&id).unwrap();
        assert!(tracker.has_active_jobs(&id));
        assert_eq!(tracker.active_job_count(&id), 1);

        match tracker.finish(ApplyBulkOutcome::ready(
            id,
            Some(guard),
            id,
            "src".into(),
            p("/src/a.txt"),
            verified,
            hash,
        )) {
            FinishDecision::Commit { entry, verified } => {
                assert_eq!(entry.extra, 7);
                assert_eq!(verified.read_bytes().unwrap(), body);
            }
            _ => panic!("expected Commit"),
        }
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_rejects_verified_length_mismatch_and_drops_pending() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"hello";
        let hash = hash_bytes(body);
        let bogus_meta = FileMetadata::file(999, 100, 0o100644, hash);
        let id = TransferId(1);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/a.txt"),
            bogus_meta,
            (),
            Instant::now(),
        );
        tracker.assert_index_invariants();

        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(body).unwrap();
        let verified = stage.finish(hash).unwrap();
        let guard = tracker.begin_job(&id).unwrap();

        match tracker.finish(ApplyBulkOutcome::ready(
            id,
            Some(guard),
            id,
            "src".into(),
            p("/src/a.txt"),
            verified,
            hash,
        )) {
            FinishDecision::Failed {
                entry,
                failure: TransferFailure::SizeMismatch { got, want },
            } => {
                assert_eq!(entry.transfer_id, id);
                assert_eq!((got, want), (body.len() as u64, 999));
            }
            _ => panic!("expected SizeMismatch Failed"),
        }
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_passes_want_hash_on_mismatch_and_ignores_stale_failure() {
        let dir = tempfile::tempdir().unwrap();
        let body1 = b"v1";
        let hash1 = hash_bytes(body1);
        let body2 = b"v2-newer";
        let hash2 = hash_bytes(body2);
        let meta2 = FileMetadata::file(body2.len() as u64, 200, 0o100644, hash2);
        let id = TransferId(2);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/a.txt"),
            meta2,
            (),
            Instant::now(),
        );
        tracker.assert_index_invariants();

        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(body1).unwrap();
        let verified1 = stage.finish(hash1).unwrap();

        match tracker.finish(ApplyBulkOutcome::ready(
            id,
            None,
            id,
            "src".into(),
            p("/src/a.txt"),
            verified1,
            hash1,
        )) {
            FinishDecision::NotPending { want_hash, .. } => {
                assert_eq!(want_hash, hash1, "must pass want_hash, not pending hash");
            }
            _ => panic!("expected NotPending"),
        }
        assert_eq!(tracker.len(), 1);

        // Stale failure for hash1 must resolve as NotPending and not consume retry budget for hash2.
        match tracker.finish(ApplyBulkOutcome::failed(
            id,
            None,
            id,
            "src".into(),
            p("/src/a.txt"),
            hash1,
        )) {
            FinishDecision::NotPending {
                key,
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } => {
                assert_eq!(key, id);
                assert!(entry_gen.is_none());
                assert_eq!(transfer_id, id);
                assert_eq!(checkout_id, "src");
                assert_eq!(path, p("/src/a.txt"));
                assert_eq!(want_hash, hash1);
            }
            _ => panic!("expected NotPending"),
        }
        assert!(!tracker.get(&id).unwrap().retried);

        // Real failure for hash2 retries once, then fails with KeepLive.
        let header2 = BulkHeader {
            transfer_id: id,
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash2,
            encoding: BulkEncoding::Whole,
            size: 3,
        };
        let job = ApplyBulkJob::prepare(
            id,
            &header2,
            crate::meta::EntryKind::File,
            crate::meta::RootedTarget::new(
                crate::meta::RootHandle::open(dir.path()).unwrap(),
                p("/a.txt"),
            ),
            false,
        )
        .unwrap()
        .with_registration(tracker.begin_job(&id).unwrap());
        let outcome = job.run_slice(b"bad").unwrap();
        match tracker.finish(outcome) {
            FinishDecision::Retry(ProtocolMessage::SignatureRequest {
                transfer_id,
                want_hash,
                signature,
                ..
            }) => {
                assert_eq!(transfer_id, id);
                assert_eq!(want_hash, hash2);
                assert!(signature.is_empty());
            }
            _ => panic!("expected Retry"),
        }
        assert!(tracker.get(&id).unwrap().retried);
        assert!(!tracker.has_active_jobs(&id));
        tracker.assert_index_invariants();

        let retry_guard = tracker.begin_job(&id).unwrap();
        match tracker.finish(ApplyBulkOutcome::failed(
            id,
            Some(retry_guard),
            id,
            "src".into(),
            p("/src/a.txt"),
            hash2,
        )) {
            FinishDecision::Failed {
                entry,
                failure: TransferFailure::KeepLive,
            } => {
                assert_eq!(entry.transfer_id, id);
            }
            _ => panic!("expected KeepLive"),
        }
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_unmatched_ready_and_failed_both_return_not_pending() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"live-body";
        let hash = hash_bytes(body);
        let other_body = b"other-body";
        let other_hash = hash_bytes(other_body);
        let id = TransferId(10);
        let other_id = TransferId(11);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/a.txt"),
            meta_for(body),
            (),
            Instant::now(),
        );
        tracker.assert_index_invariants();

        let make_verified = |payload: &[u8], expected: ContentHash| {
            let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
            stage.write_all(payload).unwrap();
            stage.finish(expected).unwrap()
        };

        // Test every unmatched case: missing key, wrong transfer_id, wrong checkout_id,
        // wrong path, and wrong want_hash — for BOTH Ready and Failed outcomes.
        let cases: [_; 5] = [
            (other_id, other_id, "src", "/src/a.txt", body.as_slice(), hash),
            (id, other_id, "src", "/src/a.txt", body.as_slice(), hash),
            (id, id, "bak", "/src/a.txt", body.as_slice(), hash),
            (id, id, "src", "/src/other.txt", body.as_slice(), hash),
            (id, id, "src", "/src/a.txt", other_body.as_slice(), other_hash),
        ];

        for (key, tid, ck, path_str, payload, wh) in cases {
            let verified = make_verified(payload, wh);
            let guard = tracker.begin_job(&id);
            match tracker.finish(ApplyBulkOutcome::ready(
                key,
                guard,
                tid,
                ck.into(),
                p(path_str),
                verified,
                wh,
            )) {
                FinishDecision::NotPending {
                    key: got_key,
                    transfer_id: got_tid,
                    checkout_id: got_ck,
                    path: got_path,
                    want_hash: got_hash,
                    ..
                } => {
                    assert_eq!(got_key, key);
                    assert_eq!(got_tid, tid);
                    assert_eq!(got_ck, ck);
                    assert_eq!(got_path, p(path_str));
                    assert_eq!(got_hash, wh);
                }
                _ => panic!("expected NotPending for unmatched Ready"),
            }

            let guard = tracker.begin_job(&id);
            match tracker.finish(ApplyBulkOutcome::failed(
                key,
                guard,
                tid,
                ck.into(),
                p(path_str),
                wh,
            )) {
                FinishDecision::NotPending {
                    key: got_key,
                    transfer_id: got_tid,
                    checkout_id: got_ck,
                    path: got_path,
                    want_hash: got_hash,
                    ..
                } => {
                    assert_eq!(got_key, key);
                    assert_eq!(got_tid, tid);
                    assert_eq!(got_ck, ck);
                    assert_eq!(got_path, p(path_str));
                    assert_eq!(got_hash, wh);
                }
                _ => panic!("expected NotPending for unmatched Failed"),
            }

            // Live pending entry must remain completely undisturbed.
            assert_eq!(tracker.len(), 1);
            assert!(!tracker.get(&id).unwrap().retried);
            assert!(!tracker.has_active_jobs(&id));
            tracker.assert_index_invariants();
        }

        // After the pending entry is removed, both Ready and Failed for its exact
        // identity also return NotPending (carrying the entry's PendingGen for
        // CompletedTransferCache::lookup_for_gen replay).
        let gen1 = tracker.get(&id).unwrap().entry_gen;
        let late_ready_guard = tracker.begin_job(&id).unwrap();
        let late_fail_guard = tracker.begin_job(&id).unwrap();
        assert!(tracker.remove(&id).is_some());
        assert_eq!(tracker.len(), 0);
        let verified = make_verified(body, hash);
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::ready(
                id,
                Some(late_ready_guard),
                id,
                "src".into(),
                p("/src/a.txt"),
                verified,
                hash,
            )),
            FinishDecision::NotPending {
                key,
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } if key == id
                && entry_gen == gen1
                && transfer_id == id
                && checkout_id == "src"
                && path == p("/src/a.txt")
                && want_hash == hash
        ));
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::failed(
                id,
                Some(late_fail_guard),
                id,
                "src".into(),
                p("/src/a.txt"),
                hash,
            )),
            FinishDecision::NotPending {
                key,
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } if key == id
                && entry_gen == gen1
                && transfer_id == id
                && checkout_id == "src"
                && path == p("/src/a.txt")
                && want_hash == hash
        ));
        tracker.assert_index_invariants();
    }

    fn meta_for(body: &[u8]) -> FileMetadata {
        FileMetadata::file(body.len() as u64, 100, 0o100644, hash_bytes(body))
    }

    #[test]
    fn tracker_secondary_indexes_stay_consistent_across_all_mutations() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let peer_c = [0xC3; 32];
        let now = Instant::now();

        let mut tracker: BulkApplyTracker<([u8; 32], TransferId), u32> = BulkApplyTracker::new();
        tracker.assert_index_invariants();

        // Multiple keys on the SAME (scope, checkout_id, path) plus another scope
        // sharing the exact same (checkout_id, path).
        let k_a1 = (peer_a, TransferId(1));
        let k_a2 = (peer_a, TransferId(2));
        let k_a3 = (peer_a, TransferId(3));
        let k_a4 = (peer_a, TransferId(4));
        let k_b1 = (peer_b, TransferId(1));
        let k_b2 = (peer_b, TransferId(2));

        tracker.track(k_a1, k_a1.1, "src".into(), p("/src/shared.txt"), meta_for(b"a1"), 1, now);
        tracker.track(k_a2, k_a2.1, "src".into(), p("/src/shared.txt"), meta_for(b"a2"), 2, now);
        tracker.track(k_a3, k_a3.1, "src".into(), p("/src/other.txt"), meta_for(b"a3"), 3, now);
        tracker.track(k_a4, k_a4.1, "alt".into(), p("/src/shared.txt"), meta_for(b"a4"), 4, now);
        tracker.track(k_b1, k_b1.1, "src".into(), p("/src/shared.txt"), meta_for(b"b1"), 5, now);
        tracker.track(k_b2, k_b2.1, "src".into(), p("/src/dir/child.txt"), meta_for(b"b2"), 6, now);
        tracker.assert_index_invariants();

        assert_eq!(tracker.len(), 6);
        assert_eq!(tracker.len_for_scope(&peer_a), 4);
        assert_eq!(tracker.len_for_scope(&peer_b), 2);
        assert_eq!(tracker.len_for_scope(&peer_c), 0);

        let a_keys: HashSet<_> = tracker.keys_for_scope(&peer_a).copied().collect();
        assert_eq!(a_keys, HashSet::from([k_a1, k_a2, k_a3, k_a4]));
        let b_keys: HashSet<_> = tracker.keys_for_scope(&peer_b).copied().collect();
        assert_eq!(b_keys, HashSet::from([k_b1, k_b2]));
        assert_eq!(tracker.keys_for_scope(&peer_c).count(), 0);

        // remove_by_slot on a missing scope / checkout / path is a no-op.
        assert!(tracker.remove_by_slot(&peer_c, "src", &p("/src/shared.txt")).is_empty());
        assert!(tracker.remove_by_slot(&peer_a, "nope", &p("/src/shared.txt")).is_empty());
        assert!(tracker.remove_by_slot(&peer_a, "src", &p("/src/nope.txt")).is_empty());
        tracker.assert_index_invariants();

        // remove_by_slot removes BOTH keys on (peer_a, "src", "/src/shared.txt"),
        // leaving peer_b's entry at the exact same ("src", "/src/shared.txt") and
        // peer_a's other checkouts/paths untouched.
        let removed_slot: HashSet<_> = tracker
            .remove_by_slot(&peer_a, "src", &p("/src/shared.txt"))
            .into_iter()
            .collect();
        assert_eq!(removed_slot, HashSet::from([k_a1, k_a2]));
        assert!(tracker.get(&k_a1).is_none());
        assert!(tracker.get(&k_a2).is_none());
        assert!(tracker.get(&k_a3).is_some());
        assert!(tracker.get(&k_a4).is_some());
        assert!(tracker.get(&k_b1).is_some());
        assert_eq!(tracker.len_for_scope(&peer_a), 2);
        tracker.assert_index_invariants();

        // Overwriting an existing key moves it cleanly from old slot to new slot
        // and prunes the old empty path/checkout entries.
        tracker.track(
            k_a3,
            k_a3.1,
            "moved".into(),
            p("/src/sub/relocated.txt"),
            meta_for(b"a3-moved"),
            30,
            now,
        );
        tracker.assert_index_invariants();
        assert!(tracker.remove_by_slot(&peer_a, "src", &p("/src/other.txt")).is_empty());
        assert_eq!(tracker.get(&k_a3).unwrap().extra, 30);

        // Overwriting the same key in place on the same slot stays consistent.
        tracker.track(
            k_a3,
            k_a3.1,
            "moved".into(),
            p("/src/sub/relocated.txt"),
            meta_for(b"a3-v2"),
            31,
            now,
        );
        tracker.assert_index_invariants();
        assert_eq!(tracker.get(&k_a3).unwrap().extra, 31);

        // touch_asked_at updates only asked_at without disturbing indexes.
        let later = now + std::time::Duration::from_secs(10);
        assert_eq!(tracker.touch_asked_at(&k_a3, later).unwrap().asked_at, later);
        tracker.assert_index_invariants();

        // remove_by_checkout_under removes only matching prefix in that (scope, checkout).
        let k_a5 = (peer_a, TransferId(5));
        tracker.track(k_a5, k_a5.1, "moved".into(), p("/src/outside.txt"), meta_for(b"a5"), 50, now);
        tracker.assert_index_invariants();
        let under = tracker.remove_by_checkout_under(&peer_a, "moved", &p("/src/sub"));
        assert_eq!(under.len(), 1);
        assert_eq!(under[0].0, k_a3);
        assert!(tracker.get(&k_a5).is_some());
        assert!(tracker.get(&k_b2).is_some());
        tracker.assert_index_invariants();

        // remove_by_checkout removes only that checkout for that scope.
        let ck_removed = tracker.remove_by_checkout(&peer_a, "moved");
        assert_eq!(ck_removed.len(), 1);
        assert_eq!(ck_removed[0].0, k_a5);
        assert!(tracker.get(&k_a4).is_some());
        tracker.assert_index_invariants();

        // remove_by_scope drops all remaining keys for peer_a and prunes peer_a completely,
        // leaving peer_b untouched.
        let scope_removed = tracker.remove_by_scope(&peer_a);
        assert_eq!(scope_removed, vec![k_a4]);
        assert_eq!(tracker.len_for_scope(&peer_a), 0);
        assert_eq!(tracker.len_for_scope(&peer_b), 2);
        assert!(tracker.remove_by_scope(&peer_a).is_empty());
        tracker.assert_index_invariants();

        // retain removes un-retained keys from waiting + secondary indexes and returns them.
        let retained_dropped = tracker.retain(|_, entry| !p("/src/dir").covers(&entry.path));
        assert_eq!(retained_dropped, vec![k_b2]);
        assert!(tracker.get(&k_b2).is_none());
        assert!(tracker.get(&k_b1).is_some());
        tracker.assert_index_invariants();

        // finish (Commit / Retry / SizeMismatch / KeepLive) on scoped keys maintains invariants.
        let dir = tempfile::tempdir().unwrap();
        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(b"b1").unwrap();
        let verified_b1 = stage.finish(hash_bytes(b"b1")).unwrap();
        let b1_guard = tracker.begin_job(&k_b1).unwrap();
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::ready(
                k_b1,
                Some(b1_guard),
                k_b1.1,
                "src".into(),
                p("/src/shared.txt"),
                verified_b1,
                hash_bytes(b"b1"),
            )),
            FinishDecision::Commit { .. }
        ));
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();

        // Seed two more entries and test remove + clear.
        let k_c1 = (peer_c, TransferId(10));
        let k_c2 = (peer_c, TransferId(11));
        tracker.track(k_c1, k_c1.1, "src".into(), p("/src/one.txt"), meta_for(b"1"), 1, now);
        tracker.track(k_c2, k_c2.1, "src".into(), p("/src/two.txt"), meta_for(b"2"), 2, now);
        tracker.assert_index_invariants();
        assert!(tracker.remove(&k_c1).is_some());
        tracker.assert_index_invariants();
        tracker.clear();
        assert_eq!(tracker.len(), 0);
        assert_eq!(tracker.len_for_scope(&peer_c), 0);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_settle_matching_validates_key_checkout_path_and_outcome() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let peer_c = [0xC3; 32];
        let now = Instant::now();
        let id1 = TransferId(1);
        let meta_a = meta_for(b"alpha");
        let meta_b = meta_for(b"beta");

        let mut tracker: BulkApplyTracker<([u8; 32], TransferId), u32> = BulkApplyTracker::new();
        tracker.track(
            (peer_a, id1),
            id1,
            "src".into(),
            p("/src/x"),
            meta_a.clone(),
            42,
            now,
        );
        tracker.track(
            (peer_b, id1),
            id1,
            "src".into(),
            p("/src/x"),
            meta_b,
            99,
            now,
        );
        tracker.assert_index_invariants();

        let failed = TransferOutcome::Failed(TransferFailure::MissingHash);

        // Wrong path must not remove or drift indexes.
        assert!(
            tracker
                .settle_matching(&(peer_a, id1), "src", &p("/src/other"), &failed)
                .is_none()
        );
        assert_eq!(tracker.len(), 2);
        tracker.assert_index_invariants();

        // Wrong checkout must not remove or drift indexes.
        assert!(
            tracker
                .settle_matching(&(peer_a, id1), "bak", &p("/src/x"), &failed)
                .is_none()
        );
        assert_eq!(tracker.len(), 2);
        tracker.assert_index_invariants();

        // Unknown transfer id and unknown scope must not remove or drift indexes.
        assert!(
            tracker
                .settle_matching(&(peer_a, TransferId(999)), "src", &p("/src/x"), &failed)
                .is_none()
        );
        assert!(
            tracker
                .settle_matching(&(peer_c, id1), "src", &p("/src/x"), &failed)
                .is_none()
        );
        assert_eq!(tracker.len(), 2);
        tracker.assert_index_invariants();

        // Disallowed outcomes (Accepted / Rejected) must not remove even with exact identity.
        for disallowed in [
            TransferOutcome::Accepted(None),
            TransferOutcome::Accepted(Some(crate::merkle::file_node(&meta_a))),
            TransferOutcome::Rejected(None),
            TransferOutcome::Rejected(Some(meta_a.clone())),
        ] {
            assert!(
                tracker
                    .settle_matching(&(peer_a, id1), "src", &p("/src/x"), &disallowed)
                    .is_none()
            );
            assert_eq!(tracker.len(), 2);
            assert!(tracker.get(&(peer_a, id1)).is_some());
            tracker.assert_index_invariants();
        }

        // Exact (key, checkout_id, path, Failed(_)) settles and removes only that entry.
        let settled = tracker
            .settle_matching(&(peer_a, id1), "src", &p("/src/x"), &failed)
            .expect("matching Failed should settle");
        assert_eq!(settled.transfer_id, id1);
        assert_eq!(settled.checkout_id, "src");
        assert_eq!(settled.path, p("/src/x"));
        assert_eq!(settled.extra, 42);
        assert!(tracker.get(&(peer_a, id1)).is_none());
        assert_eq!(tracker.len_for_scope(&peer_a), 0);
        assert!(tracker.get(&(peer_b, id1)).is_some());
        assert_eq!(tracker.len(), 1);
        tracker.assert_index_invariants();

        // Duplicate settlement for the already-settled entry returns None cleanly.
        assert!(
            tracker
                .settle_matching(&(peer_a, id1), "src", &p("/src/x"), &failed)
                .is_none()
        );
        assert_eq!(tracker.len(), 1);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_matching_pending_requires_matching_checkout_path_and_hash() {
        let body = b"exact-payload";
        let hash = hash_bytes(body);
        let id = TransferId(7);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/x.txt"),
            meta_for(body),
            (),
            Instant::now(),
        );
        tracker.assert_index_invariants();

        let exact = BulkHeader {
            transfer_id: id,
            path: p("/src/x.txt"),
            checkout_id: "src".into(),
            want_hash: hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        assert!(tracker.matching_pending(&id, &exact).is_some());

        // Same transfer_id and want_hash, wrong checkout_id -> must NOT match.
        let wrong_checkout = BulkHeader {
            checkout_id: "bak".into(),
            ..exact.clone()
        };
        assert!(tracker.matching_pending(&id, &wrong_checkout).is_none());

        // Same transfer_id and want_hash, wrong path -> must NOT match.
        let wrong_path = BulkHeader {
            path: p("/src/other.txt"),
            ..exact.clone()
        };
        assert!(tracker.matching_pending(&id, &wrong_path).is_none());

        // Same transfer_id, checkout_id, and path, wrong want_hash -> must NOT match.
        let wrong_hash = BulkHeader {
            want_hash: hash_bytes(b"different"),
            ..exact.clone()
        };
        assert!(tracker.matching_pending(&id, &wrong_hash).is_none());

        // Mismatched header transfer_id for live key -> must NOT match.
        let wrong_tid = BulkHeader {
            transfer_id: TransferId(8),
            ..exact
        };
        assert!(tracker.matching_pending(&id, &wrong_tid).is_none());

        assert_eq!(tracker.len(), 1);
        tracker.assert_index_invariants();
    }

    #[test]
    fn completed_cache_replays_exact_match_and_rejects_mismatches() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let h1 = hash_bytes(b"payload-1");
        let h2 = hash_bytes(b"payload-2");
        let k1 = (peer_a, TransferId(1));

        let mut cache: CompletedTransferCache<([u8; 32], TransferId), &'static str> =
            CompletedTransferCache::with_capacity(4);
        cache.assert_invariants();

        let g1 = PendingGen::new(1);
        let g2 = PendingGen::new(2);
        cache.record(k1, g1, "src".into(), p("/src/x.txt"), h1, "accepted-v1");
        cache.assert_invariants();
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.len_for_scope(&peer_a), 1);

        // Exact identity matches (both session-scoped lookup and generation-scoped lookup_for_gen).
        assert_eq!(
            cache.lookup(&k1, "src", &p("/src/x.txt"), h1),
            Some(&"accepted-v1")
        );
        assert_eq!(
            cache.lookup_for_gen(&k1, g1, "src", &p("/src/x.txt"), h1),
            Some(&"accepted-v1")
        );
        assert_eq!(
            cache.lookup_for_gen(&k1, g2, "src", &p("/src/x.txt"), h1),
            None
        );
        assert_eq!(
            cache.lookup_for_gen(&k1, PendingGen::NONE, "src", &p("/src/x.txt"), h1),
            None
        );

        // Mismatched checkout_id, path, want_hash, transfer_id, or peer must miss.
        assert_eq!(cache.lookup(&k1, "bak", &p("/src/x.txt"), h1), None);
        assert_eq!(cache.lookup(&k1, "src", &p("/src/other.txt"), h1), None);
        assert_eq!(cache.lookup(&k1, "src", &p("/src/x.txt"), h2), None);
        assert_eq!(
            cache.lookup(&(peer_a, TransferId(2)), "src", &p("/src/x.txt"), h1),
            None
        );
        assert_eq!(
            cache.lookup(&(peer_b, TransferId(1)), "src", &p("/src/x.txt"), h1),
            None
        );

        // Updating an existing key replaces in place without duplicating queue entries.
        cache.record(k1, g2, "src".into(), p("/src/x.txt"), h2, "accepted-v2");
        cache.assert_invariants();
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.len_for_scope(&peer_a), 1);
        assert_eq!(cache.lookup(&k1, "src", &p("/src/x.txt"), h1), None);
        assert_eq!(
            cache.lookup(&k1, "src", &p("/src/x.txt"), h2),
            Some(&"accepted-v2")
        );
        assert_eq!(
            cache.lookup_for_gen(&k1, g1, "src", &p("/src/x.txt"), h2),
            None
        );
        assert_eq!(
            cache.lookup_for_gen(&k1, g2, "src", &p("/src/x.txt"), h2),
            Some(&"accepted-v2")
        );

        // Removing a single key cleans both entries and order and prunes empty scope.
        cache.remove(&k1);
        cache.assert_invariants();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.len_for_scope(&peer_a), 0);
        assert_eq!(cache.lookup(&k1, "src", &p("/src/x.txt"), h2), None);
    }

    #[test]
    fn completed_cache_enforces_per_scope_fifo_eviction_and_zero_cap() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let h = hash_bytes(b"same");

        let mut zero: CompletedTransferCache<TransferId, u32> =
            CompletedTransferCache::with_capacity(0);
        zero.record(TransferId(1), PendingGen::new(1), "src".into(), p("/src/a"), h, 1);
        assert_eq!(zero.len(), 0);
        assert_eq!(zero.lookup(&TransferId(1), "src", &p("/src/a"), h), None);
        zero.assert_invariants();

        let mut cache: CompletedTransferCache<([u8; 32], TransferId), u64> =
            CompletedTransferCache::with_capacity(3);
        cache.record(
            (peer_b, TransferId(99)),
            PendingGen::new(99),
            "bak".into(),
            p("/bak/keep"),
            h,
            99,
        );
        for i in 1..=5u64 {
            cache.record(
                (peer_a, TransferId(i)),
                PendingGen::new(i),
                "src".into(),
                p("/src/f"),
                h,
                i,
            );
            cache.assert_invariants();
        }
        assert_eq!(cache.len_for_scope(&peer_a), 3);
        assert_eq!(cache.len_for_scope(&peer_b), 1);
        assert_eq!(cache.len(), 4);

        // Oldest two entries (1, 2) evicted from peer_a; 3, 4, 5 retained.
        for evicted in 1..=2u64 {
            assert_eq!(
                cache.lookup(&(peer_a, TransferId(evicted)), "src", &p("/src/f"), h),
                None
            );
        }
        for kept in 3..=5u64 {
            assert_eq!(
                cache.lookup(&(peer_a, TransferId(kept)), "src", &p("/src/f"), h),
                Some(&kept)
            );
        }
        // Peer B's scope is unaffected by peer A's evictions.
        assert_eq!(
            cache.lookup(&(peer_b, TransferId(99)), "bak", &p("/bak/keep"), h),
            Some(&99)
        );
    }

    #[test]
    fn completed_cache_clear_scope_and_clear_checkout_are_isolated() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let h = hash_bytes(b"body");

        let mut cache: CompletedTransferCache<([u8; 32], TransferId), &'static str> =
            CompletedTransferCache::with_capacity(8);
        cache.record(
            (peer_a, TransferId(1)),
            PendingGen::new(1),
            "src".into(),
            p("/src/a"),
            h,
            "a-src-1",
        );
        cache.record(
            (peer_a, TransferId(2)),
            PendingGen::new(2),
            "src".into(),
            p("/src/b"),
            h,
            "a-src-2",
        );
        cache.record(
            (peer_a, TransferId(3)),
            PendingGen::new(3),
            "docs".into(),
            p("/docs/c"),
            h,
            "a-docs-3",
        );
        cache.record(
            (peer_b, TransferId(1)),
            PendingGen::new(4),
            "src".into(),
            p("/src/a"),
            h,
            "b-src-1",
        );
        cache.record(
            (peer_b, TransferId(2)),
            PendingGen::new(5),
            "bak".into(),
            p("/bak/d"),
            h,
            "b-bak-2",
        );
        cache.assert_invariants();

        // clear_checkout removes only (peer_a, "src"), preserving peer_a's "docs" and peer_b's "src".
        cache.clear_checkout(&peer_a, "src");
        cache.assert_invariants();
        assert_eq!(cache.lookup(&(peer_a, TransferId(1)), "src", &p("/src/a"), h), None);
        assert_eq!(cache.lookup(&(peer_a, TransferId(2)), "src", &p("/src/b"), h), None);
        assert_eq!(
            cache.lookup(&(peer_a, TransferId(3)), "docs", &p("/docs/c"), h),
            Some(&"a-docs-3")
        );
        assert_eq!(
            cache.lookup(&(peer_b, TransferId(1)), "src", &p("/src/a"), h),
            Some(&"b-src-1")
        );

        // Removing peer_a's last checkout prunes peer_a's scope cleanly.
        cache.clear_checkout(&peer_a, "docs");
        cache.assert_invariants();
        assert_eq!(cache.len_for_scope(&peer_a), 0);
        assert_eq!(cache.len_for_scope(&peer_b), 2);

        // clear_scope removes all entries for peer_b cleanly.
        cache.clear_scope(&peer_b);
        cache.assert_invariants();
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.len_for_scope(&peer_b), 0);
    }

    #[test]
    fn tracker_prefix_removals_isolate_ascii_adjacent_siblings_and_preserve_invariants() {
        let peer_a = [0xA1; 32];
        let peer_b = [0xB2; 32];
        let now = Instant::now();

        let mut tracker: BulkApplyTracker<([u8; 32], TransferId), u32> = BulkApplyTracker::new();
        let seed_paths = [
            (peer_a, "src", 1, "/src/a"),
            (peer_a, "src", 2, "/src/a-1"),
            (peer_a, "src", 3, "/src/a.txt"),
            (peer_a, "src", 4, "/src/a/child"),
            (peer_a, "src", 5, "/src/a/deep/leaf"),
            (peer_a, "src", 6, "/src/a0"),
            (peer_a, "src", 7, "/src/ab"),
            (peer_a, "alt", 8, "/src/a/child"),
            (peer_b, "src", 1, "/src/a"),
            (peer_b, "src", 2, "/src/a/child"),
            (peer_b, "src", 3, "/src/a-1"),
            (peer_b, "src", 4, "/src/a.txt"),
            (peer_b, "src", 5, "/src/a0"),
        ];
        for (peer, ck, tid, path) in seed_paths {
            let key = (peer, TransferId(tid));
            tracker.track(
                key,
                TransferId(tid),
                ck.into(),
                p(path),
                meta_for(path.as_bytes()),
                tid as u32,
                now,
            );
        }
        tracker.assert_index_invariants();
        assert_eq!(tracker.len(), seed_paths.len());

        // K = 0 fast path on non-matching path leaves everything untouched.
        assert!(
            tracker
                .remove_by_checkout_under(&peer_a, "src", &p("/src/nonexistent"))
                .is_empty()
        );
        assert!(tracker.remove_by_prefix(&p("/src/nonexistent")).is_empty());
        assert_eq!(tracker.len(), seed_paths.len());
        tracker.assert_index_invariants();

        // `remove_by_checkout_under` removes ONLY (peer_a, "src") entries covered by `/src/a`.
        let removed_ck: HashSet<_> = tracker
            .remove_by_checkout_under(&peer_a, "src", &p("/src/a"))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            removed_ck,
            HashSet::from([
                (peer_a, TransferId(1)),
                (peer_a, TransferId(4)),
                (peer_a, TransferId(5)),
            ])
        );
        // ASCII-adjacent siblings on (peer_a, "src") and matching paths on other checkouts/peers survive.
        for surviving in [
            (peer_a, TransferId(2)),
            (peer_a, TransferId(3)),
            (peer_a, TransferId(6)),
            (peer_a, TransferId(7)),
            (peer_a, TransferId(8)),
            (peer_b, TransferId(1)),
            (peer_b, TransferId(2)),
            (peer_b, TransferId(3)),
            (peer_b, TransferId(4)),
            (peer_b, TransferId(5)),
        ] {
            assert!(tracker.get(&surviving).is_some(), "expected {surviving:?} to survive");
        }
        tracker.assert_index_invariants();

        // `remove_by_prefix("/src/a")` removes remaining `/src/a` and `/src/a/child`
        // across ALL peers/checkouts while preserving ASCII-adjacent siblings everywhere.
        let removed_all: HashSet<_> = tracker
            .remove_by_prefix(&p("/src/a"))
            .into_iter()
            .collect();
        assert_eq!(
            removed_all,
            HashSet::from([
                (peer_a, TransferId(8)),
                (peer_b, TransferId(1)),
                (peer_b, TransferId(2)),
            ])
        );
        for surviving in [
            (peer_a, TransferId(2)),
            (peer_a, TransferId(3)),
            (peer_a, TransferId(6)),
            (peer_a, TransferId(7)),
            (peer_b, TransferId(3)),
            (peer_b, TransferId(4)),
            (peer_b, TransferId(5)),
        ] {
            assert!(
                tracker.get(&surviving).is_some(),
                "expected ASCII sibling {surviving:?} to survive remove_by_prefix"
            );
        }
        tracker.assert_index_invariants();

        // `remove_by_checkout_under` with root `/` clears just that checkout.
        let root_ck = tracker.remove_by_checkout_under(&peer_b, "src", &CanonicalPath::root());
        assert_eq!(root_ck.len(), 3);
        assert_eq!(tracker.len_for_scope(&peer_b), 0);
        assert_eq!(tracker.len_for_scope(&peer_a), 4);
        tracker.assert_index_invariants();

        // `remove_by_prefix("/")` clears every remaining entry cleanly.
        let root_all = tracker.remove_by_prefix(&CanonicalPath::root());
        assert_eq!(root_all.len(), 4);
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_remove_by_prefix_and_checkout_under_scale_near_linearly() {
        use std::time::Duration;

        fn bench(n: usize) -> Duration {
            let peer = [0xA1; 32];
            let now = Instant::now();
            let mut tracker: BulkApplyTracker<([u8; 32], TransferId), ()> = BulkApplyTracker::new();
            let pending_paths: Vec<CanonicalPath> = (0..n)
                .map(|i| p(&format!("/src/pending/d{:02}/f{:05}.txt", i / 100, i)))
                .collect();
            let delete_paths: Vec<CanonicalPath> = (0..n)
                .map(|i| p(&format!("/src/deleted/d{:02}/g{:05}.txt", i / 100, i)))
                .collect();

            for (i, path) in pending_paths.iter().enumerate() {
                let tid = TransferId((i as u64) + 1);
                tracker.track((peer, tid), tid, "src".into(), path.clone(), meta_for(b"x"), (), now);
            }

            let start = Instant::now();
            // N cross-scope and checkout-scoped prefix drops while N unrelated transfers are pending.
            for path in &delete_paths {
                assert!(tracker.remove_by_prefix(path).is_empty());
                assert!(tracker.remove_by_checkout_under(&peer, "src", path).is_empty());
            }
            // Also drop half of the live pending transfers by exact path via `remove_by_prefix`.
            for path in &pending_paths[..n / 2] {
                assert_eq!(tracker.remove_by_prefix(path).len(), 1);
            }
            let elapsed = start.elapsed();

            assert_eq!(tracker.len(), n - n / 2);
            tracker.assert_index_invariants();
            elapsed
        }

        let _ = bench(200);
        // 8x input growth: O(N²) would be ~64x; O(N log N) is ~10x.
        let t_small = bench(500);
        let t_large = bench(4_000);
        let ratio = t_large.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
        eprintln!(
            "bulk tracker prefix drop scaling: n=500 {t_small:?}, n=4000 {t_large:?}, ratio={ratio:.2}x"
        );
        assert!(
            t_large < Duration::from_secs(2),
            "4,000 prefix drops took too long: {t_large:?}"
        );
        assert!(
            ratio < 32.0,
            "expected near-linear O(N log N) scaling (8x input -> ~10x, well below 64x quadratic): n=500 {t_small:?}, n=4000 {t_large:?}, ratio={ratio:.2}x"
        );
    }

    #[test]
    fn tracker_per_job_active_accounting_is_idempotent_and_isolated_across_overlap_retry_and_replace()
    {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let peer = [0xA1; 32];
        let key = (peer, TransferId(1));
        let body_v1 = b"version-one";
        let hash_v1 = hash_bytes(body_v1);
        let body_v2 = b"version-two-replacement";
        let hash_v2 = hash_bytes(body_v2);

        let mut tracker: BulkApplyTracker<([u8; 32], TransferId), u32> = BulkApplyTracker::new();
        assert!(tracker.begin_job(&key).is_none());
        assert!(!tracker.has_active_jobs(&key));
        assert!(!tracker.cancel_job(&key, BulkJobId::UNASSIGNED));

        let gen1 = tracker.track(
            key,
            TransferId(1),
            "src".into(),
            p("/src/x.txt"),
            meta_for(body_v1),
            1,
            now,
        );
        assert!(!gen1.is_none());
        assert!(!tracker.has_active_jobs(&key));
        assert_eq!(tracker.active_job_count(&key), 0);

        // 1. Overlapping jobs get distinct non-zero BulkJobIds; cancel_job is idempotent.
        let g1 = tracker.begin_job(&key).unwrap();
        let g2 = tracker.begin_job(&key).unwrap();
        let g3 = tracker.begin_job(&key).unwrap();
        let (j1, j2, j3) = (g1.id(), g2.id(), g3.id());
        assert!(j1.is_assigned() && j2.is_assigned() && j3.is_assigned());
        assert_eq!(g1.entry_gen(), gen1);
        assert_eq!(g2.entry_gen(), gen1);
        assert_eq!(g3.entry_gen(), gen1);
        assert_ne!(j1, j2);
        assert_ne!(j2, j3);
        assert_ne!(j1, j3);
        assert!(tracker.has_active_jobs(&key));
        assert_eq!(tracker.active_job_count(&key), 3);
        tracker.assert_index_invariants();

        // Cancelling j1 twice removes only j1 once; j2 and j3 remain active.
        assert!(tracker.cancel_job(&key, j1));
        assert_eq!(tracker.active_job_count(&key), 2);
        assert!(!tracker.cancel_job(&key, j1));
        assert_eq!(tracker.active_job_count(&key), 2);
        assert!(tracker.has_active_jobs(&key));
        tracker.assert_index_invariants();

        // Finishing the already-cancelled j1 (even with matching metadata/gen) MUST return
        // NotPending without consuming retry budget or touching j2/j3!
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::failed(
                key,
                Some(g1),
                TransferId(1),
                "src".into(),
                p("/src/x.txt"),
                hash_v1,
            )),
            FinishDecision::NotPending { entry_gen, .. } if entry_gen == gen1
        ));
        assert!(!tracker.get(&key).unwrap().retried);
        assert_eq!(tracker.active_job_count(&key), 2);
        tracker.assert_index_invariants();

        // 2. Unmatched outcome (wrong want_hash) returns NotPending without touching retried or j2/j3.
        let g_bad = tracker.begin_job(&key).unwrap();
        assert_eq!(tracker.active_job_count(&key), 3);
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::failed(
                key,
                Some(g_bad),
                TransferId(1),
                "src".into(),
                p("/src/x.txt"),
                hash_v2,
            )),
            FinishDecision::NotPending { entry_gen, .. } if entry_gen == gen1
        ));
        assert!(!tracker.get(&key).unwrap().retried);
        assert_eq!(tracker.active_job_count(&key), 2);
        tracker.assert_index_invariants();

        // 3. Job 2 fails with Retry -> removes ONLY j2, leaving j3 registered.
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::failed(
                key,
                Some(g2),
                TransferId(1),
                "src".into(),
                p("/src/x.txt"),
                hash_v1,
            )),
            FinishDecision::Retry(_)
        ));
        assert!(tracker.get(&key).unwrap().retried);
        assert!(tracker.has_active_jobs(&key));
        assert_eq!(tracker.active_job_count(&key), 1);
        assert!(!tracker.cancel_job(&key, j2));
        tracker.assert_index_invariants();

        // 4. Replacing the exact same key allocates a fresh PendingGen and resets active_jobs;
        //    stale cancel_job(j3) and stale finish(g3) never affect the new entry!
        let gen2 = tracker.track(
            key,
            TransferId(1),
            "src".into(),
            p("/src/x.txt"),
            meta_for(body_v2),
            2,
            now,
        );
        assert_ne!(gen1, gen2);
        assert!(!tracker.has_active_jobs(&key));
        let g_new = tracker.begin_job(&key).unwrap();
        assert_eq!(g_new.entry_gen(), gen2);
        assert_ne!(g_new.id(), j3);
        assert_eq!(tracker.active_job_count(&key), 1);
        assert!(!tracker.cancel_job(&key, j3));
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::failed(
                key,
                Some(g3),
                TransferId(1),
                "src".into(),
                p("/src/x.txt"),
                hash_v2,
            )),
            FinishDecision::NotPending { entry_gen, .. } if entry_gen == gen1
        ));
        assert!(!tracker.get(&key).unwrap().retried);
        assert!(tracker.has_active_jobs(&key));
        assert_eq!(tracker.active_job_count(&key), 1);
        tracker.assert_index_invariants();

        // 5. Commit atomically removes pending entry and all concurrent active jobs.
        let g_new2 = tracker.begin_job(&key).unwrap();
        let j_new2 = g_new2.id();
        assert_eq!(tracker.active_job_count(&key), 2);
        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(body_v2).unwrap();
        let verified = stage.finish(hash_v2).unwrap();
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::ready(
                key,
                Some(g_new),
                TransferId(1),
                "src".into(),
                p("/src/x.txt"),
                verified,
                hash_v2,
            )),
            FinishDecision::Commit { entry, .. } if entry.entry_gen == gen2
        ));
        assert_eq!(tracker.len(), 0);
        assert_eq!(tracker.total_active_jobs(), 0);
        assert!(!tracker.cancel_job(&key, j_new2));
        drop(g_new2);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_raii_drop_of_job_or_outcome_immediately_releases_active_registration() {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let id = TransferId(42);
        let body = b"raii-release-payload";
        let hash = hash_bytes(body);
        let header = BulkHeader {
            transfer_id: id,
            path: p("/src/raii.txt"),
            checkout_id: "src".into(),
            want_hash: hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        let gen1 = tracker.track(id, id, "src".into(), p("/src/raii.txt"), meta_for(body), (), now);

        let root = crate::meta::RootHandle::open(dir.path()).unwrap();
        let target = crate::meta::RootedTarget::new(root, p("/raii.txt"));

        // 1. Dropping ApplyBulkJob without cancel_job or finish immediately releases liveness.
        let job = ApplyBulkJob::prepare(
            id,
            &header,
            crate::meta::EntryKind::File,
            target.clone(),
            false,
        )
        .unwrap()
        .with_registration(tracker.begin_job(&id).unwrap());
        assert_eq!(job.entry_gen(), gen1);
        assert!(tracker.has_active_jobs(&id));
        assert_eq!(tracker.active_job_count(&id), 1);
        drop(job);
        assert!(!tracker.has_active_jobs(&id));
        assert_eq!(tracker.active_job_count(&id), 0);
        assert_eq!(tracker.total_active_jobs(), 0);
        tracker.prune_dead_jobs(&id);
        tracker.assert_index_invariants();

        // 2. Dropping ApplyBulkOutcome (Ready or Failed) without finish also immediately releases liveness.
        let job_ready = ApplyBulkJob::prepare(
            id,
            &header,
            crate::meta::EntryKind::File,
            target.clone(),
            false,
        )
        .unwrap()
        .with_registration(tracker.begin_job(&id).unwrap());
        let job_failed = ApplyBulkJob::prepare(
            id,
            &header,
            crate::meta::EntryKind::File,
            target,
            false,
        )
        .unwrap()
        .with_registration(tracker.begin_job(&id).unwrap());
        let ready_outcome = job_ready.run_slice(body).unwrap();
        let failed_outcome = job_failed.run_slice(b"corrupt").unwrap();
        assert_eq!(ready_outcome.entry_gen(), gen1);
        assert_eq!(failed_outcome.entry_gen(), gen1);
        assert_eq!(tracker.active_job_count(&id), 2);
        drop(ready_outcome);
        assert!(tracker.has_active_jobs(&id));
        assert_eq!(tracker.active_job_count(&id), 1);
        drop(failed_outcome);
        assert!(!tracker.has_active_jobs(&id));
        assert_eq!(tracker.active_job_count(&id), 0);
        tracker.prune_dead_jobs(&id);
        tracker.assert_index_invariants();
    }

    #[test]
    fn tracker_finish_rejects_stale_generation_even_when_all_wire_fields_match() {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let peer = [0xA1; 32];
        let key = (peer, TransferId(7));
        let body = b"reused-transfer-id-body";
        let hash = hash_bytes(body);

        let mut tracker: BulkApplyTracker<([u8; 32], TransferId), u32> = BulkApplyTracker::new();
        let gen1 = tracker.track(key, TransferId(7), "src".into(), p("/src/x"), meta_for(body), 1, now);
        let old_fail_1 = tracker.begin_job(&key).unwrap();
        let old_fail_2 = tracker.begin_job(&key).unwrap();
        let old_ready = tracker.begin_job(&key).unwrap();

        // Simulate disconnect + reconnect reusing exact same (peer, TransferId, checkout, path, hash).
        tracker.remove_by_scope(&peer);
        let gen2 = tracker.track(key, TransferId(7), "src".into(), p("/src/x"), meta_for(body), 2, now);
        assert_ne!(gen1, gen2);
        assert_eq!(tracker.get(&key).unwrap().entry_gen, gen2);

        // Both old Failed outcomes and an old Ready outcome MUST return NotPending(gen1)
        // without touching gen2's retried flag or removing gen2!
        for stale_guard in [old_fail_1, old_fail_2] {
            assert!(matches!(
                tracker.finish(ApplyBulkOutcome::failed(
                    key,
                    Some(stale_guard),
                    TransferId(7),
                    "src".into(),
                    p("/src/x"),
                    hash,
                )),
                FinishDecision::NotPending { entry_gen, .. } if entry_gen == gen1
            ));
            assert!(tracker.get(&key).is_some());
            assert!(!tracker.get(&key).unwrap().retried);
        }
        let mut stage = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage.write_all(body).unwrap();
        let verified_old = stage.finish(hash).unwrap();
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::ready(
                key,
                Some(old_ready),
                TransferId(7),
                "src".into(),
                p("/src/x"),
                verified_old,
                hash,
            )),
            FinishDecision::NotPending { entry_gen, .. } if entry_gen == gen1
        ));
        assert!(tracker.get(&key).is_some());
        assert!(!tracker.get(&key).unwrap().retried);

        // Now a fresh gen2 job commits cleanly.
        let fresh_guard = tracker.begin_job(&key).unwrap();
        assert_eq!(fresh_guard.entry_gen(), gen2);
        let mut stage2 = BulkStage::create(&crate::meta::RootHandle::open(dir.path()).unwrap()).unwrap();
        stage2.write_all(body).unwrap();
        let verified_fresh = stage2.finish(hash).unwrap();
        assert!(matches!(
            tracker.finish(ApplyBulkOutcome::ready(
                key,
                Some(fresh_guard),
                TransferId(7),
                "src".into(),
                p("/src/x"),
                verified_fresh,
                hash,
            )),
            FinishDecision::Commit { entry, .. } if entry.entry_gen == gen2 && entry.extra == 2
        ));
        assert_eq!(tracker.len(), 0);
        tracker.assert_index_invariants();
    }
}
