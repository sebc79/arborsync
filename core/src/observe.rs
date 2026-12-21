use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome};
use crate::ignore::{CombinedIgnores, IgnoreRules};
use crate::meta::{self, Collected, FileMetadata, InspectedStat, RegularFileMetadata, StatFingerprint};
use crate::path::{
    CanonicalPath, HostPath, PathError, is_reserved_root_entry, join_central, prefixes_overlap,
    strip_central,
};
use crate::storage::{CheckoutId, MetaRow, RedbStorage, RedbStoreError};
use crate::watch::LocalEvent;

pub(crate) const STEP_BUDGET: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum ObserveError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, #[source] source: io::Error },
    #[error(transparent)]
    Index(#[from] RedbStoreError),
    #[error(transparent)]
    Path(#[from] PathError),
}

fn io_err(path: impl AsRef<Path>, source: io::Error) -> ObserveError {
    ObserveError::Io { path: path.as_ref().to_path_buf(), source }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub path: CanonicalPath,
    pub outcome: ObservationOutcome,
}

impl Observation {
    fn present(path: CanonicalPath, meta: FileMetadata, stat: StatFingerprint, renamed_from: Option<CanonicalPath>) -> Self {
        Self { path, outcome: ObservationOutcome::Present { meta, stat, renamed_from } }
    }
    fn absent(path: CanonicalPath) -> Self {
        Self { path, outcome: ObservationOutcome::Absent }
    }
    fn unreadable(path: CanonicalPath) -> Self {
        Self { path, outcome: ObservationOutcome::Unreadable }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationOutcome {
    Present { meta: FileMetadata, stat: StatFingerprint, renamed_from: Option<CanonicalPath> },
    Absent,
    Unreadable,
}

pub(crate) enum Probe {
    Present {
        meta: FileMetadata,
        stat: StatFingerprint,
        renamed_from: Option<CanonicalPath>,
        previous: Option<FileMetadata>,
    },
    NeedHash { host: HostPath, pre_stat: StatFingerprint },
    Absent,
    Unreadable,
}

type RenameKey = (u64, u64, u64, i64);

/// Lazy `(dev, ino, size, mtime_ns) -> (path, RegularFileMetadata)` lookup over
/// a checkout's `META` table for zero-rehash rename detection.
#[derive(Default)]
pub(crate) struct RenameLookup {
    gone: HashMap<RenameKey, (CanonicalPath, RegularFileMetadata)>,
    all: Option<HashMap<RenameKey, (CanonicalPath, RegularFileMetadata)>>,
}

impl RenameLookup {
    pub(crate) fn add_gone(&mut self, store: &RedbStorage, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        for (path, row) in store.begin_read()?.range_meta_rows(ck, prefix)? {
            if let (FileMetadata::File(f), Some(fp)) = (row.meta, row.stat) {
                self.gone.entry(fp.rename_key()).or_insert((path, f));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_miss(
        &mut self,
        store: &RedbStorage,
        ck: &CheckoutId,
        scope: &CanonicalPath,
        target: &CanonicalPath,
        cur_fp: StatFingerprint,
        mode: u32,
        skip: &HashSet<CanonicalPath>,
        resolve: impl Fn(&CanonicalPath) -> Option<HostPath>,
    ) -> Option<(FileMetadata, Option<CanonicalPath>)> {
        let key = cur_fp.rename_key();
        let make = |f: RegularFileMetadata| f.with_mode(mode).with_mtime(cur_fp.mtime_ns).into_file_metadata();
        if let Some((from, f)) = self.gone.get(&key) {
            if from != target && !skip.contains(from) {
                return Some((make(*f), Some(from.clone())));
            }
        }
        let all = self.all.get_or_insert_with(|| {
            let mut m = HashMap::new();
            if let Ok(rows) = store.begin_read().and_then(|t| t.range_meta_rows(ck, scope)) {
                for (path, row) in rows {
                    if let (FileMetadata::File(f), Some(fp)) = (row.meta, row.stat) {
                        m.entry(fp.rename_key()).or_insert((path, f));
                    }
                }
            }
            m
        });
        let (from, f) = all.get(&key)?;
        if from == target || skip.contains(from) {
            return None;
        }
        match resolve(from) {
            None => Some((make(*f), Some(from.clone()))),
            Some(host) => match StatFingerprint::from_path(&host) {
                Ok(None) => Some((make(*f), Some(from.clone()))),
                Ok(Some(live)) if live.rename_key() != key => Some((make(*f), None)),
                _ => None,
            },
        }
    }
}

struct OpenDir {
    rel: CanonicalPath,
    remaining: Vec<(String, HostPath)>,
}

struct RescanState {
    id: u64,
    pending: Vec<(CanonicalPath, HostPath)>,
    open: Option<OpenDir>,
    inflight_stat: usize,
    lookup: RenameLookup,
    claimed_renames: HashSet<CanonicalPath>,
    seen: HashSet<CanonicalPath>,
    awaiting_hash: HashSet<CanonicalPath>,
    root_write: Option<(FileMetadata, Option<FileMetadata>, StatFingerprint)>,
}

impl RescanState {
    fn collect_done(&self) -> bool {
        self.open.is_none() && self.pending.is_empty() && self.inflight_stat == 0
    }

    fn wants_stat(&self) -> bool {
        self.inflight_stat == 0
            && (self.open.as_ref().is_some_and(|o| !o.remaining.is_empty()) || !self.pending.is_empty())
    }
}

pub struct RescanStat {
    walk_id: u64,
    checkout_id: String,
    child: CanonicalPath,
    rel_child: CanonicalPath,
    host: HostPath,
    prior: Option<MetaRow>,
}

pub struct RescanStated {
    stat: RescanStat,
    result: Result<InspectedStat, io::Error>,
}

impl RescanStat {
    pub fn host(&self) -> &Path {
        self.host.as_path()
    }

    pub fn checkout_id(&self) -> &str {
        &self.checkout_id
    }

    pub fn inspect(self) -> RescanStated {
        let prior_meta = self.prior.as_ref().map(|r| &r.meta);
        let prior_stat = self.prior.as_ref().and_then(MetaRow::stat_pair);
        let result = meta::inspect_stat(&self.host, prior_meta, prior_stat);
        RescanStated { stat: self, result }
    }
}

/// Unified local-change observer shared by `Master` and each `Slave` checkout.
///
/// Tracks in-flight off-actor hashes by `StatFingerprint` (accepting a hash
/// only when the file's live fingerprint is unchanged from scheduling through
/// acceptance) and drives cooperative incremental rescans without hash
/// generation counters.
pub struct Observer {
    root: PathBuf,
    ck: CheckoutId,
    central: CanonicalPath,
    checkout_id: Option<String>,
    ignores: Arc<RwLock<CombinedIgnores>>,
    hashing: BTreeMap<CanonicalPath, StatFingerprint>,
    next_walk_id: u64,
    rescan: Option<RescanState>,
}

impl Observer {
    fn new(root: PathBuf, ck: CheckoutId, central: CanonicalPath, checkout_id: Option<String>, ignores: Arc<RwLock<CombinedIgnores>>) -> Self {
        Self { root, ck, central, checkout_id, ignores, hashing: BTreeMap::new(), next_walk_id: 0, rescan: None }
    }
    pub fn central(central_root: PathBuf, ignores: Arc<RwLock<CombinedIgnores>>) -> Self {
        Self::new(central_root, CheckoutId::master(), CanonicalPath::root(), None, ignores)
    }
    pub fn checkout(local: PathBuf, ck: CheckoutId, central: CanonicalPath, ignores: Arc<RwLock<CombinedIgnores>>) -> Self {
        let id = Some(ck.as_str().to_string());
        Self::new(local, ck, central, id, ignores)
    }
    pub(crate) fn ignores_handle(&self) -> Arc<RwLock<CombinedIgnores>> { Arc::clone(&self.ignores) }
    pub(crate) fn is_ignored(&self, path: &CanonicalPath, is_dir: bool) -> bool {
        path != &self.central && self.ignores.read().expect("ignores").is_ignored(path, is_dir)
    }
    pub(crate) fn set_central_ignores(&mut self, central: IgnoreRules) {
        self.ignores.write().expect("ignores").set_central(central);
        self.drop_ignored_inflight();
    }
    pub(crate) fn set_local_ignores(&mut self, local: IgnoreRules) {
        self.ignores.write().expect("ignores").set_local(local);
        self.drop_ignored_inflight();
    }
    fn drop_ignored_inflight(&mut self) {
        let (ig, central) = (self.ignores.read().expect("ignores").clone(), self.central.clone());
        self.drop_matching(|p| p != &central && ig.is_ignored(p, false), false);
    }

    fn hash_key(&self, path: CanonicalPath) -> HashKey {
        match &self.checkout_id {
            Some(id) => HashKey::Checkout { id: id.clone(), path },
            None => HashKey::Central(path),
        }
    }

    fn own_key_path(&self, key: HashKey) -> Option<CanonicalPath> {
        match (&self.checkout_id, key) {
            (None, HashKey::Central(path)) => Some(path),
            (Some(want), HashKey::Checkout { id, path }) if want == &id => Some(path),
            _ => None,
        }
    }

    pub(crate) fn is_reserved(&self, path: &CanonicalPath) -> bool {
        strip_central(&self.central, path).is_ok_and(|rel| rel.has_reserved_root_name())
    }

    pub(crate) fn resolve(&self, path: &CanonicalPath) -> Option<HostPath> {
        HostPath::resolve_in_checkout(&self.root, &self.central, path).ok()
    }

    pub(crate) fn still_present(&self, path: &CanonicalPath) -> Result<bool, ObserveError> {
        match self.resolve(path) {
            Some(host) => meta::still_present(&host).map_err(|err| io_err(&host, err)),
            None => Ok(false),
        }
    }

    pub fn is_hashing(&self, path: &CanonicalPath) -> bool {
        self.hashing.contains_key(path)
    }

    pub fn has_in_flight_hashes(&self) -> bool {
        !self.hashing.is_empty()
    }

    pub(crate) fn is_hashing_busy(&self, path: &CanonicalPath, needs_subtree: bool) -> bool {
        if self.hashing.is_empty() {
            return false;
        }
        if self.hashing.contains_key(path) || path.ancestors().any(|a| self.hashing.contains_key(&a)) {
            return true;
        }
        if !needs_subtree {
            return false;
        }
        let s = path.as_str();
        if s == "/" {
            return self.hashing.range::<str, _>((Bound::Excluded("/"), Bound::Unbounded)).next().is_some();
        }
        let prefix = format!("{s}/");
        self.hashing
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .next()
            .is_some_and(|(k, _)| k.as_str().starts_with(prefix.as_str()))
    }

    pub(crate) fn schedule_hash(&mut self, path: CanonicalPath, host: HostPath, pre_stat: StatFingerprint) -> Option<HashNeed> {
        if self.hashing.get(&path) == Some(&pre_stat) {
            return None;
        }
        self.hashing.insert(path.clone(), pre_stat);
        Some(HashNeed { key: self.hash_key(path), host })
    }

    pub(crate) fn cancel_hash(&mut self, path: &CanonicalPath) {
        self.hashing.remove(path);
        if let Some(walk) = &mut self.rescan {
            walk.awaiting_hash.remove(path);
        }
    }

    pub(crate) fn unsee_rescan(&mut self, path: &CanonicalPath, claimed_from: Option<&CanonicalPath>) {
        if let Some(walk) = &mut self.rescan {
            walk.seen.remove(path);
            if let Some(from) = claimed_from {
                walk.claimed_renames.remove(from);
            }
        }
    }

    fn drop_matching(&mut self, pred: impl Fn(&CanonicalPath) -> bool, clear_root: bool) {
        self.hashing.retain(|p, _| !pred(p));
        if let Some(walk) = &mut self.rescan {
            walk.awaiting_hash.retain(|p| !pred(p));
            if clear_root {
                walk.root_write = None;
            }
        }
    }

    pub(crate) fn on_index_write(&mut self, path: &CanonicalPath, is_dir: bool) {
        self.drop_matching(|p| if is_dir { p.covers(path) } else { prefixes_overlap(path, p) }, path == &self.central);
    }

    pub(crate) fn on_index_delete(&mut self, prefix: &CanonicalPath) {
        self.drop_matching(|p| prefixes_overlap(prefix, p), prefix.covers(&self.central));
    }

    pub(crate) fn reset(&mut self) {
        self.hashing.clear();
        self.rescan = None;
    }

    pub(crate) fn probe_path(
        &self,
        store: &RedbStorage,
        path: &CanonicalPath,
        lookup: &mut RenameLookup,
        skip: &HashSet<CanonicalPath>,
    ) -> Result<Probe, ObserveError> {
        if self.is_reserved(path) || self.is_ignored(path, false) { return Ok(Probe::Unreadable); }
        let Some(host) = self.resolve(path) else { return Ok(Probe::Absent); };
        let prev_row = store.get_meta_row(&self.ck, path)?;
        let inspected = meta::inspect_stat(
            &host, prev_row.as_ref().map(|r| &r.meta), prev_row.as_ref().and_then(MetaRow::stat_pair),
        ).map_err(|err| io_err(&host, err))?;
        let previous = prev_row.map(|r| r.meta);
        Ok(match inspected {
            InspectedStat::Ready(meta, _) if meta.is_dir() && self.is_ignored(path, true) => Probe::Unreadable,
            InspectedStat::Ready(meta, stat) => Probe::Present { meta, stat, renamed_from: None, previous },
            InspectedStat::NeedHash { host, stat, mode } => {
                match lookup.resolve_miss(store, &self.ck, &self.central, path, stat, mode, skip, |p| self.resolve(p)) {
                    Some((meta, renamed_from)) => Probe::Present { meta, stat, renamed_from, previous },
                    None => Probe::NeedHash { host, pre_stat: stat },
                }
            }
            InspectedStat::Absent if previous.as_ref().is_some_and(FileMetadata::is_dir) && self.is_ignored(path, true) => Probe::Unreadable,
            InspectedStat::Absent => Probe::Absent,
            InspectedStat::Skipped => Probe::Unreadable,
        })
    }

    pub fn observe_events(
        &mut self,
        store: &RedbStorage,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<(Vec<Observation>, Vec<HashNeed>), ObserveError> {
        let (mut work, mut removed) = (Vec::new(), Vec::new());
        for event in events {
            let (path, recurse) = match event {
                LocalEvent::Changed(p) | LocalEvent::Removed(p) => (p, true),
                LocalEvent::Metadata(p) => (p, false),
            };
            if self.is_reserved(&path) || self.is_ignored(&path, false) {
                continue;
            }
            if self.still_present(&path)? {
                work.push((path, recurse));
            } else {
                removed.push(path);
            }
        }
        let mut lookup = RenameLookup::default();
        for path in &removed {
            lookup.add_gone(store, &self.ck, path)?;
        }

        let (empty_skip, mut observations, mut needs) = (HashSet::new(), Vec::new(), Vec::new());
        let (mut visited, mut walked_dirs) = (HashSet::new(), HashSet::new());
        work.reverse();
        while let Some((path, recurse_dirs)) = work.pop() {
            if !visited.insert(path.clone()) {
                continue;
            }
            match self.probe_path(store, &path, &mut lookup, &empty_skip)? {
                Probe::Present { meta, stat, renamed_from, previous } => {
                    let (is_dir, had_prev) = (meta.is_dir(), previous.is_some());
                    if previous.as_ref() != Some(&meta) {
                        observations.push(Observation::present(path.clone(), meta, stat, renamed_from));
                    }
                    if is_dir && (recurse_dirs || !had_prev) && walked_dirs.insert(path.clone()) {
                        for child in self.direct_children(&path)? {
                            if !visited.contains(&child) {
                                work.push((child, true));
                            }
                        }
                    }
                }
                Probe::NeedHash { host, pre_stat } => {
                    if let Some(need) = self.schedule_hash(path, host, pre_stat) {
                        needs.push(need);
                    }
                }
                Probe::Absent => {
                    visited.remove(&path);
                    if !self.still_present(&path)? {
                        removed.push(path);
                    }
                }
                Probe::Unreadable => {}
            }
        }
        for path in removed {
            let was_dir = store.get_meta(&self.ck, &path)?.is_some_and(|m| m.is_dir());
            if path != self.central && !self.is_reserved(&path) && !self.is_ignored(&path, was_dir) && visited.insert(path.clone()) {
                observations.push(Observation::absent(path));
            }
        }
        Ok((observations, needs))
    }

    /// Verify completed off-actor hashes against the live on-disk `StatFingerprint`.
    /// A hash is accepted only if the path is still tracked in `hashing` AND its
    /// live fingerprint matches both `expected_pre_stat` and `done.stat`.
    pub fn accept_hashes(
        &mut self,
        dones: impl IntoIterator<Item = HashDone>,
    ) -> Result<(Vec<Observation>, Vec<HashNeed>), ObserveError> {
        let (mut observations, mut requeue) = (Vec::new(), Vec::new());
        for done in dones {
            let Some(path) = self.own_key_path(done.key) else { continue };
            let Some(&expected_pre_stat) = self.hashing.get(&path) else { continue };
            if self.is_ignored(&path, false) { self.finish_hashing(&path, false); continue; }
            let Some(host) = self.resolve(&path) else {
                self.finish_hashing(&path, false);
                observations.push(Observation::absent(path));
                continue;
            };
            let md = match fs::symlink_metadata(&host) {
                Ok(md) => md,
                Err(err) if meta::is_absent_err(&err) => {
                    self.finish_hashing(&path, false);
                    observations.push(Observation::absent(path));
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.as_path().display());
                    self.finish_hashing(&path, false);
                    observations.push(Observation::unreadable(path));
                    continue;
                }
                Err(source) => {
                    self.finish_hashing(&path, false);
                    return Err(io_err(&host, source));
                }
            };
            if !md.file_type().is_file() {
                match meta::inspect_stat(&host, None, None) {
                    Ok(InspectedStat::Ready(meta, stat)) => {
                        let keep = !self.is_ignored(&path, meta.is_dir());
                        self.finish_hashing(&path, keep);
                        if keep { observations.push(Observation::present(path, meta, stat, None)); }
                    }
                    Ok(InspectedStat::Absent) => {
                        self.finish_hashing(&path, false);
                        observations.push(Observation::absent(path));
                    }
                    Ok(InspectedStat::Skipped) => {
                        self.finish_hashing(&path, false);
                        observations.push(Observation::unreadable(path));
                    }
                    Ok(InspectedStat::NeedHash { host, stat, .. }) => {
                        self.hashing.insert(path.clone(), stat);
                        requeue.push(HashNeed { key: self.hash_key(path), host });
                    }
                    Err(err) => {
                        self.finish_hashing(&path, false);
                        return Err(io_err(&host, err));
                    }
                }
                continue;
            }
            let live_stat = StatFingerprint::from_metadata(&md);
            if live_stat != expected_pre_stat {
                self.hashing.insert(path.clone(), live_stat);
                requeue.push(HashNeed { key: self.hash_key(path), host });
                continue;
            }
            match done.outcome {
                HashOutcome::File(meta) if meta.is_file() && done.stat == Some(live_stat) => {
                    self.finish_hashing(&path, true);
                    observations.push(Observation::present(path, meta, live_stat, None));
                }
                HashOutcome::File(_) | HashOutcome::Absent => {
                    requeue.push(HashNeed { key: self.hash_key(path), host });
                }
                HashOutcome::Skipped => {
                    self.finish_hashing(&path, false);
                    observations.push(Observation::unreadable(path));
                }
                HashOutcome::Io(kind) => {
                    log::warn!("hash {}: {kind}", path.as_str());
                    self.finish_hashing(&path, false);
                    observations.push(Observation::unreadable(path));
                }
            }
        }
        Ok((observations, requeue))
    }

    fn finish_hashing(&mut self, path: &CanonicalPath, present: bool) {
        self.hashing.remove(path);
        if let Some(walk) = &mut self.rescan {
            walk.awaiting_hash.remove(path);
            if present {
                walk.seen.insert(path.clone());
            }
        }
    }

    pub fn is_rescanning(&self) -> bool { self.rescan.is_some() }
    pub fn rescan_wants_stat(&self) -> bool { self.rescan.as_ref().is_some_and(RescanState::wants_stat) }
    pub fn rescan_runnable(&self) -> bool { self.rescan.as_ref().is_some_and(|w| !w.collect_done() || w.awaiting_hash.is_empty()) }
    pub fn rescan_collect_done(&self) -> bool { self.rescan.as_ref().is_some_and(RescanState::collect_done) }
    pub fn rescan_ready_to_finish(&self) -> bool { self.rescan.as_ref().is_some_and(|w| w.collect_done() && w.awaiting_hash.is_empty()) }

    pub fn abort_rescan(&mut self) {
        if let Some(walk) = self.rescan.take() {
            for path in walk.awaiting_hash {
                self.hashing.remove(&path);
            }
        }
    }

    pub fn start_rescan(&mut self, store: &RedbStorage) -> Result<(), ObserveError> {
        if self.rescan.is_some() {
            return Ok(());
        }
        let prev_row = store.get_meta_row(&self.ck, &self.central)?;
        let prev_meta = prev_row.as_ref().map(|r| r.meta.clone());
        let root_rel = CanonicalPath::root();
        let root_host = HostPath::resolve(&self.root, &root_rel).map_err(PathError::from)?;
        let root_entry = match meta::inspect_stat(
            &root_host,
            prev_meta.as_ref(),
            prev_row.as_ref().and_then(MetaRow::stat_pair),
        )
        .map_err(|err| io_err(&root_host, err))?
        {
            InspectedStat::Ready(meta, fp) => Some((meta, fp)),
            InspectedStat::NeedHash { .. } => {
                match meta::collect_from_path_with_stat(&root_host).map_err(|err| io_err(&root_host, err))? {
                    (Collected::Present(meta), Some(fp)) => Some((meta, fp)),
                    _ => None,
                }
            }
            InspectedStat::Absent | InspectedStat::Skipped => None,
        };
        self.next_walk_id = self.next_walk_id.wrapping_add(1);
        let (mut pending, mut seen, mut root_write) = (Vec::new(), HashSet::new(), None);
        if let Some((meta, fp)) = root_entry {
            seen.insert(self.central.clone());
            if meta.is_dir() {
                pending.push((root_rel, root_host));
            }
            if prev_meta.as_ref() != Some(&meta) {
                root_write = Some((meta, prev_meta, fp));
            }
        }
        self.rescan = Some(RescanState {
            id: self.next_walk_id,
            pending,
            open: None,
            inflight_stat: 0,
            lookup: RenameLookup::default(),
            claimed_renames: HashSet::new(),
            seen,
            awaiting_hash: HashSet::new(),
            root_write,
        });
        Ok(())
    }

    pub fn take_rescan_stats(&mut self, store: &RedbStorage, budget: usize) -> Result<Vec<RescanStat>, ObserveError> {
        let Some(walk) = &mut self.rescan else { return Ok(Vec::new()) };
        if walk.inflight_stat > 0 {
            return Ok(Vec::new());
        }
        let read_txn = store.begin_read()?;
        let ignores = self.ignores.read().expect("ignores");
        let ck_label = self.checkout_id.clone().unwrap_or_default();
        let mut needs = Vec::new();
        while needs.len() < budget {
            if let Some(open) = &mut walk.open {
                if let Some((name, host_child)) = open.remaining.pop() {
                    let rel_child = join_central(&open.rel, &name)?;
                    let child = join_central(&self.central, rel_child.as_str().trim_start_matches('/'))?;
                    if ignores.is_ignored(&child, false) { continue; }
                    let prior = read_txn.get_meta_row(&self.ck, &child)?;
                    needs.push(RescanStat { walk_id: walk.id, checkout_id: ck_label.clone(), child, rel_child, host: host_child, prior });
                    continue;
                }
                walk.open = None;
            }
            let Some((rel_dir, host)) = walk.pending.pop() else { break };
            let Some(remaining) = read_dir_opt(&host, rel_dir.as_str() == "/", false)? else { continue };
            walk.open = Some(OpenDir { rel: rel_dir, remaining });
        }
        walk.inflight_stat += needs.len();
        Ok(needs)
    }

    pub fn apply_rescan_stats(
        &mut self,
        store: &RedbStorage,
        done: Vec<RescanStated>,
    ) -> Result<(Vec<Observation>, Vec<HashNeed>), ObserveError> {
        let Some(walk_id) = self.rescan.as_ref().map(|w| w.id) else {
            return Ok((Vec::new(), Vec::new()));
        };
        let read_txn = store.begin_read()?;
        let (mut observations, mut needs) = (Vec::new(), Vec::new());

        for stated in done {
            if stated.stat.walk_id != walk_id || stated.stat.checkout_id != self.checkout_id.as_deref().unwrap_or("") {
                continue;
            }
            let RescanStated { stat, result } = stated;
            if let Some(walk) = &mut self.rescan {
                walk.inflight_stat = walk.inflight_stat.saturating_sub(1);
            }
            let inspected = result.map_err(|source| io_err(&stat.host, source))?;
            let prior_meta = stat.prior.map(|r| r.meta);

            match inspected {
                InspectedStat::Ready(meta, fp) => {
                    if self.is_ignored(&stat.child, meta.is_dir()) { continue; }
                    if let Some(walk) = &mut self.rescan {
                        if meta.is_dir() { walk.pending.push((stat.rel_child, stat.host)); }
                        walk.seen.insert(stat.child.clone());
                    }
                    let current = read_txn.get_meta(&self.ck, &stat.child)?;
                    if current == prior_meta && current.as_ref() != Some(&meta) {
                        observations.push(Observation::present(stat.child, meta, fp, None));
                    }
                }
                InspectedStat::NeedHash { host, stat: pre_stat, mode } => {
                    if self.is_ignored(&stat.child, false) { continue; }
                    let current = read_txn.get_meta(&self.ck, &stat.child)?;
                    if current != prior_meta {
                        if let Some(walk) = &mut self.rescan {
                            walk.seen.insert(stat.child);
                        }
                        continue;
                    }
                    let (root, central) = (&self.root, &self.central);
                    let renamed = self.rescan.as_mut().and_then(|walk| {
                        let (meta, from) = walk.lookup.resolve_miss(
                            store, &self.ck, central, &stat.child, pre_stat, mode, &walk.claimed_renames,
                            |p| HostPath::resolve_in_checkout(root, central, p).ok(),
                        )?;
                        if let Some(ref f) = from {
                            walk.claimed_renames.insert(f.clone());
                        }
                        walk.seen.insert(stat.child.clone());
                        Some((meta, from))
                    });
                    if let Some((meta, renamed_from)) = renamed {
                        observations.push(Observation::present(stat.child, meta, pre_stat, renamed_from));
                        continue;
                    }
                    if let Some(walk) = &mut self.rescan {
                        walk.awaiting_hash.insert(stat.child.clone());
                    }
                    if let Some(need) = self.schedule_hash(stat.child, host, pre_stat) {
                        needs.push(need);
                    }
                }
                InspectedStat::Absent | InspectedStat::Skipped => {}
            }
        }
        Ok((observations, needs))
    }

    pub fn step_rescan(&mut self, store: &RedbStorage, budget: usize) -> Result<(Vec<Observation>, Vec<HashNeed>), ObserveError> {
        let (mut obs, mut needs, mut used) = (Vec::new(), Vec::new(), 0usize);
        while used < budget {
            let batch = self.take_rescan_stats(store, (budget - used).min(STEP_BUDGET))?;
            if batch.is_empty() {
                break;
            }
            used += batch.len();
            let stated = batch.into_iter().map(RescanStat::inspect).collect();
            let (o, n) = self.apply_rescan_stats(store, stated)?;
            obs.extend(o);
            needs.extend(n);
        }
        Ok((obs, needs))
    }

    /// Finalize an active rescan, returning root-dir updates (if changed) and
    /// confirmed `Absent` observations for indexed paths no longer on disk.
    pub fn finish_rescan(&mut self, store: &RedbStorage) -> Result<Vec<Observation>, ObserveError> {
        let Some(walk) = self.rescan.take() else { return Ok(Vec::new()) };
        let indexed: BTreeMap<CanonicalPath, FileMetadata> =
            store.begin_read()?.range_meta(&self.ck, &self.central)?.into_iter().collect();
        let mut out = Vec::new();
        if let Some((meta, expected, stat)) = walk.root_write {
            let current = indexed.get(&self.central);
            if current != Some(&meta) && current == expected.as_ref() {
                out.push(Observation::present(self.central.clone(), meta, stat, None));
            }
        }
        let mut removed_dirs: HashSet<CanonicalPath> = HashSet::new();
        for (path, previous) in &indexed {
            if walk.seen.contains(path)
                || walk.awaiting_hash.contains(path)
                || self.is_ignored(path, previous.is_dir())
                || (!removed_dirs.is_empty() && path.ancestors().any(|a| removed_dirs.contains(&a)))
            {
                continue;
            }
            if self.still_present(path)? {
                continue;
            }
            if previous.is_dir() {
                removed_dirs.insert(path.clone());
            }
            out.push(Observation::absent(path.clone()));
        }
        Ok(out)
    }

    pub(crate) fn direct_children(&self, dir: &CanonicalPath) -> Result<Vec<CanonicalPath>, ObserveError> {
        let Some(host) = self.resolve(dir) else { return Ok(Vec::new()) };
        let Some(entries) = read_dir_opt(&host, dir == &self.central, true)? else { return Ok(Vec::new()) };
        let ignores = self.ignores.read().expect("ignores");
        let mut out = Vec::with_capacity(entries.len());
        for (name, _) in entries {
            let child = join_central(dir, &name)?;
            if !ignores.is_ignored(&child, false) { out.push(child); }
        }
        Ok(out)
    }

    pub(crate) fn walk_live_tree(&self) -> Result<BTreeMap<CanonicalPath, FileMetadata>, ObserveError> {
        let mut live = BTreeMap::new();
        let Some(start_host) = self.resolve(&self.central) else { return Ok(live) };
        let ignores = self.ignores.read().expect("ignores");
        let mut pending = vec![(self.central.clone(), start_host)];
        while let Some((dir, host)) = pending.pop() {
            let Some(entries) = read_dir_opt(&host, dir == self.central, false)? else { continue };
            for (name, host_child) in entries {
                let child = join_central(&dir, &name)?;
                if self.is_reserved(&child) || ignores.is_ignored(&child, false) { continue; }
                if let Some(found) = meta::collect_from_path(&host_child).map_err(|err| io_err(&host_child, err))? {
                    let is_dir = found.is_dir();
                    if ignores.is_ignored(&child, is_dir) { continue; }
                    live.insert(child.clone(), found);
                    if is_dir { pending.push((child, host_child)); }
                }
            }
        }
        Ok(live)
    }
}

fn read_dir_opt(host: &HostPath, at_root: bool, skip_not_dir: bool) -> Result<Option<Vec<(String, HostPath)>>, ObserveError> {
    let entries = match host.read_dir() {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) if skip_not_dir && err.kind() == io::ErrorKind::NotADirectory => return Ok(None),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            log::warn!("skipping {}: permission denied", host.as_path().display());
            return Ok(None);
        }
        Err(source) => return Err(io_err(host, source)),
    };
    let mut names = Vec::with_capacity(entries.len());
    for (raw, child) in entries {
        let Some(name) = raw.to_str() else {
            log::warn!("skipping non-UTF-8 name under {}", host.as_path().display());
            continue;
        };
        if at_root && is_reserved_root_entry(name) {
            continue;
        }
        names.push((name.to_string(), child));
    }
    Ok(Some(names))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::hash_bytes;
    use crate::test_support::{mem_store, p};

    #[test]
    fn accept_hashes_drops_stale_hash_when_file_changes_mid_hash_and_requeues() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let store = mem_store();
        let mut observer = Observer::central(root.clone(), Arc::new(RwLock::new(CombinedIgnores::for_central(IgnoreRules::default()))));

        let file_path = p("/f.txt");
        let host_file = root.join("f.txt");
        fs::write(&host_file, b"v1-initial-bytes").unwrap();

        // Schedule hash for v1 (captures pre_stat of v1).
        let (obs, needs) = observer
            .observe_events(&store, [LocalEvent::Changed(file_path.clone())])
            .unwrap();
        assert!(obs.is_empty());
        assert_eq!(needs.len(), 1);
        assert!(observer.is_hashing(&file_path));

        // Hash v1 off-actor, then modify f.txt on disk BEFORE accept_hashes runs.
        let stale_done = needs.into_iter().next().unwrap().run();
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(&host_file, b"v2-modified-while-hashing-longer").unwrap();

        // accept_hashes MUST drop the stale v1 hash, emit 0 observations, and re-queue.
        let (accepted, requeued) = observer.accept_hashes([stale_done]).unwrap();
        assert!(accepted.is_empty(), "stale hash must never be accepted: {accepted:?}");
        assert_eq!(requeued.len(), 1, "modified file must be re-queued for fresh hashing");
        assert!(observer.is_hashing(&file_path));

        // Running the re-queued HashNeed and accepting it commits the verified v2 bytes.
        let fresh_done = requeued.into_iter().next().unwrap().run();
        let (accepted2, requeued2) = observer.accept_hashes([fresh_done]).unwrap();
        assert!(requeued2.is_empty());
        assert!(!observer.is_hashing(&file_path));
        assert_eq!(accepted2.len(), 1);
        match &accepted2[0].outcome {
            ObservationOutcome::Present { meta, .. } => {
                assert_eq!(meta.content_hash(), hash_bytes(b"v2-modified-while-hashing-longer"));
            }
            other => panic!("expected verified Present observation for v2, got {other:?}"),
        }
    }

    #[test]
    fn accept_hashes_requeues_when_done_stat_differs_from_live_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let store = mem_store();
        let mut observer = Observer::central(root.clone(), Arc::new(RwLock::new(CombinedIgnores::for_central(IgnoreRules::default()))));

        let file_path = p("/f.txt");
        let host_file = root.join("f.txt");
        fs::write(&host_file, b"stable-on-disk-bytes").unwrap();

        let (obs, needs) = observer
            .observe_events(&store, [LocalEvent::Changed(file_path.clone())])
            .unwrap();
        assert!(obs.is_empty());
        assert_eq!(needs.len(), 1);
        assert!(observer.is_hashing(&file_path));

        // Feed a HashDone whose stat differs from pre_stat while disk still matches pre_stat.
        let mut mismatched = needs.into_iter().next().unwrap().run();
        mismatched.stat = mismatched.stat.map(|mut s| {
            s.size += 1;
            s
        });
        let (accepted, requeued) = observer.accept_hashes([mismatched]).unwrap();
        assert!(accepted.is_empty(), "mismatched hash must not be accepted: {accepted:?}");
        assert_eq!(requeued.len(), 1, "mismatched HashDone must re-queue, never wedge hashing");
        assert!(observer.is_hashing(&file_path));

        // Running the re-queued HashNeed commits the real bytes and clears `is_hashing`.
        let fresh_done = requeued.into_iter().next().unwrap().run();
        let (accepted2, requeued2) = observer.accept_hashes([fresh_done]).unwrap();
        assert!(requeued2.is_empty());
        assert!(!observer.is_hashing(&file_path));
        assert_eq!(accepted2.len(), 1);
        match &accepted2[0].outcome {
            ObservationOutcome::Present { meta, .. } => {
                assert_eq!(meta.content_hash(), hash_bytes(b"stable-on-disk-bytes"));
            }
            other => panic!("expected verified Present observation, got {other:?}"),
        }
    }
}
