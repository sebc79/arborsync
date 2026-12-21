mod bulk;
mod cycle;
mod local;
mod reconcile;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::apply;
use crate::config::{ConfigError, LoadedCheckout, LoadedSlave, ReloadError, SlaveReload};
use crate::hash::{ContentHash, FileNode};
use crate::hashing::{HashKey, HashNeed};
use crate::ignore::{CombinedIgnores, IgnoreRules};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Observation};
use crate::observe::{ObserveError, Observer};
use crate::path::{
    CanonicalPath, HostPath, PathError, RESERVED_CONFLICTS, RESERVED_TMP, conflict_sidecar_path,
    find_on_disk_case_collision, is_case_insensitive_path, local_paths_overlap,
    local_to_canonical, normalize_host_path, strip_central,
};
use crate::plan::{PlanAction, PlanEntry, SavedSyncPlan, SyncPlan};
use crate::protocol::{
    CHANGES_PAGE_MAX_BYTES, ChangeEntry, ChangeKind, CheckoutRef, ProtocolMessage, TransferFailure,
    TransferId, TransferOutcome, TransferResult,
};
use crate::status::{
    CentralDiskFullStatus, CheckoutStatus, DiskFullStatus, Health, Queues, SlaveStatus, StatusLedger,
};
use crate::storage::{CheckoutId, LastSyncedRow, RedbStorage, RedbStoreError};
use crate::transfer::BulkTransfer;
use crate::tune::Tune;

use bulk::{BlobWindow, PendingDownload, PendingUpload};
use cycle::{CheckoutCycle, DirtyMode, InFlightEntry};
use reconcile::LocalRenameCtx;

pub use crate::apply::ApplyError;
pub use crate::observe::{RescanStat, RescanStated};
pub use crate::transfer::FulfillJob;

struct StagedAnnounce {
    checkout_id: String,
    ck: CheckoutId,
    path: CanonicalPath,
    found: FileMetadata,
    stat: Option<meta::StatFingerprint>,
    base: Option<FileMetadata>,
    base_seq: Option<u64>,
    dirty: bool,
    force_offer: bool,
    paired_delete: Option<(CanonicalPath, u64, Option<FileMetadata>)>,
    drop_unsynced_source: Option<CanonicalPath>,
    takeover_upload: Option<CanonicalPath>,
}

#[derive(Debug)]
pub enum Reply {
    Send(Vec<ProtocolMessage>),
    Hangup { reason: String },
    Bulk(Box<BulkTransfer>),
}

/// Unified outcome of one inbound control message on [`Slave`].
///
/// Off-actor disk work (bulk chunk streaming) is returned explicitly so the
/// daemon runs it off-actor while [`Slave::handle`] executes the exact same
/// transition path inline.
#[derive(Debug)]
pub enum SlaveStep {
    Reply(Reply),
    FulfillBulk {
        job: FulfillJob,
        size: Option<u64>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum SlaveError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("no space left on device: {}", dir.display())]
    NoSpace { dir: PathBuf },
    #[error("storage failed: {0}")]
    StorageFailed(String),
    #[error(transparent)]
    Apply(apply::ApplyError),
    #[error("index: {0}")]
    Index(RedbStoreError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("unknown checkout {0}")]
    UnknownCheckout(String),
    #[error(transparent)]
    Reload(#[from] ReloadError),
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl SlaveError {
    pub fn storage_failed_reason(&self) -> Option<&str> {
        match self { Self::StorageFailed(r) => Some(r), _ => None }
    }

    fn index(err: RedbStoreError) -> Self { Self::from(err) }

    fn io<P: AsRef<Path> + ?Sized>(path: &P) -> impl Fn(io::Error) -> Self + '_ {
        let path = path.as_ref();
        move |source| if crate::disk::is_out_of_space(&source) {
            Self::NoSpace { dir: crate::disk::space_dir(path) }
        } else {
            Self::Io { path: path.to_path_buf(), source }
        }
    }
}

impl From<RedbStoreError> for SlaveError {
    fn from(err: RedbStoreError) -> Self {
        if err.is_io_failure() { Self::StorageFailed(err.to_string()) } else { Self::Index(err) }
    }
}

impl From<apply::ApplyError> for SlaveError {
    fn from(err: apply::ApplyError) -> Self {
        match err {
            apply::ApplyError::Io { path, source } if crate::disk::is_out_of_space(&source) => {
                Self::NoSpace { dir: crate::disk::space_dir(&path) }
            }
            other => Self::Apply(other),
        }
    }
}

impl From<ObserveError> for SlaveError {
    fn from(err: ObserveError) -> Self {
        match err {
            ObserveError::Io { path, source } => Self::io(&path)(source),
            ObserveError::Index(err) => Self::from(err),
            ObserveError::Path(err) => Self::Path(err),
        }
    }
}

pub use crate::rules::{
    DeleteAction, ReplicaAction, decide_incoming, decide_incoming_with_base,
    decide_master_won_delete,
};

pub(super) enum PlanGate {
    Live,
    Previewing {
        collected: Vec<ChangeEntry>,
    },
    VerifyingSaved {
        saved: SavedSyncPlan,
        collected: Vec<ChangeEntry>,
    },
    Held {
        plan: SyncPlan,
    },
}

impl PlanGate {
    pub(super) fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }

    pub(super) fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    fn collecting_mut(&mut self) -> Option<&mut Vec<ChangeEntry>> {
        match self {
            Self::Previewing { collected } | Self::VerifyingSaved { collected, .. } => {
                Some(collected)
            }
            Self::Live | Self::Held { .. } => None,
        }
    }
}

#[derive(Default)]
pub(super) enum Catchup {
    #[default]
    Idle,
    Pulling { since: u64, rescan: bool },
    Snapshot { start_seq: Option<u64>, cursor: Option<CanonicalPath>, rescan: bool },
}

impl Catchup {
    pub(super) fn as_str(&self) -> &'static str {
        match self { Self::Idle => "idle", Self::Pulling { .. } => "pulling", Self::Snapshot { .. } => "snapshot" }
    }

    pub(super) fn request(&self, checkout_id: &str) -> Option<ProtocolMessage> {
        let (since_seq, after_path) = match self {
            Self::Idle => return None,
            Self::Pulling { since, .. } => (*since, None),
            Self::Snapshot { cursor, .. } => (0, cursor.clone()),
        };
        Some(ProtocolMessage::GetChanges {
            checkout_id: checkout_id.into(),
            since_seq,
            after_path,
            max_bytes: CHANGES_PAGE_MAX_BYTES,
        })
    }

    fn rescan(&self) -> bool {
        match self {
            Self::Idle => false,
            Self::Pulling { rescan, .. } | Self::Snapshot { rescan, .. } => *rescan,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum Verify {
    #[default]
    Idle,
    Pending(Option<u64>),
    Snapshotted(u64),
}

impl Verify {
    pub(super) fn snapshotted_at(self) -> Option<u64> {
        match self {
            Self::Idle => None,
            Self::Pending(s) => s,
            Self::Snapshotted(s) => Some(s),
        }
    }

    pub(super) fn request(&mut self) {
        *self = Self::Pending(self.snapshotted_at());
    }

    pub(super) fn clear_pending(&mut self) {
        *self = self.snapshotted_at().map_or(Self::Idle, Self::Snapshotted);
    }
}

pub(super) struct DiskFullState {
    pub dir: PathBuf,
    pub free_bytes: u64,
    pub needed_bytes: u64,
    pub since: u64,
    pub entered_at: Instant,
}

pub(super) struct CentralDiskFull {
    pub since: u64,
    pub entered_at: Instant,
    pub next_retry: Instant,
    pub backoff_secs: u64,
    pub retry_pending: bool,
}

pub(super) struct Checkout {
    id: CheckoutId,
    central: CanonicalPath,
    local: PathBuf,
    case_insensitive: bool,
    master_epoch: u64,
    synced_seq: u64,
    pending_synced_seq: u64,
    known_master_seq: u64,
    catchup: Catchup,
    verify: Verify,
    plan_gate: PlanGate,
    cycle: CheckoutCycle,
    observer: Observer,
    catchup_trash: HashMap<ContentHash, Vec<(u64, PathBuf)>>,
    conflict_count: u64,
    recent_conflicts: Vec<(SystemTime, String)>,
    last_catchup_at: Option<u64>,
    catchup_completions: u64,
    disk_full: Option<DiskFullState>,
    central_disk_full: Option<CentralDiskFull>,
}

impl Checkout {
    fn new(loaded: &LoadedCheckout, local: PathBuf, master_epoch: u64, synced_seq: u64) -> Self {
        let (id, central) = (loaded.id().clone(), loaded.central().clone());
        let (case_insensitive, (conflict_count, recent_conflicts)) = (is_case_insensitive_path(&local), scan_conflicts_dir(&local));
        let ignores = Arc::new(RwLock::new(CombinedIgnores::new(IgnoreRules::defaults(), loaded.ignores().clone(), central.clone())));
        let observer = Observer::checkout(local.clone(), id.clone(), central.clone(), ignores);
        Self {
            id, central, local, case_insensitive, master_epoch, synced_seq, pending_synced_seq: 0, known_master_seq: 0,
            catchup: Catchup::Idle, verify: Verify::Idle, plan_gate: PlanGate::Live, cycle: CheckoutCycle::default(),
            observer, catchup_trash: HashMap::new(), conflict_count, recent_conflicts, last_catchup_at: None, catchup_completions: 0,
            disk_full: None, central_disk_full: None,
        }
    }
    pub(super) fn is_ignored(&self, path: &CanonicalPath, is_dir: bool) -> bool { self.observer.is_ignored(path, is_dir) }

    pub(super) fn is_active(&self) -> bool {
        self.cycle.is_active() || self.observer.has_in_flight_hashes()
    }

    pub(super) fn is_busy(&self, path: &CanonicalPath, needs_subtree: bool) -> bool {
        self.cycle.is_busy(path, needs_subtree) || self.observer.is_hashing_busy(path, needs_subtree)
    }

    pub(super) fn is_catching_up(&self) -> bool {
        !self.plan_gate.is_live() || !matches!(self.catchup, Catchup::Idle)
    }

    pub(super) fn reclaim_catchup_trash(&mut self) {
        if self.catchup_trash.is_empty() {
            return;
        }
        for (_, entries) in self.catchup_trash.drain() {
            for (_, path) in entries {
                let _ = fs::remove_file(&path);
            }
        }
        let _ = fs::remove_dir(self.local.join(crate::path::RESERVED_TMP).join("trash"));
    }

    pub(super) fn reset_catchup(&mut self) {
        self.catchup = Catchup::Idle;
        self.verify = Verify::Idle;
        self.pending_synced_seq = 0;
        self.reclaim_catchup_trash();
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        self.reclaim_catchup_trash();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SidecarPolicy {
    /// Sidecar displaced content only if it differs from both the incoming
    /// content and `expected` (or `last_synced_content`). Used for clean
    /// fast-forward applies so an edit made while bulk bytes are in flight is
    /// still preserved.
    IfChangedFrom(Option<ContentHash>),
    /// Sidecar displaced content whenever its kind or content hash differs from
    /// the incoming entry, even if it matches `last_synced_content`. Used for
    /// conflict applies (`SidecarThenApply` and `CasReject`).
    AlwaysIfDiffers,
}

pub struct SyncTargets {
    pub checkouts: Vec<String>,
    pub path: Option<(String, CanonicalPath)>,
}

/// Queues the slave binary owns and the core cannot see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    pub connected: bool,
    pub parked: usize,
    pub sending: usize,
    pub work_depth: usize,
}

impl LinkState {
    pub fn offline(work_depth: usize) -> Self {
        Self {
            connected: false,
            parked: 0,
            sending: 0,
            work_depth,
        }
    }
}

pub struct Slave {
    cfg: LoadedSlave,
    store: RedbStorage,
    checkouts: HashMap<String, Checkout>,
    pending_downloads: HashMap<ContentHash, PendingDownload>,
    download_window: BlobWindow,
    pending_uploads: HashMap<ContentHash, Vec<PendingUpload>>,
    upload_window: BlobWindow,
    next_transfer_id: u64,
    denied_centrals: HashSet<CanonicalPath>,
    rescan_queue: VecDeque<String>,
    pending_hash: Vec<HashNeed>,
    status: StatusLedger,
    subscribed: bool,
    safe_mode: bool,
}

impl Slave {
    pub fn open(cfg: LoadedSlave, store: RedbStorage) -> Result<Self, SlaveError> {
        Self::open_with_mode(cfg, store, false)
    }

    pub fn open_with_mode(
        cfg: LoadedSlave,
        store: RedbStorage,
        safe_mode: bool,
    ) -> Result<Self, SlaveError> {
        let mut checkouts = HashMap::new();
        for loaded in cfg.checkouts() {
            let local = apply::prepare_root(loaded.local())?;
            let (master_epoch, synced_seq) = store.synced_state(loaded.id()).map_err(SlaveError::index)?;
            checkouts.insert(
                loaded.id().as_str().to_string(),
                Checkout::new(loaded, local, master_epoch, synced_seq),
            );
        }
        reject_resolved_overlap(&checkouts)?;
        let mut slave = Self {
            cfg,
            store,
            checkouts,
            pending_downloads: HashMap::new(),
            download_window: BlobWindow::default(),
            pending_uploads: HashMap::new(),
            upload_window: BlobWindow::default(),
            next_transfer_id: 1,
            denied_centrals: HashSet::new(),
            rescan_queue: VecDeque::new(),
            pending_hash: Vec::new(),
            status: StatusLedger::default(),
            subscribed: false,
            safe_mode,
        };
        if !safe_mode {
            for id in slave.sorted_checkout_ids() {
                slave.untrack_ignored_local(&id)?;
                let ck = slave.checkout(&id)?.id.clone();
                let has_saved = slave
                    .store
                    .saved_plan(&ck)
                    .map_err(SlaveError::index)?
                    .is_some();
                if !has_saved
                    && slave
                        .store
                        .get_dir_node(&ck, &CanonicalPath::root())
                        .map_err(SlaveError::index)?
                        .is_none()
                {
                    slave.rescan(&id)?;
                }
            }
        }
        Ok(slave)
    }

    pub fn is_safe_mode(&self) -> bool { self.safe_mode }
    pub fn is_subscribed(&self) -> bool { self.subscribed }
    pub fn is_held(&self, checkout_id: &str) -> bool { self.checkouts.get(checkout_id).is_some_and(|ck| ck.plan_gate.is_held()) }
    pub fn is_checkout_live(&self, checkout_id: &str) -> bool { self.checkouts.get(checkout_id).is_some_and(|ck| ck.plan_gate.is_live()) }
    pub fn is_disk_full(&self, checkout_id: &str) -> bool { self.checkouts.get(checkout_id).is_some_and(|ck| ck.disk_full.is_some() || ck.central_disk_full.is_some()) }
    pub fn checkout_conflicts(&self, checkout_id: &str) -> u64 { self.checkouts.get(checkout_id).map_or(0, |ck| ck.conflict_count) }

    pub(super) fn enter_disk_full(&mut self, checkout_id: &str, dir: PathBuf, needed_bytes: u64) {
        let free_bytes = crate::disk::available_bytes(&dir).unwrap_or(0);
        self.drop_pending_downloads_for_checkout(checkout_id);
        let Some(ck) = self.checkouts.get_mut(checkout_id) else { return };
        ck.reset_catchup();
        if let Some(st) = &mut ck.disk_full {
            st.free_bytes = free_bytes;
            st.needed_bytes = st.needed_bytes.max(needed_bytes);
        } else {
            log::warn!("disk full on checkout={checkout_id} dir={} free_bytes={free_bytes} needed_bytes={needed_bytes}; pausing downloads and apply", dir.display());
            ck.disk_full = Some(DiskFullState { dir, free_bytes, needed_bytes, since: crate::storage::now_wall_secs(), entered_at: Instant::now() });
        }
    }

    pub(super) fn enter_central_disk_full(&mut self, checkout_id: &str) {
        let Some(ck) = self.checkouts.get_mut(checkout_id) else { return };
        if let Some(st) = &mut ck.central_disk_full {
            st.retry_pending = false;
        } else {
            log::warn!("central disk full for checkout={checkout_id}; pausing uploads");
            let now = Instant::now();
            ck.central_disk_full = Some(CentralDiskFull { since: crate::storage::now_wall_secs(), entered_at: now, next_retry: now + Duration::from_secs(5), backoff_secs: 5, retry_pending: false });
        }
    }

    pub fn poll_disk_full(&mut self) -> Vec<SlaveStep> {
        self.poll_disk_full_at(Instant::now())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn poll_disk_full_at_for_test(&mut self, now: Instant) -> Vec<SlaveStep> {
        self.poll_disk_full_at(now)
    }

    fn poll_disk_full_at(&mut self, now: Instant) -> Vec<SlaveStep> {
        let mut msgs = Vec::new();
        for id in self.sorted_checkout_ids() {
            let recovered = self.checkouts.get_mut(&id).is_some_and(|ck| {
                let Some(st) = &mut ck.disk_full else { return false };
                let Ok(free) = crate::disk::available_bytes(&st.dir) else { return false };
                st.free_bytes = free;
                if free >= st.needed_bytes.saturating_add(crate::disk::DISK_RESERVE) {
                    log::info!("disk space recovered on checkout={id} dir={} free_bytes={free} after={}s; resuming sync", st.dir.display(), st.entered_at.elapsed().as_secs());
                    ck.disk_full = None;
                    return true;
                }
                false
            });
            if recovered && self.subscribed {
                msgs.extend(self.pull_changes(&id, false));
            }
            let due = self.checkouts.get_mut(&id).is_some_and(|ck| {
                let Some(st) = &mut ck.central_disk_full else { return false };
                if now >= st.next_retry {
                    st.backoff_secs = (st.backoff_secs * 2).min(60);
                    st.next_retry = now + Duration::from_secs(st.backoff_secs);
                    st.retry_pending = true;
                    return true;
                }
                false
            });
            if due && self.subscribed && self.checkouts.get(&id).is_some_and(|ck| !ck.is_catching_up() && ck.cycle.has_pending_work()) {
                let mut plan = crate::hashing::HashPlan::default();
                if self.run_checkout_cycle_limit(&id, &mut plan, Some(1)).is_ok() {
                    self.pending_hash.extend(plan.hash);
                    msgs.extend(plan.send);
                    let _ = self.pump_transfers(&mut msgs);
                }
            }
        }
        for m in &msgs { self.status.outbound(None, m); }
        if msgs.is_empty() { Vec::new() } else { vec![SlaveStep::Reply(Reply::Send(msgs))] }
    }

    pub fn is_checkout_settled(&self, id: &str, min_completions: Option<u64>) -> bool {
        self.checkouts.get(id).is_some_and(|ck| {
            !ck.is_catching_up()
                && ck.synced_seq >= ck.known_master_seq
                && min_completions.is_none_or(|min| ck.catchup_completions > min)
                && !self.is_checkout_busy(id)
        })
    }

    pub fn observe_path_for_sync(&mut self, id: &str, path: CanonicalPath) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.plan_local_batch(id, [crate::watch::LocalEvent::Changed(path)])?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub fn resolve_sync_targets(&self, path: Option<&Path>, cwd: Option<&Path>) -> Result<SyncTargets, String> {
        let match_host = |host: &Path| {
            self.checkouts.iter().filter(|(_, ck)| host.starts_with(&ck.local))
                .max_by_key(|(_, ck)| ck.local.components().count())
                .and_then(|(id, ck)| local_to_canonical(&ck.local, &ck.central, host).ok().map(|c| (id.clone(), c)))
        };
        if let Some(arg) = path {
            if let Some((id, c)) = normalize_host_path(arg, cwd).ok().and_then(|h| match_host(&h)) {
                return Ok(SyncTargets { checkouts: vec![id.clone()], path: Some((id, c)) });
            }
            if let Some(c) = arg.to_str().and_then(|s| CanonicalPath::parse(s).ok()) {
                if let Some((id, _)) = self.checkouts.iter().filter(|(_, ck)| ck.central.covers(&c)).max_by_key(|(_, ck)| ck.central.as_str().len()) {
                    return Ok(SyncTargets { checkouts: vec![id.clone()], path: Some((id.clone(), c)) });
                }
            }
            return Err(format!("{} is not inside any configured checkout", arg.display()));
        }
        if let Some((id, _)) = cwd.and_then(|c| normalize_host_path(c, None).ok()).and_then(|h| match_host(&h)) {
            return Ok(SyncTargets { checkouts: vec![id], path: None });
        }
        Ok(SyncTargets { checkouts: self.sorted_checkout_ids(), path: None })
    }

    /// True once every checkout has finished computing its `--safe` preview plan.
    pub fn safe_plans_ready(&self) -> bool {
        !self.checkouts.is_empty()
            && self
                .checkouts
                .values()
                .all(|ck| ck.plan_gate.is_held())
    }

    /// Return the current held/saved plans (for `--safe` output or `GetPlan` control requests).
    pub fn plans(&self, checkout_id: Option<&str>) -> Vec<SyncPlan> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if checkout_id.is_some_and(|want| want != id) {
                continue;
            }
            if let Some(ck) = self.checkouts.get(&id) {
                if let PlanGate::Held { plan } = &ck.plan_gate {
                    out.push(plan.clone());
                } else if let Ok(Some(saved)) = self.store.saved_plan(&ck.id) {
                    out.push(SyncPlan {
                        checkout_id: id,
                        plan_hash: saved.plan_hash,
                        entries: saved.entries,
                        fingerprints: saved.fingerprints,
                    });
                }
            }
        }
        out
    }

    /// Compute an exact, read-only [`SyncPlan`] for `checkout_id` by diffing
    /// live local disk state, `last_synced` / `base_seq`, and `master_changes`.
    fn compute_plan(
        &self,
        checkout_id: &str,
        master_changes: &[ChangeEntry],
        is_snapshot: bool,
    ) -> Result<SyncPlan, SlaveError> {
        let (ck, _, central) = self.checkout_info(checkout_id)?;
        let last_synced_rows: BTreeMap<CanonicalPath, LastSyncedRow> = self
            .store
            .begin_read()
            .map_err(SlaveError::index)?
            .range_last_synced(&ck, &central)
            .map_err(SlaveError::index)?
            .into_iter()
            .collect();

        let live_map = self.checkout(checkout_id)?.observer.walk_live_tree()?;

        let mut changes_by_path: BTreeMap<CanonicalPath, &ChangeEntry> = BTreeMap::new();
        for entry in master_changes {
            if central.covers(&entry.path)
                && !is_reserved(&central, &entry.path)
                && changes_by_path
                    .get(&entry.path)
                    .is_none_or(|prev| prev.seq <= entry.seq)
            {
                changes_by_path.insert(entry.path.clone(), entry);
            }
        }

        let ck_ref = self.checkout(checkout_id)?;
        let is_untracked = |path: &CanonicalPath| {
            let remote = changes_by_path.get(path).copied();
            remote.is_some_and(|e| e.kind == ChangeKind::Untracked) || ck_ref.is_ignored(path, {
                remote.and_then(|e| match &e.kind { ChangeKind::Present(m) => Some(m.is_dir()), _ => None })
                    .or_else(|| live_map.get(path).map(FileMetadata::is_dir))
                    .or_else(|| last_synced_rows.get(path).and_then(|r| r.meta.as_ref()).map(FileMetadata::is_dir))
                    .unwrap_or(false)
            })
        };

        let deleted_dirs: Vec<CanonicalPath> = last_synced_rows
            .keys()
            .chain(std::iter::once(&central))
            .filter(|path| {
                if is_untracked(path) { return false; }
                let deleted = match changes_by_path.get(*path).copied() {
                    Some(e) => e.kind == ChangeKind::Deleted,
                    None => is_snapshot && last_synced_rows.contains_key(*path),
                };
                deleted && (live_map.get(*path).is_some_and(FileMetadata::is_dir) || *path == &central)
            })
            .cloned()
            .collect();

        let mut all_paths: BTreeSet<CanonicalPath> = changes_by_path
            .keys()
            .chain(live_map.keys())
            .chain(last_synced_rows.keys())
            .cloned()
            .collect();
        all_paths.remove(&central);

        let mut entries = Vec::new();
        let mut fingerprints = BTreeMap::new();
        for path in all_paths {
            if is_reserved(&central, &path) || is_untracked(&path) {
                continue;
            }
            let live = live_map.get(&path);
            let base = last_synced_rows.get(&path);
            let remote = changes_by_path.get(&path).copied();
            let in_deleted_dir = deleted_dirs.iter().any(|d| d != &path && d.covers(&path));
            let effective_delete_seq = match remote {
                Some(entry) if entry.kind == ChangeKind::Deleted => Some(Some(entry.seq)),
                None if is_snapshot && base.is_some() => Some(None),
                _ => None,
            };
            let planned = match (effective_delete_seq, remote) {
                (Some(del_seq), _) => match (base, live) {
                    (Some(b), Some(l)) => {
                        let unchanged = l.is_dir()
                            || b.node == file_node(l)
                            || b.content_hash == Some(l.content_hash());
                        Some((
                            if unchanged {
                                PlanAction::DeleteLocal
                            } else {
                                PlanAction::Conflict
                            },
                            del_seq,
                        ))
                    }
                    (None, Some(l)) => Some((
                        if !in_deleted_dir {
                            PlanAction::PushEdit
                        } else if l.is_dir() {
                            PlanAction::DeleteLocal
                        } else {
                            PlanAction::Conflict
                        },
                        None,
                    )),
                    _ => None,
                },
                (
                    None,
                    Some(ChangeEntry {
                        seq,
                        kind: ChangeKind::Present(m),
                        ..
                    }),
                ) => {
                    if *seq > 0
                        && base.is_some_and(|b| b.base_seq == Some(*seq) || (b.base_seq.is_none() && b.node == file_node(m)))
                    {
                        match live {
                            None => Some((PlanAction::PushDelete, Some(*seq))),
                            Some(l) if file_node(l) == base.unwrap().node => None,
                            Some(_) => Some((PlanAction::PushEdit, Some(*seq))),
                        }
                    } else if live == Some(m) {
                        None
                    } else {
                        live.map_or(Some(PlanAction::Pull), |l| {
                            match decide_incoming_with_base(
                                Some(l),
                                base.map(|b| b.node),
                                base.and_then(|b| b.meta.as_ref()),
                                m,
                                true,
                            ) {
                                ReplicaAction::NoopRefresh => None,
                                ReplicaAction::ApplyMetaOnly => Some(PlanAction::UpdateMode),
                                ReplicaAction::DeferToLocalContent => Some(PlanAction::PushEdit),
                                ReplicaAction::Apply => Some(PlanAction::Pull),
                                ReplicaAction::SidecarThenApply => Some(PlanAction::Conflict),
                            }
                        })
                        .map(|action| (action, Some(*seq)))
                    }
                }
                (None, _) if in_deleted_dir => live.map(|l| {
                    (
                        if l.is_dir() {
                            PlanAction::DeleteLocal
                        } else {
                            PlanAction::Conflict
                        },
                        None,
                    )
                }),
                (None, _) => match (live, base) {
                    (Some(_), None) => Some((PlanAction::PushEdit, None)),
                    (Some(l), Some(b)) if b.node != file_node(l) => {
                        Some((PlanAction::PushEdit, b.base_seq))
                    }
                    (None, Some(b)) => Some((PlanAction::PushDelete, b.base_seq)),
                    _ => None,
                },
            };
            if let Some((action, seq)) = planned {
                let fp = match self.resolve_present_host(checkout_id, &path)? {
                    Some(host) => meta::StatFingerprint::from_path(&host).map_err(SlaveError::io(&host))?,
                    None => None,
                };
                fingerprints.insert(path.clone(), fp);
                entries.push(PlanEntry { path, action, seq });
            }
        }
        Ok(SyncPlan::build(checkout_id.into(), entries, fingerprints))
    }

    pub(super) fn alloc_transfer_id(&mut self) -> TransferId {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        TransferId(id)
    }

    pub(super) fn prune_pending_hash(&mut self) {
        if !self.pending_hash.is_empty() {
            self.pending_hash.retain(|n| match &n.key {
                HashKey::Checkout { id, path } => self
                    .checkouts
                    .get(id)
                    .is_some_and(|ck| ck.observer.is_hashing(path)),
                HashKey::Central(_) => false,
            });
        }
    }

    pub fn pin_check(&self, peer: [u8; 32]) -> Result<(), Reply> {
        if self.cfg.pins_master().iter().any(|pin| pin == &peer) {
            Ok(())
        } else {
            Err(Reply::Hangup {
                reason: "master pin miss".into(),
            })
        }
    }

    /// Clear all session-scoped in-flight state (crawl walks/pages, hashing
    /// queues, pending bulk/pull/rename state) so disconnecting mid-rescan or
    /// mid-hash never wedges a later session.
    pub fn reset_session_state(&mut self) {
        self.subscribed = false;
        self.clear_all_inflight();
        self.rescan_queue.clear();
        self.pending_hash.clear();
        for checkout in self.checkouts.values_mut() {
            checkout.known_master_seq = 0;
            checkout.reset_catchup();
            checkout.observer.reset();
        }
    }

    pub fn subscribe(&mut self) -> ProtocolMessage {
        self.reset_session_state();
        let msg = self.subscribe_message();
        self.status.outbound(None, &msg);
        msg
    }

    fn subscribe_message(&self) -> ProtocolMessage {
        ProtocolMessage::Subscribe {
            slave_id: self.cfg.slave_id().into(),
            checkouts: self
                .cfg
                .checkouts()
                .iter()
                .filter(|checkout| !self.denied_centrals.contains(checkout.central()))
                .map(|checkout| {
                    let id = checkout.id().as_str();
                    let ck = self.checkouts.get(id);
                    CheckoutRef {
                        id: id.into(),
                        central: checkout.central().clone(),
                        case_insensitive: ck
                            .map(|c| c.case_insensitive)
                            .unwrap_or_else(|| is_case_insensitive_path(checkout.local())),
                        conflicts: ck.map_or(0, |c| c.conflict_count),
                    }
                })
                .collect(),
        }
    }

    pub fn slave_id(&self) -> &str { self.cfg.slave_id() }
    pub fn tune(&self) -> &Tune { self.cfg.tune() }
    pub fn has_checkout(&self, id: &str) -> bool { self.checkouts.contains_key(id) }
    pub fn checkout_local(&self, id: &str) -> Option<&std::path::Path> { self.checkouts.get(id).map(|c| c.local.as_path()) }
    pub fn storage(&self) -> RedbStorage { self.store.clone() }
    pub fn checkout_case_insensitive(&self, id: &str) -> Option<bool> { self.checkouts.get(id).map(|c| c.case_insensitive) }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_checkout_case_insensitive(&mut self, id: &str, case_insensitive: bool) -> Result<(), SlaveError> {
        let checkout = self.checkouts.get_mut(id).ok_or_else(|| SlaveError::UnknownCheckout(id.into()))?;
        checkout.case_insensitive = case_insensitive;
        Ok(())
    }

    pub fn master_addr(&self) -> &str { self.cfg.master_addr() }
    pub fn transport(&self) -> crate::config::TransportKind { self.cfg.transport() }
    pub fn pins_master(&self) -> &[[u8; 32]] { self.cfg.pins_master() }
    pub fn watched_checkouts(&self) -> Vec<(String, PathBuf, CanonicalPath, Arc<RwLock<CombinedIgnores>>)> {
        self.checkouts.iter().map(|(id, ck)| (id.clone(), ck.local.clone(), ck.central.clone(), ck.observer.ignores_handle())).collect()
    }
    pub fn watcher_debounce_ms(&self) -> u64 { self.cfg.watcher_debounce_ms() }
    pub fn rescan_interval_seconds(&self) -> u64 { self.cfg.rescan_interval_seconds() }
    pub fn status_interval_seconds(&self) -> u64 { self.cfg.status_interval_seconds() }

    pub fn status_snapshot(&self, link: LinkState) -> SlaveStatus {
        let pending_dl: usize = self.pending_downloads.values().map(|d| d.waiters.len()).sum();
        let pending_up: usize = self.pending_uploads.values().map(Vec::len).sum();
        let queues = Queues {
            pending: pending_dl + pending_up, parked: link.parked, sending: link.sending, work: link.work_depth, ..Queues::default()
        };
        let link_name = if link.connected { "connected" } else if self.status.has_error() { "reconnecting" } else { "disconnected" };
        let mut status = self.status.snapshot_slave(link.connected, link_name.into(), queues);
        status.conflicts = self.checkouts.values().map(|c| c.conflict_count).sum();
        let mut recent: Vec<_> = self.checkouts.values().flat_map(|c| c.recent_conflicts.iter()).collect();
        recent.sort_by(|a, b| b.0.cmp(&a.0));
        status.recent_conflicts = recent.into_iter().take(5).map(|(_, p)| p.clone()).collect();
        status.checkouts = self.sorted_checkout_ids().into_iter().filter_map(|id| {
            let ck = self.checkouts.get(&id)?;
            let dl = self.pending_downloads.values().flat_map(|d| &d.waiters).filter(|w| w.checkout_id == id).count();
            Some(CheckoutStatus {
                id, catchup: ck.catchup.as_str().into(), known_master_seq: ck.known_master_seq,
                synced_seq: ck.synced_seq, lag: ck.known_master_seq.saturating_sub(ck.synced_seq),
                dirty: ck.cycle.dirty_len(), in_flight_commits: ck.cycle.in_flight_len(), pending_downloads: dl,
                tmp_bytes: dir_size_bytes(&ck.local.join(RESERVED_TMP)), conflicts: ck.conflict_count,
                recent_conflicts: ck.recent_conflicts.iter().map(|(_, p)| p.clone()).collect(),
                last_catchup_at: ck.last_catchup_at, held: !ck.plan_gate.is_live(),
                disk_full: ck.disk_full.as_ref().map(|d| DiskFullStatus { dir: d.dir.display().to_string(), free_bytes: d.free_bytes, needed_bytes: d.needed_bytes, since: d.since }),
                central_disk_full: ck.central_disk_full.as_ref().map(|c| CentralDiskFullStatus { since: c.since }),
            })
        }).collect();
        if status.checkouts.iter().any(|c| c.disk_full.is_some() || c.central_disk_full.is_some()) {
            status.health = Health::Failed;
        }
        status
    }

    pub fn take_status(&mut self, link: LinkState) -> SlaveStatus {
        let status = self.status_snapshot(link);
        self.status.advance_slave_mark();
        status
    }

    pub fn control_socket(&self) -> &std::path::Path { self.cfg.control_socket() }
    pub fn control_socket_mode(&self) -> u32 { self.cfg.control_socket_mode() }
    pub fn path_snapshot(&self, checkout_id: &str, path: &CanonicalPath) -> Result<crate::control::PathIndexSnapshot, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        crate::control::PathIndexSnapshot::read(&self.store, &ck, path).map_err(SlaveError::index)
    }

    fn write_index(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        leaf: Option<&FileMetadata>,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        self.write_indexes(
            ck,
            [index::LeafChange {
                path,
                meta: leaf,
                last_synced,
            }],
        )
    }

    fn write_indexes<'a>(
        &mut self,
        ck: &CheckoutId,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
    ) -> Result<(), SlaveError> {
        let target = self
            .checkouts
            .get(ck.as_str())
            .map(|c| (c.local.clone(), c.central.clone()));
        self.write_indexes_with_stats(ck, changes, |path| {
            stat_for_target(target.as_ref(), path)
        })
    }

    pub(super) fn write_indexes_with_stats<'a>(
        &mut self,
        ck: &CheckoutId,
        changes: impl IntoIterator<Item = index::LeafChange<'a>>,
        stat_for: impl Fn(&CanonicalPath) -> Option<meta::StatFingerprint>,
    ) -> Result<(), SlaveError> {
        let changes: Vec<index::LeafChange<'a>> = changes.into_iter().collect();
        index::commit_leaves_with_stats(&self.store, ck, changes.iter().copied(), stat_for)
            .map_err(SlaveError::index)?;
        if let Some(checkout) = self.checkouts.get_mut(ck.as_str()) {
            for change in &changes {
                match change.meta {
                    Some(meta) => checkout.observer.on_index_write(change.path, meta.is_dir()),
                    None => checkout.observer.on_index_delete(change.path),
                }
            }
        }
        self.prune_pending_hash();
        Ok(())
    }

    pub fn note_status_error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        self.status.error(slave, reason);
    }

    fn record_reply(&mut self, reply: &Reply) {
        match reply {
            Reply::Send(msgs) => {
                for msg in msgs {
                    self.status.outbound(None, msg);
                }
            }
            Reply::Hangup { reason } => {
                self.status.error(None, format!("hangup:{reason}"));
            }
            Reply::Bulk(xfer) => self.status.bulk_out(None, xfer.body.len() as u64),
        }
    }

    pub fn log_level(&self) -> &str {
        self.cfg.log_level()
    }

    pub fn reload(&mut self, next: LoadedSlave) -> Result<SlaveReload, SlaveError> {
        let plan = self.cfg.plan_reload(&next)?;

        let mut next_locals: HashMap<String, PathBuf> = self
            .checkouts
            .iter()
            .filter(|(id, _)| !plan.removed.iter().any(|removed| removed == *id))
            .map(|(id, checkout)| (id.clone(), checkout.local.clone()))
            .collect();
        let mut added: Vec<(String, Checkout)> = Vec::new();
        for id in &plan.added {
            let loaded = next
                .checkout(id)
                .ok_or_else(|| SlaveError::UnknownCheckout(id.clone()))?;
            let configured = loaded.local().to_path_buf();
            fs::create_dir_all(&configured).map_err(SlaveError::io(&configured))?;
            let local = fs::canonicalize(&configured).map_err(SlaveError::io(&configured))?;
            next_locals.insert(id.clone(), local.clone());
            let (master_epoch, synced_seq) = self.store.synced_state(loaded.id()).map_err(SlaveError::index)?;
            added.push((id.clone(), Checkout::new(loaded, local, master_epoch, synced_seq)));
        }
        reject_resolved_locals(&next_locals)?;
        for (_, checkout) in &added {
            crate::cdc::wipe_tmp_dir(&checkout.local).map_err(SlaveError::io(&checkout.local))?;
        }

        for id in &plan.removed {
            if let Some(checkout) = self.checkouts.remove(id) {
                self.store
                    .delete_checkout(&checkout.id)
                    .map_err(SlaveError::index)?;
            }
            self.drop_pending_checkout(id);
            self.rescan_queue.retain(|q| q != id);
            self.prune_pending_hash();
        }
        for (id, checkout) in added {
            self.checkouts.insert(id, checkout);
        }

        let changed_ignores: Vec<_> = next.checkouts().iter().filter_map(|next_ck| {
            let id = next_ck.id().as_str();
            let old_ck = self.cfg.checkout(id)?;
            (old_ck.ignore_patterns() != next_ck.ignore_patterns() && !plan.added.iter().any(|a| a == id))
                .then(|| (id.to_owned(), next_ck.ignores().clone(), old_ck.ignore_patterns().iter().any(|p| !next_ck.ignore_patterns().contains(p))))
        }).collect();
        let pins_changed = self.cfg.pins_master() != next.pins_master();
        self.cfg = next;
        for (id, local_ig, removed) in changed_ignores {
            if let Some(ck) = self.checkouts.get_mut(&id) {
                ck.observer.set_local_ignores(local_ig);
                if removed {
                    ck.synced_seq = 0;
                    self.store.set_synced_state(&ck.id, ck.master_epoch, 0).map_err(SlaveError::index)?;
                }
            }
            if !self.safe_mode { self.untrack_ignored_local(&id)?; }
        }
        if plan.resubscribe || pins_changed {
            self.denied_centrals.clear();
            self.reset_session_state();
        }
        Ok(plan)
    }

    pub fn handle(&mut self, msg: ProtocolMessage) -> Result<Reply, SlaveError> {
        match self.step(msg)? {
            SlaveStep::Reply(reply) => Ok(reply),
            SlaveStep::FulfillBulk { job, .. } => {
                let reply = self.run_fulfill_sync(job)?;
                self.record_reply(&reply);
                Ok(reply)
            }
        }
    }

    /// Execute one inbound control message under the actor, returning any
    /// off-actor disk work explicitly as a [`SlaveStep`].
    pub fn step(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        self.status.inbound(None, &msg);
        let step = self.step_message(msg)?;
        match &step {
            SlaveStep::Reply(reply) => self.record_reply(reply),
            SlaveStep::FulfillBulk { .. } => {}
        }
        Ok(step)
    }

    fn step_message(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        match self.step_message_inner(msg) {
            Err(SlaveError::UnknownCheckout(_)) => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            other => other,
        }
    }

    fn step_message_inner(&mut self, msg: ProtocolMessage) -> Result<SlaveStep, SlaveError> {
        match msg {
            ProtocolMessage::SubscribeAck { master_seq, master_epoch, ignore, .. } => {
                Ok(SlaveStep::Reply(Reply::Send(self.on_subscribe_ack(master_seq, master_epoch, ignore)?)))
            }
            ProtocolMessage::ChangesAvailable { master_seq } => {
                Ok(SlaveStep::Reply(Reply::Send(self.on_changes_available(master_seq)?)))
            }
            ProtocolMessage::ChangesResponse {
                checkout_id,
                entries,
                next_seq,
                next_after_path,
                master_seq,
                truncated,
            } => Ok(SlaveStep::Reply(Reply::Send(self.on_changes_response(
                checkout_id,
                entries,
                next_seq,
                next_after_path,
                master_seq,
                truncated,
            )?))),
            ProtocolMessage::SubscribeReject {
                reason,
                denied_centrals,
            } => Ok(SlaveStep::Reply(
                self.on_subscribe_reject(reason, denied_centrals)?,
            )),
            ProtocolMessage::RootAck {
                checkout_id,
                path,
                matched,
                seq,
            } => Ok(SlaveStep::Reply(Reply::Send(self.on_root_ack(
                &checkout_id,
                path,
                matched,
                seq,
            )?))),
            ProtocolMessage::TransferResult(result) => {
                Ok(SlaveStep::Reply(Reply::Send(self.on_transfer_result(result)?)))
            }
            ProtocolMessage::Disconnect { reason } => {
                self.reset_session_state();
                Ok(SlaveStep::Reply(Reply::Hangup { reason }))
            }
            ProtocolMessage::Error { .. } => Ok(SlaveStep::Reply(Reply::Send(Vec::new()))),
            ProtocolMessage::BlobManifest {
                content_hash,
                size,
                chunks,
            } => Ok(SlaveStep::Reply(
                self.on_blob_manifest(content_hash, size, chunks)?,
            )),
            ProtocolMessage::NeedChunks {
                content_hash,
                missing,
            } => self.on_need_chunks(content_hash, missing),
            ProtocolMessage::BlobReady { content_hash } => {
                Ok(SlaveStep::Reply(self.on_blob_ready(content_hash)?))
            }
            ProtocolMessage::BlobMissing { content_hash } => {
                Ok(SlaveStep::Reply(self.on_blob_missing(content_hash)?))
            }
            other => Ok(SlaveStep::Reply(Reply::Send(vec![
                ProtocolMessage::error("unsupported", format!("{other:?}")),
            ]))),
        }
    }

    pub fn meta(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_meta(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub fn meta_row(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<crate::storage::MetaRow>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_meta_row(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub fn last_synced(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileNode>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .get_last_synced(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub(super) fn last_synced_row(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        self.store
            .begin_read()
            .map_err(SlaveError::index)?
            .get_last_synced_row(&checkout.id, path)
            .map_err(SlaveError::index)
    }

    pub fn synced_seq(&self, checkout_id: &str) -> Result<u64, SlaveError> {
        Ok(self.checkout(checkout_id)?.synced_seq)
    }

    fn on_changes_available(&mut self, master_seq: u64) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if let Some(ck) = self.checkouts.get_mut(&id) {
                ck.known_master_seq = ck.known_master_seq.max(master_seq);
            }
            out.extend(self.maybe_request_changes(&id, false));
        }
        Ok(out)
    }

    fn on_changes_response(
        &mut self,
        checkout_id: String,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
        next_after_path: Option<CanonicalPath>,
        master_seq: u64,
        truncated: bool,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let Some(ck) = self.checkouts.get_mut(&checkout_id) else {
            return Ok(Vec::new());
        };
        ck.known_master_seq = ck.known_master_seq.max(master_seq);
        if ck.plan_gate.is_held() || ck.disk_full.is_some() {
            ck.reset_catchup();
            return Ok(Vec::new());
        }
        if truncated && !matches!(ck.catchup, Catchup::Snapshot { .. }) {
            let rescan = ck.catchup.rescan();
            if let Some(collected) = ck.plan_gate.collecting_mut() {
                collected.clear();
            }
            return Ok(self.start_snapshot(&checkout_id, master_seq, rescan).into_iter().collect());
        }

        // Emit the next GetChanges BEFORE applying the current page so the next
        // RTT overlaps local apply while keeping at most one request in flight.
        let mut out = Vec::new();
        let page = match &mut ck.catchup {
            Catchup::Snapshot { start_seq, cursor, .. } => {
                start_seq.get_or_insert(master_seq);
                Err(std::mem::replace(cursor, next_after_path.clone()))
            }
            other => {
                let rescan = other.rescan();
                if next_seq < ck.known_master_seq {
                    *other = Catchup::Pulling { since: next_seq, rescan };
                    Ok(None)
                } else {
                    *other = Catchup::Idle;
                    Ok(Some(rescan))
                }
            }
        };
        if matches!(page, Ok(None)) || (page.is_err() && next_after_path.is_some()) {
            out.extend(ck.catchup.request(&checkout_id));
        }

        if let Some(collected) = ck.plan_gate.collecting_mut() {
            collected.extend(entries);
            return if out.is_empty() {
                self.finish_plan_gate(&checkout_id, next_seq, master_seq)
            } else {
                Ok(out)
            };
        }
        match page {
            Err(prev_cursor) => {
                self.apply_snapshot_page(&checkout_id, entries, prev_cursor, next_after_path, master_seq, out)
            }
            Ok(finish_rescan) => {
                self.apply_incremental_page(&checkout_id, entries, next_seq, finish_rescan, out)
            }
        }
    }

    pub(super) fn finish_plan_gate(
        &mut self,
        checkout_id: &str,
        next_seq: u64,
        master_seq: u64,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let (ck_id, snap_start, prev) = {
            let ck = self.checkouts.get_mut(checkout_id).unwrap();
            let snap_start = match &ck.catchup {
                Catchup::Snapshot { start_seq, .. } => Some(start_seq.unwrap_or(master_seq)),
                _ => None,
            };
            (ck.id.clone(), snap_start, std::mem::replace(&mut ck.plan_gate, PlanGate::Live))
        };
        let held_plan = match prev {
            PlanGate::Previewing { collected } => {
                let fresh = self.compute_plan(checkout_id, &collected, snap_start.is_some())?;
                if !self.safe_mode {
                    log::warn!("checkout {checkout_id}: master epoch changed since --safe preview; staying held\n{}", fresh.format_report());
                }
                fresh
            }
            PlanGate::VerifyingSaved { saved, collected } => {
                let fresh = self.compute_plan(checkout_id, &collected, snap_start.is_some())?;
                if saved.matches(&fresh) {
                    self.store.clear_saved_plan(&ck_id).map_err(SlaveError::index)?;
                    if let Some(start_seq) = snap_start {
                        self.checkouts.get_mut(checkout_id).unwrap().catchup = Catchup::Snapshot {
                            start_seq: Some(start_seq),
                            cursor: None,
                            rescan: true,
                        };
                        return self.apply_snapshot_page(checkout_id, collected, None, None, start_seq, Vec::new());
                    }
                    return self.apply_incremental_page(checkout_id, collected, next_seq, Some(true), Vec::new());
                }
                log::warn!(
                    "checkout {checkout_id}: state changed since --safe preview; staying held\n{}",
                    fresh.format_report()
                );
                fresh
            }
            other => {
                self.checkouts.get_mut(checkout_id).unwrap().plan_gate = other;
                return Ok(Vec::new());
            }
        };
        self.store
            .set_saved_plan(&ck_id, &held_plan.to_saved())
            .map_err(SlaveError::index)?;
        let ck = self.checkouts.get_mut(checkout_id).unwrap();
        ck.reset_catchup();
        ck.plan_gate = PlanGate::Held { plan: held_plan };
        Ok(Vec::new())
    }

    fn apply_remote_present(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        incoming_seq: u64,
        last_synced_row: Option<LastSyncedRow>,
        local_renames: Option<&mut LocalRenameCtx>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let indexed = self.meta(checkout_id, &path)?;
        let effective_basis = last_synced_row.as_ref().map(|r| r.node);
        let last_synced_meta = last_synced_row.and_then(|r| r.meta);
        let live_obs = self.observe_live(checkout_id, &path)?;
        if matches!(live_obs, Observation::Unreadable) {
            return Err(self.unreadable_err(checkout_id, &path)?);
        }
        let current = live_obs.as_meta();
        let incoming_seq = (incoming_seq > 0).then_some(incoming_seq);
        let keep_strict_descendants = new.is_dir();
        match decide_incoming_with_base(
            current,
            effective_basis,
            last_synced_meta.as_ref(),
            &new,
            true,
        ) {
            ReplicaAction::NoopRefresh => {
                self.drop_pending_checkout_path(checkout_id, &path);
                self.clear_dirty_for_path(checkout_id, &path, keep_strict_descendants);
                if indexed.as_ref() != Some(&new) {
                    let ck = self.checkout(checkout_id)?.id.clone();
                    self.index_ancestors(checkout_id, &path, index::LastSynced::AdoptLeaf)?;
                    self.write_index(&ck, &path, Some(&new), index::LastSynced::AdoptLeaf)?;
                }
                self.set_last_synced(checkout_id, &path, &new, incoming_seq)?;
                if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                    ck.observer.on_index_write(&path, new.is_dir());
                }
                self.prune_pending_hash();
                self.advance_cycles_to_pending()
            }
            ReplicaAction::ApplyMetaOnly => {
                self.drop_pending_checkout_path(checkout_id, &path);
                self.clear_dirty_for_path(checkout_id, &path, keep_strict_descendants);
                if self.apply_meta(checkout_id, &path, &new)? {
                    self.set_last_synced(checkout_id, &path, &new, incoming_seq)?;
                    self.advance_cycles_to_pending()
                } else {
                    self.apply_new(checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers, incoming_seq, local_renames)
                }
            }
            ReplicaAction::DeferToLocalContent => {
                self.mark_dirty(checkout_id, path, DirtyMode::CHANGED);
                self.advance_cycles_to_pending()
            }
            ReplicaAction::SidecarThenApply => {
                self.clear_dirty_for_path(checkout_id, &path, keep_strict_descendants);
                self.apply_new(checkout_id, path, new, SidecarPolicy::AlwaysIfDiffers, incoming_seq, local_renames)
            }
            ReplicaAction::Apply => {
                self.clear_dirty_for_path(checkout_id, &path, keep_strict_descendants);
                let policy = SidecarPolicy::IfChangedFrom(
                    current.and_then(|meta| meta.content().map(|(_, hash)| hash)),
                );
                self.apply_new(checkout_id, path, new, policy, incoming_seq, local_renames)
            }
        }
    }

    fn on_transfer_result(&mut self, result: TransferResult) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let TransferResult { id, checkout_id, path, outcome, master_seq, op_seqs } = result;
        let commit = self.take_in_flight_op(&checkout_id, id);

        match outcome {
            TransferOutcome::Accepted(node) => {
                let (accepted_ck, can_fast_forward) = match commit {
                    Some((claim_ck, commit)) => {
                        let (mut ff, mut first_put) = (true, true);
                        for (idx, entry) in commit.ops.iter().enumerate() {
                            let entry_seq = op_seqs.get(idx).copied().filter(|&s| s > 0).or((master_seq > 0).then_some(master_seq));
                            match entry {
                                InFlightEntry::Put { path: p, sent } => {
                                    let exact = if first_put { first_put = false; node == Some(file_node(sent)) } else { true };
                                    if exact { self.set_last_synced(&claim_ck, p, sent, entry_seq)?; } else { ff = false; }
                                }
                                InFlightEntry::Delete { path: p, had_base_seq } => {
                                    self.put_last_synced_row(&claim_ck, p, None)?;
                                    ff &= *had_base_seq;
                                }
                            }
                        }
                        (Some(claim_ck), ff)
                    }
                    None if self.checkouts.contains_key(&checkout_id) => {
                        let base_seq = (master_seq > 0).then_some(master_seq);
                        let matched = node.and_then(|acc| self.meta(&checkout_id, &path).ok().flatten().filter(|l| file_node(l) == acc));
                        if let Some(ref local) = matched {
                            self.set_last_synced(&checkout_id, &path, local, base_seq)?;
                        }
                        (Some(checkout_id.clone()), matched.is_some())
                    }
                    None => (None, false),
                };
                if let Some(ref ck_name) = accepted_ck {
                    if let Some(prev) = self.checkouts.get_mut(ck_name).and_then(|ck| ck.central_disk_full.take()) {
                        log::info!("central disk space recovered for checkout={ck_name} after={}s; resuming uploads", prev.entered_at.elapsed().as_secs());
                    }
                }
                let mut out = self.advance_cycles_to_pending()?;
                if let Some(ck_name) = accepted_ck {
                    if master_seq > 0 {
                        let ff = self.checkouts.get_mut(&ck_name).is_some_and(|ck| {
                            ck.known_master_seq = ck.known_master_seq.max(master_seq);
                            if !can_fast_forward || ck.is_catching_up() || ck.pending_synced_seq > 0 || master_seq <= ck.synced_seq {
                                return false;
                            }
                            if op_seqs.is_empty() {
                                master_seq == ck.synced_seq.saturating_add(1)
                            } else {
                                let unique: HashSet<u64> = op_seqs.iter().copied().collect();
                                (master_seq - ck.synced_seq) == op_seqs.len() as u64
                                    && unique.len() == op_seqs.len()
                                    && op_seqs.iter().all(|&s| s > ck.synced_seq && s <= master_seq)
                            }
                        });
                        if ff { self.advance_synced_seq(&ck_name, master_seq)?; }
                        if self.subscribed { out.extend(self.maybe_request_changes(&ck_name, false)); }
                    }
                    self.maybe_emit_root_report(&ck_name, &mut out)?;
                }
                Ok(out)
            }
            TransferOutcome::Rejected(current) => {
                if !self.checkouts.contains_key(&checkout_id) {
                    return Ok(Vec::new());
                }
                let mut check_recreated = false;
                if let Some((_, commit)) = commit {
                    let multi = commit.ops.len() > 1;
                    for entry in commit.ops {
                        let p = entry.path();
                        if p == &path {
                            check_recreated |= matches!(entry, InFlightEntry::Delete { .. });
                        } else {
                            self.mark_dirty(&checkout_id, p.clone(), DirtyMode::CHANGED);
                        }
                    }
                    if multi {
                        if let Some(ck) = self.checkouts.get_mut(&checkout_id) { ck.verify.request(); }
                    }
                }
                if master_seq > 0 {
                    if let Some(ck) = self.checkouts.get_mut(&checkout_id) {
                        ck.known_master_seq = ck.known_master_seq.max(master_seq);
                    }
                }
                if check_recreated && current.is_none() && self.still_present(&checkout_id, &path)? {
                    self.put_last_synced_row(&checkout_id, &path, None)?;
                    self.mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
                    return self.advance_cycles_to_pending();
                }
                let keep_strict_descendants = current.as_ref().is_some_and(FileMetadata::is_dir);
                self.clear_dirty_for_path(&checkout_id, &path, keep_strict_descendants);
                let needed = current.as_ref().map_or(0, FileMetadata::size);
                let apply_res = match current {
                    None => self.remove_path_for_sync(&checkout_id, &path, SidecarPolicy::AlwaysIfDiffers, false).map(|()| Vec::new()),
                    Some(winner) => self.apply_new(
                        &checkout_id, path, winner, SidecarPolicy::AlwaysIfDiffers, (master_seq > 0).then_some(master_seq), None,
                    ),
                };
                let mut msgs = match apply_res {
                    Ok(m) => m,
                    Err(SlaveError::NoSpace { dir }) => {
                        self.enter_disk_full(&checkout_id, dir, needed);
                        return Ok(Vec::new());
                    }
                    Err(err) => return Err(err),
                };
                msgs.extend(self.advance_cycles_to_pending()?);
                if master_seq > 0 && self.subscribed {
                    msgs.extend(self.maybe_request_changes(&checkout_id, false));
                }
                self.maybe_emit_root_report(&checkout_id, &mut msgs)?;
                Ok(msgs)
            }
            TransferOutcome::Failed(failure) => {
                if failure == TransferFailure::NoSpace {
                    if id.is_none() {
                        self.abort_uploads_no_space();
                    } else if self.checkouts.contains_key(&checkout_id) {
                        self.requeue_failed_commit(&checkout_id, commit, path);
                        self.enter_central_disk_full(&checkout_id);
                    }
                } else if failure.is_retryable() && self.checkouts.contains_key(&checkout_id) {
                    self.requeue_failed_commit(&checkout_id, commit, path);
                }
                let mut out = self.advance_cycles_to_pending()?;
                self.maybe_emit_root_report(&checkout_id, &mut out)?;
                Ok(out)
            }
        }
    }

    fn requeue_failed_commit(
        &mut self,
        checkout_id: &str,
        commit: Option<(String, cycle::InFlightCommit)>,
        path: CanonicalPath,
    ) {
        if let Some((ck, commit)) = commit {
            for entry in commit.ops {
                let mode = match entry {
                    InFlightEntry::Put { .. } => DirtyMode::FORCE_OFFER,
                    InFlightEntry::Delete { .. } => DirtyMode::CHANGED,
                };
                self.mark_dirty(&ck, entry.path().clone(), mode);
            }
        } else {
            self.mark_dirty(checkout_id, path, DirtyMode::FORCE_OFFER);
        }
    }

    fn apply_new(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        incoming_seq: Option<u64>,
        local_renames: Option<&mut LocalRenameCtx>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let want_hash = new.content_hash();
        let immediate = if new.is_dir() || new.size() == 0 {
            Some(apply::LiveSource::Bytes(&[]))
        } else if let Some(part) = self.take_local_rename_source(checkout_id, &new, local_renames)? {
            Some(apply::LiveSource::Part(part))
        } else {
            self.stage_local_blob(checkout_id, want_hash, new.kind(), new.size())?
        };
        if let Some(source) = immediate {
            self.drop_pending_checkout_path(checkout_id, &path);
            self.install_to_checkout(checkout_id, &path, &new, source, sidecar_policy)?;
            if incoming_seq.is_some() {
                self.set_last_synced(checkout_id, &path, &new, incoming_seq)?;
            }
            self.clear_dirty_for_path(checkout_id, &path, new.is_dir());
            let mut out = self.advance_cycles_to_pending()?;
            self.maybe_emit_root_report(checkout_id, &mut out)?;
            return Ok(out);
        }
        self.track_pending_download(checkout_id, path, new, sidecar_policy, incoming_seq)?;
        let mut out = Vec::new();
        self.pump_transfers(&mut out)?;
        Ok(out)
    }

    fn record_catchup_trash(&mut self, checkout_id: &str, hash: ContentHash, size: u64, path: PathBuf) {
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.catchup_trash.entry(hash).or_default().push((size, path));
        }
    }

    fn take_local_rename_source(
        &mut self,
        checkout_id: &str,
        new: &FileMetadata,
        local_renames: Option<&mut LocalRenameCtx>,
    ) -> Result<Option<crate::cdc::StagedPart>, SlaveError> {
        if !new.is_file() || new.size() == 0 {
            return Ok(None);
        }
        let (want_hash, want_size) = (new.content_hash(), new.size());
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            while let Some(entries) = ck.catchup_trash.get_mut(&want_hash) {
                let Some(pos) = entries.iter().position(|(sz, _)| *sz == want_size) else { break };
                let (_, trash_path) = entries.swap_remove(pos);
                if entries.is_empty() { ck.catchup_trash.remove(&want_hash); }
                if fs::symlink_metadata(&trash_path).is_ok_and(|md| md.file_type().is_file() && md.len() == want_size) {
                    return Ok(Some(crate::cdc::StagedPart::from_verified(trash_path, want_size, want_hash)));
                }
            }
        }
        if let Some(ctx) = local_renames {
            while let Some(from) = ctx.pending_deletes.get_mut(&want_hash).and_then(Vec::pop) {
                if !ctx.consumed_deletes.contains(&from) {
                    if let Some(part) = self.stash_unchanged_file(checkout_id, &from, Some((want_hash, want_size)), true)? {
                        ctx.consumed_deletes.insert(from);
                        return Ok(Some(part));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Move an unchanged synced regular file at `path` into `.arborsync-tmp/trash/`
    /// and return a verified `StagedPart` (0 hashing on clean `StatFingerprint`, <=1 hash on fallback).
    fn stash_unchanged_file(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        expect: Option<(ContentHash, u64)>,
        slow_fallback: bool,
    ) -> Result<Option<crate::cdc::StagedPart>, SlaveError> {
        let (Some(ls), Some(host)) = (self.last_synced_row(checkout_id, path)?, self.resolve_present_host(checkout_id, path)?) else {
            return Ok(None);
        };
        let local = self.checkout(checkout_id)?.local.clone();
        if let Some(row) = self.meta_row(checkout_id, path)? {
            let (hash, size) = (row.meta.content_hash(), row.meta.size());
            if row.meta.is_file()
                && size > 0
                && expect.is_none_or(|e| e == (hash, size))
                && (ls.content_hash == Some(hash) || ls.node == file_node(&row.meta))
            {
                if let (Some(prev_fp), Some(before_fp)) = (row.stat, meta::StatFingerprint::from_path(&host).map_err(SlaveError::io(&host))?) {
                    if prev_fp.matches_clean(&before_fp, row.observed_at_ns) {
                        let Some(trash) = apply::move_to_catchup_trash(&local, host.as_path())? else { return Ok(None) };
                        if fs::symlink_metadata(&trash).is_ok_and(|md| {
                            md.file_type().is_file() && meta::StatFingerprint::from_metadata(&md).rename_key() == before_fp.rename_key()
                        }) {
                            return Ok(Some(crate::cdc::StagedPart::from_verified(trash, size, hash)));
                        }
                        let _ = fs::rename(&trash, host.as_path());
                        return Ok(None);
                    }
                }
            }
        }
        let Some((want_hash, want_size)) = expect.filter(|_| slow_fallback) else { return Ok(None) };
        if ls.content_hash != Some(want_hash)
            || !fs::symlink_metadata(&host).is_ok_and(|md| md.file_type().is_file() && md.len() == want_size)
        {
            return Ok(None);
        }
        let Some(trash) = apply::move_to_catchup_trash(&local, host.as_path())? else { return Ok(None) };
        if matches!(
            meta::observe_isolated_path(&trash).map_err(SlaveError::io(&trash))?,
            Observation::Present(p) if p.as_meta().is_file() && p.as_meta().size() == want_size && p.content_hash() == want_hash
        ) {
            return Ok(Some(crate::cdc::StagedPart::from_verified(trash, want_size, want_hash)));
        }
        let _ = fs::rename(&trash, host.as_path());
        Ok(None)
    }

    pub(super) fn detect_on_disk_case_collision(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<String>, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        if !checkout.case_insensitive {
            return Ok(None);
        }
        let relative = strip_central(&checkout.central, path)?;
        find_on_disk_case_collision(&checkout.local, &relative)
            .map_err(SlaveError::io(&checkout.local))
    }

    pub(super) fn install_to_checkout(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        source: apply::LiveSource<'_>,
        sidecar_policy: SidecarPolicy,
    ) -> Result<(), SlaveError> {
        // If a local symlink or regular file sits at an ancestor of `path` inside
        // this checkout, displace it (sidecaring unsynced content) before mutating
        // `path` so we never follow a symlink ancestor or hit `EscapesRoot`.
        let central = self.checkout(checkout_id)?.central.clone();
        let mut ancestors: Vec<CanonicalPath> = path
            .ancestors()
            .filter(|a| a != &central && central.covers(a))
            .collect();
        ancestors.reverse();
        for anc in ancestors {
            let Some(anc_host) = self.resolve_present_host(checkout_id, &anc)? else {
                continue;
            };
            if let Ok(md) = fs::symlink_metadata(&anc_host) {
                if !md.file_type().is_dir() {
                    self.remove_path_for_sync(checkout_id, &anc, SidecarPolicy::AlwaysIfDiffers, false)?;
                }
            }
        }
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        if let Some(existing) = self.detect_on_disk_case_collision(checkout_id, path)? {
            let sidecar = conflict_sidecar_path(&local, path, &new.content_hash());
            let is_new = fs::symlink_metadata(&sidecar).is_err();
            apply::write_incoming_sidecar(&sidecar, new, source)?;
            log::warn!("case-insensitive collision on checkout {checkout_id}: {} vs '{existing}'", path.as_str());
            if !new.is_dir() {
                self.record_conflict(checkout_id, path, is_new);
            }
            return Ok(());
        }
        let prepared = apply::PreparedEntry::from_source(new.clone(), source);
        let mut applied = match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceInstall(prepared),
        )? {
            apply::MutationResult::Applied(applied) => applied,
            apply::MutationResult::Diverged(_) => {
                unreachable!("ForceInstall with prepared content never diverges")
            }
        };
        if let Some(old) = applied.take_old() {
            if let Err(err) = self.preserve_displaced(
                checkout_id, path, &old, Some(new.kind()), new.content_hash(), sidecar_policy, false,
            ) {
                if matches!(err, SlaveError::NoSpace { .. }) {
                    if let Ok(t) = HostPath::resolve(&local, &relative) {
                        if fs::rename(old.tmp_path(), t.as_path()).is_ok() { let _ = old.into_trash_path(); }
                    }
                }
                return Err(err);
            }
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, path, index::LastSynced::AdoptLeaf)?;
        self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf)?;
        Ok(())
    }

    pub fn note_outbound(&mut self, msg: &ProtocolMessage) {
        self.status.outbound(None, msg);
    }

    pub fn note_bulk_out(&mut self, bytes: u64) {
        self.status.bulk_out(None, bytes);
    }

    fn host_for(&self, checkout_id: &str, path: &CanonicalPath) -> Result<HostPath, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        Ok(HostPath::resolve_in_checkout(&checkout.local, &checkout.central, path)
            .map_err(PathError::from)?)
    }

    pub(super) fn resolve_present_host(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<HostPath>, SlaveError> {
        match self.host_for(checkout_id, path) {
            Ok(host) => Ok(Some(host)),
            Err(SlaveError::Path(PathError::EscapesRoot)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub(super) fn still_present(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<bool, SlaveError> {
        match self.resolve_present_host(checkout_id, path)? {
            Some(host) => meta::still_present(&host).map_err(SlaveError::io(&host)),
            None => Ok(false),
        }
    }

    /// Fully observe `path` on disk without ever reusing cached hashes.
    pub(super) fn observe_live(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Observation, SlaveError> {
        if self.detect_on_disk_case_collision(checkout_id, path)?.is_some() {
            return Ok(Observation::Absent);
        }
        let Some(host) = self.resolve_present_host(checkout_id, path)? else {
            return Ok(Observation::Absent);
        };
        meta::observe_path(&host).map_err(SlaveError::io(&host))
    }

    pub(super) fn unreadable_err(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<SlaveError, SlaveError> {
        let host = self
            .resolve_present_host(checkout_id, path)?
            .map_or_else(|| PathBuf::from(path.as_str()), HostPath::into_path_buf);
        Ok(SlaveError::Io {
            path: host,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot verify unreadable or special local entry",
            ),
        })
    }

    /// Apply metadata in place only if the pinned disk entry still matches the
    /// expected content hash. Returns `Ok(false)` when disk diverged concurrently.
    pub(super) fn apply_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
    ) -> Result<bool, SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        match apply::mutate(
            &local,
            &relative,
            apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(new.clone())),
        )? {
            apply::MutationResult::Applied(_) => {}
            apply::MutationResult::Diverged(_) => return Ok(false),
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, path, Some(new), index::LastSynced::AdoptLeaf)?;
        Ok(true)
    }

    pub(super) fn remove_path_for_sync(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        policy: SidecarPolicy,
        stash_trash: bool,
    ) -> Result<(), SlaveError> {
        self.clear_pending_under(checkout_id, path);
        self.clear_dirty_for_path(checkout_id, path, false);
        let indexed = self.meta(checkout_id, path)?;
        if stash_trash {
            if let Some(part) = self.stash_unchanged_file(checkout_id, path, None, false)? {
                let (hash, size) = (part.content_hash(), part.size());
                self.record_catchup_trash(checkout_id, hash, size, part.into_path());
                return self.purge_deleted_index(checkout_id, path, true);
            }
        }
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let mut applied = match apply::mutate(&local, &relative, apply::Mutation::ForceRemove { recursive: true }) {
            Ok(apply::MutationResult::Applied(applied)) => applied,
            Ok(apply::MutationResult::Diverged(_)) => unreachable!("recursive ForceRemove never diverges"),
            Err(apply::ApplyError::EscapesRoot) => return self.purge_deleted_index(checkout_id, path, indexed.is_some()),
            Err(err) => return Err(err.into()),
        };
        let had_old = applied.old().is_some();
        if let Some(old) = applied.take_old() {
            let preserved = match self.preserve_displaced(
                checkout_id, path, &old, None, ContentHash::ZERO, policy, stash_trash,
            ) {
                Ok(v) => v,
                Err(err) => {
                    if matches!(err, SlaveError::NoSpace { .. }) {
                        if let Ok(t) = HostPath::resolve(&local, &relative) {
                            if fs::rename(old.tmp_path(), t.as_path()).is_ok() { let _ = old.into_trash_path(); }
                        }
                    }
                    return Err(err);
                }
            };
            if let Some((hash, size)) = preserved {
                let tmp = old.into_trash_path();
                match apply::move_to_catchup_trash(&local, &tmp)? {
                    Some(trash_path) => self.record_catchup_trash(checkout_id, hash, size, trash_path),
                    None => { let _ = fs::remove_file(&tmp); }
                }
            }
        }
        self.purge_deleted_index(checkout_id, path, had_old || indexed.is_some())
    }

    pub(super) fn untrack_path_local(&mut self, checkout_id: &str, path: &CanonicalPath) -> Result<(), SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        if path == &central { return Ok(()); }
        self.clear_pending_under(checkout_id, path);
        self.clear_dirty_for_path(checkout_id, path, false);
        self.write_index(&ck, path, None, index::LastSynced::Untrack)
    }

    pub(super) fn untrack_ignored_local(&mut self, checkout_id: &str) -> Result<(), SlaveError> {
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        let txn = self.store.begin_read().map_err(SlaveError::index)?;
        let items: Vec<_> = txn.range_meta(&ck_id, &central).map_err(SlaveError::index)?.into_iter().map(|(p, m)| (p, m.is_dir()))
            .chain(txn.range_last_synced(&ck_id, &central).map_err(SlaveError::index)?.into_iter()
                .map(|(p, r)| (p, r.meta.as_ref().is_some_and(FileMetadata::is_dir))))
            .collect();
        drop(txn);
        let roots = self.checkout(checkout_id)?.observer.ignores_handle().read().expect("ignores").ignored_roots(&central, items);
        if roots.is_empty() { return Ok(()); }
        for (p, _) in &roots { self.clear_pending_under(checkout_id, p); self.clear_dirty_for_path(checkout_id, p, false); }
        let changes: Vec<_> = roots.iter().map(|(path, _)| index::LeafChange { path, meta: None, last_synced: index::LastSynced::Untrack }).collect();
        self.write_indexes_with_stats(&ck_id, changes, |_| None)
    }

    pub(super) fn purge_deleted_index(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        update_meta: bool,
    ) -> Result<(), SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        if update_meta {
            self.write_index(&ck, path, None, index::LastSynced::AdoptLeaf)
        } else {
            self.store
                .write_batch(|batch| batch.del_last_synced_prefix(&ck, path))
                .map_err(SlaveError::index)?;
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.observer.on_index_delete(path);
            }
            self.prune_pending_hash();
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn preserve_displaced(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        old: &apply::SwappedOut,
        incoming_kind: Option<EntryKind>,
        incoming_hash: ContentHash,
        policy: SidecarPolicy,
        stash_trash: bool,
    ) -> Result<Option<(ContentHash, u64)>, SlaveError> {
        let verified = match old.observe().map_err(SlaveError::io(old.tmp_path()))? {
            Observation::Absent => return Ok(None),
            Observation::Unreadable => return Err(self.unreadable_err(checkout_id, path)?),
            Observation::Present(meta) => meta,
        };
        if verified.is_dir() {
            self.sidecar_dir_tree(checkout_id, path, old.tmp_path(), stash_trash)?;
            return Ok(None);
        }
        if incoming_kind == Some(verified.kind()) && verified.content_hash() == incoming_hash {
            return Ok(None);
        }
        if let SidecarPolicy::IfChangedFrom(expected) = policy {
            let row = self.last_synced_row(checkout_id, path)?;
            let last_node = row.as_ref().map(|r| r.node);
            let last_content = row.as_ref().and_then(|r| r.content_hash).or(expected);
            let basis = last_node.unwrap_or(FileNode::ZERO);
            if expected == Some(verified.content_hash())
                || decide_master_won_delete(Some(verified.as_meta()), basis, last_node, last_content)
                    != DeleteAction::SidecarThenRemove
            {
                return Ok(
                    (stash_trash && verified.as_meta().is_file() && verified.as_meta().size() > 0)
                        .then(|| (verified.content_hash(), verified.as_meta().size())),
                );
            }
        }
        self.save_conflict_sidecar(checkout_id, path, old.tmp_path(), verified.kind(), &verified.content_hash())?;
        Ok(None)
    }

    fn save_conflict_sidecar(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        src: &Path,
        kind: EntryKind,
        hash: &ContentHash,
    ) -> Result<(), SlaveError> {
        let sidecar = conflict_sidecar_path(&self.checkout(checkout_id)?.local, path, hash);
        let is_new = fs::symlink_metadata(&sidecar).is_err();
        apply::write_sidecar(src, &sidecar, kind)?;
        self.record_conflict(checkout_id, path, is_new);
        Ok(())
    }

    fn record_conflict(&mut self, checkout_id: &str, path: &CanonicalPath, is_new: bool) {
        log::warn!("conflict saved for checkout={checkout_id} path={}", path.as_str());
        let subscribed = self.subscribed;
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            if is_new {
                ck.conflict_count += 1;
            } else if let Some(i) = ck.recent_conflicts.iter().position(|(_, p)| p == path.as_str()) {
                ck.recent_conflicts.remove(i);
            }
            ck.recent_conflicts.insert(0, (SystemTime::now(), path.as_str().to_string()));
            ck.recent_conflicts.truncate(5);
            if subscribed {
                ck.verify.request();
            }
        }
    }

    fn sidecar_dir_tree(
        &mut self,
        checkout_id: &str,
        dir_path: &CanonicalPath,
        host_dir: &Path,
        stash_trash: bool,
    ) -> Result<(), SlaveError> {
        let local = self.checkout(checkout_id)?.local.clone();
        let mut stack: Vec<(Option<CanonicalPath>, PathBuf)> =
            vec![(Some(dir_path.clone()), host_dir.to_path_buf())];
        while let Some((canon_dir, cur_host)) = stack.pop() {
            let rd = match fs::read_dir(&cur_host) {
                Ok(rd) => rd,
                Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => continue,
                Err(err) => return Err(SlaveError::io(&cur_host)(err)),
            };
            for entry in rd {
                let entry = entry.map_err(SlaveError::io(&cur_host))?;
                let child_host = entry.path();
                let raw_name = entry.file_name();
                let child_canon = canon_dir.as_ref().and_then(|parent| {
                    raw_name
                        .to_str()
                        .and_then(|s| crate::path::join_central(parent, s).ok())
                });
                let live = match meta::observe_isolated_path(&child_host)
                    .map_err(SlaveError::io(&child_host))?
                {
                    Observation::Absent => continue,
                    Observation::Unreadable => {
                        return Err(self.unreadable_err(
                            checkout_id,
                            child_canon.as_ref().unwrap_or(dir_path),
                        )?);
                    }
                    Observation::Present(meta) => meta,
                };
                if live.is_dir() {
                    stack.push((child_canon, child_host));
                    continue;
                }
                let synced = match &child_canon {
                    Some(c) => self.last_synced_row(checkout_id, c)?.is_some_and(|r| {
                        r.node == file_node(live.as_meta())
                            || (r.meta.as_ref().is_none_or(|m| m.kind() == live.kind())
                                && r.content_hash == Some(live.content_hash()))
                    }),
                    None => false,
                };
                if !synced {
                    let sidecar_key = child_canon.unwrap_or_else(|| {
                        let lossy: String = raw_name
                            .to_string_lossy()
                            .chars()
                            .map(|ch| if ch == '/' || ch == '\0' { '_' } else { ch })
                            .collect();
                        crate::path::join_central(dir_path, &lossy)
                            .unwrap_or_else(|_| dir_path.clone())
                    });
                    self.save_conflict_sidecar(checkout_id, &sidecar_key, &child_host, live.kind(), &live.content_hash())?;
                } else if stash_trash && live.as_meta().is_file() && live.as_meta().size() > 0 {
                    if let Some(trash_path) = apply::move_to_catchup_trash(&local, &child_host)? {
                        self.record_catchup_trash(checkout_id, live.content_hash(), live.as_meta().size(), trash_path);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn set_last_synced(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        meta: &FileMetadata,
        base_seq: Option<u64>,
    ) -> Result<(), SlaveError> {
        self.put_last_synced_row(
            checkout_id,
            path,
            Some(&LastSyncedRow {
                node: file_node(meta),
                content_hash: Some(meta.content_hash()),
                meta: Some(meta.clone()),
                base_seq,
            }),
        )
    }

    fn put_last_synced_row(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        row: Option<&LastSyncedRow>,
    ) -> Result<(), SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        self.store
            .write_batch(|batch| match row {
                Some(row) => batch.put_last_synced_row(&ck, path, row),
                None => batch.del_last_synced(&ck, path),
            })
            .map_err(SlaveError::index)
    }

    fn index_ancestors(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let mut missing: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for dir in ancestors {
            if !central.covers(&dir) {
                continue;
            }
            if self
                .store
                .get_meta(&ck, &dir)
                .map_err(SlaveError::index)?
                .is_some()
            {
                continue;
            }
            let host = HostPath::resolve_in_checkout(&local, &central, &dir)
                .map_err(PathError::from)?;
            fs::create_dir_all(&host).map_err(SlaveError::io(&host))?;
            let Some(found) = meta::collect_from_path(&host).map_err(SlaveError::io(&host))? else {
                continue;
            };
            missing.push((dir, found));
        }
        if !missing.is_empty() {
            let changes: Vec<index::LeafChange<'_>> = missing
                .iter()
                .map(|(dir, found)| index::LeafChange {
                    path: dir,
                    meta: Some(found),
                    last_synced,
                })
                .collect();
            self.write_indexes(&ck, changes)?;
        }
        Ok(())
    }

    fn sorted_checkout_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.checkouts.keys().cloned().collect();
        ids.sort();
        ids
    }
    fn checkout_target(&self, checkout_id: &str, path: &CanonicalPath) -> Result<(PathBuf, CanonicalPath), SlaveError> {
        let ck = self.checkout(checkout_id)?;
        Ok((ck.local.clone(), strip_central(&ck.central, path)?))
    }
    fn checkout_id_central(&self, checkout_id: &str) -> Result<(CheckoutId, CanonicalPath), SlaveError> {
        let ck = self.checkout(checkout_id)?;
        Ok((ck.id.clone(), ck.central.clone()))
    }
    fn checkout_info(&self, checkout_id: &str) -> Result<(CheckoutId, PathBuf, CanonicalPath), SlaveError> {
        let ck = self.checkout(checkout_id)?;
        Ok((ck.id.clone(), ck.local.clone(), ck.central.clone()))
    }
    fn checkout(&self, id: &str) -> Result<&Checkout, SlaveError> {
        self.checkouts.get(id).ok_or_else(|| SlaveError::UnknownCheckout(id.into()))
    }
}

fn reject_resolved_overlap(checkouts: &HashMap<String, Checkout>) -> Result<(), SlaveError> {
    let locals: HashMap<String, PathBuf> = checkouts
        .iter()
        .map(|(id, checkout)| (id.clone(), checkout.local.clone()))
        .collect();
    reject_resolved_locals(&locals)
}

fn reject_resolved_locals(locals: &HashMap<String, PathBuf>) -> Result<(), SlaveError> {
    let paths: Vec<&PathBuf> = locals.values().collect();
    for (i, a) in paths.iter().enumerate() {
        for b in paths.iter().skip(i + 1) {
            if local_paths_overlap(a, b) {
                return Err(ConfigError::LocalOverlap {
                    a: a.display().to_string(),
                    b: b.display().to_string(),
                }
                .into());
            }
        }
    }
    Ok(())
}

fn stat_for_target(
    target: Option<&(PathBuf, CanonicalPath)>,
    path: &CanonicalPath,
) -> Option<meta::StatFingerprint> {
    let (local, central) = target?;
    let host = HostPath::resolve_in_checkout(local, central, path).ok()?;
    meta::StatFingerprint::from_path(&host).ok().flatten()
}

fn is_reserved(central: &CanonicalPath, path: &CanonicalPath) -> bool {
    strip_central(central, path).is_ok_and(|relative| relative.has_reserved_root_name())
}

fn dir_size_bytes(root: &Path) -> u64 {
    let (mut total, mut stack) = (0u64, vec![root.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        for p in fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()) {
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.file_type().is_dir() { stack.push(p); } else { total = total.saturating_add(md.len()); }
            }
        }
    }
    total
}

pub(super) fn scan_conflicts_dir(local: &Path) -> (u64, Vec<(SystemTime, String)>) {
    let root = local.join(RESERVED_CONFLICTS);
    let (mut stack, mut count, mut recent) = (vec![root.clone()], 0u64, Vec::new());
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for path in rd.flatten().map(|e| e.path()) {
            let Ok(md) = fs::symlink_metadata(&path) else { continue };
            if md.file_type().is_dir() {
                stack.push(path);
                continue;
            }
            count += 1;
            let rel = path.strip_prefix(&root).unwrap_or(&path).to_string_lossy();
            let display = format!("/{}", match rel.rsplit_once("--") {
                Some((h, x)) if x.len() == 16 && x.bytes().all(|b| b.is_ascii_hexdigit()) => h,
                _ => &rel,
            });
            let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            let pos = recent.partition_point(|(t, p): &(SystemTime, String)| (*t, p.as_str()) > (mtime, display.as_str()));
            if pos < 5 {
                recent.insert(pos, (mtime, display));
                recent.truncate(5);
            }
        }
    }
    (count, recent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MemoryContent, SyncSandbox, p};

    #[test]
    fn host_for_refuses_path_under_symlinked_folder() {
        let sandbox = SyncSandbox::new();
        let src_dir = sandbox.add_checkout("dev-bob", "src");
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("f.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.path(), src_dir.join("d")).unwrap();

        let store = RedbStorage::open(&sandbox.slave_db("dev-bob")).unwrap();
        let slave = sandbox.open_slave_with_store(
            "dev-bob",
            &[("src", "/src", &src_dir)],
            store,
            MemoryContent::new(),
        );

        let err = slave
            .host_for("src", &p("/src/d/f.txt"))
            .expect_err("host_for must reject path under symlinked folder");
        assert!(
            matches!(err, SlaveError::Path(PathError::EscapesRoot)),
            "expected EscapesRoot, got {err:?}"
        );
    }
}
