use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

use crate::hashing::{HashKey, HashNeed};
use crate::meta::{self, FileMetadata, Inspected};
use crate::path::{
    CanonicalPath, HostPath, PathError, is_reserved_root_entry, join_central,
};
use crate::storage::{CheckoutId, MetaRow};

pub(crate) enum Walked {
    Ready(CanonicalPath, FileMetadata, Option<FileMetadata>),
    Needs(HashNeed),
}

pub(crate) struct RescanEntry {
    pub meta: FileMetadata,
    pub expected: Option<FileMetadata>,
}

pub(crate) const STEP_BUDGET: usize = 64;

pub(crate) enum WalkError<E> {
    Io { path: PathBuf, source: io::Error },
    Index(E),
    Path(PathError),
}

#[derive(Default)]
pub(crate) struct Crawl {
    next_walk_id: u64,
    rescans: VecDeque<RescanWalk>,
}

pub(crate) struct RescanWalk {
    pub id: u64,
    pub checkout_id: String,
    pub ck: CheckoutId,
    pub local: PathBuf,
    pub central: CanonicalPath,
    pending: Vec<(CanonicalPath, HostPath)>,
    open: Option<OpenDir>,
    inflight_stat: usize,
    pub found: BTreeMap<CanonicalPath, RescanEntry>,
    pub awaiting_hash: HashSet<CanonicalPath>,
}

struct OpenDir {
    rel: CanonicalPath,
    remaining: Vec<(String, HostPath)>,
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
    result: Result<Inspected, io::Error>,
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
        let result = meta::inspect_for_hash_with_stat(&self.host, prior_meta, prior_stat);
        RescanStated { stat: self, result }
    }
}

impl RescanStated {
    pub fn checkout_id(&self) -> &str {
        self.stat.checkout_id()
    }

    pub(crate) fn walk_id(&self) -> u64 {
        self.stat.walk_id
    }
}

impl Crawl {
    pub(crate) fn pending(&self) -> bool {
        !self.rescans.is_empty()
    }

    pub(crate) fn runnable(&self) -> bool {
        let Some(walk) = self.rescans.front() else {
            return false;
        };
        !walk.collect_done() || walk.awaiting_hash.is_empty()
    }

    pub(crate) fn has_rescan(&self) -> bool {
        !self.rescans.is_empty()
    }

    pub(crate) fn rescanning(&self, checkout_id: &str) -> bool {
        self.rescans
            .iter()
            .any(|walk| walk.checkout_id == checkout_id)
    }

    pub(crate) fn push_rescan(&mut self, mut walk: RescanWalk) {
        if self.rescanning(&walk.checkout_id) {
            return;
        }
        self.next_walk_id = self.next_walk_id.wrapping_add(1);
        walk.id = self.next_walk_id;
        self.rescans.push_back(walk);
    }

    pub(crate) fn clear(&mut self) {
        self.rescans.clear();
    }

    pub(crate) fn drop_rescan(&mut self, checkout_id: &str) {
        self.rescans.retain(|walk| walk.checkout_id != checkout_id);
    }

    pub(crate) fn clear_awaiting_hash(&mut self, checkout_id: &str, path: &CanonicalPath) {
        for walk in &mut self.rescans {
            if walk.checkout_id == checkout_id {
                walk.awaiting_hash.remove(path);
            }
        }
    }

    pub(crate) fn drop_checkout(&mut self, checkout_id: &str) {
        self.rescans.retain(|walk| walk.checkout_id != checkout_id);
    }

    pub(crate) fn front_rescan(&self) -> Option<&RescanWalk> {
        self.rescans.front()
    }

    pub(crate) fn front_rescan_mut(&mut self) -> Option<&mut RescanWalk> {
        self.rescans.front_mut()
    }

    pub(crate) fn take_finished_rescan(&mut self) -> Option<RescanWalk> {
        let done = self
            .rescans
            .front()
            .is_some_and(|walk| walk.collect_done() && walk.awaiting_hash.is_empty());
        if done { self.rescans.pop_front() } else { None }
    }
}

impl RescanWalk {
    pub(crate) fn begin(
        checkout_id: String,
        ck: CheckoutId,
        local: PathBuf,
        central: CanonicalPath,
        start_rel: CanonicalPath,
        start_meta: Option<FileMetadata>,
        start_previous: Option<FileMetadata>,
    ) -> Result<Self, crate::path::PathError> {
        let mut found = BTreeMap::new();
        let mut pending = Vec::new();
        if let Some(meta) = start_meta {
            let start_path = if start_rel.as_str() == "/" {
                central.clone()
            } else {
                join_central(&central, start_rel.as_str().trim_start_matches('/'))?
            };
            if let Ok(start_host) = HostPath::resolve(&local, &start_rel) {
                found.insert(
                    start_path,
                    RescanEntry {
                        meta,
                        expected: start_previous,
                    },
                );
                pending.push((start_rel, start_host));
            }
        }
        Ok(Self {
            id: 0,
            checkout_id,
            ck,
            local,
            central,
            pending,
            open: None,
            inflight_stat: 0,
            found,
            awaiting_hash: HashSet::new(),
        })
    }

    pub(crate) fn collect_done(&self) -> bool {
        self.open.is_none() && self.pending.is_empty() && self.inflight_stat == 0
    }

    pub(crate) fn wants_stat(&self) -> bool {
        self.inflight_stat == 0
            && (self
                .open
                .as_ref()
                .is_some_and(|open| !open.remaining.is_empty())
                || !self.pending.is_empty())
    }

    pub(crate) fn take_unstated<E>(
        &mut self,
        budget: usize,
        mut previous: impl FnMut(&CanonicalPath) -> Result<Option<MetaRow>, E>,
    ) -> Result<Vec<RescanStat>, WalkError<E>> {
        if self.inflight_stat > 0 {
            return Ok(Vec::new());
        }
        let mut needs = Vec::new();
        while needs.len() < budget {
            if let Some(open) = &mut self.open {
                if let Some((name, host_child)) = open.remaining.pop() {
                    let rel_child = join_central(&open.rel, &name).map_err(WalkError::Path)?;
                    let child = join_central(
                        &self.central,
                        rel_child.as_str().trim_start_matches('/'),
                    )
                    .map_err(WalkError::Path)?;
                    let prior = previous(&child).map_err(WalkError::Index)?;
                    needs.push(RescanStat {
                        walk_id: self.id,
                        checkout_id: self.checkout_id.clone(),
                        child,
                        rel_child,
                        host: host_child,
                        prior,
                    });
                    continue;
                }
                self.open = None;
            }
            let Some((rel_dir, host)) = self.pending.pop() else {
                break;
            };
            let remaining = match read_dir_names(&host, rel_dir.as_str() == "/") {
                Ok(names) => names,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    log::warn!("skipping {}: permission denied", host.as_path().display());
                    continue;
                }
                Err(source) => {
                    return Err(WalkError::Io {
                        path: host.into_path_buf(),
                        source,
                    });
                }
            };
            self.open = Some(OpenDir {
                rel: rel_dir,
                remaining,
            });
        }
        self.inflight_stat += needs.len();
        Ok(needs)
    }

    pub(crate) fn apply_stated(
        &mut self,
        stated: RescanStated,
    ) -> Result<Option<Walked>, WalkError<crate::storage::RedbStoreError>> {
        self.inflight_stat = self.inflight_stat.saturating_sub(1);
        let RescanStated { stat, result } = stated;
        let inspected = result.map_err(|source| WalkError::Io {
            path: stat.host.as_path().to_path_buf(),
            source,
        })?;
        let prior_meta = stat.prior.map(|r| r.meta);
        match inspected {
            Inspected::Ready(meta) => {
                if meta.is_dir() {
                    self.pending.push((stat.rel_child, stat.host));
                }
                self.found.insert(
                    stat.child.clone(),
                    RescanEntry {
                        meta: meta.clone(),
                        expected: prior_meta.clone(),
                    },
                );
                Ok(Some(Walked::Ready(stat.child, meta, prior_meta)))
            }
            Inspected::NeedHash(host) => {
                self.awaiting_hash.insert(stat.child.clone());
                Ok(Some(Walked::Needs(HashNeed {
                    key: HashKey::Checkout {
                        id: stat.checkout_id,
                        path: stat.child,
                    },
                    host,
                    previous: prior_meta,
                    generation: 0,
                })))
            }
            Inspected::Absent | Inspected::Skipped => Ok(None),
        }
    }

    pub(crate) fn collect<E>(
        &mut self,
        budget: usize,
        mut previous: impl FnMut(&CanonicalPath) -> Result<Option<MetaRow>, E>,
    ) -> Result<Vec<Walked>, WalkError<E>> {
        let mut newly = Vec::new();
        let mut used = 0;
        while used < budget {
            let needs = self.take_unstated(budget - used, &mut previous)?;
            if needs.is_empty() {
                break;
            }
            let total = needs.len();
            for (i, need) in needs.into_iter().enumerate() {
                match self.apply_stated(need.inspect()) {
                    Ok(Some(row)) => newly.push(row),
                    Ok(None) => {}
                    Err(WalkError::Io { path, source }) => {
                        self.inflight_stat = self.inflight_stat.saturating_sub(total - i - 1);
                        return Err(WalkError::Io { path, source });
                    }
                    Err(WalkError::Index(_)) | Err(WalkError::Path(_)) => unreachable!(),
                }
                used += 1;
            }
        }
        Ok(newly)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_children<E>(
    root: &Path,
    central: &CanonicalPath,
    start: &CanonicalPath,
    skip_reserved_at_root: bool,
    skip_missing_or_not_dir: bool,
    skip_eperm: bool,
    mut on_io: impl FnMut(&Path, io::Error) -> E,
    mut on_path: impl FnMut(PathError) -> E,
    mut visit: impl FnMut(CanonicalPath, HostPath) -> Result<bool, E>,
) -> Result<(), E> {
    let Ok(start_host) = HostPath::resolve_in_checkout(root, central, start) else {
        return Ok(());
    };
    let mut pending = vec![(start.clone(), start_host)];
    while let Some((dir, host)) = pending.pop() {
        let entries = match read_dir_names(&host, skip_reserved_at_root && &dir == central) {
            Ok(entries) => entries,
            Err(err) if skip_eperm && err.kind() == io::ErrorKind::PermissionDenied => {
                log::warn!("skipping {}: permission denied", host.as_path().display());
                continue;
            }
            Err(err)
                if skip_missing_or_not_dir
                    && matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
            {
                continue;
            }
            Err(err) => return Err(on_io(host.as_path(), err)),
        };
        for (name, host_child) in entries {
            let child = join_central(&dir, &name).map_err(&mut on_path)?;
            if visit(child.clone(), host_child.clone())? {
                pending.push((child, host_child));
            }
        }
    }
    Ok(())
}

fn read_dir_names(host: &HostPath, at_root: bool) -> Result<Vec<(String, HostPath)>, io::Error> {
    let mut names = Vec::new();
    for (raw, child) in host.read_dir()? {
        let Some(name) = raw.to_str() else {
            log::warn!("skipping non-UTF-8 name under {}", host.as_path().display());
            continue;
        };
        if at_root && is_reserved_root_entry(name) {
            continue;
        }
        names.push((name.to_string(), child));
    }
    Ok(names)
}
