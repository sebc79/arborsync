use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{ContentHash, FileNode};
use crate::merkle::{DirChild, empty_dir_node, file_node};
use crate::meta::{EntryKind, FileMetadata, hash_bytes};
use crate::path::{CanonicalPath, join_central};
use crate::reconcile::{TreeAuthority, WalkAction, decide_under};
use crate::recovery::{EpochId, prefixes_overlap};
use crate::slave::{
    DeleteAction, RenameAction, ReplicaAction, decide_incoming, decide_master_won_delete,
    decide_rename,
};

use super::tree::MerkleTree;
use super::types::{
    CheckoutKey, PeerId, RecoveryFence, RecoveryPhase, Sidecar, SlaveEffect, SlaveEvent, WireMsg,
};

/// Logical ticks before slave retries a stalled inbound pull or root report.
pub const SLAVE_REASK_TICKS: u64 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPull {
    new: FileMetadata,
    basis: Option<FileNode>,
    from_restore: bool,
    asked_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceArm {
    prefix: CanonicalPath,
    epoch_id: EpochId,
}

#[derive(Clone, Debug)]
struct CheckoutState {
    // --- Durable state ---
    central: CanonicalPath,
    disk: MerkleTree,
    index: MerkleTree,
    last_synced: BTreeMap<CanonicalPath, (FileNode, Option<ContentHash>)>,
    sidecars: Vec<Sidecar>,
    applied_epochs: BTreeMap<CanonicalPath, u64>,
    source_arm: Option<SourceArm>,

    // --- Volatile state ---
    subscribed: bool,
    pending_pulls: BTreeMap<CanonicalPath, PendingPull>,
    pending_renames: BTreeMap<CanonicalPath, CanonicalPath>,
    fences: Vec<RecoveryFence>,
}

impl CheckoutState {
    fn new(central: CanonicalPath) -> Self {
        let mut disk = MerkleTree::new();
        let mut index = MerkleTree::new();
        if central.as_str() != "/" {
            disk.ensure_ancestors(&central, &CanonicalPath::root());
            disk.put(central.clone(), FileMetadata::directory(0, 0o040755), None);
            index.ensure_ancestors(&central, &CanonicalPath::root());
            index.put(central.clone(), FileMetadata::directory(0, 0o040755), None);
        }
        Self {
            central,
            disk,
            index,
            last_synced: BTreeMap::new(),
            sidecars: Vec::new(),
            applied_epochs: BTreeMap::new(),
            source_arm: None,
            subscribed: false,
            pending_pulls: BTreeMap::new(),
            pending_renames: BTreeMap::new(),
            fences: Vec::new(),
        }
    }

    fn record_last_synced(&mut self, path: CanonicalPath, meta: &FileMetadata) {
        self.last_synced
            .insert(path, (file_node(meta), Some(meta.content_hash)));
    }

    fn purge_last_synced_under(&mut self, prefix: &CanonicalPath) {
        self.last_synced.retain(|p, _| !prefix.covers(p));
    }

    /// Ensure all ancestor directories of `path` beneath `self.central` exist on
    /// `disk` and `index`. Seeds `last_synced` for any newly synthesized ancestor
    /// that did not already record a directory entry, and returns all newly created
    /// ancestor paths so callers can request master's exact directory metadata.
    fn ensure_synced_ancestors(&mut self, path: &CanonicalPath) -> Vec<CanonicalPath> {
        let central = self.central.clone();
        let mut created = Vec::new();
        let mut ancs: Vec<CanonicalPath> = path.ancestors().collect();
        ancs.reverse();
        for anc in ancs {
            if central.covers(&anc)
                && anc != central
                && anc.as_str() != "/"
                && self.disk.get_meta(&anc).is_none()
            {
                created.push(anc);
            }
        }
        self.disk.ensure_ancestors(path, &central);
        self.index.ensure_ancestors(path, &central);
        for anc in &created {
            if let Some(meta) = self.disk.get_meta(anc).cloned() {
                let already_synced_dir = self
                    .last_synced
                    .get(anc)
                    .is_some_and(|(_, h)| *h == Some(ContentHash::ZERO));
                if !already_synced_dir {
                    self.record_last_synced(anc.clone(), &meta);
                }
            }
        }
        created
    }

    /// Capture sidecars for any divergent unsynced local file/symlink beneath `dir`.
    fn sidecar_divergent_descendants(&mut self, dir: &CanonicalPath) {
        let entries = self.disk.entries_under(dir);
        for (p, m) in entries {
            if &p == dir || m.kind == EntryKind::Dir {
                continue;
            }
            let synced = self.last_synced.get(&p).copied();
            let live_node = file_node(&m);
            let unchanged = synced.is_some_and(|(sn, sc)| {
                sn == live_node || sc == Some(m.content_hash)
            });
            if !unchanged {
                if let Some(bytes) = self.disk.get_blob(&p) {
                    self.sidecars.push(Sidecar {
                        original_path: p,
                        meta: m,
                        bytes: bytes.to_vec(),
                    });
                }
            }
        }
    }

    fn sidecar_if_content_differs(&mut self, path: &CanonicalPath, incoming_hash: Option<ContentHash>) {
        let Some(local) = self.disk.get_meta(path).cloned() else {
            return;
        };
        if local.kind == EntryKind::Dir {
            self.sidecar_divergent_descendants(path);
            return;
        }
        if incoming_hash == Some(local.content_hash) {
            return;
        }
        if let Some(bytes) = self.disk.get_blob(path) {
            self.sidecars.push(Sidecar {
                original_path: path.clone(),
                meta: local,
                bytes: bytes.to_vec(),
            });
        }
    }

    fn active_source_fence(&self, peer_id: PeerId, ck: &CheckoutKey, path: &CanonicalPath) -> Option<&RecoveryFence> {
        let arm = self.source_arm.as_ref()?;
        self.fences.iter().find(|f| {
            f.phase == RecoveryPhase::Recovering
                && f.epoch_id == arm.epoch_id
                && f.prefix == arm.prefix
                && f.authoritative_source.as_ref() == Some(&(peer_id, ck.clone()))
                && f.prefix.covers(path)
        })
    }

    fn unapplied_sealed_fence(&self, path: &CanonicalPath) -> Option<&RecoveryFence> {
        self.fences.iter().find(|f| {
            f.phase == RecoveryPhase::Sealed
                && f.prefix.covers(path)
                && self.applied_epochs.get(&f.prefix).copied().unwrap_or(0) < f.seq
        })
    }

    fn active_non_source_fence(&self, peer_id: PeerId, ck: &CheckoutKey, path: &CanonicalPath) -> bool {
        self.fences.iter().any(|f| {
            f.phase == RecoveryPhase::Recovering
                && prefixes_overlap(&f.prefix, path)
                && f.authoritative_source.as_ref() != Some(&(peer_id, ck.clone()))
        })
    }

    fn authority_for(&self, peer_id: PeerId, ck: &CheckoutKey, path: &CanonicalPath) -> TreeAuthority {
        if self.active_source_fence(peer_id, ck, path).is_some() {
            TreeAuthority::PushSource
        } else if self.unapplied_sealed_fence(path).is_some() {
            TreeAuthority::Restore
        } else {
            TreeAuthority::Steady
        }
    }
}

/// Pure, deterministic, Sans-I/O state machine for an ArborSync slave.
///
/// Durable state (`disk`, `index`, `last_synced`, `sidecars`, `applied_epochs`,
/// `source_arm`) survives [`SlaveEvent::CrashRestart`]; volatile network and
/// in-flight pull state is dropped on disconnect or crash.
#[derive(Clone, Debug)]
pub struct SlaveKernel {
    peer_id: PeerId,
    checkouts: BTreeMap<CheckoutKey, CheckoutState>,
    connected: bool,
    ack_received: bool,
    now: u64,
}

impl SlaveKernel {
    pub fn new(peer_id: PeerId, checkouts: Vec<(CheckoutKey, CanonicalPath)>) -> Self {
        let mut map = BTreeMap::new();
        for (ck, central) in checkouts {
            map.insert(ck, CheckoutState::new(central));
        }
        Self {
            peer_id,
            checkouts: map,
            connected: false,
            ack_received: false,
            now: 0,
        }
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn checkout_keys(&self) -> Vec<CheckoutKey> {
        self.checkouts.keys().cloned().collect()
    }

    pub fn central_of(&self, ck: &CheckoutKey) -> Option<&CanonicalPath> {
        self.checkouts.get(ck).map(|c| &c.central)
    }

    pub fn disk(&self, ck: &CheckoutKey) -> Option<&MerkleTree> {
        self.checkouts.get(ck).map(|c| &c.disk)
    }

    pub fn index(&self, ck: &CheckoutKey) -> Option<&MerkleTree> {
        self.checkouts.get(ck).map(|c| &c.index)
    }

    pub fn sidecars(&self, ck: &CheckoutKey) -> &[Sidecar] {
        self.checkouts
            .get(ck)
            .map(|c| c.sidecars.as_slice())
            .unwrap_or(&[])
    }

    pub fn last_synced_node(&self, ck: &CheckoutKey, path: &CanonicalPath) -> Option<FileNode> {
        self.checkouts
            .get(ck)
            .and_then(|c| c.last_synced.get(path))
            .map(|(n, _)| *n)
    }

    pub fn last_synced_content(&self, ck: &CheckoutKey, path: &CanonicalPath) -> Option<ContentHash> {
        self.checkouts
            .get(ck)
            .and_then(|c| c.last_synced.get(path))
            .and_then(|(_, h)| *h)
    }

    pub fn is_under_restore(&self, ck: &CheckoutKey, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(ck)
            .is_some_and(|c| c.unapplied_sealed_fence(path).is_some())
    }

    pub fn step(&mut self, event: SlaveEvent) -> Vec<SlaveEffect> {
        let mut out = Vec::new();
        match event {
            SlaveEvent::Connected => {
                self.connected = true;
                self.ack_received = false;
                for c in self.checkouts.values_mut() {
                    c.subscribed = false;
                    c.pending_pulls.clear();
                    c.pending_renames.clear();
                }
                let checkouts = self
                    .checkouts
                    .iter()
                    .map(|(k, c)| (k.clone(), c.central.clone()))
                    .collect();
                out.push(SlaveEffect::Send {
                    msg: WireMsg::Subscribe { checkouts },
                });
            }
            SlaveEvent::Disconnected => {
                self.connected = false;
                self.ack_received = false;
                for c in self.checkouts.values_mut() {
                    c.subscribed = false;
                    c.pending_pulls.clear();
                    c.pending_renames.clear();
                }
            }
            SlaveEvent::CrashRestart => {
                self.connected = false;
                self.ack_received = false;
                for c in self.checkouts.values_mut() {
                    c.subscribed = false;
                    c.pending_pulls.clear();
                    c.pending_renames.clear();
                    c.fences.clear();
                    // Re-sync local index to live disk on boot (preserving last_synced!).
                    c.index = c.disk.clone();
                }
            }
            SlaveEvent::ArmRecoverySource {
                checkout,
                prefix,
                epoch_id,
            } => {
                if let Some(c) = self.checkouts.get_mut(&checkout) {
                    c.source_arm = Some(SourceArm { prefix, epoch_id });
                }
            }
            SlaveEvent::LocalPut {
                checkout,
                path,
                meta,
                blob,
            } => self.on_local_put(checkout, path, meta, blob, &mut out),
            SlaveEvent::LocalDelete { checkout, path } => {
                self.on_local_delete(checkout, path, &mut out)
            }
            SlaveEvent::LocalRename {
                checkout,
                from,
                to,
                to_new,
            } => self.on_local_rename(checkout, from, to, to_new, &mut out),
            SlaveEvent::Recv { msg } => self.on_recv(msg, &mut out),
            SlaveEvent::Tick { now } => self.on_tick(now, &mut out),
        }
        out
    }

    fn on_local_put(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        meta: FileMetadata,
        blob: Option<Vec<u8>>,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&path) || !meta.is_valid() {
            return;
        }
        if has_non_dir_ancestor(&c.disk, &path) {
            return;
        }
        if path == c.central && meta.kind != EntryKind::Dir {
            return;
        }
        let central = c.central.clone();
        let mut created_ancestors = Vec::new();
        let mut ancs: Vec<CanonicalPath> = path.ancestors().collect();
        ancs.reverse();
        for anc in ancs {
            if central.covers(&anc) && anc != central && anc.as_str() != "/" && c.disk.get_meta(&anc).is_none() {
                created_ancestors.push(anc);
            }
        }
        c.disk.ensure_ancestors(&path, &central);
        c.disk.put(path.clone(), meta.clone(), blob.clone());
        c.index.ensure_ancestors(&path, &central);
        c.index.put(path.clone(), meta.clone(), blob);
        c.pending_pulls.remove(&path);

        if !self.connected || !c.subscribed {
            return;
        }
        if let Some(fence) = c.active_source_fence(self.peer_id, &checkout, &path) {
            let epoch_id = fence.epoch_id;
            for anc in created_ancestors {
                if let Some(m) = c.disk.get_meta(&anc).cloned() {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RecoveryPush {
                            checkout: checkout.clone(),
                            epoch_id,
                            path: anc,
                            new: m,
                        },
                    });
                }
            }
            out.push(SlaveEffect::Send {
                msg: WireMsg::RecoveryPush {
                    checkout,
                    epoch_id,
                    path,
                    new: meta,
                },
            });
            return;
        }
        if c.active_non_source_fence(self.peer_id, &checkout, &path)
            || c.unapplied_sealed_fence(&path).is_some()
        {
            return;
        }
        for anc in created_ancestors {
            if let Some(m) = c.disk.get_meta(&anc).cloned() {
                out.push(SlaveEffect::Send {
                    msg: WireMsg::FileAnnounce {
                        checkout: checkout.clone(),
                        path: anc,
                        new: m,
                        basis: None,
                    },
                });
            }
        }
        let basis = c.last_synced.get(&path).map(|(n, _)| *n);
        out.push(SlaveEffect::Send {
            msg: WireMsg::FileAnnounce {
                checkout,
                path,
                new: meta,
                basis,
            },
        });
    }

    fn on_local_delete(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&path) || path == c.central {
            return;
        }
        let entries = c.disk.entries_under(&path);
        if entries.is_empty() {
            return;
        }
        let mut sorted = entries;
        // Delete children before parent so non-empty dirs delete cleanly on master.
        sorted.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));

        c.disk.delete_prefix(&path);
        c.index.delete_prefix(&path);
        c.pending_pulls.retain(|p, _| !path.covers(p));

        if !self.connected || !c.subscribed {
            return;
        }
        if let Some(fence) = c.active_source_fence(self.peer_id, &checkout, &path) {
            out.push(SlaveEffect::Send {
                msg: WireMsg::RecoveryDelete {
                    checkout,
                    epoch_id: fence.epoch_id,
                    path,
                    recursive: true,
                },
            });
            return;
        }
        if c.active_non_source_fence(self.peer_id, &checkout, &path)
            || c.unapplied_sealed_fence(&path).is_some()
        {
            return;
        }
        for (p, _) in sorted {
            if let Some((basis, _)) = c.last_synced.get(&p).copied() {
                out.push(SlaveEffect::Send {
                    msg: WireMsg::Delete {
                        checkout: checkout.clone(),
                        path: p,
                        basis,
                    },
                });
            }
        }
    }

    fn on_local_rename(
        &mut self,
        checkout: CheckoutKey,
        from: CanonicalPath,
        to: CanonicalPath,
        to_new: FileMetadata,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&from)
            || !c.central.covers(&to)
            || from == c.central
            || to == c.central
            || from == to
            || from.covers(&to)
            || has_non_dir_ancestor(&c.disk, &to)
        {
            return;
        }
        let Some(prev_from) = c.disk.get_meta(&from).cloned() else {
            return;
        };
        if prev_from.kind != to_new.kind
            || (to_new.kind != EntryKind::Dir && prev_from.content_hash != to_new.content_hash)
        {
            return;
        }
        let from_basis = c.last_synced.get(&from).map(|(n, _)| *n);
        let central = c.central.clone();
        c.disk.ensure_ancestors(&to, &central);
        c.disk.rename_subtree(&from, &to, to_new.clone());
        c.index.ensure_ancestors(&to, &central);
        c.index.rename_subtree(&from, &to, to_new.clone());
        c.pending_pulls.retain(|p, _| !from.covers(p) && !to.covers(p));

        if !self.connected || !c.subscribed {
            return;
        }
        if c.active_non_source_fence(self.peer_id, &checkout, &from)
            || c.active_non_source_fence(self.peer_id, &checkout, &to)
            || c.unapplied_sealed_fence(&from).is_some()
            || c.unapplied_sealed_fence(&to).is_some()
            || c.active_source_fence(self.peer_id, &checkout, &from).is_some()
        {
            return;
        }
        if let Some(basis) = from_basis {
            c.pending_renames.insert(from.clone(), to.clone());
            out.push(SlaveEffect::Send {
                msg: WireMsg::Rename {
                    checkout,
                    from,
                    to,
                    from_basis: basis,
                    to_new,
                },
            });
        } else {
            // Unsynced local rename: announce moved entries as creates.
            let mut entries = c.disk.entries_under(&to);
            entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
            for (p, m) in entries {
                out.push(SlaveEffect::Send {
                    msg: WireMsg::FileAnnounce {
                        checkout: checkout.clone(),
                        path: p,
                        new: m,
                        basis: None,
                    },
                });
            }
        }
    }

    fn on_recv(&mut self, msg: WireMsg, out: &mut Vec<SlaveEffect>) {
        if !self.connected {
            return;
        }
        match msg {
            WireMsg::SubscribeAck {
                accepted,
                denied: _,
                fences,
            } => {
                self.ack_received = true;
                let accepted_set: BTreeSet<CheckoutKey> =
                    accepted.iter().map(|(k, _, _)| k.clone()).collect();
                for (ck, c) in &mut self.checkouts {
                    c.subscribed = accepted_set.contains(ck);
                    c.fences = fences
                        .iter()
                        .filter(|f| prefixes_overlap(&f.prefix, &c.central))
                        .cloned()
                        .collect();
                }
                self.emit_root_reports(out);
            }
            WireMsg::RecoveryState { fences } => {
                for c in self.checkouts.values_mut() {
                    c.fences = fences
                        .iter()
                        .filter(|f| prefixes_overlap(&f.prefix, &c.central))
                        .cloned()
                        .collect();
                }
                self.emit_root_reports(out);
            }
            WireMsg::FileAnnounce {
                checkout,
                path,
                new,
                basis,
            } => self.on_incoming_announce(checkout, path, new, basis, out),
            WireMsg::Delete {
                checkout,
                path,
                basis,
            } => self.on_incoming_delete(checkout, path, basis, out),
            WireMsg::Rename {
                checkout,
                from,
                to,
                from_basis,
                to_new,
            } => self.on_incoming_rename(checkout, from, to, from_basis, to_new, out),
            WireMsg::CasAccept {
                checkout,
                path,
                file_node: accepted_node,
            } => self.on_cas_accept(checkout, path, accepted_node),
            WireMsg::CasReject {
                checkout,
                path,
                current,
            } => self.on_cas_reject(checkout, path, current, out),
            WireMsg::RequestBytes {
                checkout,
                path,
                want_hash,
            } => self.on_request_bytes(checkout, path, want_hash, out),
            WireMsg::BulkBytes {
                checkout,
                path,
                want_hash,
                bytes,
            } => self.on_bulk_bytes(checkout, path, want_hash, bytes, out),
            WireMsg::RootAck {
                checkout,
                path,
                matched,
            } => self.on_root_ack(checkout, path, matched, out),
            WireMsg::DirListResponse {
                checkout,
                path,
                entries,
            } => self.on_dir_list_response(checkout, path, entries, out),
            WireMsg::ProtocolError {
                checkout: Some(ck),
                path: Some(p),
                ..
            } => {
                if let Some(c) = self.checkouts.get_mut(&ck) {
                    c.pending_pulls.remove(&p);
                }
            }
            _ => {}
        }
    }

    fn on_incoming_announce(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&path) {
            return;
        }
        // Authoritative recovery source NEVER accepts central mutations under its prefix.
        if c.active_source_fence(self.peer_id, &checkout, &path).is_some() {
            return;
        }
        // Ignore reordered child frames whose ancestor is currently a non-directory locally;
        // top-down reconcile / parent announce will resolve the ancestor conflict first.
        if has_non_dir_ancestor(&c.disk, &path) {
            return;
        }
        let from_restore = c.unapplied_sealed_fence(&path).is_some();
        let local = c.disk.get_meta(&path).cloned();
        let action = if from_restore {
            if local.as_ref().is_some_and(|l| file_node(l) == file_node(&new)) {
                ReplicaAction::NoopRefresh
            } else if local.as_ref().is_some_and(|l| {
                l.kind == new.kind && l.content_hash == new.content_hash
            }) {
                ReplicaAction::ApplyMetaOnly
            } else {
                ReplicaAction::Apply
            }
        } else {
            decide_incoming(local.as_ref(), basis, &new)
        };

        match action {
            ReplicaAction::NoopRefresh => {
                c.pending_pulls.remove(&path);
                c.index = c.disk.clone();
                c.record_last_synced(path, &new);
            }
            ReplicaAction::ApplyMetaOnly => {
                c.pending_pulls.remove(&path);
                let blob = if new.kind == EntryKind::Dir {
                    None
                } else {
                    c.disk.get_blob(&path).map(ToOwned::to_owned)
                };
                let created_ancs = c.ensure_synced_ancestors(&path);
                c.disk.put(path.clone(), new.clone(), blob.clone());
                c.index.put(path.clone(), new.clone(), blob);
                c.record_last_synced(path, &new);
                for anc in created_ancs {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::FileRequest {
                            checkout: checkout.clone(),
                            path: anc,
                        },
                    });
                }
            }
            ReplicaAction::Apply | ReplicaAction::SidecarThenApply => {
                if new.kind == EntryKind::Dir {
                    c.pending_pulls.remove(&path);
                    if !from_restore && action == ReplicaAction::SidecarThenApply {
                        c.sidecar_if_content_differs(&path, None);
                    }
                    let created_ancs = c.ensure_synced_ancestors(&path);
                    c.disk.put(path.clone(), new.clone(), None);
                    c.index.put(path.clone(), new.clone(), None);
                    c.record_last_synced(path, &new);
                    for anc in created_ancs {
                        out.push(SlaveEffect::Send {
                            msg: WireMsg::FileRequest {
                                checkout: checkout.clone(),
                                path: anc,
                            },
                        });
                    }
                } else {
                    let want_hash = new.content_hash;
                    c.pending_pulls.insert(
                        path.clone(),
                        PendingPull {
                            new,
                            basis,
                            from_restore,
                            asked_at: self.now,
                        },
                    );
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RequestBytes {
                            checkout,
                            path,
                            want_hash,
                        },
                    });
                }
            }
        }
    }

    fn on_bulk_bytes(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
        bytes: Vec<u8>,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if c.active_source_fence(self.peer_id, &checkout, &path).is_some() {
            c.pending_pulls.remove(&path);
            return;
        }
        let Some(pull) = c.pending_pulls.remove(&path) else {
            return;
        };
        if pull.new.content_hash != want_hash
            || bytes.len() as u64 != pull.new.size
            || hash_bytes(&bytes) != want_hash
        {
            return;
        }
        if has_non_dir_ancestor(&c.disk, &path) {
            return;
        }

        // Re-check live state right before overwrite (catches mid-pull local edits!).
        let local = c.disk.get_meta(&path).cloned();
        if !pull.from_restore {
            let action = decide_incoming(local.as_ref(), pull.basis, &pull.new);
            if action == ReplicaAction::SidecarThenApply {
                c.sidecar_if_content_differs(&path, Some(pull.new.content_hash));
            }
        }

        if local.as_ref().is_some_and(|l| l.kind == EntryKind::Dir) {
            c.purge_last_synced_under(&path);
        }
        let created_ancs = c.ensure_synced_ancestors(&path);
        c.disk.put(path.clone(), pull.new.clone(), Some(bytes.clone()));
        c.index.put(path.clone(), pull.new.clone(), Some(bytes));
        c.record_last_synced(path, &pull.new);
        for anc in created_ancs {
            out.push(SlaveEffect::Send {
                msg: WireMsg::FileRequest {
                    checkout: checkout.clone(),
                    path: anc,
                },
            });
        }
    }

    fn on_incoming_delete(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        basis: FileNode,
        _out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&path) || path == c.central {
            return;
        }
        if c.active_source_fence(self.peer_id, &checkout, &path).is_some() {
            return;
        }
        c.pending_pulls.retain(|p, _| !path.covers(p));
        let from_restore = c.unapplied_sealed_fence(&path).is_some();
        let local = c.disk.get_meta(&path).cloned();
        let synced = c.last_synced.get(&path).copied();
        let action = if from_restore {
            if local.is_some() {
                DeleteAction::Remove
            } else {
                DeleteAction::AlreadyGone
            }
        } else {
            decide_master_won_delete(
                local.as_ref(),
                basis,
                synced.map(|(n, _)| n),
                synced.and_then(|(_, h)| h),
            )
        };
        match action {
            DeleteAction::AlreadyGone => {
                c.purge_last_synced_under(&path);
            }
            DeleteAction::Remove => {
                if !from_restore && local.as_ref().is_some_and(|l| l.kind == EntryKind::Dir) {
                    c.sidecar_divergent_descendants(&path);
                }
                c.disk.delete_prefix(&path);
                c.index.delete_prefix(&path);
                c.purge_last_synced_under(&path);
            }
            DeleteAction::SidecarThenRemove => {
                c.sidecar_if_content_differs(&path, None);
                c.disk.delete_prefix(&path);
                c.index.delete_prefix(&path);
                c.purge_last_synced_under(&path);
            }
        }
    }

    fn on_incoming_rename(
        &mut self,
        checkout: CheckoutKey,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if !c.central.covers(&from) || !c.central.covers(&to) || from == c.central || to == c.central {
            return;
        }
        if c.active_source_fence(self.peer_id, &checkout, &from).is_some()
            || c.active_source_fence(self.peer_id, &checkout, &to).is_some()
        {
            return;
        }
        if has_non_dir_ancestor(&c.disk, &to) {
            return;
        }
        let from_local = c.disk.get_meta(&from).cloned();
        let to_local = c.disk.get_meta(&to).cloned();
        let last_synced_from = c.last_synced.get(&from).map(|(n, _)| *n);
        let action = decide_rename(
            from_local.as_ref(),
            to_local.as_ref(),
            from_basis,
            last_synced_from,
            &to_new,
        );
        match action {
            RenameAction::NoopRefresh => {
                c.record_last_synced(to, &to_new);
            }
            RenameAction::Apply => {
                let to_differs = to_local.as_ref().is_some_and(|l| {
                    l.kind != to_new.kind
                        || (to_new.kind != EntryKind::Dir && l.content_hash != to_new.content_hash)
                });
                if to_differs {
                    c.sidecar_if_content_differs(&to, Some(to_new.content_hash));
                }
                let remapped_synced: Vec<(CanonicalPath, (FileNode, Option<ContentHash>))> =
                    if to_new.kind == EntryKind::Dir {
                        c.last_synced
                            .iter()
                            .filter(|(p, _)| from.covers(p) && *p != &from)
                            .map(|(p, v)| (super::tree::remap_path(&from, &to, p), *v))
                            .collect()
                    } else {
                        Vec::new()
                    };
                let created_ancs = c.ensure_synced_ancestors(&to);
                c.disk.rename_subtree(&from, &to, to_new.clone());
                c.index.rename_subtree(&from, &to, to_new.clone());
                c.purge_last_synced_under(&from);
                c.purge_last_synced_under(&to);
                c.record_last_synced(to, &to_new);
                for (p, v) in remapped_synced {
                    c.last_synced.insert(p, v);
                }
                for anc in created_ancs {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::FileRequest {
                            checkout: checkout.clone(),
                            path: anc,
                        },
                    });
                }
            }
            RenameAction::SidecarThenApply | RenameAction::CreateAtTo => {
                if action == RenameAction::SidecarThenApply {
                    c.sidecar_if_content_differs(&from, None);
                    c.disk.delete_prefix(&from);
                    c.index.delete_prefix(&from);
                    c.purge_last_synced_under(&from);
                }
                if to_new.kind == EntryKind::Dir {
                    if to_local.is_some() {
                        c.sidecar_if_content_differs(&to, None);
                    }
                    let created_ancs = c.ensure_synced_ancestors(&to);
                    c.disk.put(to.clone(), to_new.clone(), None);
                    c.index.put(to.clone(), to_new.clone(), None);
                    c.record_last_synced(to.clone(), &to_new);
                    for anc in created_ancs {
                        out.push(SlaveEffect::Send {
                            msg: WireMsg::FileRequest {
                                checkout: checkout.clone(),
                                path: anc,
                            },
                        });
                    }
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::DirListRequest { checkout, path: to },
                    });
                } else {
                    let want_hash = to_new.content_hash;
                    c.pending_pulls.insert(
                        to.clone(),
                        PendingPull {
                            new: to_new,
                            basis: None,
                            from_restore: false,
                            asked_at: self.now,
                        },
                    );
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RequestBytes {
                            checkout,
                            path: to,
                            want_hash,
                        },
                    });
                }
            }
        }
    }

    fn on_cas_accept(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        accepted_node: Option<FileNode>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        match accepted_node {
            Some(node) => {
                let hash = c
                    .disk
                    .get_meta(&path)
                    .filter(|m| file_node(m) == node)
                    .map(|m| m.content_hash);
                c.last_synced.insert(path, (node, hash));
            }
            None => {
                if let Some(to) = c.pending_renames.remove(&path) {
                    let remapped: Vec<(CanonicalPath, (FileNode, Option<ContentHash>))> = c
                        .last_synced
                        .iter()
                        .filter(|(p, _)| path.covers(p) && *p != &path)
                        .map(|(p, v)| (super::tree::remap_path(&path, &to, p), *v))
                        .collect();
                    c.purge_last_synced_under(&path);
                    for (p, v) in remapped {
                        c.last_synced.insert(p, v);
                    }
                } else {
                    c.purge_last_synced_under(&path);
                }
            }
        }
    }

    fn on_cas_reject(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        current: Option<FileMetadata>,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if c.active_source_fence(self.peer_id, &checkout, &path).is_some() {
            return;
        }
        match current {
            Some(master_meta) => {
                self.on_incoming_announce(checkout.clone(), path.clone(), master_meta.clone(), None, out);
                if master_meta.kind == EntryKind::Dir {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::DirListRequest { checkout, path },
                    });
                }
            }
            None => {
                // Master has no entry at `path` (master-won delete).
                let local = c.disk.get_meta(&path).cloned();
                let synced = c.last_synced.get(&path).copied();
                let dummy_basis = FileNode::from_bytes([0u8; 32]);
                let action = decide_master_won_delete(
                    local.as_ref(),
                    dummy_basis,
                    synced.map(|(n, _)| n),
                    synced.and_then(|(_, h)| h),
                );
                match action {
                    DeleteAction::AlreadyGone => c.purge_last_synced_under(&path),
                    DeleteAction::Remove => {
                        if local.as_ref().is_some_and(|l| l.kind == EntryKind::Dir) {
                            c.sidecar_divergent_descendants(&path);
                        }
                        c.disk.delete_prefix(&path);
                        c.index.delete_prefix(&path);
                        c.purge_last_synced_under(&path);
                    }
                    DeleteAction::SidecarThenRemove => {
                        c.sidecar_if_content_differs(&path, None);
                        c.disk.delete_prefix(&path);
                        c.index.delete_prefix(&path);
                        c.purge_last_synced_under(&path);
                    }
                }
            }
        }
    }

    fn on_request_bytes(
        &self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get(&checkout) else {
            return;
        };
        if let (Some(meta), Some(bytes)) = (c.disk.get_meta(&path), c.disk.get_blob(&path)) {
            if meta.kind != EntryKind::Dir && meta.content_hash == want_hash {
                out.push(SlaveEffect::Send {
                    msg: WireMsg::BulkBytes {
                        checkout,
                        path,
                        want_hash,
                        bytes: bytes.to_vec(),
                    },
                });
                return;
            }
        }
        out.push(SlaveEffect::Send {
            msg: WireMsg::ProtocolError {
                checkout: Some(checkout),
                path: Some(path),
                code: "missing_hash",
            },
        });
    }

    fn on_root_ack(
        &mut self,
        checkout: CheckoutKey,
        path: CanonicalPath,
        matched: bool,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get_mut(&checkout) else {
            return;
        };
        if matched {
            let sealed_updates: Vec<(CanonicalPath, u64)> = c
                .fences
                .iter()
                .filter(|f| {
                    f.phase == RecoveryPhase::Sealed
                        && (f.prefix == path
                            || (f.prefix.covers(&c.central) && path == c.central))
                })
                .map(|f| (f.prefix.clone(), f.seq))
                .collect();
            for (prefix, seq) in sealed_updates {
                c.applied_epochs.insert(prefix, seq);
            }
            return;
        }
        out.push(SlaveEffect::Send {
            msg: WireMsg::DirListRequest { checkout, path },
        });
    }

    fn on_dir_list_response(
        &mut self,
        checkout: CheckoutKey,
        dir: CanonicalPath,
        master_entries: Vec<DirChild>,
        out: &mut Vec<SlaveEffect>,
    ) {
        let Some(c) = self.checkouts.get(&checkout) else {
            return;
        };
        let local_entries = c.disk.children_of(&dir);
        let local_map: BTreeMap<String, DirChild> = local_entries
            .into_iter()
            .map(|e| (e.name().as_str().to_string(), e))
            .collect();
        let master_map: BTreeMap<String, DirChild> = master_entries
            .into_iter()
            .map(|e| (e.name().as_str().to_string(), e))
            .collect();
        let all_names: BTreeSet<String> = local_map
            .keys()
            .chain(master_map.keys())
            .cloned()
            .collect();

        for name in all_names {
            let Ok(child_path) = join_central(&dir, &name) else {
                continue;
            };
            let Some(c) = self.checkouts.get(&checkout) else {
                break;
            };
            if !c.central.covers(&child_path) {
                continue;
            }
            let authority = c.authority_for(self.peer_id, &checkout, &child_path);
            let local_child = local_map.get(&name);
            let master_child = master_map.get(&name);
            let last_synced = c.last_synced.get(&child_path).map(|(n, _)| *n);
            let local_meta = c.disk.get_meta(&child_path).cloned();
            let local_node = local_meta.as_ref().map(file_node);

            // Handle offline local delete in steady mode: local is absent and we previously
            // synced this path.
            //
            // Note: production `core/src/slave/reconcile.rs` currently follows `doc/spec.md` §10
            // and pulls master-only entries; this kernel models bottom-up offline delete
            // propagation for both files and (possibly non-empty) directories.
            if authority == TreeAuthority::Steady
                && local_child.is_none()
                && !c.active_non_source_fence(self.peer_id, &checkout, &child_path)
            {
                if let (Some(mc), Some((ls, ls_hash))) =
                    (master_child, c.last_synced.get(&child_path).copied())
                {
                    match mc {
                        DirChild::File { node, .. } | DirChild::Symlink { node, .. }
                            if *node == ls =>
                        {
                            out.push(SlaveEffect::Send {
                                msg: WireMsg::Delete {
                                    checkout: checkout.clone(),
                                    path: child_path,
                                    basis: ls,
                                },
                            });
                            continue;
                        }
                        DirChild::Directory { node, .. }
                            if !ls_hash.is_some_and(|h| h != ContentHash::ZERO) =>
                        {
                            if *node == empty_dir_node() {
                                out.push(SlaveEffect::Send {
                                    msg: WireMsg::Delete {
                                        checkout: checkout.clone(),
                                        path: child_path,
                                        basis: ls,
                                    },
                                });
                            } else {
                                // Non-empty synced directory deleted offline: inspect children
                                // WITHOUT recreating the directory locally. Unchanged synced
                                // descendants delete bottom-up; any new or concurrently edited
                                // descendant pulls and recreates ancestors via
                                // `ensure_synced_ancestors`.
                                out.push(SlaveEffect::Send {
                                    msg: WireMsg::DirListRequest {
                                        checkout: checkout.clone(),
                                        path: child_path,
                                    },
                                });
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
            }

            let action = decide_under(authority, local_child, master_child, last_synced, local_node);
            match action {
                WalkAction::Matched => {
                    if let (Some(c), Some(meta)) = (self.checkouts.get_mut(&checkout), local_meta) {
                        if meta.kind != EntryKind::Dir {
                            c.record_last_synced(child_path, &meta);
                        }
                    }
                }
                WalkAction::Recurse => {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::DirListRequest {
                            checkout: checkout.clone(),
                            path: child_path,
                        },
                    });
                }
                WalkAction::Pull => {
                    match master_child {
                        Some(DirChild::Directory { .. }) => {
                            let c = self.checkouts.get_mut(&checkout).unwrap();
                            let from_restore = authority == TreeAuthority::Restore;
                            if !from_restore
                                && local_meta.as_ref().is_some_and(|m| m.kind != EntryKind::Dir)
                            {
                                c.sidecar_if_content_differs(&child_path, None);
                            }
                            let dir_meta = FileMetadata::directory(0, 0o040755);
                            let created_ancs = c.ensure_synced_ancestors(&child_path);
                            c.disk.put(child_path.clone(), dir_meta.clone(), None);
                            c.index.put(child_path.clone(), dir_meta.clone(), None);
                            c.record_last_synced(child_path.clone(), &dir_meta);
                            for anc in created_ancs {
                                out.push(SlaveEffect::Send {
                                    msg: WireMsg::FileRequest {
                                        checkout: checkout.clone(),
                                        path: anc,
                                    },
                                });
                            }
                            out.push(SlaveEffect::Send {
                                msg: WireMsg::FileRequest {
                                    checkout: checkout.clone(),
                                    path: child_path.clone(),
                                },
                            });
                            out.push(SlaveEffect::Send {
                                msg: WireMsg::DirListRequest {
                                    checkout: checkout.clone(),
                                    path: child_path,
                                },
                            });
                        }
                        Some(_) => {
                            out.push(SlaveEffect::Send {
                                msg: WireMsg::FileRequest {
                                    checkout: checkout.clone(),
                                    path: child_path,
                                },
                            });
                        }
                        None => {}
                    }
                }
                WalkAction::AnnounceCreate => {
                    let c = self.checkouts.get(&checkout).unwrap();
                    if c.active_non_source_fence(self.peer_id, &checkout, &child_path) {
                        continue;
                    }
                    let mut entries = c.disk.entries_under(&child_path);
                    entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
                    for (p, m) in entries {
                        out.push(SlaveEffect::Send {
                            msg: WireMsg::FileAnnounce {
                                checkout: checkout.clone(),
                                path: p,
                                new: m,
                                basis: None,
                            },
                        });
                    }
                }
                WalkAction::AnnounceCas => {
                    let c = self.checkouts.get(&checkout).unwrap();
                    if c.active_non_source_fence(self.peer_id, &checkout, &child_path) {
                        continue;
                    }
                    if let Some(meta) = local_meta {
                        out.push(SlaveEffect::Send {
                            msg: WireMsg::FileAnnounce {
                                checkout: checkout.clone(),
                                path: child_path,
                                new: meta,
                                basis: last_synced,
                            },
                        });
                    }
                }
                WalkAction::DropLocal => {
                    let c = self.checkouts.get_mut(&checkout).unwrap();
                    c.disk.delete_prefix(&child_path);
                    c.index.delete_prefix(&child_path);
                    c.purge_last_synced_under(&child_path);
                }
                WalkAction::AuthoritativePush => {
                    let c = self.checkouts.get(&checkout).unwrap();
                    let Some(fence) = c.active_source_fence(self.peer_id, &checkout, &child_path) else {
                        continue;
                    };
                    let epoch_id = fence.epoch_id;
                    let mut entries = c.disk.entries_under(&child_path);
                    entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
                    for (p, m) in entries {
                        out.push(SlaveEffect::Send {
                            msg: WireMsg::RecoveryPush {
                                checkout: checkout.clone(),
                                epoch_id,
                                path: p,
                                new: m,
                            },
                        });
                    }
                }
                WalkAction::AuthoritativeDelete => {
                    let c = self.checkouts.get(&checkout).unwrap();
                    let Some(fence) = c.active_source_fence(self.peer_id, &checkout, &child_path) else {
                        continue;
                    };
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RecoveryDelete {
                            checkout: checkout.clone(),
                            epoch_id: fence.epoch_id,
                            path: child_path,
                            recursive: true,
                        },
                    });
                }
            }
        }
    }

    fn on_tick(&mut self, now: u64, out: &mut Vec<SlaveEffect>) {
        self.now = now;
        if !self.connected {
            return;
        }
        if !self.ack_received {
            let checkouts = self
                .checkouts
                .iter()
                .map(|(k, c)| (k.clone(), c.central.clone()))
                .collect();
            out.push(SlaveEffect::Send {
                msg: WireMsg::Subscribe { checkouts },
            });
            return;
        }
        // Re-ask any stalled inbound pulls.
        for (ck, c) in &mut self.checkouts {
            if !c.subscribed {
                continue;
            }
            for (path, pull) in &mut c.pending_pulls {
                if now.saturating_sub(pull.asked_at) >= SLAVE_REASK_TICKS {
                    pull.asked_at = now;
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RequestBytes {
                            checkout: ck.clone(),
                            path: path.clone(),
                            want_hash: pull.new.content_hash,
                        },
                    });
                }
            }
        }
        // Periodically check convergence via root reports (heals dropped frames/messages).
        self.emit_root_reports(out);
    }

    fn emit_root_reports(&self, out: &mut Vec<SlaveEffect>) {
        for (ck, c) in &self.checkouts {
            if !c.subscribed {
                continue;
            }
            // Active authoritative source reports on its recovery prefix.
            if let Some(arm) = &c.source_arm {
                if c.active_source_fence(self.peer_id, ck, &arm.prefix).is_some() {
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RecoveryRootReport {
                            checkout: ck.clone(),
                            epoch_id: arm.epoch_id,
                            path: arm.prefix.clone(),
                            root: c.disk.subtree_root_opt(&arm.prefix),
                        },
                    });
                    continue;
                }
            }
            // Unapplied sealed recovery prefixes report on each prefix so Restore authority applies.
            let mut reported_sealed = false;
            for f in &c.fences {
                if f.phase == RecoveryPhase::Sealed
                    && prefixes_overlap(&c.central, &f.prefix)
                    && c.applied_epochs.get(&f.prefix).copied().unwrap_or(0) < f.seq
                {
                    let target = if c.central.covers(&f.prefix) {
                        f.prefix.clone()
                    } else {
                        c.central.clone()
                    };
                    out.push(SlaveEffect::Send {
                        msg: WireMsg::RootReport {
                            checkout: ck.clone(),
                            path: target.clone(),
                            root: c.disk.subtree_root_opt(&target),
                        },
                    });
                    reported_sealed = true;
                }
            }
            if !reported_sealed {
                out.push(SlaveEffect::Send {
                    msg: WireMsg::RootReport {
                        checkout: ck.clone(),
                        path: c.central.clone(),
                        root: c.disk.subtree_root_opt(&c.central),
                    },
                });
            }
        }
    }
}

fn has_non_dir_ancestor(tree: &MerkleTree, path: &CanonicalPath) -> bool {
    path.ancestors().any(|anc| {
        anc.as_str() != "/"
            && tree
                .get_meta(&anc)
                .is_some_and(|m| m.kind != EntryKind::Dir)
    })
}
