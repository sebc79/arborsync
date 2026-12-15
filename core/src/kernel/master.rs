use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{ContentHash, FileNode};
use crate::index::roots_match_for_checkout;
use crate::master::{CasDecision, decide_cas};
use crate::merkle::file_node;
use crate::meta::{EntryKind, FileMetadata, hash_bytes};
use crate::path::CanonicalPath;
use crate::recovery::{EpochId, prefixes_overlap};

use super::tree::MerkleTree;
use super::types::{
    CheckoutKey, MasterEffect, MasterEvent, PeerId, RecoveryFence, RecoveryPhase, WireMsg,
};

/// Logical ticks before master re-asks a peer for pending bulk bytes.
pub const MASTER_REASK_TICKS: u64 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoveryMark {
    seq: u64,
    epoch_id: EpochId,
    phase: RecoveryPhase,
    source_peer: PeerId,
    source_checkout: CheckoutKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingBulk {
    peer: PeerId,
    checkout: CheckoutKey,
    path: CanonicalPath,
    new: FileMetadata,
    basis: Option<FileNode>,
    recovery_epoch: Option<(CanonicalPath, EpochId)>,
    asked_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    checkouts: BTreeMap<CheckoutKey, CanonicalPath>,
}

/// Pure, deterministic, Sans-I/O state machine for the ArborSync master.
///
/// Durable state (`tree`, `acl`, `recovery_marks`, `next_recovery_seq`) survives
/// [`MasterEvent::CrashRestart`]; volatile state (`sessions`, `pending_bulks`,
/// `source_converged`, `now`) is dropped on crash.
#[derive(Clone, Debug)]
pub struct MasterKernel {
    // --- Durable state ---
    tree: MerkleTree,
    acl: BTreeMap<PeerId, Vec<CanonicalPath>>,
    recovery_marks: BTreeMap<CanonicalPath, RecoveryMark>,
    next_recovery_seq: u64,

    // --- Volatile state ---
    sessions: BTreeMap<PeerId, Session>,
    pending_bulks: BTreeMap<(PeerId, CheckoutKey, CanonicalPath), PendingBulk>,
    source_converged: BTreeSet<CanonicalPath>,
    now: u64,
}

impl MasterKernel {
    pub fn new(acl: BTreeMap<PeerId, Vec<CanonicalPath>>) -> Self {
        Self {
            tree: MerkleTree::new(),
            acl,
            recovery_marks: BTreeMap::new(),
            next_recovery_seq: 1,
            sessions: BTreeMap::new(),
            pending_bulks: BTreeMap::new(),
            source_converged: BTreeSet::new(),
            now: 0,
        }
    }

    pub fn tree(&self) -> &MerkleTree {
        &self.tree
    }

    pub fn acl_of(&self, peer: PeerId) -> &[CanonicalPath] {
        self.acl.get(&peer).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn is_allowed(&self, peer: PeerId, path: &CanonicalPath) -> bool {
        self.acl_of(peer).iter().any(|p| p.covers(path))
    }

    pub fn pending_bulk_count(&self) -> usize {
        self.pending_bulks.len()
    }

    pub fn active_recoveries(&self) -> Vec<CanonicalPath> {
        self.recovery_marks
            .iter()
            .filter(|(_, m)| m.phase == RecoveryPhase::Recovering)
            .map(|(p, _)| p.clone())
            .collect()
    }

    pub fn step(&mut self, event: MasterEvent) -> Vec<MasterEffect> {
        let mut out = Vec::new();
        match event {
            MasterEvent::Recv { peer, msg } => self.on_recv(peer, msg, &mut out),
            MasterEvent::PeerDisconnected { peer } => {
                self.sessions.remove(&peer);
                self.pending_bulks.retain(|(p, _, _), _| *p != peer);
            }
            MasterEvent::LocalPut { path, meta, blob } => {
                if !self.under_active_recovery(&path) && meta.is_valid() && path.as_str() != "/" {
                    let prev = self.tree.get_meta(&path).cloned();
                    self.tree.ensure_ancestors(&path, &CanonicalPath::root());
                    self.tree.put(path.clone(), meta.clone(), blob);
                    self.fanout_announce(None, &path, &meta, prev.as_ref().map(file_node), &mut out);
                }
            }
            MasterEvent::LocalDelete { path } => {
                if !self.under_active_recovery(&path) && path.as_str() != "/" {
                    if let Some(prev) = self.tree.get_meta(&path).cloned() {
                        self.drop_pending_under(&path);
                        let narrower = self.snapshot_narrower_for_delete(None, &path, &prev);
                        self.tree.delete_prefix(&path);
                        self.fanout_delete(None, &path, &prev, &narrower, &mut out);
                    }
                }
            }
            MasterEvent::StartRecovery {
                prefix,
                source_peer,
                source_checkout,
                epoch_id,
            } => {
                let seq = self.next_recovery_seq;
                self.next_recovery_seq += 1;
                self.drop_pending_under(&prefix);
                self.source_converged.remove(&prefix);
                self.recovery_marks.insert(
                    prefix,
                    RecoveryMark {
                        seq,
                        epoch_id,
                        phase: RecoveryPhase::Recovering,
                        source_peer,
                        source_checkout,
                    },
                );
                self.broadcast_recovery_state(&mut out);
            }
            MasterEvent::Tick { now } => {
                self.now = now;
                let due: Vec<(PeerId, CheckoutKey, CanonicalPath, ContentHash)> = self
                    .pending_bulks
                    .iter()
                    .filter(|(_, p)| now.saturating_sub(p.asked_at) >= MASTER_REASK_TICKS)
                    .map(|((peer, ck, path), p)| {
                        (*peer, ck.clone(), path.clone(), p.new.content_hash)
                    })
                    .collect();
                for (peer, checkout, path, want_hash) in due {
                    if let Some(entry) = self
                        .pending_bulks
                        .get_mut(&(peer, checkout.clone(), path.clone()))
                    {
                        entry.asked_at = now;
                    }
                    out.push(MasterEffect::Send {
                        peer,
                        msg: WireMsg::RequestBytes {
                            checkout,
                            path,
                            want_hash,
                        },
                    });
                }
            }
            MasterEvent::CrashRestart => {
                self.sessions.clear();
                self.pending_bulks.clear();
                self.source_converged.clear();
            }
        }
        out
    }

    fn on_recv(&mut self, peer: PeerId, msg: WireMsg, out: &mut Vec<MasterEffect>) {
        match msg {
            WireMsg::Subscribe { checkouts } => self.on_subscribe(peer, checkouts, out),
            WireMsg::FileAnnounce {
                checkout,
                path,
                new,
                basis,
            } => self.on_announce(peer, checkout, path, new, basis, out),
            WireMsg::Delete {
                checkout,
                path,
                basis,
            } => self.on_delete(peer, checkout, path, basis, out),
            WireMsg::Rename {
                checkout,
                from,
                to,
                from_basis,
                to_new,
            } => self.on_rename(peer, checkout, from, to, from_basis, to_new, out),
            WireMsg::RequestBytes {
                checkout,
                path,
                want_hash,
            } => self.on_request_bytes(peer, checkout, path, want_hash, out),
            WireMsg::BulkBytes {
                checkout,
                path,
                want_hash,
                bytes,
            } => self.on_bulk_bytes(peer, checkout, path, want_hash, bytes, out),
            WireMsg::DirListRequest { checkout, path } => {
                self.on_dir_list(peer, checkout, path, out)
            }
            WireMsg::FileRequest { checkout, path } => {
                self.on_file_request(peer, checkout, path, out)
            }
            WireMsg::RootReport {
                checkout,
                path,
                root,
            } => self.on_root_report(peer, checkout, path, root, out),
            WireMsg::RecoveryPush {
                checkout,
                epoch_id,
                path,
                new,
            } => self.on_recovery_push(peer, checkout, epoch_id, path, new, out),
            WireMsg::RecoveryDelete {
                checkout,
                epoch_id,
                path,
                recursive,
            } => self.on_recovery_delete(peer, checkout, epoch_id, path, recursive, out),
            WireMsg::RecoveryRootReport {
                checkout,
                epoch_id,
                path,
                root,
            } => self.on_recovery_root_report(peer, checkout, epoch_id, path, root, out),
            WireMsg::ProtocolError {
                checkout: Some(ck),
                path: Some(p),
                ..
            } => {
                self.pending_bulks.remove(&(peer, ck, p));
            }
            _ => {}
        }
    }

    fn on_subscribe(
        &mut self,
        peer: PeerId,
        checkouts: Vec<(CheckoutKey, CanonicalPath)>,
        out: &mut Vec<MasterEffect>,
    ) {
        self.pending_bulks.retain(|(p, _, _), _| *p != peer);
        let mut accepted_map = BTreeMap::new();
        let mut accepted = Vec::new();
        let mut denied = Vec::new();
        for (ck, central) in checkouts {
            if self.is_allowed(peer, &central) {
                let root = self.tree.subtree_root_opt(&central);
                accepted_map.insert(ck.clone(), central.clone());
                accepted.push((ck, central, root));
            } else {
                denied.push(ck);
            }
        }
        let fences = self.fences_for_session(peer, &accepted_map);
        self.sessions.insert(
            peer,
            Session {
                checkouts: accepted_map,
            },
        );
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::SubscribeAck {
                accepted,
                denied,
                fences,
            },
        });
    }

    fn check_checkout_path(
        &self,
        peer: PeerId,
        checkout: &CheckoutKey,
        path: &CanonicalPath,
    ) -> Result<CanonicalPath, &'static str> {
        let Some(session) = self.sessions.get(&peer) else {
            return Err("not_subscribed");
        };
        let Some(central) = session.checkouts.get(checkout) else {
            return Err("unknown_checkout");
        };
        if !central.covers(path) || !self.is_allowed(peer, path) {
            return Err("outside_central");
        }
        Ok(central.clone())
    }

    fn under_active_recovery(&self, path: &CanonicalPath) -> bool {
        self.recovery_marks.iter().any(|(prefix, mark)| {
            mark.phase == RecoveryPhase::Recovering && prefixes_overlap(prefix, path)
        })
    }

    fn check_steady_write(&self, paths: &[&CanonicalPath]) -> Option<&'static str> {
        if paths.iter().any(|p| self.under_active_recovery(p)) {
            Some("recovery_active")
        } else {
            None
        }
    }

    fn check_recovery_source(
        &self,
        peer: PeerId,
        checkout: &CheckoutKey,
        epoch_id: EpochId,
        path: &CanonicalPath,
    ) -> Result<CanonicalPath, &'static str> {
        for (prefix, mark) in &self.recovery_marks {
            if mark.phase == RecoveryPhase::Recovering
                && mark.epoch_id == epoch_id
                && mark.source_peer == peer
                && &mark.source_checkout == checkout
                && prefix.covers(path)
            {
                return Ok(prefix.clone());
            }
        }
        Err("recovery_not_authorized")
    }

    fn on_announce(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if let Some(code) = self.check_steady_write(&[&path]) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if path.as_str() == "/" && new.kind != EntryKind::Dir {
            out.push(Self::err(peer, Some(checkout), Some(path), "invalid_root"));
            return;
        }
        if !new.is_valid() {
            out.push(Self::err(
                peer,
                Some(checkout),
                Some(path),
                "invalid_metadata",
            ));
            return;
        }
        let current = self.tree.get_meta(&path).cloned();
        if let CasDecision::Reject { current } =
            decide_cas(current.as_ref(), basis, Some(new.kind))
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path,
                    current,
                },
            });
            return;
        }
        if current.as_ref().is_some_and(|m| m.kind == EntryKind::Dir)
            && new.kind != EntryKind::Dir
            && self.tree.has_children(&path)
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path,
                    current,
                },
            });
            return;
        }
        if self.has_non_dir_ancestor(&path) {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path,
                    current,
                },
            });
            return;
        }

        // Directories or metadata-only updates (same kind + same content hash) commit immediately.
        let need_bytes = match new.kind {
            EntryKind::Dir => false,
            EntryKind::File | EntryKind::Symlink => !current.as_ref().is_some_and(|live| {
                live.kind == new.kind && live.content_hash == new.content_hash
            }),
        };

        if !need_bytes {
            self.pending_bulks
                .remove(&(peer, checkout.clone(), path.clone()));
            let existing_blob = if new.kind == EntryKind::Dir {
                None
            } else {
                self.tree.get_blob(&path).map(ToOwned::to_owned)
            };
            self.tree.ensure_ancestors(&path, &CanonicalPath::root());
            self.tree.put(path.clone(), new.clone(), existing_blob);
            self.fanout_announce(
                Some((peer, &checkout)),
                &path,
                &new,
                current.as_ref().map(file_node),
                out,
            );
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasAccept {
                    checkout,
                    path,
                    file_node: Some(file_node(&new)),
                },
            });
            return;
        }

        // Need file/symlink bytes from the announcing peer.
        let want_hash = new.content_hash;
        self.pending_bulks.insert(
            (peer, checkout.clone(), path.clone()),
            PendingBulk {
                peer,
                checkout: checkout.clone(),
                path: path.clone(),
                new,
                basis,
                recovery_epoch: None,
                asked_at: self.now,
            },
        );
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::RequestBytes {
                checkout,
                path,
                want_hash,
            },
        });
    }

    fn on_bulk_bytes(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
        bytes: Vec<u8>,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        let key = (peer, checkout.clone(), path.clone());
        let Some(entry) = self.pending_bulks.remove(&key) else {
            // Idempotent accept if live already matches want_hash.
            if let Some(live) = self.tree.get_meta(&path) {
                if live.kind != EntryKind::Dir && live.content_hash == want_hash {
                    out.push(MasterEffect::Send {
                        peer,
                        msg: WireMsg::CasAccept {
                            checkout,
                            path,
                            file_node: Some(file_node(live)),
                        },
                    });
                    return;
                }
            }
            out.push(Self::err(
                peer,
                Some(checkout),
                Some(path),
                "unknown_transfer",
            ));
            return;
        };

        if entry.new.content_hash != want_hash
            || bytes.len() as u64 != entry.new.size
            || hash_bytes(&bytes) != want_hash
        {
            out.push(Self::err(
                peer,
                Some(checkout),
                Some(path),
                "hash_mismatch",
            ));
            return;
        }

        if let Some((_, epoch_id)) = entry.recovery_epoch {
            if let Err(code) = self.check_recovery_source(peer, &checkout, epoch_id, &path) {
                out.push(Self::err(peer, Some(checkout), Some(path), code));
                return;
            }
        } else {
            if let Some(code) = self.check_steady_write(&[&path]) {
                out.push(Self::err(peer, Some(checkout), Some(path), code));
                return;
            }
            let live = self.tree.get_meta(&path).cloned();
            if let CasDecision::Reject { current } =
                decide_cas(live.as_ref(), entry.basis, Some(entry.new.kind))
            {
                out.push(MasterEffect::Send {
                    peer,
                    msg: WireMsg::CasReject {
                        checkout,
                        path,
                        current,
                    },
                });
                return;
            }
            if live.as_ref().is_some_and(|m| m.kind == EntryKind::Dir)
                && entry.new.kind != EntryKind::Dir
                && self.tree.has_children(&path)
            {
                out.push(MasterEffect::Send {
                    peer,
                    msg: WireMsg::CasReject {
                        checkout,
                        path,
                        current: live,
                    },
                });
                return;
            }
            if self.has_non_dir_ancestor(&path) {
                out.push(MasterEffect::Send {
                    peer,
                    msg: WireMsg::CasReject {
                        checkout,
                        path,
                        current: live,
                    },
                });
                return;
            }
        }

        let prev = self.tree.get_meta(&path).cloned();
        self.tree.ensure_ancestors(&path, &CanonicalPath::root());
        self.tree
            .put(path.clone(), entry.new.clone(), Some(bytes));
        self.fanout_announce(
            Some((peer, &checkout)),
            &path,
            &entry.new,
            prev.as_ref().map(file_node),
            out,
        );
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::CasAccept {
                checkout,
                path,
                file_node: Some(file_node(&entry.new)),
            },
        });
    }

    fn on_delete(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        basis: FileNode,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if let Some(code) = self.check_steady_write(&[&path]) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if path.as_str() == "/" {
            out.push(Self::err(peer, Some(checkout), Some(path), "invalid_root"));
            return;
        }
        let current = self.tree.get_meta(&path).cloned();
        if let CasDecision::Reject { current } = decide_cas(current.as_ref(), Some(basis), None) {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path,
                    current,
                },
            });
            return;
        }
        if current.as_ref().is_some_and(|m| m.kind == EntryKind::Dir)
            && self.tree.has_children(&path)
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path,
                    current,
                },
            });
            return;
        }
        let prev = current.expect("CAS accepted live delete");
        self.drop_pending_under(&path);
        let narrower = self.snapshot_narrower_for_delete(Some((peer, &checkout)), &path, &prev);
        self.tree.delete_prefix(&path);
        self.fanout_delete(Some((peer, &checkout)), &path, &prev, &narrower, out);
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::CasAccept {
                checkout,
                path,
                file_node: None,
            },
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_rename(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &from) {
            out.push(Self::err(peer, Some(checkout), Some(from), code));
            return;
        }
        if let Err(code) = self.check_checkout_path(peer, &checkout, &to) {
            out.push(Self::err(peer, Some(checkout), Some(to), code));
            return;
        }
        if let Some(code) = self.check_steady_write(&[&from, &to]) {
            out.push(Self::err(peer, Some(checkout), Some(from), code));
            return;
        }
        if from.as_str() == "/" || to.as_str() == "/" || from == to || from.covers(&to) {
            out.push(Self::err(peer, Some(checkout), Some(from), "invalid_rename"));
            return;
        }
        if !to_new.is_valid() {
            out.push(Self::err(
                peer,
                Some(checkout),
                Some(to),
                "invalid_metadata",
            ));
            return;
        }
        let current_to = self.tree.get_meta(&to).cloned();
        if let CasDecision::Reject { current } =
            decide_cas(current_to.as_ref(), None, Some(to_new.kind))
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path: to,
                    current,
                },
            });
            return;
        }
        if self.has_non_dir_ancestor(&to) {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path: to,
                    current: current_to,
                },
            });
            return;
        }
        let current_from = self.tree.get_meta(&from).cloned();
        if let CasDecision::Reject { current } =
            decide_cas(current_from.as_ref(), Some(from_basis), None)
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path: from,
                    current,
                },
            });
            return;
        }
        let prev_from = current_from.expect("rename CAS accepted live from");
        if prev_from.kind != to_new.kind
            || (to_new.kind != EntryKind::Dir && prev_from.content_hash != to_new.content_hash)
        {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasReject {
                    checkout,
                    path: from,
                    current: Some(prev_from),
                },
            });
            return;
        }

        self.drop_pending_under(&from);
        self.drop_pending_under(&to);
        self.tree.ensure_ancestors(&to, &CanonicalPath::root());
        self.tree.rename_subtree(&from, &to, to_new.clone());

        let moved_under_to = if to_new.kind == EntryKind::Dir {
            let mut entries = self.tree.entries_under(&to);
            entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            vec![(to.clone(), to_new.clone())]
        };

        for (other_peer, session) in &self.sessions {
            for (other_ck, central) in &session.checkouts {
                if *other_peer == peer && other_ck == &checkout {
                    continue;
                }
                let has_from = central.covers(&from) && &from != central;
                let has_to = central.covers(&to) && &to != central;
                match (has_from, has_to) {
                    (true, true) => {
                        out.push(MasterEffect::Send {
                            peer: *other_peer,
                            msg: WireMsg::Rename {
                                checkout: other_ck.clone(),
                                from: from.clone(),
                                to: to.clone(),
                                from_basis,
                                to_new: to_new.clone(),
                            },
                        });
                    }
                    (true, false) => {
                        out.push(MasterEffect::Send {
                            peer: *other_peer,
                            msg: WireMsg::Delete {
                                checkout: other_ck.clone(),
                                path: from.clone(),
                                basis: from_basis,
                            },
                        });
                    }
                    (false, true) => {
                        for (p, m) in &moved_under_to {
                            if central.covers(p) && p != central {
                                out.push(MasterEffect::Send {
                                    peer: *other_peer,
                                    msg: WireMsg::FileAnnounce {
                                        checkout: other_ck.clone(),
                                        path: p.clone(),
                                        new: m.clone(),
                                        basis: None,
                                    },
                                });
                            }
                        }
                    }
                    (false, false) => {}
                }
            }
        }

        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::CasAccept {
                checkout: checkout.clone(),
                path: from,
                file_node: None,
            },
        });
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::CasAccept {
                checkout,
                path: to,
                file_node: Some(file_node(&to_new)),
            },
        });
    }

    fn on_request_bytes(
        &self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if let (Some(meta), Some(bytes)) = (self.tree.get_meta(&path), self.tree.get_blob(&path)) {
            if meta.kind != EntryKind::Dir && meta.content_hash == want_hash {
                out.push(MasterEffect::Send {
                    peer,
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
        out.push(Self::err(
            peer,
            Some(checkout),
            Some(path),
            "missing_hash",
        ));
    }

    fn on_dir_list(
        &self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        let entries = self.tree.children_of(&path);
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::DirListResponse {
                checkout,
                path,
                entries,
            },
        });
    }

    fn on_file_request(
        &self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if let Some(meta) = self.tree.get_meta(&path) {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::FileAnnounce {
                    checkout,
                    path,
                    new: meta.clone(),
                    basis: None,
                },
            });
        } else {
            out.push(Self::err(peer, Some(checkout), Some(path), "not_found"));
        }
    }

    fn on_root_report(
        &self,
        peer: PeerId,
        checkout: CheckoutKey,
        path: CanonicalPath,
        root: Option<crate::hash::SubtreeRoot>,
        out: &mut Vec<MasterEffect>,
    ) {
        let central = match self.check_checkout_path(peer, &checkout, &path) {
            Ok(c) => c,
            Err(code) => {
                out.push(Self::err(peer, Some(checkout), Some(path), code));
                return;
            }
        };
        let master_root = self.tree.subtree_root_opt(&path);
        let matched = roots_match_for_checkout(&central, &path, root, master_root);
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::RootAck {
                checkout,
                path,
                matched,
            },
        });
    }

    fn on_recovery_push(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        let recovery_prefix = match self.check_recovery_source(peer, &checkout, epoch_id, &path) {
            Ok(p) => p,
            Err(code) => {
                out.push(Self::err(peer, Some(checkout), Some(path), code));
                return;
            }
        };
        if !new.is_valid() {
            out.push(Self::err(
                peer,
                Some(checkout),
                Some(path),
                "invalid_metadata",
            ));
            return;
        }
        let current = self.tree.get_meta(&path).cloned();
        if current.as_ref() == Some(&new) {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasAccept {
                    checkout,
                    path,
                    file_node: Some(file_node(&new)),
                },
            });
            return;
        }

        let need_bytes = match new.kind {
            EntryKind::Dir => false,
            EntryKind::File | EntryKind::Symlink => !current.as_ref().is_some_and(|live| {
                live.kind == new.kind && live.content_hash == new.content_hash
            }),
        };
        if !need_bytes {
            let blob = if new.kind == EntryKind::Dir {
                None
            } else {
                self.tree.get_blob(&path).map(ToOwned::to_owned)
            };
            self.tree.ensure_ancestors(&path, &CanonicalPath::root());
            self.tree.put(path.clone(), new.clone(), blob);
            self.fanout_announce(
                Some((peer, &checkout)),
                &path,
                &new,
                current.as_ref().map(file_node),
                out,
            );
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasAccept {
                    checkout,
                    path,
                    file_node: Some(file_node(&new)),
                },
            });
            return;
        }

        let want_hash = new.content_hash;
        self.pending_bulks.insert(
            (peer, checkout.clone(), path.clone()),
            PendingBulk {
                peer,
                checkout: checkout.clone(),
                path: path.clone(),
                new,
                basis: None,
                recovery_epoch: Some((recovery_prefix, epoch_id)),
                asked_at: self.now,
            },
        );
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::RequestBytes {
                checkout,
                path,
                want_hash,
            },
        });
    }

    fn on_recovery_delete(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
        out: &mut Vec<MasterEffect>,
    ) {
        if let Err(code) = self.check_checkout_path(peer, &checkout, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if let Err(code) = self.check_recovery_source(peer, &checkout, epoch_id, &path) {
            out.push(Self::err(peer, Some(checkout), Some(path), code));
            return;
        }
        if path.as_str() == "/" {
            out.push(Self::err(peer, Some(checkout), Some(path), "invalid_root"));
            return;
        }
        let Some(prev) = self.tree.get_meta(&path).cloned() else {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::CasAccept {
                    checkout,
                    path,
                    file_node: None,
                },
            });
            return;
        };
        if prev.kind == EntryKind::Dir && !recursive && self.tree.has_children(&path) {
            out.push(Self::err(peer, Some(checkout), Some(path), "dir_not_empty"));
            return;
        }
        self.drop_pending_under(&path);
        let narrower = self.snapshot_narrower_for_delete(Some((peer, &checkout)), &path, &prev);
        self.tree.delete_prefix(&path);
        self.fanout_delete(Some((peer, &checkout)), &path, &prev, &narrower, out);
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::CasAccept {
                checkout,
                path,
                file_node: None,
            },
        });
    }

    fn on_recovery_root_report(
        &mut self,
        peer: PeerId,
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        root: Option<crate::hash::SubtreeRoot>,
        out: &mut Vec<MasterEffect>,
    ) {
        let central = match self.check_checkout_path(peer, &checkout, &path) {
            Ok(c) => c,
            Err(code) => {
                out.push(Self::err(peer, Some(checkout), Some(path), code));
                return;
            }
        };
        let Ok(prefix) = self.check_recovery_source(peer, &checkout, epoch_id, &path) else {
            out.push(MasterEffect::Send {
                peer,
                msg: WireMsg::RootAck {
                    checkout,
                    path,
                    matched: false,
                },
            });
            return;
        };
        let busy = self
            .pending_bulks
            .keys()
            .any(|(_, _, p)| prefixes_overlap(&prefix, p));
        let master_root = self.tree.subtree_root_opt(&path);
        let matched = !busy && roots_match_for_checkout(&central, &path, root, master_root);
        if matched && path == prefix {
            self.source_converged.insert(prefix.clone());
            if let Some(mark) = self.recovery_marks.get_mut(&prefix) {
                mark.phase = RecoveryPhase::Sealed;
            }
            self.broadcast_recovery_state(out);
        }
        out.push(MasterEffect::Send {
            peer,
            msg: WireMsg::RootAck {
                checkout,
                path,
                matched,
            },
        });
    }

    fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.pending_bulks
            .retain(|(_, _, p), _| !prefix.covers(p));
    }

    fn snapshot_narrower_for_delete(
        &self,
        origin: Option<(PeerId, &CheckoutKey)>,
        path: &CanonicalPath,
        prev: &FileMetadata,
    ) -> Vec<(CanonicalPath, FileMetadata)> {
        if prev.kind != EntryKind::Dir {
            return Vec::new();
        }
        let has_narrower = self.sessions.iter().any(|(p, s)| {
            s.checkouts.iter().any(|(ck, central)| {
                origin != Some((*p, ck)) && path.covers(central)
            })
        });
        if !has_narrower {
            return Vec::new();
        }
        let mut entries = self.tree.entries_under(path);
        entries.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
        entries
    }

    fn fanout_announce(
        &self,
        origin: Option<(PeerId, &CheckoutKey)>,
        path: &CanonicalPath,
        new: &FileMetadata,
        basis: Option<FileNode>,
        out: &mut Vec<MasterEffect>,
    ) {
        for (peer, session) in &self.sessions {
            for (ck, central) in &session.checkouts {
                if origin == Some((*peer, ck)) || !central.covers(path) {
                    continue;
                }
                if path == central && new.kind == EntryKind::Dir {
                    continue;
                }
                out.push(MasterEffect::Send {
                    peer: *peer,
                    msg: WireMsg::FileAnnounce {
                        checkout: ck.clone(),
                        path: path.clone(),
                        new: new.clone(),
                        basis,
                    },
                });
            }
        }
    }

    fn fanout_delete(
        &self,
        origin: Option<(PeerId, &CheckoutKey)>,
        path: &CanonicalPath,
        prev: &FileMetadata,
        narrower_entries: &[(CanonicalPath, FileMetadata)],
        out: &mut Vec<MasterEffect>,
    ) {
        for (peer, session) in &self.sessions {
            for (ck, central) in &session.checkouts {
                if origin == Some((*peer, ck)) {
                    continue;
                }
                if central.covers(path) && path != central {
                    out.push(MasterEffect::Send {
                        peer: *peer,
                        msg: WireMsg::Delete {
                            checkout: ck.clone(),
                            path: path.clone(),
                            basis: file_node(prev),
                        },
                    });
                } else if path.covers(central) && prev.kind == EntryKind::Dir {
                    for (entry_path, entry_meta) in narrower_entries {
                        if central.covers(entry_path) && entry_path != central {
                            out.push(MasterEffect::Send {
                                peer: *peer,
                                msg: WireMsg::Delete {
                                    checkout: ck.clone(),
                                    path: entry_path.clone(),
                                    basis: file_node(entry_meta),
                                },
                            });
                        }
                    }
                }
            }
        }
    }

    fn fences_for_session(
        &self,
        peer: PeerId,
        checkouts: &BTreeMap<CheckoutKey, CanonicalPath>,
    ) -> Vec<RecoveryFence> {
        self.recovery_marks
            .iter()
            .filter(|(prefix, _)| {
                checkouts
                    .values()
                    .any(|central| prefixes_overlap(prefix, central))
                    && self.acl_of(peer).iter().any(|p| prefixes_overlap(p, prefix))
            })
            .map(|(prefix, mark)| RecoveryFence {
                prefix: prefix.clone(),
                seq: mark.seq,
                epoch_id: mark.epoch_id,
                phase: mark.phase,
                authoritative_source: if mark.phase == RecoveryPhase::Recovering {
                    Some((mark.source_peer, mark.source_checkout.clone()))
                } else {
                    None
                },
            })
            .collect()
    }

    fn broadcast_recovery_state(&self, out: &mut Vec<MasterEffect>) {
        for (peer, session) in &self.sessions {
            let fences = self.fences_for_session(*peer, &session.checkouts);
            out.push(MasterEffect::Send {
                peer: *peer,
                msg: WireMsg::RecoveryState { fences },
            });
        }
    }

    fn has_non_dir_ancestor(&self, path: &CanonicalPath) -> bool {
        path.ancestors().any(|anc| {
            anc.as_str() != "/"
                && self
                    .tree
                    .get_meta(&anc)
                    .is_some_and(|m| m.kind != EntryKind::Dir)
        })
    }

    fn err(
        peer: PeerId,
        checkout: Option<CheckoutKey>,
        path: Option<CanonicalPath>,
        code: &'static str,
    ) -> MasterEffect {
        MasterEffect::Send {
            peer,
            msg: WireMsg::ProtocolError {
                checkout,
                path,
                code,
            },
        }
    }
}
