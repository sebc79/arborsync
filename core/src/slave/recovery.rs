use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::config::LoadedSlave;
use crate::crawl::STEP_BUDGET;
use crate::hash::{FileNode, SubtreeRoot};
use crate::index;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host, is_reserved_root_entry, strip_central};
use crate::protocol::{ProtocolMessage, TransferId};
use crate::recovery::{
    AppliedEpochEntry, AppliedEpochRecord, CheckoutEpochReport, ClearedEpoch, EpochId,
    RecoveryClaim, RecoveryEntry, SlaveCheckoutRecoveryView, SourceRecovery, WireRecoveryKind,
    prefixes_overlap, random_token, valid_token,
};
use crate::rules::TreeAuthority;
use crate::storage::{CheckoutId, RedbStorage};

use super::local::PlannedBatch;
use super::operations::EphemeralClaimId;
use super::reconcile::EnsuredDir;
use super::{Checkout, RemoveOutcome, Reply, Slave, SlaveError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutboundMode {
    Steady,
    RecoveryPush(EpochId),
    Suppress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SourceEpoch {
    pub(super) id: EpochId,
    pub(super) seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SourceState {
    Inactive,
    Armed(SourceRecovery),
    Scanning {
        source: SourceRecovery,
        epoch: SourceEpoch,
    },
    Publishing {
        source: SourceRecovery,
        epoch: SourceEpoch,
    },
}

impl SourceState {
    pub(super) fn from_option(source: Option<SourceRecovery>) -> Self {
        match source {
            Some(sr) => Self::Armed(sr),
            None => Self::Inactive,
        }
    }

    pub(super) fn arm(&mut self, source: SourceRecovery) {
        *self = Self::Armed(source);
    }

    pub(super) fn disarm(&mut self) {
        *self = Self::Inactive;
    }

    /// Activate `epoch` when armed, entering `Scanning` unless already active
    /// on the exact same `epoch` (preserving `Scanning` / `Publishing`).
    /// Returns `false` when `Inactive`.
    pub(super) fn activate_epoch(&mut self, epoch: SourceEpoch) -> bool {
        match std::mem::replace(self, Self::Inactive) {
            Self::Inactive => false,
            Self::Scanning {
                mut source,
                epoch: cur,
            } if cur == epoch => {
                source.active_epoch_id = Some(epoch.id);
                *self = Self::Scanning { source, epoch: cur };
                true
            }
            Self::Publishing {
                mut source,
                epoch: cur,
            } if cur == epoch => {
                source.active_epoch_id = Some(epoch.id);
                *self = Self::Publishing { source, epoch: cur };
                true
            }
            Self::Armed(mut source)
            | Self::Scanning { mut source, .. }
            | Self::Publishing { mut source, .. } => {
                source.active_epoch_id = Some(epoch.id);
                *self = Self::Scanning { source, epoch };
                true
            }
        }
    }

    /// Promote `Scanning` -> `Publishing`. No-op returning `false` in every
    /// other state.
    pub(super) fn mark_rescan_ready(&mut self) -> bool {
        match std::mem::replace(self, Self::Inactive) {
            Self::Scanning { source, epoch } => {
                *self = Self::Publishing { source, epoch };
                true
            }
            other => {
                *self = other;
                false
            }
        }
    }

    /// Demote active runtime state (`Scanning` / `Publishing`) back to
    /// `Armed(source)`, keeping the armed shield. Keeps `Armed` / `Inactive`.
    pub(super) fn clear_runtime(&mut self) {
        match std::mem::replace(self, Self::Inactive) {
            Self::Inactive => {}
            Self::Armed(source)
            | Self::Scanning { source, .. }
            | Self::Publishing { source, .. } => {
                *self = Self::Armed(source);
            }
        }
    }

    pub(super) fn source(&self) -> Option<&SourceRecovery> {
        match self {
            Self::Inactive => None,
            Self::Armed(source)
            | Self::Scanning { source, .. }
            | Self::Publishing { source, .. } => Some(source),
        }
    }

    pub(super) fn source_mut(&mut self) -> Option<&mut SourceRecovery> {
        match self {
            Self::Inactive => None,
            Self::Armed(source)
            | Self::Scanning { source, .. }
            | Self::Publishing { source, .. } => Some(source),
        }
    }

    pub(super) fn active_epoch(&self) -> Option<(&SourceRecovery, SourceEpoch)> {
        match self {
            Self::Scanning { source, epoch } | Self::Publishing { source, epoch } => {
                Some((source, *epoch))
            }
            Self::Inactive | Self::Armed(_) => None,
        }
    }

    pub(super) fn is_publishing(&self) -> bool {
        matches!(self, Self::Publishing { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PathPolicy {
    pub(super) source_shielded: bool,
    pub(super) active_source_epoch: Option<EpochId>,
    pub(super) source_publishing: bool,
    pub(super) fenced_follower: bool,
    pub(super) quarantined: bool,
    pub(super) inbound_blocked: bool,
    pub(super) suppress_sidecar: bool,
    pub(super) outbound: OutboundMode,
    pub(super) tree_authority: TreeAuthority,
    pub(super) can_emit_recovery_delete: bool,
}

impl PathPolicy {
    pub(super) const STEADY: Self = Self {
        source_shielded: false,
        active_source_epoch: None,
        source_publishing: false,
        fenced_follower: false,
        quarantined: false,
        inbound_blocked: false,
        suppress_sidecar: false,
        outbound: OutboundMode::Steady,
        tree_authority: TreeAuthority::Steady,
        can_emit_recovery_delete: false,
    };
}

impl Checkout {
    pub(super) fn path_policy(&self, path: &CanonicalPath) -> PathPolicy {
        let source_shielded = self
            .source_state
            .source()
            .is_some_and(|sr| prefixes_overlap(&sr.prefix, path));
        let active_source_epoch = self
            .source_state
            .active_epoch()
            .and_then(|(sr, epoch)| sr.prefix.covers(path).then_some(epoch.id));
        let source_publishing =
            active_source_epoch.is_some() && self.source_state.is_publishing();
        let fenced_follower = self
            .recovery_fences
            .iter()
            .any(|e| prefixes_overlap(&e.prefix, path));
        let restore_covered = self
            .recovery_fences
            .iter()
            .any(|e| e.prefix.covers(path));
        let quarantined = self
            .quarantined_prefixes
            .iter()
            .any(|q| prefixes_overlap(q, path));
        let inbound_blocked = source_shielded || quarantined;
        let suppress_sidecar = self
            .no_sidecar_prefixes
            .iter()
            .any(|p| prefixes_overlap(p, path));
        let outbound = if let Some(epoch_id) = active_source_epoch {
            OutboundMode::RecoveryPush(epoch_id)
        } else if source_shielded || quarantined || fenced_follower {
            OutboundMode::Suppress
        } else {
            OutboundMode::Steady
        };
        let tree_authority = if source_publishing {
            TreeAuthority::PushSource
        } else if restore_covered {
            TreeAuthority::Restore
        } else {
            TreeAuthority::Steady
        };
        let can_emit_recovery_delete = source_publishing && path.as_str() != "/";
        PathPolicy {
            source_shielded,
            active_source_epoch,
            source_publishing,
            fenced_follower,
            quarantined,
            inbound_blocked,
            suppress_sidecar,
            outbound,
            tree_authority,
            can_emit_recovery_delete,
        }
    }
}

fn applied_epoch_entries(
    store: &RedbStorage,
    ck: &CheckoutId,
) -> Result<Vec<AppliedEpochEntry>, SlaveError> {
    Ok(store
        .list_applied_recovery(ck)
        .map_err(SlaveError::index)?
        .into_iter()
        .map(|(prefix, rec)| AppliedEpochEntry {
            prefix,
            epoch_id: rec.epoch_id,
            seq: rec.seq,
        })
        .collect())
}

/// Build recovery status views directly from a slave config and optional persisted cache while offline.
pub fn offline_recovery_status(
    cfg: &LoadedSlave,
    store: Option<&RedbStorage>,
) -> Result<Vec<SlaveCheckoutRecoveryView>, SlaveError> {
    let mut out = Vec::with_capacity(cfg.checkouts().len());
    for ck in cfg.checkouts() {
        let (source, applied_epochs) = match store {
            Some(store) => (
                store.source_recovery(ck.id()).map_err(SlaveError::index)?,
                applied_epoch_entries(store, ck.id())?,
            ),
            None => (None, Vec::new()),
        };
        out.push(SlaveCheckoutRecoveryView {
            checkout_id: ck.id().as_str().to_string(),
            central: ck.central().clone(),
            source,
            fenced_prefixes: Vec::new(),
            quarantined_prefixes: Vec::new(),
            applied_epochs,
        });
    }
    out.sort_by(|a, b| a.checkout_id.cmp(&b.checkout_id));
    Ok(out)
}

impl Slave {
    fn record_outbound(&mut self, msgs: Vec<ProtocolMessage>) -> Vec<ProtocolMessage> {
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        msgs
    }

    fn fence_checkout(&mut self, checkout_id: &str, entry: RecoveryEntry) -> Result<(), SlaveError> {
        self.outbound
            .clear_outbound_under(checkout_id, &entry.prefix);
        self.invalidate_hash_prefix(checkout_id, &entry.prefix);
        let checkout = self.checkout_mut(checkout_id)?;
        if let Some(slot) = checkout
            .recovery_fences
            .iter_mut()
            .find(|e| e.prefix == entry.prefix)
        {
            *slot = entry;
        } else {
            checkout.recovery_fences.push(entry);
        }
        checkout.last_reported_convergence.clear();
        Ok(())
    }

    /// Build an `EpochReport` announcing this slave's persisted applied epochs,
    /// quarantined prefixes, and any locally armed authoritative source claims.
    pub fn epoch_report(&self) -> ProtocolMessage {
        let mut checkouts = Vec::new();
        let mut claims = Vec::new();
        for id in self.sorted_checkout_ids() {
            let Some(checkout) = self.checkouts.get(&id) else {
                continue;
            };
            if self.denied_centrals.contains(&checkout.central) {
                continue;
            }
            let mut quarantined: Vec<CanonicalPath> =
                checkout.quarantined_prefixes.iter().cloned().collect();
            quarantined.sort();
            checkouts.push(CheckoutEpochReport {
                checkout_id: id.clone(),
                applied: applied_epoch_entries(&self.store, &checkout.id).unwrap_or_default(),
                quarantined_prefixes: quarantined,
            });
            if let Some(sr) = checkout.source_state.source() {
                claims.push(RecoveryClaim {
                    checkout_id: id,
                    prefix: sr.prefix.clone(),
                    token: sr.token.clone(),
                });
            }
        }
        ProtocolMessage::EpochReport { checkouts, claims }
    }

    /// Arm this checkout as the authoritative recovery push source for `prefix`
    /// (defaulting to the checkout's `central`). Immediately refuses all central
    /// mutations overlapping `prefix` and persists the shield in redb.
    pub fn arm_source_recovery(
        &mut self,
        checkout_id: &str,
        prefix: Option<CanonicalPath>,
        token: Option<String>,
    ) -> Result<(SourceRecovery, Vec<ProtocolMessage>), SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let prefix = prefix.unwrap_or_else(|| central.clone());
        if !central.covers(&prefix) {
            return Err(SlaveError::InvalidRecovery(format!(
                "prefix {} is outside checkout {checkout_id} central {}",
                prefix.as_str(),
                central.as_str()
            )));
        }
        let token = match token {
            Some(tok) if valid_token(&tok) => tok,
            Some(tok) => {
                return Err(SlaveError::InvalidRecovery(format!(
                    "invalid recovery token {tok}"
                )));
            }
            None => random_token(),
        };
        let sr = SourceRecovery {
            checkout_id: checkout_id.to_string(),
            prefix: prefix.clone(),
            token,
            active_epoch_id: None,
        };
        self.store
            .put_source_recovery(&ck, &sr)
            .map_err(SlaveError::index)?;
        self.outbound.clear_inbound_under(checkout_id, &prefix);
        self.outbound.clear_outbound_under(checkout_id, &prefix);
        self.outbound.clear_recovery(checkout_id);
        self.invalidate_hash_prefix(checkout_id, &prefix);

        {
            let checkout = self.checkout_mut(checkout_id)?;
            checkout.source_state.arm(sr.clone());
            checkout.last_reported_convergence.clear();
            checkout
                .quarantined_prefixes
                .retain(|q| !prefixes_overlap(&prefix, q));
        }

        let out = if self.subscribed {
            self.record_outbound(vec![self.epoch_report()])
        } else {
            Vec::new()
        };
        Ok((sr, out))
    }

    /// Disarm authoritative source recovery on `checkout_id` and return to normal
    /// (or follower-fenced) operation.
    pub fn cancel_source_recovery(
        &mut self,
        checkout_id: &str,
    ) -> Result<(bool, Vec<ProtocolMessage>), SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let removed_prefix = self
            .checkout(checkout_id)?
            .source_state
            .source()
            .map(|sr| sr.prefix.clone());
        let had = removed_prefix.is_some();
        self.store
            .delete_source_recovery(&ck)
            .map_err(SlaveError::index)?;
        {
            let checkout = self.checkout_mut(checkout_id)?;
            checkout.source_state.disarm();
            checkout.last_reported_convergence.clear();
        }
        self.outbound.clear_recovery(checkout_id);
        if let Some(prefix) = removed_prefix {
            self.reevaluate_recovery_blocks(checkout_id, &prefix);
        }
        let mut out = Vec::new();
        if self.subscribed {
            out.push(self.epoch_report());
            out.extend(self.maybe_emit_convergence_reports()?);
            if !self.is_central_covered_by_recovery(checkout_id) {
                out.push(self.root_report(checkout_id, &ck, &central)?);
            }
        }
        Ok((had, self.record_outbound(out)))
    }

    /// Release quarantine on `checkout_id` (optionally scoped to `prefix`) and
    /// begin pulling central's recovered tree under `Restore` authority.
    pub fn adopt_central(
        &mut self,
        checkout_id: &str,
        prefix: Option<CanonicalPath>,
        sidecar: bool,
    ) -> Result<(usize, Vec<ProtocolMessage>), SlaveError> {
        let checkout = self.checkout_mut(checkout_id)?;
        let released: Vec<CanonicalPath> = checkout
            .quarantined_prefixes
            .iter()
            .filter(|q| prefix.as_ref().is_none_or(|t| *q == t || prefixes_overlap(t, q)))
            .cloned()
            .collect();
        for p in &released {
            checkout.quarantined_prefixes.remove(p);
            if !sidecar {
                checkout.no_sidecar_prefixes.insert(p.clone());
            }
        }
        checkout.last_reported_convergence.clear();

        let mut unblocked_recovery = false;
        for p in &released {
            unblocked_recovery |= self.reevaluate_recovery_blocks(checkout_id, p);
        }

        let mut out = Vec::new();
        if self.subscribed && !released.is_empty() {
            out.push(self.epoch_report());
            out.extend(self.maybe_emit_convergence_reports()?);
            if unblocked_recovery && !self.is_central_covered_by_recovery(checkout_id) {
                let (ck, central) = self.checkout_id_central(checkout_id)?;
                out.push(self.root_report(checkout_id, &ck, &central)?);
            }
        }
        Ok((released.len(), self.record_outbound(out)))
    }

    pub fn recovery_status(&self) -> Vec<SlaveCheckoutRecoveryView> {
        self.sorted_checkout_ids()
            .into_iter()
            .filter_map(|id| {
                let checkout = self.checkouts.get(&id)?;
                let mut fenced_prefixes: Vec<_> = checkout
                    .recovery_fences
                    .iter()
                    .map(|e| (e.prefix.clone(), e.seq))
                    .collect();
                fenced_prefixes.sort();
                fenced_prefixes.dedup();
                let mut quarantined_prefixes: Vec<_> =
                    checkout.quarantined_prefixes.iter().cloned().collect();
                quarantined_prefixes.sort();
                Some(SlaveCheckoutRecoveryView {
                    checkout_id: id,
                    central: checkout.central.clone(),
                    source: checkout.source_state.source().cloned(),
                    fenced_prefixes,
                    quarantined_prefixes,
                    applied_epochs: applied_epoch_entries(&self.store, &checkout.id)
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    pub fn active_recovery_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        for id in self.sorted_checkout_ids() {
            let Some(checkout) = self.checkouts.get(&id) else {
                continue;
            };
            if let Some(sr) = checkout.source_state.source() {
                let state = if checkout.source_state.active_epoch().is_some() {
                    "pushing"
                } else {
                    "armed"
                };
                parts.push(format!("{id}:{}({state})", sr.prefix.as_str()));
            }
            let mut q: Vec<&CanonicalPath> = checkout.quarantined_prefixes.iter().collect();
            q.sort();
            for p in q {
                parts.push(format!("{id}:{}(quarantined)", p.as_str()));
            }
            for fence in &checkout.recovery_fences {
                if !checkout.quarantined_prefixes.contains(&fence.prefix) {
                    let state = match fence.kind {
                        WireRecoveryKind::Recovering { .. } => "fenced",
                        WireRecoveryKind::Sealed { .. } => "converging",
                        WireRecoveryKind::Aborted => continue,
                    };
                    parts.push(format!("{id}:{}({state})", fence.prefix.as_str()));
                }
            }
        }
        (!parts.is_empty()).then(|| parts.join(","))
    }

    pub(super) fn path_policy(&self, checkout_id: &str, path: &CanonicalPath) -> PathPolicy {
        self.checkouts
            .get(checkout_id)
            .map_or(PathPolicy::STEADY, |ck| ck.path_policy(path))
    }

    pub(super) fn reevaluate_recovery_blocks(
        &mut self,
        checkout_id: &str,
        changed_prefix: &CanonicalPath,
    ) -> bool {
        let checkout = self.checkouts.get(checkout_id);
        !self
            .outbound
            .on_journal_recovery_cleared(checkout_id, changed_prefix, |path| {
                let policy = checkout.map_or(PathPolicy::STEADY, |ck| ck.path_policy(path));
                !policy.quarantined
                    && !policy.source_shielded
                    && policy.outbound == OutboundMode::Steady
            })
            .is_empty()
    }

    pub(super) fn is_inbound_blocked(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.path_policy(checkout_id, path).inbound_blocked
    }

    pub(super) fn suppress_sidecar(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.path_policy(checkout_id, path).suppress_sidecar
    }

    pub(super) fn outbound_mode(&self, checkout_id: &str, path: &CanonicalPath) -> OutboundMode {
        self.path_policy(checkout_id, path).outbound
    }

    pub(super) fn is_central_covered_by_recovery(&self, checkout_id: &str) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.source_state
                .source()
                .is_some_and(|sr| sr.prefix.covers(&ck.central))
                || ck.quarantined_prefixes.iter().any(|q| q.covers(&ck.central))
                || ck.recovery_fences.iter().any(|e| e.prefix.covers(&ck.central))
        })
    }

    pub(super) fn clear_convergence_cache(&mut self, checkout_id: &str) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            checkout.last_reported_convergence.clear();
        }
    }

    pub(super) fn register_recovery_push(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        epoch_id: EpochId,
        path: CanonicalPath,
        expected_node: FileNode,
    ) -> Option<EphemeralClaimId> {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            if let Some((_, active)) = checkout.source_state.active_epoch() {
                debug_assert_eq!(active.id, epoch_id);
                checkout.last_reported_convergence.clear();
                return Some(self.outbound.record_recovery_push(
                    id,
                    checkout_id,
                    epoch_id,
                    path,
                    expected_node,
                ));
            }
        }
        None
    }

    pub(super) fn register_recovery_delete(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        epoch_id: EpochId,
        path: CanonicalPath,
    ) -> Option<EphemeralClaimId> {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            if let Some((_, active)) = checkout.source_state.active_epoch() {
                debug_assert_eq!(active.id, epoch_id);
                checkout.last_reported_convergence.clear();
                return Some(
                    self.outbound
                        .record_recovery_delete(id, checkout_id, epoch_id, path),
                );
            }
        }
        None
    }

    pub(super) fn on_recovery_state(
        &mut self,
        entries: Vec<RecoveryEntry>,
    ) -> Result<Reply, SlaveError> {
        let ids = self.sorted_checkout_ids();
        let mut need_epoch_report = false;
        let mut kick_rescans = Vec::new();
        let mut unblocked_checkouts = Vec::new();

        for entry in entries {
            match entry.kind {
                WireRecoveryKind::Recovering {
                    ref source_checkout,
                } => {
                    for id in &ids {
                        let c = self.checkout(id)?;
                        if !prefixes_overlap(&c.central, &entry.prefix) {
                            continue;
                        }
                        let ck = c.id.clone();
                        let sr_prefix = c.source_state.source().map(|sr| sr.prefix.clone());
                        if source_checkout.as_deref() == Some(id.as_str())
                            && sr_prefix.as_ref() == Some(&entry.prefix)
                        {
                            let epoch = SourceEpoch {
                                id: entry.epoch_id,
                                seq: entry.seq,
                            };
                            let (updated_sr, need_rescan, is_new_epoch) = {
                                let checkout = self.checkout_mut(id)?;
                                let was_same_epoch = checkout
                                    .source_state
                                    .active_epoch()
                                    .is_some_and(|(_, cur)| cur == epoch);
                                let activated = checkout.source_state.activate_epoch(epoch);
                                debug_assert!(activated, "sr_prefix was checked above");
                                checkout.recovery_fences.retain(|f| f.prefix != entry.prefix);
                                checkout.last_reported_convergence.clear();
                                let sr = checkout
                                    .source_state
                                    .source()
                                    .expect("checked above")
                                    .clone();
                                let need_rescan = !checkout.source_state.is_publishing();
                                (sr, need_rescan, !was_same_epoch)
                            };
                            self.store
                                .put_source_recovery(&ck, &updated_sr)
                                .map_err(SlaveError::index)?;
                            if is_new_epoch {
                                self.outbound.clear_recovery(id);
                                self.outbound.clear_inbound_under(id, &entry.prefix);
                            }
                            if need_rescan {
                                kick_rescans.push(id.clone());
                            }
                        } else if sr_prefix
                            .as_ref()
                            .is_some_and(|p| prefixes_overlap(p, &entry.prefix))
                        {
                            self.checkout_mut(id)?.clear_source_runtime();
                            self.outbound.clear_recovery(id);
                        } else {
                            self.fence_checkout(id, entry.clone())?;
                        }
                    }
                }
                WireRecoveryKind::Sealed { sealed_root } => {
                    for id in &ids {
                        let (ck, local, central) = self.checkout_info(id)?;
                        if !prefixes_overlap(&central, &entry.prefix) {
                            continue;
                        }
                        let c = self.checkout(id)?;
                        let sealed_epoch = SourceEpoch {
                            id: entry.epoch_id,
                            seq: entry.seq,
                        };
                        let was_active_source = c
                            .source_state
                            .active_epoch()
                            .is_some_and(|(sr, ep)| sr.prefix == entry.prefix && ep == sealed_epoch);
                        let shielded = c.path_policy(&entry.prefix).source_shielded;
                        if was_active_source {
                            let rec = AppliedEpochRecord {
                                epoch_id: entry.epoch_id,
                                seq: entry.seq,
                            };
                            self.store
                                .put_applied_recovery(&ck, &entry.prefix, rec)
                                .map_err(SlaveError::index)?;
                            let local_root =
                                index::subtree_root_opt(&self.store, &ck, &entry.prefix)
                                    .map_err(SlaveError::index)?;
                            self.refresh_last_synced_under(
                                &ck,
                                &entry.prefix,
                                local_root == sealed_root,
                            )?;
                            self.store
                                .delete_source_recovery(&ck)
                                .map_err(SlaveError::index)?;
                            {
                                let checkout = self.checkout_mut(id)?;
                                checkout.source_state.disarm();
                                checkout.last_reported_convergence.clear();
                                checkout.recovery_fences.retain(|f| f.prefix != entry.prefix);
                            }
                            self.outbound.clear_recovery(id);
                            if self.reevaluate_recovery_blocks(id, &entry.prefix) {
                                unblocked_checkouts.push(id.clone());
                            }
                            continue;
                        }
                        if shielded {
                            continue;
                        }
                        if self
                            .store
                            .applied_recovery(&ck, &entry.prefix)
                            .map_err(SlaveError::index)?
                            .is_some_and(|r| r.epoch_id == entry.epoch_id && r.seq == entry.seq)
                        {
                            let checkout = self.checkout_mut(id)?;
                            checkout.recovery_fences.retain(|f| f.prefix != entry.prefix);
                            checkout.quarantined_prefixes.remove(&entry.prefix);
                            if self.reevaluate_recovery_blocks(id, &entry.prefix) {
                                unblocked_checkouts.push(id.clone());
                            }
                            continue;
                        }

                        self.fence_checkout(id, entry.clone())?;
                        let has_history = self
                            .store
                            .has_checkout_history_under(&ck, &entry.prefix)
                            .map_err(SlaveError::index)?;
                        let inspect = if central.covers(&entry.prefix) {
                            &entry.prefix
                        } else {
                            &central
                        };
                        if !has_history
                            && path_has_non_reserved_entries(&local, &central, inspect)?
                            && self
                                .checkout_mut(id)?
                                .quarantined_prefixes
                                .insert(entry.prefix.clone())
                        {
                            log::warn!(
                                "quarantined checkout {id} prefix {}: non-empty fresh checkout encountered sealed recovery epoch {} ({}); run `arborsync recover adopt-central --checkout {id}` or `arborsync recover push --checkout {id}`",
                                entry.prefix.as_str(),
                                entry.seq,
                                entry.epoch_id.short_hex(),
                            );
                            need_epoch_report = true;
                        }
                    }
                }
                WireRecoveryKind::Aborted => {
                    for id in &ids {
                        let (ck, central) = self.checkout_id_central(id)?;
                        if !prefixes_overlap(&central, &entry.prefix) {
                            continue;
                        }
                        let updated_sr = {
                            let checkout = self.checkout_mut(id)?;
                            checkout.recovery_fences.retain(|f| {
                                !(f.prefix == entry.prefix
                                    && f.epoch_id == entry.epoch_id
                                    && matches!(f.kind, WireRecoveryKind::Recovering { .. }))
                            });
                            let matches_source = checkout.source_state.source().is_some_and(|sr| {
                                sr.prefix == entry.prefix
                                    && (checkout
                                        .source_state
                                        .active_epoch()
                                        .map(|(_, ep)| ep.id)
                                        == Some(entry.epoch_id)
                                        || sr.active_epoch_id == Some(entry.epoch_id))
                            });
                            if matches_source {
                                checkout.clear_source_runtime();
                                let sr = checkout.source_state.source_mut().expect("checked");
                                sr.active_epoch_id = None;
                                Some(sr.clone())
                            } else {
                                None
                            }
                        };
                        if let Some(sr) = updated_sr {
                            self.outbound.clear_recovery(id);
                            self.store
                                .put_source_recovery(&ck, &sr)
                                .map_err(SlaveError::index)?;
                        }
                        if self.reevaluate_recovery_blocks(id, &entry.prefix) {
                            unblocked_checkouts.push(id.clone());
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        if self.subscribed {
            let mut batch = PlannedBatch::default();
            let res = (|| -> Result<(), SlaveError> {
                if need_epoch_report {
                    batch.plan.send.push(self.epoch_report());
                }
                let kicked: HashSet<String> = kick_rescans.iter().cloned().collect();
                for id in kick_rescans {
                    if self.checkouts.contains_key(&id) {
                        self.start_rescan(&id)?;
                    }
                }
                if self.crawl.pending() {
                    self.step_crawl_into(STEP_BUDGET, &mut batch)?;
                }
                unblocked_checkouts.sort();
                unblocked_checkouts.dedup();
                for id in unblocked_checkouts {
                    if !kicked.contains(&id)
                        && self.checkouts.contains_key(&id)
                        && !self.is_central_covered_by_recovery(&id)
                    {
                        let (ck, central) = self.checkout_id_central(&id)?;
                        batch.plan.send.push(self.root_report(&id, &ck, &central)?);
                    }
                }
                batch.check_convergence = true;
                Ok(())
            })();
            if let Err(err) = res {
                self.rollback_planned_batch(batch);
                return Err(err);
            }
            let plan = self.publish_planned_batch(batch)?;
            self.pending_hash.extend(plan.hash);
            out = plan.send;
        }
        Ok(Reply::Send(out))
    }

    pub(super) fn on_epoch_cleared(
        &mut self,
        checkout_id: &str,
        epochs: Vec<ClearedEpoch>,
    ) -> Result<Reply, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let mut unblocked_recovery = false;
        for ep in &epochs {
            self.store
                .put_applied_recovery(
                    &ck,
                    &ep.prefix,
                    AppliedEpochRecord {
                        epoch_id: ep.epoch_id,
                        seq: ep.seq,
                    },
                )
                .map_err(SlaveError::index)?;
            self.refresh_last_synced_under(&ck, &ep.prefix, false)?;
            let checkout = self.checkout_mut(checkout_id)?;
            checkout.recovery_fences.retain(|f| {
                !(f.prefix == ep.prefix && f.epoch_id == ep.epoch_id && f.seq == ep.seq)
            });
            checkout.quarantined_prefixes.remove(&ep.prefix);
            checkout.no_sidecar_prefixes.remove(&ep.prefix);
            checkout.last_reported_convergence.clear();
            unblocked_recovery |= self.reevaluate_recovery_blocks(checkout_id, &ep.prefix);
        }
        let mut out = if self.subscribed {
            self.maybe_emit_convergence_reports()?
        } else {
            Vec::new()
        };
        if self.subscribed
            && unblocked_recovery
            && !self.is_central_covered_by_recovery(checkout_id)
        {
            out.push(self.root_report(checkout_id, &ck, &central)?);
        }
        Ok(Reply::Send(out))
    }

    fn refresh_last_synced_under(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        overwrite_all: bool,
    ) -> Result<(), SlaveError> {
        let entries = self.store.range_meta(ck, prefix).map_err(SlaveError::index)?;
        let existing: HashSet<CanonicalPath> = if overwrite_all {
            HashSet::new()
        } else {
            self.store
                .range_last_synced(ck, prefix)
                .map_err(SlaveError::index)?
                .into_iter()
                .map(|(p, _)| p)
                .collect()
        };
        self.store
            .write_batch(|batch| {
                batch.cancel_pending_subtree(ck, prefix)?;
                for (path, meta) in &entries {
                    if overwrite_all || !existing.contains(path) {
                        batch.put_last_synced(
                            ck,
                            path,
                            file_node(meta),
                            Some(meta.content_hash()),
                        )?;
                    }
                }
                Ok(())
            })
            .map_err(SlaveError::index)
    }

    fn checkout_busy(&self, checkout_id: &str) -> bool {
        self.crawl.rescanning(checkout_id)
            || self.crawl.has_pages()
            || self.outbound.has_inbound_for_checkout(checkout_id)
            || self
                .hashing
                .iter()
                .any(|k| matches!(k, crate::hashing::HashKey::Checkout { id, .. } if id == checkout_id))
            || self
                .active_hash_gen
                .keys()
                .any(|k| matches!(k, crate::hashing::HashKey::Checkout { id, .. } if id == checkout_id))
            || self.pending_hash.iter().any(
                |n| matches!(&n.key, crate::hashing::HashKey::Checkout { id, .. } if id == checkout_id),
            )
    }

    pub(super) fn convergence_targets(
        &self,
        extra_publishing: &HashSet<&str>,
    ) -> Result<Vec<(String, CheckoutId, CanonicalPath, EpochId)>, SlaveError> {
        if !self.subscribed {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if self.checkout_busy(&id) {
                continue;
            }
            let (ck, central) = self.checkout_id_central(&id)?;
            let checkout = self.checkout(&id)?;
            let is_publishing = checkout.source_state.is_publishing()
                || (extra_publishing.contains(id.as_str())
                    && checkout.source_state.active_epoch().is_some());
            if is_publishing && !self.outbound.has_pending_recovery(&id) {
                if let Some((sr, epoch)) = checkout.source_state.active_epoch() {
                    out.push((id.clone(), ck.clone(), sr.prefix.clone(), epoch.id));
                }
            }
            for entry in &checkout.recovery_fences {
                if matches!(entry.kind, WireRecoveryKind::Sealed { .. })
                    && !checkout.quarantined_prefixes.contains(&entry.prefix)
                {
                    let report_path = if central.covers(&entry.prefix) {
                        entry.prefix.clone()
                    } else {
                        central.clone()
                    };
                    out.push((id.clone(), ck.clone(), report_path, entry.epoch_id));
                }
            }
        }
        Ok(out)
    }

    pub(super) fn apply_convergence_readings(
        &mut self,
        readings: Vec<(String, CanonicalPath, EpochId, Option<SubtreeRoot>)>,
    ) -> Vec<ProtocolMessage> {
        let mut out = Vec::new();
        for (id, report_path, epoch_id, root) in readings {
            let Some(checkout) = self.checkouts.get_mut(&id) else {
                continue;
            };
            let key = (report_path.clone(), epoch_id);
            if checkout.last_reported_convergence.get(&key).copied() != Some(root) {
                checkout.last_reported_convergence.insert(key, root);
                out.push(ProtocolMessage::RecoveryRootReport {
                    checkout_id: id,
                    epoch_id,
                    path: report_path,
                    root,
                    rescan_complete: true,
                });
            }
        }
        out
    }

    pub(super) fn maybe_emit_convergence_reports(
        &mut self,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let targets = self.convergence_targets(&HashSet::new())?;
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let mut readings = Vec::with_capacity(targets.len());
        for (id, ck, report_path, epoch_id) in targets {
            let root =
                index::subtree_root_opt(&self.store, &ck, &report_path).map_err(SlaveError::index)?;
            readings.push((id, report_path, epoch_id, root));
        }
        Ok(self.apply_convergence_readings(readings))
    }

    /// Public poll for the daemon loop to flush any ready convergence probes
    /// and record them on the status ledger.
    pub fn poll_convergence_reports(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let msgs = self.maybe_emit_convergence_reports()?;
        Ok(self.record_outbound(msgs))
    }

    pub(super) fn mark_rescan_committed(&mut self, checkout_id: &str) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            checkout.source_state.mark_rescan_ready();
            checkout.last_reported_convergence.clear();
        }
    }

    pub(super) fn handle_recovery_root_ack_mismatch(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<Vec<ProtocolMessage>>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let policy = self.path_policy(checkout_id, path);
        if policy.quarantined {
            return Ok(Some(Vec::new()));
        }

        if self
            .checkout(checkout_id)?
            .source_state
            .source()
            .is_some_and(|sr| sr.prefix == *path)
        {
            let Some(epoch_id) = policy.active_source_epoch else {
                return Ok(Some(Vec::new()));
            };
            if !policy.source_publishing {
                return Ok(Some(Vec::new()));
            }
            let mut out = Vec::new();
            match self.meta(checkout_id, path)? {
                None if policy.can_emit_recovery_delete => {
                    let transfer_id = self.alloc_transfer_id();
                    self.register_recovery_delete(transfer_id, checkout_id, epoch_id, path.clone());
                    out.push(ProtocolMessage::RecoveryDelete {
                        transfer_id,
                        checkout_id: checkout_id.to_string(),
                        epoch_id,
                        path: path.clone(),
                        recursive: true,
                    });
                }
                Some(meta) => {
                    let is_dir = meta.is_dir();
                    if !is_dir || path.as_str() != "/" {
                        let transfer_id = self.alloc_transfer_id();
                        self.register_recovery_push(
                            transfer_id,
                            checkout_id,
                            epoch_id,
                            path.clone(),
                            file_node(&meta),
                        );
                        out.push(ProtocolMessage::RecoveryPush {
                            transfer_id,
                            checkout_id: checkout_id.to_string(),
                            epoch_id,
                            path: path.clone(),
                            new: meta,
                        });
                    }
                    if is_dir {
                        out.push(ProtocolMessage::DirListRequest {
                            checkout_id: checkout_id.to_string(),
                            path: path.clone(),
                            after: None,
                        });
                    }
                }
                None => out.push(ProtocolMessage::DirListRequest {
                    checkout_id: checkout_id.to_string(),
                    path: path.clone(),
                    after: None,
                }),
            }
            return Ok(Some(out));
        }

        let sealed_absent = self.checkout(checkout_id)?.recovery_fences.iter().any(|e| {
            e.prefix == *path && matches!(e.kind, WireRecoveryKind::Sealed { sealed_root: None })
        });
        if sealed_absent && *path != central && self.meta(checkout_id, path)?.is_some() {
            if self.drop_local(checkout_id, path)? == RemoveOutcome::Diverged {
                return Ok(Some(self.pump_and_report()?));
            }
            self.clear_convergence_cache(checkout_id);
            return Ok(Some(self.maybe_emit_convergence_reports()?));
        }

        Ok(None)
    }

    pub(super) fn maybe_materialize_sealed_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<EnsuredDir, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if *path == central || self.is_inbound_blocked(checkout_id, path) {
            return Ok(EnsuredDir::Ready);
        }
        let sealed_present = self.checkout(checkout_id)?.recovery_fences.iter().any(|e| {
            e.prefix == *path
                && matches!(
                    e.kind,
                    WireRecoveryKind::Sealed {
                        sealed_root: Some(_)
                    }
                )
        });
        if !sealed_present {
            return Ok(EnsuredDir::Ready);
        }
        match self.meta(checkout_id, path)? {
            Some(ref m) if m.is_dir() => Ok(EnsuredDir::Ready),
            other => {
                if other.is_some()
                    && self.drop_local(checkout_id, path)? == RemoveOutcome::Diverged
                {
                    return Ok(EnsuredDir::Diverged);
                }
                let ensured = self.ensure_local_dir(checkout_id, path)?;
                self.clear_convergence_cache(checkout_id);
                Ok(ensured)
            }
        }
    }
}

fn path_has_non_reserved_entries(
    local: &Path,
    central: &CanonicalPath,
    path: &CanonicalPath,
) -> Result<bool, SlaveError> {
    let relative = strip_central(central, path)?;
    let host = canonical_to_host(local, &relative);
    let md = match fs::symlink_metadata(&host) {
        Ok(md) => md,
        Err(err) if crate::meta::is_absent_err(&err) => return Ok(false),
        Err(err) => return Err(SlaveError::io(&host)(err)),
    };
    if !md.file_type().is_dir() {
        return Ok(true);
    }
    let is_checkout_root = relative.as_str() == "/";
    for entry in fs::read_dir(&host).map_err(SlaveError::io(&host))? {
        let entry = entry.map_err(SlaveError::io(&host))?;
        if is_checkout_root && entry.file_name().to_str().is_some_and(is_reserved_root_entry) {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).expect("valid canonical path")
    }

    fn epoch(byte: u8, seq: u64) -> SourceEpoch {
        SourceEpoch {
            id: EpochId::from_bytes([byte; 16]),
            seq,
        }
    }

    fn source_recovery(prefix: &str) -> SourceRecovery {
        SourceRecovery {
            checkout_id: "ck".into(),
            prefix: p(prefix),
            token: "rec-test".into(),
            active_epoch_id: None,
        }
    }

    fn make_checkout(central: &str, source: Option<SourceRecovery>) -> Checkout {
        let local = std::env::temp_dir();
        let root_handle = crate::meta::RootHandle::open(&local).unwrap();
        let prepared = crate::apply::PreparedRoot::from_handle_for_test(root_handle);
        Checkout::new(CheckoutId::new("ck"), p(central), prepared, source)
    }

    fn recovering_fence(prefix: &str, ep: SourceEpoch) -> RecoveryEntry {
        RecoveryEntry::recovering(p(prefix), ep.id, ep.seq, None)
    }

    fn sealed_fence(prefix: &str, ep: SourceEpoch) -> RecoveryEntry {
        RecoveryEntry {
            prefix: p(prefix),
            epoch_id: ep.id,
            seq: ep.seq,
            kind: WireRecoveryKind::Sealed { sealed_root: None },
        }
    }

    #[test]
    fn source_state_transitions_and_pending_carryover() {
        use crate::protocol::TransferOutcome;
        use crate::slave::operations::{OperationRegistry, SettledEphemeral};

        let settle_ephemeral = |ops: &mut OperationRegistry,
                                id: TransferId,
                                ck: &str,
                                path: &CanonicalPath,
                                outcome: &TransferOutcome| {
            ops.settle_transfer_scoped::<_, ()>(
                id,
                ck,
                path,
                outcome,
                Ok,
                |op| panic!("expected ephemeral recovery transfer, got durable {op:?}"),
            )
            .unwrap()
        };

        let sr = source_recovery("/src");
        let ep1 = epoch(0x11, 1);
        let t1 = TransferId(1);
        let t2 = TransferId(2);
        let t3 = TransferId(3);

        // Inactive baseline and no-ops.
        let mut state = SourceState::from_option(None);
        let mut ops = OperationRegistry::new();
        assert_eq!(state, SourceState::Inactive);
        assert!(state.source().is_none());
        assert!(state.active_epoch().is_none());
        assert!(!state.is_publishing());
        assert!(!ops.has_pending_recovery("ck"));
        assert_eq!(ops.pending_recovery_count("ck"), 0);
        assert!(!state.activate_epoch(ep1));
        assert!(!state.mark_rescan_ready());
        state.clear_runtime();
        assert_eq!(state, SourceState::Inactive);

        // Arming (and from_option(Some)).
        assert_eq!(
            SourceState::from_option(Some(sr.clone())),
            SourceState::Armed(sr.clone())
        );
        state.arm(sr.clone());
        assert_eq!(state, SourceState::Armed(sr.clone()));
        assert_eq!(state.source(), Some(&sr));
        assert!(state.active_epoch().is_none());
        assert!(!state.is_publishing());
        assert!(!state.mark_rescan_ready());
        state.clear_runtime();
        assert_eq!(state, SourceState::Armed(sr.clone()));

        let n1 = FileNode::from_bytes([0x11; 32]);
        let n2 = FileNode::from_bytes([0x22; 32]);

        // Armed -> Scanning with pending ops tracked in the unified registry.
        assert!(state.activate_epoch(ep1));
        assert!(!state.is_publishing());
        assert_eq!(state.active_epoch().map(|(_, ep)| ep), Some(ep1));
        assert_eq!(state.source().and_then(|s| s.active_epoch_id), Some(ep1.id));
        ops.record_recovery_push(t1, "ck", ep1.id, p("/src/a.txt"), n1);
        ops.record_recovery_delete(t2, "ck", ep1.id, p("/src/b.txt"));
        assert!(ops.has_pending_recovery("ck"));
        assert_eq!(ops.pending_recovery_count("ck"), 2);

        // Re-activating the same epoch keeps Scanning and pending ops intact.
        assert!(state.activate_epoch(ep1));
        assert!(!state.is_publishing());
        assert_eq!(ops.pending_recovery_count("ck"), 2);

        assert!(matches!(
            settle_ephemeral(
                &mut ops,
                t1,
                "ck",
                &p("/src/a.txt"),
                &TransferOutcome::Accepted(Some(n1))
            ),
            Some(SettledEphemeral::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "ck" && epoch_id == ep1.id && path == p("/src/a.txt")
        ));
        assert!(
            settle_ephemeral(
                &mut ops,
                t1,
                "ck",
                &p("/src/a.txt"),
                &TransferOutcome::Accepted(Some(n1))
            )
            .is_none()
        );
        assert_eq!(ops.pending_recovery_count("ck"), 1);

        // Scanning -> Publishing carries remaining pending ops seamlessly.
        assert!(state.mark_rescan_ready());
        assert!(state.is_publishing());
        assert_eq!(state.active_epoch().map(|(_, ep)| ep), Some(ep1));
        assert!(ops.has_pending_recovery("ck"));
        assert_eq!(ops.pending_recovery_count("ck"), 1);

        // mark_rescan_ready and same-epoch activate_epoch are no-ops on Publishing.
        assert!(!state.mark_rescan_ready());
        assert!(state.activate_epoch(ep1));
        assert!(state.is_publishing());
        assert_eq!(ops.pending_recovery_count("ck"), 1);

        // Pending ops can start and finish while Publishing.
        ops.record_recovery_push(t3, "ck", ep1.id, p("/src/c.txt"), n2);
        assert_eq!(ops.pending_recovery_count("ck"), 2);
        assert!(matches!(
            settle_ephemeral(&mut ops, t2, "ck", &p("/src/b.txt"), &TransferOutcome::Accepted(None)),
            Some(SettledEphemeral::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "ck" && epoch_id == ep1.id && path == p("/src/b.txt")
        ));
        assert!(matches!(
            settle_ephemeral(
                &mut ops,
                t3,
                "ck",
                &p("/src/c.txt"),
                &TransferOutcome::Accepted(Some(n2))
            ),
            Some(SettledEphemeral::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "ck" && epoch_id == ep1.id && path == p("/src/c.txt")
        ));
        assert!(!ops.has_pending_recovery("ck"));
        assert_eq!(ops.pending_recovery_count("ck"), 0);

        // clear_runtime demotes Publishing -> Armed and clears registry recovery ops.
        ops.record_recovery_push(t1, "ck", ep1.id, p("/src/a.txt"), n1);
        state.clear_runtime();
        ops.clear_recovery("ck");
        assert!(matches!(state, SourceState::Armed(_)));
        assert!(state.active_epoch().is_none());
        assert!(!state.is_publishing());
        assert!(!ops.has_pending_recovery("ck"));
        assert_eq!(state.source().map(|s| &s.prefix), Some(&p("/src")));
        assert_eq!(state.source().and_then(|s| s.active_epoch_id), Some(ep1.id));

        // clear_runtime demotes Scanning -> Armed dropping pending ops.
        assert!(state.activate_epoch(ep1));
        ops.record_recovery_delete(t2, "ck", ep1.id, p("/src/b.txt"));
        assert_eq!(ops.pending_recovery_count("ck"), 1);
        state.clear_runtime();
        ops.clear_recovery("ck");
        assert!(matches!(state, SourceState::Armed(_)));
        assert_eq!(ops.pending_recovery_count("ck"), 0);

        // disarm transitions any active or armed state to Inactive.
        assert!(state.activate_epoch(ep1));
        assert!(state.mark_rescan_ready());
        state.disarm();
        ops.clear_recovery("ck");
        assert_eq!(state, SourceState::Inactive);
        assert!(state.source().is_none());
        ops.assert_invariants();
    }

    #[test]
    fn source_state_switching_epoch_resets_to_scanning_with_empty_pending() {
        use crate::slave::operations::OperationRegistry;

        let ep1 = epoch(0x11, 1);
        let ep1_seq2 = epoch(0x11, 2);
        let ep2 = epoch(0x22, 3);
        let mut state = SourceState::from_option(Some(source_recovery("/src")));
        let mut ops = OperationRegistry::new();
        let n1 = FileNode::from_bytes([0x11; 32]);

        // Scanning(ep1) with pending -> Scanning(ep1_seq2) resets pending.
        assert!(state.activate_epoch(ep1));
        ops.record_recovery_push(TransferId(10), "ck", ep1.id, p("/src/a"), n1);
        ops.record_recovery_delete(TransferId(11), "ck", ep1.id, p("/src/b"));
        assert_eq!(ops.pending_recovery_count("ck"), 2);

        assert!(state.activate_epoch(ep1_seq2));
        ops.clear_recovery("ck");
        assert!(!state.is_publishing());
        assert_eq!(state.active_epoch().map(|(_, ep)| ep), Some(ep1_seq2));
        assert_eq!(ops.pending_recovery_count("ck"), 0);

        // Publishing(ep1_seq2) with pending -> Scanning(ep2) demotes and clears pending.
        ops.record_recovery_push(TransferId(12), "ck", ep1_seq2.id, p("/src/c"), n1);
        assert!(state.mark_rescan_ready());
        assert!(state.is_publishing());
        assert_eq!(ops.pending_recovery_count("ck"), 1);

        assert!(state.activate_epoch(ep2));
        ops.clear_recovery("ck");
        assert!(!state.is_publishing());
        assert_eq!(state.active_epoch().map(|(_, ep)| ep), Some(ep2));
        assert_eq!(state.source().and_then(|s| s.active_epoch_id), Some(ep2.id));
        assert_eq!(ops.pending_recovery_count("ck"), 0);
        ops.assert_invariants();
    }

    #[test]
    fn path_policy_across_all_source_states_and_path_positions() {
        let ep = epoch(0xaa, 4);
        let prefix = p("/src/sub");
        let child = p("/src/sub/file.txt");
        let ancestor = p("/src");
        let sibling = p("/docs/readme.md");

        // 1. Inactive: steady everywhere.
        let mut ck = make_checkout("/", None);
        for path in [&prefix, &child, &ancestor, &sibling] {
            assert_eq!(ck.path_policy(path), PathPolicy::STEADY);
        }

        // 2. Armed: shields overlapping paths (prefix, child, ancestor); sibling stays steady.
        ck.source_state.arm(source_recovery("/src/sub"));
        for path in [&prefix, &child, &ancestor] {
            assert_eq!(
                ck.path_policy(path),
                PathPolicy {
                    source_shielded: true,
                    active_source_epoch: None,
                    source_publishing: false,
                    fenced_follower: false,
                    quarantined: false,
                    inbound_blocked: true,
                    suppress_sidecar: false,
                    outbound: OutboundMode::Suppress,
                    tree_authority: TreeAuthority::Steady,
                    can_emit_recovery_delete: false,
                }
            );
        }
        assert_eq!(ck.path_policy(&sibling), PathPolicy::STEADY);

        // 3. Scanning: covered paths allow RecoveryPush but NOT PushSource or RecoveryDelete.
        assert!(ck.source_state.activate_epoch(ep));
        for path in [&prefix, &child] {
            assert_eq!(
                ck.path_policy(path),
                PathPolicy {
                    source_shielded: true,
                    active_source_epoch: Some(ep.id),
                    source_publishing: false,
                    fenced_follower: false,
                    quarantined: false,
                    inbound_blocked: true,
                    suppress_sidecar: false,
                    outbound: OutboundMode::RecoveryPush(ep.id),
                    tree_authority: TreeAuthority::Steady,
                    can_emit_recovery_delete: false,
                }
            );
        }
        // Ancestor is still shielded & suppressed (not covered by /src/sub).
        assert_eq!(
            ck.path_policy(&ancestor),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: false,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Steady,
                can_emit_recovery_delete: false,
            }
        );
        assert_eq!(ck.path_policy(&sibling), PathPolicy::STEADY);

        // 4. Publishing: covered non-root paths gain PushSource and can_emit_recovery_delete.
        assert!(ck.source_state.mark_rescan_ready());
        for path in [&prefix, &child] {
            assert_eq!(
                ck.path_policy(path),
                PathPolicy {
                    source_shielded: true,
                    active_source_epoch: Some(ep.id),
                    source_publishing: true,
                    fenced_follower: false,
                    quarantined: false,
                    inbound_blocked: true,
                    suppress_sidecar: false,
                    outbound: OutboundMode::RecoveryPush(ep.id),
                    tree_authority: TreeAuthority::PushSource,
                    can_emit_recovery_delete: true,
                }
            );
        }
        assert_eq!(
            ck.path_policy(&ancestor),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: false,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Steady,
                can_emit_recovery_delete: false,
            }
        );
        assert_eq!(ck.path_policy(&sibling), PathPolicy::STEADY);

        // Root "/" cannot emit RecoveryDelete even when Publishing covers "/".
        let mut root_ck = make_checkout("/", Some(source_recovery("/")));
        assert!(root_ck.source_state.activate_epoch(ep));
        assert!(root_ck.source_state.mark_rescan_ready());
        let root_policy = root_ck.path_policy(&p("/"));
        assert!(root_policy.source_publishing);
        assert_eq!(root_policy.tree_authority, TreeAuthority::PushSource);
        assert_eq!(root_policy.outbound, OutboundMode::RecoveryPush(ep.id));
        assert!(!root_policy.can_emit_recovery_delete);
        assert!(root_ck.path_policy(&p("/top.txt")).can_emit_recovery_delete);
    }

    #[test]
    fn path_policy_follower_fences_recovering_and_sealed() {
        let ep = epoch(0xbb, 7);
        for fence in [
            recovering_fence("/src/sub", ep),
            sealed_fence("/src/sub", ep),
        ] {
            let mut ck = make_checkout("/", None);
            ck.recovery_fences.push(fence);

            // Covered prefix & descendant: fenced_follower, outbound Suppress, Restore authority, inbound allowed.
            for path in [p("/src/sub"), p("/src/sub/a.txt")] {
                assert_eq!(
                    ck.path_policy(&path),
                    PathPolicy {
                        source_shielded: false,
                        active_source_epoch: None,
                        source_publishing: false,
                        fenced_follower: true,
                        quarantined: false,
                        inbound_blocked: false,
                        suppress_sidecar: false,
                        outbound: OutboundMode::Suppress,
                        tree_authority: TreeAuthority::Restore,
                        can_emit_recovery_delete: false,
                    }
                );
            }

            // Strict ancestor: overlaps fence (so fenced_follower & outbound Suppress),
            // but NOT covered by fence (so tree_authority remains Steady).
            for path in [p("/src"), p("/")] {
                assert_eq!(
                    ck.path_policy(&path),
                    PathPolicy {
                        source_shielded: false,
                        active_source_epoch: None,
                        source_publishing: false,
                        fenced_follower: true,
                        quarantined: false,
                        inbound_blocked: false,
                        suppress_sidecar: false,
                        outbound: OutboundMode::Suppress,
                        tree_authority: TreeAuthority::Steady,
                        can_emit_recovery_delete: false,
                    }
                );
            }

            // Disjoint siblings stay completely steady.
            for path in [p("/src/other"), p("/docs/a.txt")] {
                assert_eq!(ck.path_policy(&path), PathPolicy::STEADY);
            }
        }
    }

    #[test]
    fn path_policy_precedence_between_source_state_and_overlapping_fences() {
        let src_ep = epoch(0x11, 2);
        let fence_ep = epoch(0x22, 1);

        let mut ck = make_checkout("/", None);
        // Enclosing sealed fence on /src plus nested recovering fence on /src/sub/nested.
        ck.recovery_fences.push(sealed_fence("/src", fence_ep));
        ck.recovery_fences
            .push(recovering_fence("/src/sub/nested", fence_ep));

        let covered = p("/src/sub/nested/f.txt");
        let source_ancestor = p("/src");
        let fenced_sibling = p("/src/other.txt");
        let root = p("/");

        // Armed on /src/sub: source shield blocks inbound on /src/sub/** and /src and /.
        ck.source_state.arm(source_recovery("/src/sub"));
        assert_eq!(
            ck.path_policy(&covered),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Restore,
                can_emit_recovery_delete: false,
            }
        );
        // Sibling inside /src fence is NOT shielded by /src/sub.
        let sib = ck.path_policy(&fenced_sibling);
        assert!(!sib.source_shielded);
        assert!(!sib.inbound_blocked);
        assert!(sib.fenced_follower);
        assert_eq!(sib.outbound, OutboundMode::Suppress);
        assert_eq!(sib.tree_authority, TreeAuthority::Restore);

        // Scanning on /src/sub: RecoveryPush takes precedence over fence Suppress,
        // while tree_authority stays Restore and RecoveryDelete stays forbidden.
        assert!(ck.source_state.activate_epoch(src_ep));
        assert_eq!(
            ck.path_policy(&covered),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: Some(src_ep.id),
                source_publishing: false,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::RecoveryPush(src_ep.id),
                tree_authority: TreeAuthority::Restore,
                can_emit_recovery_delete: false,
            }
        );

        // Publishing on /src/sub: PushSource and can_emit_recovery_delete win over fences.
        assert!(ck.source_state.mark_rescan_ready());
        assert_eq!(
            ck.path_policy(&covered),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: Some(src_ep.id),
                source_publishing: true,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::RecoveryPush(src_ep.id),
                tree_authority: TreeAuthority::PushSource,
                can_emit_recovery_delete: true,
            }
        );
        // Strict ancestor /src is shielded by /src/sub and covered by /src fence.
        assert_eq!(
            ck.path_policy(&source_ancestor),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Restore,
                can_emit_recovery_delete: false,
            }
        );
        // Root "/" overlaps both /src/sub and /src but is covered by neither.
        assert_eq!(
            ck.path_policy(&root),
            PathPolicy {
                source_shielded: true,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Steady,
                can_emit_recovery_delete: false,
            }
        );
    }

    #[test]
    fn path_policy_quarantines_no_sidecar_and_mixed_prefixes() {
        let ep_src = epoch(0x31, 5);
        let ep_docs = epoch(0x32, 6);
        let ep_data = epoch(0x33, 7);

        let mut ck = make_checkout("/", Some(source_recovery("/src")));
        assert!(ck.source_state.activate_epoch(ep_src));
        assert!(ck.source_state.mark_rescan_ready());

        // /docs: adopted sealed follower without sidecars.
        ck.recovery_fences.push(sealed_fence("/docs", ep_docs));
        ck.no_sidecar_prefixes.insert(p("/docs"));

        // /data/sub: quarantined sealed follower.
        ck.recovery_fences.push(sealed_fence("/data/sub", ep_data));
        ck.quarantined_prefixes.insert(p("/data/sub"));

        // /qonly: quarantine alone (no fence) still blocks inbound and suppresses outbound.
        ck.quarantined_prefixes.insert(p("/qonly"));

        // Source subtree.
        let src_pol = ck.path_policy(&p("/src/main.rs"));
        assert!(src_pol.source_shielded);
        assert!(src_pol.source_publishing);
        assert!(src_pol.inbound_blocked);
        assert!(!src_pol.fenced_follower);
        assert!(!src_pol.quarantined);
        assert!(!src_pol.suppress_sidecar);
        assert_eq!(src_pol.outbound, OutboundMode::RecoveryPush(ep_src.id));
        assert_eq!(src_pol.tree_authority, TreeAuthority::PushSource);
        assert!(src_pol.can_emit_recovery_delete);

        // Adopted sealed subtree with no_sidecar_prefixes.
        assert_eq!(
            ck.path_policy(&p("/docs/guide.md")),
            PathPolicy {
                source_shielded: false,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: false,
                inbound_blocked: false,
                suppress_sidecar: true,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Restore,
                can_emit_recovery_delete: false,
            }
        );

        // Quarantined + sealed subtree.
        assert_eq!(
            ck.path_policy(&p("/data/sub/blob")),
            PathPolicy {
                source_shielded: false,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: true,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Restore,
                can_emit_recovery_delete: false,
            }
        );
        // Ancestor /data overlaps both quarantine and fence on /data/sub.
        assert_eq!(
            ck.path_policy(&p("/data")),
            PathPolicy {
                source_shielded: false,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: true,
                quarantined: true,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Steady,
                can_emit_recovery_delete: false,
            }
        );
        // Sibling /data/other is completely unaffected.
        assert_eq!(ck.path_policy(&p("/data/other")), PathPolicy::STEADY);

        // Quarantine alone (no fence).
        assert_eq!(
            ck.path_policy(&p("/qonly/file")),
            PathPolicy {
                source_shielded: false,
                active_source_epoch: None,
                source_publishing: false,
                fenced_follower: false,
                quarantined: true,
                inbound_blocked: true,
                suppress_sidecar: false,
                outbound: OutboundMode::Suppress,
                tree_authority: TreeAuthority::Steady,
                can_emit_recovery_delete: false,
            }
        );

        // Unrelated steady subtree.
        assert_eq!(ck.path_policy(&p("/misc/notes.txt")), PathPolicy::STEADY);
    }
}
