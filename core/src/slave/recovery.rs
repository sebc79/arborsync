use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use crate::apply::ContentHook;
use crate::crawl::STEP_BUDGET;
use crate::index;
use crate::merkle::{DirChild, file_node};
use crate::meta::EntryKind;
use crate::path::{
    CanonicalPath, EntryName, canonical_to_host, is_reserved_root_entry, join_central,
    strip_central,
};
use crate::protocol::ProtocolMessage;
use crate::reconcile::{TreeAuthority, WalkAction, decide_under};
use crate::recovery::{
    AppliedEpochEntry, AppliedEpochRecord, CheckoutEpochReport, ClearedEpoch, EpochId,
    PreviewAction, PreviewChange, RecoveryClaim, RecoveryEntry, SlaveCheckoutRecoveryView,
    SourceRecovery, WireRecoveryKind, prefixes_overlap, random_token, valid_token,
};
use crate::storage::CheckoutId;

use super::{Reply, Slave, SlaveError, is_reserved};

const MAX_PREVIEW_SAMPLE: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutboundMode {
    Steady,
    RecoveryPush(EpochId),
    Suppress,
}

pub(super) struct ActivePreview {
    pub(super) preview_id: EpochId,
    pub(super) prefix: CanonicalPath,
    pub(super) waiting_for_rescan: bool,
    pub(super) in_flight_dirs: usize,
    pub(super) creates: u64,
    pub(super) replaces: u64,
    pub(super) deletes: u64,
    pub(super) sample: Vec<PreviewChange>,
}

impl ActivePreview {
    fn record(&mut self, action: PreviewAction, path: CanonicalPath) {
        match action {
            PreviewAction::Create => self.creates = self.creates.saturating_add(1),
            PreviewAction::Replace => self.replaces = self.replaces.saturating_add(1),
            PreviewAction::Delete => self.deletes = self.deletes.saturating_add(1),
        }
        if self.sample.len() < MAX_PREVIEW_SAMPLE {
            self.sample.push(PreviewChange { action, path });
        }
    }
}

impl<C: ContentHook> Slave<C> {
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
            let applied = self
                .store
                .list_applied_recovery(&checkout.id)
                .unwrap_or_default()
                .into_iter()
                .map(|(prefix, rec)| AppliedEpochEntry {
                    prefix,
                    epoch_id: rec.epoch_id,
                    seq: rec.seq,
                })
                .collect();
            let mut quarantined: Vec<CanonicalPath> =
                checkout.quarantined_prefixes.iter().cloned().collect();
            quarantined.sort();
            checkouts.push(CheckoutEpochReport {
                checkout_id: id.clone(),
                applied,
                quarantined_prefixes: quarantined,
            });
            if let Some(sr) = &checkout.source_recovery {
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
                "prefix {} is outside checkout {} central {}",
                prefix.as_str(),
                checkout_id,
                central.as_str()
            )));
        }
        let token = match token {
            Some(tok) => {
                if !valid_token(&tok) {
                    return Err(SlaveError::InvalidRecovery(format!(
                        "invalid recovery token {tok}"
                    )));
                }
                tok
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

        self.clear_pending_under(checkout_id, &prefix);
        self.pending_renames.retain(|(cid, from), to| {
            !(cid == checkout_id
                && (prefixes_overlap(&prefix, from) || prefixes_overlap(&prefix, to)))
        });

        let checkout = self.checkout_mut(checkout_id)?;
        checkout.source_recovery = Some(sr.clone());
        checkout.active_source_epoch = None;
        checkout.source_rescan_ready = false;
        checkout.pending_recovery_ops.clear();
        checkout.preview_walk = None;
        checkout.last_reported_convergence.clear();
        checkout
            .quarantined_prefixes
            .retain(|q| !prefixes_overlap(&prefix, q));
        checkout
            .unapplied_epochs
            .retain(|e| !prefixes_overlap(&prefix, &e.prefix));

        let mut out = Vec::new();
        if self.subscribed {
            out.push(self.epoch_report());
        }
        for msg in &out {
            self.status.outbound(None, msg);
        }
        Ok((sr, out))
    }

    /// Disarm authoritative source recovery on `checkout_id` and return to normal
    /// (or follower-fenced) operation.
    pub fn cancel_source_recovery(
        &mut self,
        checkout_id: &str,
    ) -> Result<(bool, Vec<ProtocolMessage>), SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let had = self.checkout(checkout_id)?.source_recovery.is_some();
        self.store
            .delete_source_recovery(&ck)
            .map_err(SlaveError::index)?;
        {
            let checkout = self.checkout_mut(checkout_id)?;
            checkout.source_recovery = None;
            checkout.active_source_epoch = None;
            checkout.source_rescan_ready = false;
            checkout.pending_recovery_ops.clear();
            checkout.preview_walk = None;
            checkout.last_reported_convergence.clear();
        }
        let mut out = Vec::new();
        if self.subscribed {
            out.push(self.epoch_report());
            let convergence = self.maybe_emit_convergence_reports()?;
            out.extend(convergence);
            if !self.is_central_covered_by_recovery(checkout_id) {
                out.push(self.root_report(checkout_id, &ck, &central)?);
            }
        }
        for msg in &out {
            self.status.outbound(None, msg);
        }
        Ok((had, out))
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
        let released: Vec<CanonicalPath> = match &prefix {
            Some(target) => checkout
                .quarantined_prefixes
                .iter()
                .filter(|q| *q == target || prefixes_overlap(target, q))
                .cloned()
                .collect(),
            None => checkout.quarantined_prefixes.iter().cloned().collect(),
        };
        for p in &released {
            checkout.quarantined_prefixes.remove(p);
            if !sidecar {
                checkout.no_sidecar_prefixes.insert(p.clone());
            }
        }
        checkout.last_reported_convergence.clear();

        let mut out = Vec::new();
        if self.subscribed && !released.is_empty() {
            out.push(self.epoch_report());
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        for msg in &out {
            self.status.outbound(None, msg);
        }
        Ok((released.len(), out))
    }

    pub fn recovery_status(&self) -> Vec<SlaveCheckoutRecoveryView> {
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            let Some(checkout) = self.checkouts.get(&id) else {
                continue;
            };
            let mut fenced_prefixes: Vec<(CanonicalPath, u64)> = checkout
                .recovery_fences
                .iter()
                .map(|e| (e.prefix.clone(), e.seq))
                .collect();
            fenced_prefixes.sort();
            fenced_prefixes.dedup();
            let mut quarantined_prefixes: Vec<CanonicalPath> =
                checkout.quarantined_prefixes.iter().cloned().collect();
            quarantined_prefixes.sort();
            let applied_epochs = self
                .store
                .list_applied_recovery(&checkout.id)
                .unwrap_or_default()
                .into_iter()
                .map(|(prefix, rec)| AppliedEpochEntry {
                    prefix,
                    epoch_id: rec.epoch_id,
                    seq: rec.seq,
                })
                .collect();
            out.push(SlaveCheckoutRecoveryView {
                checkout_id: id,
                central: checkout.central.clone(),
                source: checkout.source_recovery.clone(),
                fenced_prefixes,
                quarantined_prefixes,
                applied_epochs,
            });
        }
        out
    }

    pub fn active_recovery_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        for id in self.sorted_checkout_ids() {
            let Some(checkout) = self.checkouts.get(&id) else {
                continue;
            };
            if let Some(sr) = &checkout.source_recovery {
                let state = if checkout.active_source_epoch.is_some() {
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
                        _ => continue,
                    };
                    parts.push(format!("{id}:{}({state})", fence.prefix.as_str()));
                }
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(","))
        }
    }

    pub(super) fn is_source_shielded(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .source_recovery
                .as_ref()
                .is_some_and(|sr| prefixes_overlap(&sr.prefix, path))
        })
    }

    pub(super) fn is_quarantined(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .quarantined_prefixes
                .iter()
                .any(|q| prefixes_overlap(q, path))
        })
    }

    pub(super) fn is_inbound_blocked(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.is_source_shielded(checkout_id, path) || self.is_quarantined(checkout_id, path)
    }

    pub(super) fn is_fenced_follower(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .recovery_fences
                .iter()
                .any(|entry| prefixes_overlap(&entry.prefix, path))
        })
    }

    pub(super) fn suppress_sidecar(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .no_sidecar_prefixes
                .iter()
                .any(|p| p.covers(path) || path.covers(p))
        })
    }

    pub(super) fn active_source_for(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Option<EpochId> {
        let checkout = self.checkouts.get(checkout_id)?;
        let (epoch_id, _) = checkout.active_source_epoch?;
        let sr = checkout.source_recovery.as_ref()?;
        sr.prefix.covers(path).then_some(epoch_id)
    }

    pub(super) fn source_rescan_ready(&self, checkout_id: &str) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|checkout| checkout.source_rescan_ready)
    }

    pub(super) fn outbound_mode(&self, checkout_id: &str, path: &CanonicalPath) -> OutboundMode {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return OutboundMode::Steady;
        };
        if let Some(sr) = &checkout.source_recovery {
            if sr.prefix.covers(path) {
                if let Some((epoch_id, _)) = checkout.active_source_epoch {
                    return OutboundMode::RecoveryPush(epoch_id);
                }
                return OutboundMode::Suppress;
            }
            if prefixes_overlap(&sr.prefix, path) {
                return OutboundMode::Suppress;
            }
        }
        if self.is_quarantined(checkout_id, path)
            || self.is_fenced_follower(checkout_id, path)
            || self.overlaps_unapplied_epoch(checkout_id, path)
        {
            return OutboundMode::Suppress;
        }
        OutboundMode::Steady
    }

    pub(super) fn is_central_covered_by_recovery(&self, checkout_id: &str) -> bool {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return false;
        };
        if checkout
            .source_recovery
            .as_ref()
            .is_some_and(|sr| sr.prefix.covers(&checkout.central))
        {
            return true;
        }
        if checkout
            .quarantined_prefixes
            .iter()
            .any(|q| q.covers(&checkout.central))
        {
            return true;
        }
        checkout
            .recovery_fences
            .iter()
            .any(|e| e.prefix.covers(&checkout.central))
    }

    pub(super) fn clear_convergence_cache(&mut self, checkout_id: &str) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            checkout.last_reported_convergence.clear();
        }
    }

    pub(super) fn note_recovery_op_started(&mut self, checkout_id: &str, path: CanonicalPath) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            checkout.pending_recovery_ops.insert(path);
            checkout.last_reported_convergence.clear();
        }
    }

    pub(super) fn note_recovery_op_finished(&mut self, checkout_id: &str, path: &CanonicalPath) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            if checkout.pending_recovery_ops.remove(path) {
                checkout.last_reported_convergence.clear();
            }
        }
    }

    pub(super) fn clear_recovery_op_for_path(&mut self, path: &CanonicalPath) {
        for checkout in self.checkouts.values_mut() {
            if checkout.pending_recovery_ops.remove(path) {
                checkout.last_reported_convergence.clear();
            }
        }
    }

    pub(super) fn on_recovery_state(
        &mut self,
        entries: Vec<RecoveryEntry>,
    ) -> Result<Reply, SlaveError> {
        let ids = self.sorted_checkout_ids();
        let mut need_epoch_report = false;
        let mut kick_rescans: Vec<String> = Vec::new();

        for entry in entries {
            match entry.kind {
                WireRecoveryKind::Preview {
                    preview_id,
                    source_checkout,
                } => {
                    if let Some(checkout) = self.checkouts.get_mut(&source_checkout) {
                        if checkout
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| sr.prefix == entry.prefix)
                        {
                            checkout.preview_walk = Some(ActivePreview {
                                preview_id,
                                prefix: entry.prefix.clone(),
                                waiting_for_rescan: true,
                                in_flight_dirs: 0,
                                creates: 0,
                                replaces: 0,
                                deletes: 0,
                                sample: Vec::new(),
                            });
                            kick_rescans.push(source_checkout);
                        }
                    }
                }
                WireRecoveryKind::Recovering {
                    ref source_checkout, ..
                } => {
                    for id in &ids {
                        let central = self.checkout(id)?.central.clone();
                        if !prefixes_overlap(&central, &entry.prefix) {
                            continue;
                        }
                        let is_granted_source = source_checkout.as_deref() == Some(id.as_str())
                            && self
                                .checkout(id)?
                                .source_recovery
                                .as_ref()
                                .is_some_and(|sr| sr.prefix == entry.prefix);
                        if is_granted_source {
                            let ck = self.checkout(id)?.id.clone();
                            let updated_sr = {
                                let checkout = self.checkout_mut(id)?;
                                let mut sr =
                                    checkout.source_recovery.clone().expect("checked above");
                                sr.active_epoch_id = Some(entry.epoch_id);
                                checkout.source_recovery = Some(sr.clone());
                                checkout.active_source_epoch = Some((entry.epoch_id, entry.seq));
                                checkout.source_rescan_ready = false;
                                checkout.pending_recovery_ops.clear();
                                checkout.last_reported_convergence.clear();
                                checkout
                                    .recovery_fences
                                    .retain(|f| f.prefix != entry.prefix);
                                sr
                            };
                            self.store
                                .put_source_recovery(&ck, &updated_sr)
                                .map_err(SlaveError::index)?;
                            self.clear_pending_under(id, &entry.prefix);
                            kick_rescans.push(id.clone());
                        } else if self
                            .checkout(id)?
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| prefixes_overlap(&sr.prefix, &entry.prefix))
                        {
                            let checkout = self.checkout_mut(id)?;
                            checkout.active_source_epoch = None;
                            checkout.source_rescan_ready = false;
                        } else {
                            self.pending_renames.retain(|(cid, from), to| {
                                !(cid == id
                                    && (prefixes_overlap(&entry.prefix, from)
                                        || prefixes_overlap(&entry.prefix, to)))
                            });
                            let checkout = self.checkout_mut(id)?;
                            upsert_fence(&mut checkout.recovery_fences, entry.clone());
                            checkout.last_reported_convergence.clear();
                        }
                    }
                }
                WireRecoveryKind::Sealed { sealed_root } => {
                    for id in &ids {
                        let (ck, local, central) = self.checkout_info(id)?;
                        if !prefixes_overlap(&central, &entry.prefix) {
                            continue;
                        }
                        let was_active_source = self
                            .checkout(id)?
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| sr.prefix == entry.prefix)
                            && self.checkout(id)?.active_source_epoch
                                == Some((entry.epoch_id, entry.seq));
                        if was_active_source {
                            self.store
                                .put_applied_recovery(
                                    &ck,
                                    &entry.prefix,
                                    AppliedEpochRecord {
                                        epoch_id: entry.epoch_id,
                                        seq: entry.seq,
                                    },
                                )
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
                            let checkout = self.checkout_mut(id)?;
                            checkout.source_recovery = None;
                            checkout.active_source_epoch = None;
                            checkout.source_rescan_ready = false;
                            checkout.pending_recovery_ops.clear();
                            checkout.last_reported_convergence.clear();
                            checkout
                                .recovery_fences
                                .retain(|f| f.prefix != entry.prefix);
                            continue;
                        }

                        if self
                            .checkout(id)?
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| prefixes_overlap(&sr.prefix, &entry.prefix))
                        {
                            continue;
                        }

                        let already_applied = self
                            .store
                            .applied_recovery(&ck, &entry.prefix)
                            .map_err(SlaveError::index)?
                            .is_some_and(|rec| {
                                rec.epoch_id == entry.epoch_id && rec.seq == entry.seq
                            });
                        if already_applied {
                            let checkout = self.checkout_mut(id)?;
                            checkout
                                .recovery_fences
                                .retain(|f| f.prefix != entry.prefix);
                            checkout.quarantined_prefixes.remove(&entry.prefix);
                            continue;
                        }

                        self.pending_renames.retain(|(cid, from), to| {
                            !(cid == id
                                && (prefixes_overlap(&entry.prefix, from)
                                    || prefixes_overlap(&entry.prefix, to)))
                        });
                        let checkout = self.checkout_mut(id)?;
                        upsert_fence(&mut checkout.recovery_fences, entry.clone());
                        checkout.last_reported_convergence.clear();

                        let has_history = self
                            .store
                            .has_checkout_history_under(&ck, &entry.prefix)
                            .map_err(SlaveError::index)?;
                        if !has_history {
                            let inspect_path = if central.covers(&entry.prefix) {
                                &entry.prefix
                            } else {
                                &central
                            };
                            if path_has_non_reserved_entries(&local, &central, inspect_path)? {
                                let inserted = self
                                    .checkout_mut(id)?
                                    .quarantined_prefixes
                                    .insert(entry.prefix.clone());
                                if inserted {
                                    log::warn!(
                                        "quarantined checkout {} prefix {}: non-empty fresh checkout encountered sealed recovery epoch {} ({}); run `arborsync recover adopt-central --checkout {}` or `arborsync recover push --checkout {}`",
                                        id,
                                        entry.prefix.as_str(),
                                        entry.seq,
                                        entry.epoch_id.short_hex(),
                                        id,
                                        id
                                    );
                                    need_epoch_report = true;
                                }
                            }
                        }
                    }
                }
                WireRecoveryKind::Aborted => {
                    for id in &ids {
                        let ck = self.checkout(id)?.id.clone();
                        let mut updated_sr = None;
                        {
                            let checkout = self.checkout_mut(id)?;
                            checkout.recovery_fences.retain(|f| {
                                !(f.prefix == entry.prefix
                                    && f.epoch_id == entry.epoch_id
                                    && matches!(f.kind, WireRecoveryKind::Recovering { .. }))
                            });
                            if let Some(sr) = checkout.source_recovery.as_mut() {
                                if sr.prefix == entry.prefix
                                    && (checkout.active_source_epoch.map(|(eid, _)| eid)
                                        == Some(entry.epoch_id)
                                        || sr.active_epoch_id == Some(entry.epoch_id))
                                {
                                    sr.active_epoch_id = None;
                                    checkout.active_source_epoch = None;
                                    checkout.source_rescan_ready = false;
                                    checkout.pending_recovery_ops.clear();
                                    checkout.last_reported_convergence.clear();
                                    updated_sr = Some(sr.clone());
                                }
                            }
                        }
                        if let Some(sr) = updated_sr {
                            self.store
                                .put_source_recovery(&ck, &sr)
                                .map_err(SlaveError::index)?;
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        if self.subscribed {
            if need_epoch_report {
                out.push(self.epoch_report());
            }
            for id in kick_rescans {
                if self.checkouts.contains_key(&id) {
                    self.start_rescan(&id)?;
                }
            }
            if self.crawl.pending() {
                let plan = self.step_crawl(STEP_BUDGET)?;
                self.pending_hash.extend(plan.hash);
                out.extend(plan.send);
            }
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(Reply::Send(out))
    }

    pub(super) fn on_epoch_cleared(
        &mut self,
        checkout_id: &str,
        epochs: Vec<ClearedEpoch>,
    ) -> Result<Reply, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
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
        }
        let mut out = Vec::new();
        if self.subscribed {
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(Reply::Send(out))
    }

    fn refresh_last_synced_under(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        overwrite_all: bool,
    ) -> Result<(), SlaveError> {
        let entries = self
            .store
            .range_meta(ck, prefix)
            .map_err(SlaveError::index)?;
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
                for (path, meta) in &entries {
                    if !overwrite_all && existing.contains(path) {
                        continue;
                    }
                    batch.put_last_synced(
                        ck,
                        path,
                        file_node(meta),
                        Some(meta.content_hash),
                    )?;
                }
                Ok(())
            })
            .map_err(SlaveError::index)
    }

    fn has_pending_for(&self, checkout_id: &str) -> bool {
        self.pending.keys().any(|(cid, _)| cid == checkout_id)
            || self.pending_pulls.keys().any(|(cid, _)| cid == checkout_id)
    }

    fn has_hashing_for(&self, checkout_id: &str) -> bool {
        self.hashing
            .keys()
            .any(|k| matches!(k, crate::hashing::HashKey::Checkout { id, .. } if id == checkout_id))
            || self
                .pending_hash
                .iter()
                .any(|n| matches!(&n.key, crate::hashing::HashKey::Checkout { id, .. } if id == checkout_id))
    }

    pub(super) fn maybe_emit_convergence_reports(
        &mut self,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if !self.subscribed {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if self.crawl.rescanning(&id)
                || self.crawl.has_pages()
                || self.has_pending_for(&id)
                || self.has_hashing_for(&id)
            {
                continue;
            }
            let (ck, central) = self.checkout_id_central(&id)?;

            let active_source = {
                let checkout = self.checkout(&id)?;
                if checkout.source_rescan_ready && checkout.pending_recovery_ops.is_empty() {
                    match (&checkout.source_recovery, checkout.active_source_epoch) {
                        (Some(sr), Some((epoch_id, _))) => Some((sr.prefix.clone(), epoch_id)),
                        _ => None,
                    }
                } else {
                    None
                }
            };
            if let Some((prefix, epoch_id)) = active_source {
                let root = index::subtree_root_opt(&self.store, &ck, &prefix)
                    .map_err(SlaveError::index)?;
                let already = self
                    .checkout(&id)?
                    .last_reported_convergence
                    .get(&(prefix.clone(), epoch_id))
                    .copied();
                if already != Some(root) {
                    self.checkout_mut(&id)?
                        .last_reported_convergence
                        .insert((prefix.clone(), epoch_id), root);
                    out.push(ProtocolMessage::RecoveryRootReport {
                        checkout_id: id.clone(),
                        epoch_id,
                        path: prefix,
                        root,
                        rescan_complete: true,
                    });
                }
            }

            let sealed_targets: Vec<(CanonicalPath, EpochId)> = {
                let checkout = self.checkout(&id)?;
                checkout
                    .recovery_fences
                    .iter()
                    .filter(|entry| {
                        matches!(entry.kind, WireRecoveryKind::Sealed { .. })
                            && !checkout.quarantined_prefixes.contains(&entry.prefix)
                    })
                    .map(|entry| {
                        let report_path = if central.covers(&entry.prefix) {
                            entry.prefix.clone()
                        } else {
                            central.clone()
                        };
                        (report_path, entry.epoch_id)
                    })
                    .collect()
            };
            for (report_path, epoch_id) in sealed_targets {
                let root = index::subtree_root_opt(&self.store, &ck, &report_path)
                    .map_err(SlaveError::index)?;
                let already = self
                    .checkout(&id)?
                    .last_reported_convergence
                    .get(&(report_path.clone(), epoch_id))
                    .copied();
                if already != Some(root) {
                    self.checkout_mut(&id)?
                        .last_reported_convergence
                        .insert((report_path.clone(), epoch_id), root);
                    out.push(ProtocolMessage::RecoveryRootReport {
                        checkout_id: id.clone(),
                        epoch_id,
                        path: report_path,
                        root,
                        rescan_complete: true,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Public poll for the daemon loop to flush any ready convergence probes
    /// and record them on the status ledger.
    pub fn poll_convergence_reports(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let msgs = self.maybe_emit_convergence_reports()?;
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        Ok(msgs)
    }

    pub(super) fn on_rescan_committed(
        &mut self,
        checkout_id: &str,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        {
            let checkout = self.checkout_mut(checkout_id)?;
            if checkout.active_source_epoch.is_some() {
                checkout.source_rescan_ready = true;
            }
            checkout.last_reported_convergence.clear();
        }
        if let Some(msgs) = self.maybe_start_preview_after_rescan(checkout_id)? {
            out.extend(msgs);
        }
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(out)
    }

    fn maybe_start_preview_after_rescan(
        &mut self,
        checkout_id: &str,
    ) -> Result<Option<Vec<ProtocolMessage>>, SlaveError> {
        let prefix = {
            let checkout = self.checkout_mut(checkout_id)?;
            let Some(preview) = checkout.preview_walk.as_mut() else {
                return Ok(None);
            };
            if !preview.waiting_for_rescan {
                return Ok(None);
            }
            preview.waiting_for_rescan = false;
            preview.in_flight_dirs = 1;
            preview.prefix.clone()
        };
        Ok(Some(vec![ProtocolMessage::DirListRequest {
            checkout_id: checkout_id.to_string(),
            path: prefix,
            after: None,
        }]))
    }

    pub(super) fn try_handle_preview_dir_list(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        after: Option<&EntryName>,
        entries: &[DirChild],
        more: bool,
    ) -> Result<Option<Vec<ProtocolMessage>>, SlaveError> {
        let active = self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout.preview_walk.as_ref().is_some_and(|p| {
                !p.waiting_for_rescan && p.in_flight_dirs > 0 && p.prefix.covers(path)
            })
        });
        if !active {
            return Ok(None);
        }

        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let page_end = entries
            .last()
            .map(|child| child.name().as_str().to_string());
        let local = if more && page_end.is_none() {
            Vec::new()
        } else {
            let until = more.then_some(page_end.as_deref()).flatten();
            index::list_children_range(&self.store, &ck, path, after, until)
                .map_err(SlaveError::index)?
        };

        let mut by_name: BTreeMap<String, (Option<DirChild>, Option<DirChild>)> = BTreeMap::new();
        for child in local {
            by_name.insert(child.name().as_str().to_string(), (Some(child), None));
        }
        for child in entries {
            let key = child.name().as_str().to_string();
            match by_name.entry(key) {
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().1 = Some(child.clone());
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((None, Some(child.clone())));
                }
            }
        }

        let mut send = Vec::new();
        let mut child_dirs_to_list = Vec::new();
        let mut creates_to_count = Vec::new();
        let mut actions_to_record: Vec<(PreviewAction, CanonicalPath)> = Vec::new();

        for (entry, (slave_child, master_child)) in by_name {
            if after.is_some_and(|cursor| entry.as_str() <= cursor.as_str()) {
                continue;
            }
            if more
                && page_end
                    .as_ref()
                    .is_none_or(|end| entry.as_str() > end.as_str() && master_child.is_none())
            {
                continue;
            }
            let child_path = join_central(path, &entry)?;
            if is_reserved(&central, &child_path) {
                continue;
            }
            let local_meta = self.meta(checkout_id, &child_path)?;
            let local_file = local_meta.as_ref().map(file_node);
            match decide_under(
                TreeAuthority::PushSource,
                slave_child.as_ref(),
                master_child.as_ref(),
                None,
                local_file,
            ) {
                WalkAction::Matched => {}
                WalkAction::Recurse => {
                    child_dirs_to_list.push(child_path);
                }
                WalkAction::AuthoritativePush => match master_child {
                    None => {
                        if matches!(slave_child, Some(DirChild::Directory { .. })) {
                            creates_to_count.push(child_path);
                        } else {
                            actions_to_record.push((PreviewAction::Create, child_path));
                        }
                    }
                    Some(_) => {
                        actions_to_record.push((PreviewAction::Replace, child_path.clone()));
                        if matches!(slave_child, Some(DirChild::Directory { .. })) {
                            creates_to_count.push(child_path);
                        }
                    }
                },
                WalkAction::AuthoritativeDelete => {
                    if matches!(master_child, Some(DirChild::Directory { .. })) {
                        actions_to_record.push((PreviewAction::Delete, child_path.clone()));
                        child_dirs_to_list.push(child_path);
                    } else {
                        actions_to_record.push((PreviewAction::Delete, child_path));
                    }
                }
                WalkAction::Pull
                | WalkAction::AnnounceCreate
                | WalkAction::AnnounceCas
                | WalkAction::DropLocal => {}
            }
        }

        let mut extra_creates: Vec<CanonicalPath> = Vec::new();
        for dir in creates_to_count {
            let rows = self
                .store
                .range_meta(&ck, &dir)
                .map_err(SlaveError::index)?;
            for (p, meta) in rows {
                if !is_reserved(&central, &p) && (p == dir || meta.kind != EntryKind::Dir) {
                    extra_creates.push(p);
                }
            }
        }

        if more {
            if let Some(last) = page_end.and_then(|s| EntryName::parse(&s).ok()) {
                send.push(ProtocolMessage::DirListRequest {
                    checkout_id: checkout_id.to_string(),
                    path: path.clone(),
                    after: Some(last),
                });
            }
        }

        let finished_msg = {
            let checkout = self.checkout_mut(checkout_id)?;
            let preview = checkout.preview_walk.as_mut().expect("checked active");
            for (action, p) in actions_to_record {
                preview.record(action, p);
            }
            for p in extra_creates {
                preview.record(PreviewAction::Create, p);
            }
            if !more {
                preview.in_flight_dirs = preview.in_flight_dirs.saturating_sub(1);
            }
            for dir in child_dirs_to_list {
                preview.in_flight_dirs += 1;
                send.push(ProtocolMessage::DirListRequest {
                    checkout_id: checkout_id.to_string(),
                    path: dir,
                    after: None,
                });
            }
            if preview.in_flight_dirs == 0 {
                let done = checkout.preview_walk.take().expect("active preview");
                Some(ProtocolMessage::RecoveryPreviewResult {
                    checkout_id: checkout_id.to_string(),
                    preview_id: done.preview_id,
                    prefix: done.prefix,
                    creates: done.creates,
                    replaces: done.replaces,
                    deletes: done.deletes,
                    sample: done.sample,
                })
            } else {
                None
            }
        };
        if let Some(msg) = finished_msg {
            send.push(msg);
        }
        Ok(Some(send))
    }

    pub(super) fn try_handle_preview_file_announce(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &crate::meta::FileMetadata,
    ) -> Result<Option<Vec<ProtocolMessage>>, SlaveError> {
        let active = self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout.preview_walk.as_ref().is_some_and(|p| {
                !p.waiting_for_rescan && p.in_flight_dirs > 0 && &p.prefix == path
            })
        });
        if !active {
            return Ok(None);
        }
        let local = self.meta(checkout_id, path)?;
        let done = {
            let checkout = self.checkout_mut(checkout_id)?;
            let preview = checkout.preview_walk.as_mut().expect("checked active");
            match local {
                None => preview.record(PreviewAction::Delete, path.clone()),
                Some(ref m) if m != new => preview.record(PreviewAction::Replace, path.clone()),
                Some(_) => {}
            }
            preview.in_flight_dirs = preview.in_flight_dirs.saturating_sub(1);
            if preview.in_flight_dirs == 0 {
                checkout.preview_walk.take()
            } else {
                None
            }
        };
        let mut out = Vec::new();
        if let Some(done) = done {
            out.push(ProtocolMessage::RecoveryPreviewResult {
                checkout_id: checkout_id.to_string(),
                preview_id: done.preview_id,
                prefix: done.prefix,
                creates: done.creates,
                replaces: done.replaces,
                deletes: done.deletes,
                sample: done.sample,
            });
        }
        Ok(Some(out))
    }

    pub(super) fn handle_recovery_root_ack_mismatch(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<Vec<ProtocolMessage>>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();

        if self.is_quarantined(checkout_id, path) {
            return Ok(Some(Vec::new()));
        }

        let source_info = self.checkout(checkout_id)?.source_recovery.clone();
        if let Some(sr) = source_info {
            if sr.prefix == *path {
                let Some((epoch_id, _)) = self.checkout(checkout_id)?.active_source_epoch else {
                    return Ok(Some(Vec::new()));
                };
                if !self.source_rescan_ready(checkout_id) {
                    return Ok(Some(Vec::new()));
                }
                let local_meta = self.meta(checkout_id, path)?;
                let mut out = Vec::new();
                match local_meta {
                    None if path.as_str() != "/" => {
                        self.note_recovery_op_started(checkout_id, path.clone());
                        out.push(ProtocolMessage::RecoveryDelete {
                            checkout_id: checkout_id.to_string(),
                            epoch_id,
                            path: path.clone(),
                            recursive: true,
                        });
                    }
                    Some(meta) if meta.kind != EntryKind::Dir => {
                        self.note_recovery_op_started(checkout_id, path.clone());
                        out.push(ProtocolMessage::RecoveryPush {
                            checkout_id: checkout_id.to_string(),
                            epoch_id,
                            path: path.clone(),
                            new: meta,
                        });
                    }
                    Some(meta) => {
                        if path.as_str() != "/" {
                            self.note_recovery_op_started(checkout_id, path.clone());
                            out.push(ProtocolMessage::RecoveryPush {
                                checkout_id: checkout_id.to_string(),
                                epoch_id,
                                path: path.clone(),
                                new: meta,
                            });
                        }
                        out.push(ProtocolMessage::DirListRequest {
                            checkout_id: checkout_id.to_string(),
                            path: path.clone(),
                            after: None,
                        });
                    }
                    None => {
                        out.push(ProtocolMessage::DirListRequest {
                            checkout_id: checkout_id.to_string(),
                            path: path.clone(),
                            after: None,
                        });
                    }
                }
                return Ok(Some(out));
            }
        }

        let sealed_absent = self.checkout(checkout_id)?.recovery_fences.iter().any(|e| {
            e.prefix == *path
                && matches!(
                    e.kind,
                    WireRecoveryKind::Sealed { sealed_root: None }
                )
        });
        if sealed_absent && *path != central {
            if let Some(local_meta) = self.meta(checkout_id, path)? {
                self.drop_local(checkout_id, path, Some(&local_meta))?;
                self.clear_convergence_cache(checkout_id);
                return Ok(Some(self.maybe_emit_convergence_reports()?));
            }
        }

        Ok(None)
    }

    pub(super) fn maybe_materialize_sealed_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        entries_empty: bool,
    ) -> Result<(), SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if *path == central || self.is_inbound_blocked(checkout_id, path) {
            return Ok(());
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
        if !sealed_present && entries_empty {
            return Ok(());
        }
        if !sealed_present {
            return Ok(());
        }
        let local_meta = self.meta(checkout_id, path)?;
        match local_meta {
            Some(ref m) if m.kind == EntryKind::Dir => {}
            Some(ref m) => {
                self.sidecar_diverged(checkout_id, path)?;
                self.remove_path(checkout_id, path, Some(m))?;
                self.ensure_local_dir(checkout_id, path)?;
                self.clear_convergence_cache(checkout_id);
            }
            None => {
                self.ensure_local_dir(checkout_id, path)?;
                self.clear_convergence_cache(checkout_id);
            }
        }
        Ok(())
    }
}

fn upsert_fence(fences: &mut Vec<RecoveryEntry>, entry: RecoveryEntry) {
    if let Some(slot) = fences.iter_mut().find(|e| e.prefix == entry.prefix) {
        *slot = entry;
    } else {
        fences.push(entry);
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
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(SlaveError::io(&host)(err)),
    };
    if !md.file_type().is_dir() {
        return Ok(true);
    }
    let is_checkout_root = relative.as_str() == "/";
    for entry in fs::read_dir(&host).map_err(SlaveError::io(&host))? {
        let entry = entry.map_err(SlaveError::io(&host))?;
        let name = entry.file_name();
        if is_checkout_root && name.to_str().is_some_and(is_reserved_root_entry) {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}
