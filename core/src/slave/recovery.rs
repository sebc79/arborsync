use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::config::LoadedSlave;
use crate::crawl::STEP_BUDGET;
use crate::index;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host, is_reserved_root_entry, strip_central};
use crate::protocol::{ProtocolMessage, TransferId};
use crate::recovery::{
    AppliedEpochEntry, AppliedEpochRecord, CheckoutEpochReport, ClearedEpoch, EpochId,
    RecoveryClaim, RecoveryEntry, SlaveCheckoutRecoveryView, SourceRecovery, WireRecoveryKind,
    prefixes_overlap, random_token, valid_token,
};
use crate::storage::{CheckoutId, RedbStorage};

use super::{Reply, Slave, SlaveError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutboundMode {
    Steady,
    RecoveryPush(EpochId),
    Suppress,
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
        self.outbound.clear_under(checkout_id, &entry.prefix);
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
        self.clear_pending_under(checkout_id, &prefix);
        self.outbound.clear_under(checkout_id, &prefix);
        self.invalidate_hash_prefix(checkout_id, &prefix);

        let checkout = self.checkout_mut(checkout_id)?;
        checkout.source_recovery = Some(sr.clone());
        checkout.clear_source_runtime();
        checkout
            .quarantined_prefixes
            .retain(|q| !prefixes_overlap(&prefix, q));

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
        let had = self.checkout(checkout_id)?.source_recovery.is_some();
        self.store
            .delete_source_recovery(&ck)
            .map_err(SlaveError::index)?;
        {
            let checkout = self.checkout_mut(checkout_id)?;
            checkout.source_recovery = None;
            checkout.clear_source_runtime();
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

        let mut out = Vec::new();
        if self.subscribed && !released.is_empty() {
            out.push(self.epoch_report());
            out.extend(self.maybe_emit_convergence_reports()?);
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
                    source: checkout.source_recovery.clone(),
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
                        WireRecoveryKind::Aborted => continue,
                    };
                    parts.push(format!("{id}:{}({state})", fence.prefix.as_str()));
                }
            }
        }
        (!parts.is_empty()).then(|| parts.join(","))
    }

    pub(super) fn is_source_shielded(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.source_recovery
                .as_ref()
                .is_some_and(|sr| prefixes_overlap(&sr.prefix, path))
        })
    }

    pub(super) fn is_quarantined(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.quarantined_prefixes
                .iter()
                .any(|q| prefixes_overlap(q, path))
        })
    }

    pub(super) fn is_inbound_blocked(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.is_source_shielded(checkout_id, path) || self.is_quarantined(checkout_id, path)
    }

    pub(super) fn is_fenced_follower(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.recovery_fences
                .iter()
                .any(|e| prefixes_overlap(&e.prefix, path))
        })
    }

    pub(super) fn suppress_sidecar(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.no_sidecar_prefixes
                .iter()
                .any(|p| prefixes_overlap(p, path))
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
            .is_some_and(|c| c.source_rescan_ready)
    }

    pub(super) fn outbound_mode(&self, checkout_id: &str, path: &CanonicalPath) -> OutboundMode {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return OutboundMode::Steady;
        };
        if let Some(sr) = &checkout.source_recovery {
            if sr.prefix.covers(path) {
                return checkout
                    .active_source_epoch
                    .map_or(OutboundMode::Suppress, |(id, _)| {
                        OutboundMode::RecoveryPush(id)
                    });
            }
            if prefixes_overlap(&sr.prefix, path) {
                return OutboundMode::Suppress;
            }
        }
        if self.is_quarantined(checkout_id, path) || self.is_fenced_follower(checkout_id, path) {
            OutboundMode::Suppress
        } else {
            OutboundMode::Steady
        }
    }

    pub(super) fn is_central_covered_by_recovery(&self, checkout_id: &str) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.source_recovery
                .as_ref()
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

    pub(super) fn note_recovery_op_started(&mut self, checkout_id: &str, id: TransferId) {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            checkout.pending_recovery_ops.insert(id);
            checkout.last_reported_convergence.clear();
        }
    }

    pub(super) fn note_recovery_op_finished(&mut self, checkout_id: &str, id: TransferId) -> bool {
        if let Some(checkout) = self.checkouts.get_mut(checkout_id) {
            if checkout.pending_recovery_ops.remove(&id) {
                checkout.last_reported_convergence.clear();
                return true;
            }
        }
        false
    }

    pub(super) fn on_recovery_state(
        &mut self,
        entries: Vec<RecoveryEntry>,
    ) -> Result<Reply, SlaveError> {
        let ids = self.sorted_checkout_ids();
        let mut need_epoch_report = false;
        let mut kick_rescans = Vec::new();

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
                        let sr_prefix = c.source_recovery.as_ref().map(|sr| sr.prefix.clone());
                        if source_checkout.as_deref() == Some(id.as_str())
                            && sr_prefix.as_ref() == Some(&entry.prefix)
                        {
                            let updated_sr = {
                                let checkout = self.checkout_mut(id)?;
                                checkout.clear_source_runtime();
                                checkout.active_source_epoch = Some((entry.epoch_id, entry.seq));
                                checkout.recovery_fences.retain(|f| f.prefix != entry.prefix);
                                let sr = checkout.source_recovery.as_mut().expect("checked above");
                                sr.active_epoch_id = Some(entry.epoch_id);
                                sr.clone()
                            };
                            self.store
                                .put_source_recovery(&ck, &updated_sr)
                                .map_err(SlaveError::index)?;
                            self.clear_pending_under(id, &entry.prefix);
                            kick_rescans.push(id.clone());
                        } else if sr_prefix
                            .as_ref()
                            .is_some_and(|p| prefixes_overlap(p, &entry.prefix))
                        {
                            let checkout = self.checkout_mut(id)?;
                            checkout.active_source_epoch = None;
                            checkout.source_rescan_ready = false;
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
                        let was_active_source = c
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| sr.prefix == entry.prefix)
                            && c.active_source_epoch == Some((entry.epoch_id, entry.seq));
                        let shielded = c
                            .source_recovery
                            .as_ref()
                            .is_some_and(|sr| prefixes_overlap(&sr.prefix, &entry.prefix));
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
                            let checkout = self.checkout_mut(id)?;
                            checkout.source_recovery = None;
                            checkout.clear_source_runtime();
                            checkout.recovery_fences.retain(|f| f.prefix != entry.prefix);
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
                        let ck = self.checkout(id)?.id.clone();
                        let updated_sr = {
                            let checkout = self.checkout_mut(id)?;
                            checkout.recovery_fences.retain(|f| {
                                !(f.prefix == entry.prefix
                                    && f.epoch_id == entry.epoch_id
                                    && matches!(f.kind, WireRecoveryKind::Recovering { .. }))
                            });
                            let matches_source = checkout.source_recovery.as_ref().is_some_and(|sr| {
                                sr.prefix == entry.prefix
                                    && (checkout.active_source_epoch.map(|(eid, _)| eid)
                                        == Some(entry.epoch_id)
                                        || sr.active_epoch_id == Some(entry.epoch_id))
                            });
                            matches_source.then(|| {
                                checkout.clear_source_runtime();
                                let sr = checkout.source_recovery.as_mut().expect("checked");
                                sr.active_epoch_id = None;
                                sr.clone()
                            })
                        };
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
        let out = if self.subscribed {
            self.maybe_emit_convergence_reports()?
        } else {
            Vec::new()
        };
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
            || self
                .pending
                .values()
                .any(|entry| entry.checkout_id == checkout_id)
            || self.pending_pulls.iter().any(|(cid, _)| cid == checkout_id)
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

    pub(super) fn maybe_emit_convergence_reports(
        &mut self,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if !self.subscribed {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for id in self.sorted_checkout_ids() {
            if self.checkout_busy(&id) {
                continue;
            }
            let (ck, central) = self.checkout_id_central(&id)?;
            let mut targets = Vec::new();
            {
                let checkout = self.checkout(&id)?;
                if checkout.source_rescan_ready && checkout.pending_recovery_ops.is_empty() {
                    if let (Some(sr), Some((epoch_id, _))) =
                        (&checkout.source_recovery, checkout.active_source_epoch)
                    {
                        targets.push((sr.prefix.clone(), epoch_id));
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
                        targets.push((report_path, entry.epoch_id));
                    }
                }
            }
            for (report_path, epoch_id) in targets {
                let root = index::subtree_root_opt(&self.store, &ck, &report_path)
                    .map_err(SlaveError::index)?;
                let key = (report_path.clone(), epoch_id);
                if self.checkout(&id)?.last_reported_convergence.get(&key).copied() != Some(root) {
                    self.checkout_mut(&id)?
                        .last_reported_convergence
                        .insert(key, root);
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
        Ok(self.record_outbound(msgs))
    }

    pub(super) fn on_rescan_committed(
        &mut self,
        checkout_id: &str,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let checkout = self.checkout_mut(checkout_id)?;
        if checkout.active_source_epoch.is_some() {
            checkout.source_rescan_ready = true;
        }
        checkout.last_reported_convergence.clear();
        self.maybe_emit_convergence_reports()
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

        if let Some(sr) = self.checkout(checkout_id)?.source_recovery.clone() {
            if sr.prefix == *path {
                let Some((epoch_id, _)) = self.checkout(checkout_id)?.active_source_epoch else {
                    return Ok(Some(Vec::new()));
                };
                if !self.source_rescan_ready(checkout_id) {
                    return Ok(Some(Vec::new()));
                }
                let mut out = Vec::new();
                match self.meta(checkout_id, path)? {
                    None if path.as_str() != "/" => {
                        let transfer_id = self.alloc_transfer_id();
                        self.note_recovery_op_started(checkout_id, transfer_id);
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
                            self.note_recovery_op_started(checkout_id, transfer_id);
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
        }

        let sealed_absent = self.checkout(checkout_id)?.recovery_fences.iter().any(|e| {
            e.prefix == *path && matches!(e.kind, WireRecoveryKind::Sealed { sealed_root: None })
        });
        if sealed_absent && *path != central {
            if self.meta(checkout_id, path)?.is_some() {
                self.drop_local(checkout_id, path)?;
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
        if !sealed_present {
            return Ok(());
        }
        match self.meta(checkout_id, path)? {
            Some(ref m) if m.is_dir() => {}
            other => {
                if other.is_some() {
                    self.drop_local(checkout_id, path)?;
                }
                self.ensure_local_dir(checkout_id, path)?;
                self.clear_convergence_cache(checkout_id);
            }
        }
        Ok(())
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
