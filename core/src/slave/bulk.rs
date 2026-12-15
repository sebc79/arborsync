use std::path::PathBuf;
use std::time::Instant;

use crate::apply;
use crate::bulk_tracker::{FinishDecision, PendingEntry};
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, FulfillJob, PendingOperation, Reply,
    SidecarPolicy, Slave, SlaveError, SlavePendingMeta, SlaveStep,
};

impl Slave {
    pub fn apply_bulk(&mut self, header: BulkHeader, body: &[u8]) -> Result<Reply, SlaveError> {
        self.begin_apply_bulk(body.len() as u64);
        let reply = match self.prepare_apply_bulk(header)? {
            ApplyBulkPlan::Done(reply) => reply,
            ApplyBulkPlan::Reconstruct(job) => {
                let outcome = job.run_slice(body)?;
                self.finish_apply_bulk(outcome)?
            }
        };
        self.end_apply_bulk(&reply);
        Ok(reply)
    }

    pub fn begin_apply_bulk(&mut self, bytes: u64) {
        self.status.bulk_in(None, bytes);
    }

    pub fn end_apply_bulk(&mut self, reply: &Reply) {
        match reply {
            Reply::Send(msgs) if msgs.is_empty() => self.status.apply_ok(None),
            Reply::Send(msgs) => {
                if msgs.iter().any(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Error { .. }
                            | ProtocolMessage::TransferResult(TransferResult {
                                outcome: TransferOutcome::Failed(_),
                                ..
                            })
                    )
                }) {
                    self.status.apply_fail(None);
                }
            }
            _ => {}
        }
        self.record_reply(reply);
    }

    pub fn prepare_apply_bulk(&mut self, header: BulkHeader) -> Result<ApplyBulkPlan, SlaveError> {
        if !self.checkouts.contains_key(&header.checkout_id) {
            return Ok(ApplyBulkPlan::Done(Reply::Send(Vec::new())));
        }
        let key = header.transfer_id;
        if self.is_inbound_blocked(&header.checkout_id, &header.path) {
            let matches_pending = self
                .pending
                .get(&key)
                .is_some_and(|entry| {
                    entry.checkout_id == header.checkout_id && entry.path == header.path
                });
            if matches_pending {
                self.remove_pending_inbound(key);
                return Ok(ApplyBulkPlan::Done(Reply::Send(self.pump_and_report()?)));
            }
            return Ok(ApplyBulkPlan::Done(Reply::Send(Vec::new())));
        }
        let Some(entry) = self.pending.matching_pending(&key, &header) else {
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                header.transfer_id,
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        };
        debug_assert_eq!(entry.checkout_id, header.checkout_id);
        debug_assert_eq!(entry.path, header.path);
        let new_kind = entry.new.kind();
        let host = self.host_for(&header.checkout_id, &header.path)?;
        let previous = self.meta(&header.checkout_id, &header.path)?;
        let stage_root = self.checkout(&header.checkout_id)?.local.clone();
        let kind_changed = previous.as_ref().is_some_and(|prev| prev.kind() != new_kind);
        let job = ApplyBulkJob::prepare(key, &header, new_kind, stage_root, &host, kind_changed)?;
        Ok(ApplyBulkPlan::Reconstruct(job))
    }

    pub fn finish_apply_bulk(&mut self, outcome: ApplyBulkOutcome) -> Result<Reply, SlaveError> {
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let removed = self.operations.remove(&entry.transfer_id);
                debug_assert!(matches!(removed, Some(PendingOperation::Inbound { .. })));
                self.outbound.release(entry.extra.claim_id);
                self.remove_pending_pull(&entry.checkout_id, &entry.path);
                self.finish_verified(
                    &entry.checkout_id,
                    entry.path,
                    entry.new,
                    entry.extra.sidecar_policy,
                    verified,
                )
            }
            FinishDecision::CheckLive {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            } => self.accept_if_live_matches(transfer_id, &checkout_id, &path, want_hash),
            FinishDecision::Retry(msg) => Ok(Reply::Send(vec![msg])),
            FinishDecision::Failed {
                id,
                checkout_id,
                path,
                failure,
            } => self.settle_local_inbound_failure(id, checkout_id, path, failure),
        }
    }

    fn settle_local_inbound_failure(
        &mut self,
        id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        failure: TransferFailure,
    ) -> Result<Reply, SlaveError> {
        let released = if self.pending.get(&id).is_none() {
            let removed_op = self.remove_matching_inbound_operation(id, &checkout_id, &path);
            let removed_lock = self.outbound.release_inbound_transfer(id);
            debug_assert_eq!(removed_op, removed_lock);
            removed_op || removed_lock
        } else {
            false
        };
        if released {
            self.remove_pending_pull(&checkout_id, &path);
        }
        let mut out = vec![ProtocolMessage::transfer_failed(
            id,
            checkout_id,
            path,
            failure,
        )];
        if released {
            out.extend(self.pump_outbound_to_pending()?);
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(Reply::Send(out))
    }

    fn accept_if_live_matches(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Reply, SlaveError> {
        if !self.checkouts.contains_key(checkout_id) {
            return Ok(Reply::Send(Vec::new()));
        }
        let host = self.host_for(checkout_id, path)?;
        if apply::content_matches(&host, want_hash).map_err(SlaveError::io(&host))? {
            return Ok(Reply::Send(Vec::new()));
        }
        Ok(Reply::Send(vec![ProtocolMessage::transfer_failed(
            transfer_id,
            checkout_id,
            path.clone(),
            TransferFailure::UnknownTransfer,
        )]))
    }

    fn finish_verified(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        verified: apply::VerifiedContent,
    ) -> Result<Reply, SlaveError> {
        if self.is_inbound_blocked(checkout_id, &path) {
            return Ok(Reply::Send(self.pump_and_report()?));
        }
        self.install_to_checkout(
            checkout_id,
            &path,
            &new,
            apply::LiveSource::Verified(verified),
            sidecar_policy,
        )?;
        self.outbound
            .clear_dirty_for_path(checkout_id, &path, new.is_dir());
        self.clear_convergence_cache(checkout_id);
        Ok(Reply::Send(self.pump_and_report()?))
    }

    pub(super) fn on_signature_request(
        &self,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<SlaveStep, SlaveError> {
        let host = self.host_for(&checkout_id, &path)?;
        let size = self.meta(&checkout_id, &path)?.map(|meta| meta.size());
        Ok(SlaveStep::FulfillBulk {
            job: FulfillJob {
                transfer_id,
                host,
                checkout_id,
                path,
                want_hash,
                signature,
            },
            size,
        })
    }

    pub(super) fn run_fulfill_sync(&mut self, job: FulfillJob) -> Result<Reply, SlaveError> {
        let (transfer_id, checkout_id, path, want_hash, host) = (
            job.transfer_id,
            job.checkout_id.clone(),
            job.path.clone(),
            job.want_hash,
            job.host.clone(),
        );
        match job.into_bulk_or_control().map_err(SlaveError::io(&host))? {
            Ok(xfer) => Ok(Reply::Bulk(Box::new(xfer))),
            Err(msg) => {
                let aborted = matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
                        ..
                    })
                );
                let mut msgs = vec![msg];
                if aborted {
                    msgs.extend(self.on_outbound_fulfill_aborted_inner(
                        transfer_id,
                        &checkout_id,
                        &path,
                        want_hash,
                    )?);
                }
                Ok(Reply::Send(msgs))
            }
        }
    }

    pub fn bulk_host(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<PathBuf, SlaveError> {
        self.host_for(checkout_id, path)
    }

    pub(super) fn track_pending_inbound(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
    ) {
        self.drop_pending_checkout_path(checkout_id, &path);
        let claim_id = self
            .outbound
            .record_inbound_transfer(transfer_id, checkout_id, path.clone());
        self.pending.track(
            transfer_id,
            transfer_id,
            checkout_id.into(),
            path.clone(),
            new,
            SlavePendingMeta {
                sidecar_policy,
                claim_id,
            },
            Instant::now(),
        );
        self.register_operation(
            transfer_id,
            PendingOperation::Inbound {
                checkout_id: checkout_id.into(),
                path,
            },
        );
    }

    pub(super) fn remove_pending_inbound(
        &mut self,
        transfer_id: TransferId,
    ) -> Option<PendingEntry<SlavePendingMeta>> {
        let entry = self.pending.remove(&transfer_id)?;
        self.outbound.release(entry.extra.claim_id);
        let removed = self.operations.remove(&transfer_id);
        debug_assert!(matches!(removed, Some(PendingOperation::Inbound { .. })));
        Some(entry)
    }

    pub(super) fn remove_consumed_pending_inbound(
        &mut self,
        transfer_id: TransferId,
    ) -> Option<PendingEntry<SlavePendingMeta>> {
        let entry = self.pending.remove(&transfer_id)?;
        self.outbound.release(entry.extra.claim_id);
        Some(entry)
    }

    fn remove_matching_inbound_operation(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        let matches = matches!(
            self.operations.get(&transfer_id),
            Some(PendingOperation::Inbound {
                checkout_id: ck,
                path: p,
            }) if ck == checkout_id && p == path
        );
        if matches {
            self.operations.remove(&transfer_id);
            true
        } else {
            false
        }
    }

    pub(super) fn drop_pending_checkout_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        for transfer_id in self.outbound.inbound_transfer_ids_at(checkout_id, path) {
            let _ = self.remove_pending_inbound(transfer_id);
        }
    }

    pub(super) fn clear_pending_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        if self.pending.len() > 0 {
            let outbound = &mut self.outbound;
            let operations = &mut self.operations;
            self.pending.retain(|&transfer_id, entry| {
                if entry.checkout_id == checkout_id && prefix.covers(&entry.path) {
                    outbound.release(entry.extra.claim_id);
                    let removed = operations.remove(&transfer_id);
                    debug_assert!(matches!(removed, Some(PendingOperation::Inbound { .. })));
                    false
                } else {
                    true
                }
            });
        }
        if !self.pending_pulls.is_empty() {
            let outbound = &mut self.outbound;
            self.pending_pulls.retain(|(ck, path)| {
                if ck == checkout_id && prefix.covers(path) {
                    outbound.release_inbound_pull(ck, path);
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn drop_pending_checkout(&mut self, checkout_id: &str) {
        if self.pending.len() > 0 {
            let outbound = &mut self.outbound;
            let operations = &mut self.operations;
            self.pending.retain(|&transfer_id, entry| {
                if entry.checkout_id == checkout_id {
                    outbound.release(entry.extra.claim_id);
                    let removed = operations.remove(&transfer_id);
                    debug_assert!(matches!(removed, Some(PendingOperation::Inbound { .. })));
                    false
                } else {
                    true
                }
            });
        }
        if !self.pending_pulls.is_empty() {
            let outbound = &mut self.outbound;
            self.pending_pulls.retain(|(ck, path)| {
                if ck == checkout_id {
                    outbound.release_inbound_pull(ck, path);
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn clear_all_inflight(&mut self) {
        self.pending.clear();
        self.pending_pulls.clear();
        self.outbound.clear_all();
        self.operations.clear();
        for checkout in self.checkouts.values_mut() {
            checkout.source_state.clear_pending_ops();
        }
    }

    pub(super) fn insert_pending_pull(&mut self, checkout_id: &str, path: CanonicalPath) {
        if self.pending_pulls.insert((checkout_id.into(), path.clone())) {
            self.outbound.record_inbound_pull(checkout_id, path);
        }
    }

    pub(super) fn remove_pending_pull(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        if self.pending_pulls.remove(&(checkout_id.into(), path.clone())) {
            self.outbound.release_inbound_pull(checkout_id, path);
            true
        } else {
            false
        }
    }
}
