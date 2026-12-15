use std::path::PathBuf;

use crate::apply;
use crate::bulk_tracker::FinishDecision;
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, FulfillJob, Reply, SidecarPolicy, Slave,
    SlaveError, SlaveStep,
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
            if let Some(entry) = self.pending.get(&key) {
                if entry.checkout_id == header.checkout_id && entry.path == header.path {
                    self.pending.remove(&key);
                }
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
            FinishDecision::Commit { entry, verified } => self.finish_verified(
                &entry.checkout_id,
                entry.path,
                entry.new,
                entry.extra.sidecar_policy,
                verified,
            ),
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
            } => Ok(Reply::Send(vec![ProtocolMessage::transfer_failed(
                id,
                checkout_id,
                path,
                failure,
            )])),
        }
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
            return Ok(Reply::Send(Vec::new()));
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
            Ok(xfer) => Ok(Reply::Bulk(xfer)),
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

    pub(super) fn drop_pending_checkout_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        self.pending
            .retain(|_, entry| !(entry.checkout_id == checkout_id && &entry.path == path));
    }

    pub(super) fn clear_pending_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.pending
            .retain(|_, entry| !(entry.checkout_id == checkout_id && prefix.covers(&entry.path)));
        self.pending_pulls
            .retain(|(ck, path)| !(ck == checkout_id && prefix.covers(path)));
    }
}
