use std::path::PathBuf;

use crate::apply::{self, PendingGen};
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};

use super::operations::{InboundBulkFinish, SlaveCompletedInbound};
use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, BulkJobId, FulfillJob, InstallOutcome, Reply,
    SidecarPolicy, Slave, SlaveError, SlaveStep,
};

impl Slave {
    pub fn apply_bulk(&mut self, header: BulkHeader, body: &[u8]) -> Result<Reply, SlaveError> {
        self.begin_apply_bulk(body.len() as u64);
        let transfer_id = header.transfer_id;
        let reply = match self.prepare_apply_bulk(header)? {
            ApplyBulkPlan::Done(reply) => reply,
            ApplyBulkPlan::Reconstruct(job) => {
                let job_id = job.job_id();
                let outcome = match job.run_slice(body) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        self.cancel_apply_job(transfer_id, job_id);
                        return Err(err.into());
                    }
                };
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
            if self.outbound.cancel_inbound_transfer_if_matches(
                key,
                &header.checkout_id,
                &header.path,
            ) {
                return Ok(ApplyBulkPlan::Done(Reply::Send(self.pump_and_report()?)));
            }
            return Ok(ApplyBulkPlan::Done(Reply::Send(Vec::new())));
        }
        let Some(new_kind) = self.outbound.prepare_inbound_bulk(&header) else {
            return Ok(ApplyBulkPlan::Done(self.replay_completed_or_unknown(
                header.transfer_id,
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )));
        };
        let _ = self.checkout_fs(&header.checkout_id)?.ensure_live_root()?;
        let host = self.host_for(&header.checkout_id, &header.path)?;
        let previous = self.meta(&header.checkout_id, &header.path)?;
        let stage_root = self.checkout(&header.checkout_id)?.local.clone();
        let kind_changed = previous.as_ref().is_some_and(|prev| prev.kind() != new_kind);
        let job = ApplyBulkJob::prepare(key, &header, new_kind, stage_root, &host, kind_changed)?;
        let guard = self
            .outbound
            .begin_inbound_job(key)
            .expect("pending inbound entry verified above");
        Ok(ApplyBulkPlan::Reconstruct(job.with_registration(guard)))
    }

    pub fn cancel_apply_job(&mut self, id: TransferId, job_id: BulkJobId) {
        self.outbound.cancel_inbound_job(id, job_id);
    }

    pub fn finish_apply_bulk(&mut self, outcome: ApplyBulkOutcome) -> Result<Reply, SlaveError> {
        match self.outbound.finish_inbound_bulk(outcome) {
            InboundBulkFinish::Commit {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                new,
                sidecar_policy,
                verified,
            } => {
                self.outbound.remove_inbound_pull(&checkout_id, &path);
                self.finish_verified(
                    transfer_id,
                    entry_gen,
                    &checkout_id,
                    path,
                    new,
                    sidecar_policy,
                    verified,
                )
            }
            InboundBulkFinish::NotPending {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } => Ok(self.replay_completed_or_unknown_for_gen(
                transfer_id,
                entry_gen,
                &checkout_id,
                &path,
                want_hash,
            )),
            InboundBulkFinish::Retry(msg) => Ok(Reply::Send(vec![msg])),
            InboundBulkFinish::Failed {
                id,
                checkout_id,
                path,
                failure,
            } => {
                self.outbound.remove_inbound_pull(&checkout_id, &path);
                let mut out = vec![ProtocolMessage::transfer_failed(
                    id,
                    checkout_id,
                    path,
                    failure,
                )];
                out.extend(self.pump_outbound_to_pending()?);
                out.extend(self.maybe_emit_convergence_reports()?);
                Ok(Reply::Send(out))
            }
        }
    }

    fn replay_completed_or_unknown(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Reply {
        if !self.checkouts.contains_key(checkout_id) {
            return Reply::Send(Vec::new());
        }
        Self::completed_inbound_reply(
            transfer_id,
            checkout_id,
            path,
            self.outbound
                .lookup_completed_inbound(transfer_id, checkout_id, path, want_hash),
        )
    }

    fn replay_completed_or_unknown_for_gen(
        &self,
        transfer_id: TransferId,
        entry_gen: PendingGen,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Reply {
        if !self.checkouts.contains_key(checkout_id) {
            return Reply::Send(Vec::new());
        }
        Self::completed_inbound_reply(
            transfer_id,
            checkout_id,
            path,
            self.outbound.lookup_completed_inbound_for_gen(
                transfer_id,
                entry_gen,
                checkout_id,
                path,
                want_hash,
            ),
        )
    }

    fn completed_inbound_reply(
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        recorded: Option<&SlaveCompletedInbound>,
    ) -> Reply {
        match recorded {
            Some(SlaveCompletedInbound::Applied) => Reply::Send(Vec::new()),
            Some(SlaveCompletedInbound::Failed(failure)) => Reply::Send(vec![
                ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    path.clone(),
                    failure.clone(),
                ),
            ]),
            None => Reply::Send(vec![ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                path.clone(),
                TransferFailure::UnknownTransfer,
            )]),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_verified(
        &mut self,
        transfer_id: TransferId,
        entry_gen: PendingGen,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        verified: apply::VerifiedContent,
    ) -> Result<Reply, SlaveError> {
        if self.is_inbound_blocked(checkout_id, &path) {
            return Ok(Reply::Send(self.pump_and_report()?));
        }
        let want_hash = new.content_hash();
        let outcome = self.install_to_checkout(
            checkout_id,
            &path,
            &new,
            apply::LiveSource::Verified(verified),
            sidecar_policy,
        )?;
        self.outbound.record_completed_inbound(
            transfer_id,
            entry_gen,
            checkout_id.to_string(),
            path.clone(),
            want_hash,
            SlaveCompletedInbound::Applied,
        );
        if outcome == InstallOutcome::Applied {
            self.outbound
                .clear_dirty_for_path(checkout_id, &path, new.is_dir());
        }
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
}
