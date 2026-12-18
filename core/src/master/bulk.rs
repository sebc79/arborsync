use std::time::Instant;

use crate::apply::{self, PendingGen};
use crate::bulk_tracker::{FinishDecision, PendingEntry};
use crate::hash::ContentHash;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, BulkJobId, FulfillJob, Master, MasterError,
    MasterPendingMeta, MasterStep, PendingKey, Reply, SignatureJob, WriteAuthority,
};

impl Master {
    pub fn apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
        body: &[u8],
    ) -> Result<Reply, MasterError> {
        self.begin_apply_bulk(peer, body.len() as u64);
        let transfer_id = header.transfer_id;
        let reply = match self.prepare_apply_bulk(peer, header)? {
            ApplyBulkPlan::Done(reply) => reply,
            ApplyBulkPlan::Reconstruct(job) => {
                let job_id = job.job_id();
                let outcome = match job.run_slice(body) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        self.cancel_apply_job(&(peer, transfer_id), job_id);
                        return Err(err.into());
                    }
                };
                self.finish_apply_bulk(peer, outcome)?
            }
        };
        self.end_apply_bulk(peer, &reply);
        Ok(reply)
    }

    pub fn begin_apply_bulk(&mut self, peer: [u8; 32], bytes: u64) {
        let slave = self.status_slave(&peer);
        self.status.bulk_in(slave.as_deref(), bytes);
    }

    pub fn end_apply_bulk(&mut self, peer: [u8; 32], reply: &Reply) {
        let slave = self.status_slave(&peer);
        match reply {
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Accepted(_),
                ..
            })) => {
                self.status.apply_ok(slave.as_deref());
            }
            Reply::Send(
                ProtocolMessage::Error { .. }
                | ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Failed(_),
                    ..
                }),
            ) => {
                self.status.apply_fail(slave.as_deref());
            }
            _ => {}
        }
        self.record_reply(slave.as_deref(), reply);
    }

    /// Validate the session ACL and pending apply under the mutex. A delta
    /// snapshots the live file into `.arborsync-tmp`; a whole body is streamed
    /// later, off this lock.
    pub fn prepare_apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
    ) -> Result<ApplyBulkPlan, MasterError> {
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &header.checkout_id, &header.path, true) {
                Ok(pair) => pair,
                Err(failure) => {
                    return Ok(ApplyBulkPlan::Done(Reply::Send(
                        ProtocolMessage::transfer_failed(
                            header.transfer_id,
                            header.checkout_id,
                            header.path,
                            failure,
                        ),
                    )));
                }
            };
        let key = (peer, header.transfer_id);
        let Some(entry) = self.pending.matching_pending(&key, &header) else {
            if !header.transfer_id.is_none() {
                if let Some(recorded) = self.completed_transfers.lookup(
                    &key,
                    &header.checkout_id,
                    &header.path,
                    header.want_hash,
                ) {
                    return Ok(ApplyBulkPlan::Done(Reply::Send(
                        ProtocolMessage::TransferResult(recorded.clone()),
                    )));
                }
            }
            if let Some(failure) =
                self.check_steady_write_failure(&session.slave, &checkout, &[&header.path])
            {
                return Ok(ApplyBulkPlan::Done(Reply::Send(
                    ProtocolMessage::transfer_failed(
                        header.transfer_id,
                        header.checkout_id,
                        header.path,
                        failure,
                    ),
                )));
            }
            return Ok(ApplyBulkPlan::Done(Reply::Send(
                ProtocolMessage::transfer_failed(
                    header.transfer_id,
                    header.checkout_id,
                    header.path,
                    TransferFailure::UnknownTransfer,
                ),
            )));
        };
        let reply_id = entry.extra.reply_id;
        let authority = entry.extra.authority.clone();
        let entry_kind = entry.new.kind();
        let kind_changed = entry
            .extra
            .previous
            .as_ref()
            .is_some_and(|prev| prev.kind() != entry_kind);
        if let Err(failure) =
            self.recheck_authority_failure(&session.slave, &checkout, &header.path, &authority)
        {
            let removed = self
                .pending
                .remove(&key)
                .expect("pending entry verified above");
            let result = TransferResult {
                id: reply_id,
                checkout_id: header.checkout_id,
                path: header.path,
                outcome: TransferOutcome::Failed(failure),
            };
            self.record_completed_transfer(
                peer,
                header.transfer_id,
                removed.entry_gen,
                header.want_hash,
                &result,
            );
            return Ok(ApplyBulkPlan::Done(Reply::Send(
                ProtocolMessage::TransferResult(result),
            )));
        }
        let host = canonical_to_host(&self.central_root, &header.path);
        let job = ApplyBulkJob::prepare(
            key,
            &header,
            entry_kind,
            self.central_root.clone(),
            &host,
            kind_changed,
        )?;
        let guard = self
            .pending
            .begin_job(&key)
            .expect("pending entry verified above");
        Ok(ApplyBulkPlan::Reconstruct(job.with_registration(guard)))
    }

    pub fn cancel_apply_job(&mut self, key: &PendingKey, job_id: BulkJobId) {
        self.pending.cancel_job(key, job_id);
    }

    pub fn finish_apply_bulk(
        &mut self,
        peer: [u8; 32],
        outcome: ApplyBulkOutcome,
    ) -> Result<Reply, MasterError> {
        let key = *outcome.key();
        let transfer_id = outcome.transfer_id();
        let checkout_id = outcome.checkout_id().to_owned();
        let path = outcome.path().clone();
        let key_peer = key.0;
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &checkout_id, &path, true) {
                Ok(pair) => pair,
                Err(failure) => {
                    return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        failure,
                    )));
                }
            };
        if key_peer != peer {
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                path,
                TransferFailure::UnknownTransfer,
            )));
        }
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let reply_id = entry.extra.reply_id;
                let entry_gen = entry.entry_gen;
                let entry_hash = entry.new.content_hash();
                if let Err(failure) = self.recheck_authority_failure(
                    &session.slave,
                    &checkout,
                    &entry.path,
                    &entry.extra.authority,
                ) {
                    let result = TransferResult {
                        id: reply_id,
                        checkout_id: entry.checkout_id,
                        path: entry.path,
                        outcome: TransferOutcome::Failed(failure),
                    };
                    self.record_completed_transfer(
                        peer,
                        entry.transfer_id,
                        entry_gen,
                        entry_hash,
                        &result,
                    );
                    return Ok(Reply::Send(ProtocolMessage::TransferResult(result)));
                }
                let live = self.meta(&entry.path)?;
                if let WriteAuthority::SteadyCas { basis } = entry.extra.authority {
                    if let Some(result) = self.check_cas_replace(
                        reply_id,
                        &entry.checkout_id,
                        &entry.path,
                        live.as_ref(),
                        basis,
                        entry.new.kind(),
                    )? {
                        self.record_completed_transfer(
                            peer,
                            entry.transfer_id,
                            entry_gen,
                            entry_hash,
                            &result,
                        );
                        return Ok(Reply::Send(ProtocolMessage::TransferResult(result)));
                    }
                }
                let prepared = apply::PreparedEntry::from_source(
                    entry.new.clone(),
                    apply::LiveSource::Verified(verified),
                );
                let mutation = match &entry.extra.authority {
                    WriteAuthority::SteadyCas { basis: None } => apply::Mutation::Create(prepared),
                    WriteAuthority::SteadyCas { basis: Some(_) } => apply::Mutation::Replace {
                        expected: apply::ExpectedEntry::from_meta(
                            live.as_ref()
                                .expect("SteadyCas replace has indexed live"),
                        ),
                        new: prepared,
                    },
                    WriteAuthority::Recovery { .. } => apply::Mutation::ForceInstall(prepared),
                };
                let disposition = match &entry.extra.authority {
                    WriteAuthority::SteadyCas { .. } => apply::DisplacedDisposition::RestoreIfMissing,
                    WriteAuthority::Recovery { .. } => apply::DisplacedDisposition::DisposableTrash,
                };
                let wrote_intent =
                    self.persist_recovery_intent_if_clean(&entry.extra.authority, &entry.path)?;
                let target = self.central_fs().target(&entry.path)?;
                let validated = match apply::PreparedMutation::execute(
                    &target,
                    mutation,
                    disposition,
                    None,
                )? {
                    apply::TxOutcome::Ready(validated) => validated,
                    apply::TxOutcome::Diverged(obs) => {
                        self.clear_recovery_intent_if_clean(&entry.extra.authority, wrote_intent)?;
                        self.note_central_change(&entry.path);
                        let result = TransferResult {
                            id: reply_id,
                            checkout_id: entry.checkout_id,
                            path: entry.path,
                            outcome: TransferOutcome::Rejected(obs.into_meta()),
                        };
                        self.record_completed_transfer(
                            peer,
                            entry.transfer_id,
                            entry_gen,
                            entry_hash,
                            &result,
                        );
                        return Ok(Reply::Send(ProtocolMessage::TransferResult(result)));
                    }
                };
                match self.commit_applied_write(
                    validated,
                    &entry.extra.origin,
                    &entry.path,
                    &entry.new,
                    live.as_ref(),
                    &entry.extra.authority,
                )? {
                    Some(committed) => {
                        let result = TransferResult {
                            id: reply_id,
                            checkout_id: entry.checkout_id,
                            path: entry.path,
                            outcome: TransferOutcome::Accepted(Some(file_node(&entry.new))),
                        };
                        self.record_completed_transfer(
                            peer,
                            entry.transfer_id,
                            entry_gen,
                            entry_hash,
                            &result,
                        );
                        committed.reclaim_with_store(&self.store)?;
                        Ok(Reply::Send(ProtocolMessage::TransferResult(result)))
                    }
                    None => {
                        self.clear_recovery_intent_if_clean(&entry.extra.authority, wrote_intent)?;
                        let outcome = match &entry.extra.authority {
                            WriteAuthority::SteadyCas { .. } => {
                                let observed = self.observe_central_for_reject(&entry.path)?;
                                TransferOutcome::Rejected(observed)
                            }
                            WriteAuthority::Recovery { .. } => {
                                TransferOutcome::Failed(TransferFailure::Other {
                                    code: "concurrent_change".into(),
                                    message: "central target changed concurrently before commit"
                                        .into(),
                                })
                            }
                        };
                        let result = TransferResult {
                            id: reply_id,
                            checkout_id: entry.checkout_id,
                            path: entry.path,
                            outcome,
                        };
                        self.record_completed_transfer(
                            peer,
                            entry.transfer_id,
                            entry_gen,
                            entry_hash,
                            &result,
                        );
                        Ok(Reply::Send(ProtocolMessage::TransferResult(result)))
                    }
                }
            }
            FinishDecision::NotPending {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            } => Ok(self.replay_completed_or_unknown_for_gen(
                peer,
                transfer_id,
                entry_gen,
                &checkout_id,
                &path,
                want_hash,
            )),
            FinishDecision::Retry(msg) => Ok(Reply::Send(msg)),
            FinishDecision::Failed { entry, failure } => {
                let result = TransferResult {
                    id: entry.extra.reply_id,
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                    outcome: TransferOutcome::Failed(failure),
                };
                self.record_completed_transfer(
                    peer,
                    entry.transfer_id,
                    entry.entry_gen,
                    entry.new.content_hash(),
                    &result,
                );
                Ok(Reply::Send(ProtocolMessage::TransferResult(result)))
            }
        }
    }

    fn record_completed_transfer(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        entry_gen: PendingGen,
        want_hash: ContentHash,
        result: &TransferResult,
    ) {
        if !transfer_id.is_none() {
            self.completed_transfers.record(
                (peer, transfer_id),
                entry_gen,
                result.checkout_id.clone(),
                result.path.clone(),
                want_hash,
                result.clone(),
            );
        }
    }

    fn replay_completed_or_unknown_for_gen(
        &self,
        peer: [u8; 32],
        transfer_id: TransferId,
        entry_gen: PendingGen,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Reply {
        if !transfer_id.is_none() {
            if let Some(recorded) = self.completed_transfers.lookup_for_gen(
                &(peer, transfer_id),
                entry_gen,
                checkout_id,
                path,
                want_hash,
            ) {
                return Reply::Send(ProtocolMessage::TransferResult(recorded.clone()));
            }
        }
        Reply::Send(ProtocolMessage::transfer_failed(
            transfer_id,
            checkout_id,
            path.clone(),
            TransferFailure::UnknownTransfer,
        ))
    }

    pub(super) fn retain_pending(
        &mut self,
        keep: impl FnMut(&PendingKey, &PendingEntry<MasterPendingMeta>) -> bool,
    ) {
        self.pending.retain(keep);
    }

    /// Drop in-flight applies for `peer` without touching the roster.
    ///
    /// A replaced session must not call [`Self::disconnect`]: the new task may
    /// already own this peer. The old bulk is dead either way.
    pub fn drop_pending(&mut self, peer: [u8; 32]) {
        self.pending.remove_by_scope(&peer);
        self.completed_transfers.clear_scope(&peer);
    }

    pub(super) fn drop_pending_checkout(&mut self, peer: [u8; 32], checkout: &str) {
        self.pending.remove_by_checkout(&peer, checkout);
        self.completed_transfers.clear_checkout(&peer, checkout);
    }

    pub(super) fn drop_pending_peer_checkout_path(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        path: &CanonicalPath,
    ) {
        self.pending.remove_by_slot(&peer, checkout, path);
    }

    pub(super) fn drop_pending_peer_checkout_under(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        prefix: &CanonicalPath,
    ) {
        self.pending
            .remove_by_checkout_under(&peer, checkout, prefix);
    }

    pub(super) fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.pending.remove_by_prefix(prefix);
    }

    #[cfg(test)]
    pub(crate) fn assert_pending_invariants(&self) {
        self.pending.assert_index_invariants();
        self.completed_transfers.assert_invariants();
    }

    /// Plan off-lock `SignatureRequest` re-asks for pending origin-bytes rows
    /// that have no active bulk stream in flight and have waited at least one
    /// re-ask interval. Pure protocol-level liveness: independent of telemetry.
    pub fn plan_reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<SignatureJob> {
        let Some(slave) = self.roster.slave_of(&peer).cloned() else {
            return Vec::new();
        };
        if self.pending.len_for_scope(&peer) == 0 {
            return Vec::new();
        }
        let gap = self.reask_interval();
        let peer_keys: Vec<PendingKey> = self.pending.keys_for_scope(&peer).copied().collect();
        let mut due = Vec::new();
        for key in peer_keys {
            self.pending.prune_dead_jobs(&key);
            if !self.pending.has_active_jobs(&key)
                && self
                    .pending
                    .get(&key)
                    .is_some_and(|row| now.saturating_duration_since(row.asked_at) >= gap)
            {
                due.push(key);
            }
        }
        let mut jobs = Vec::with_capacity(due.len());
        for key in due {
            let Some(row) = self.pending.touch_asked_at(&key, now) else {
                continue;
            };
            let transfer_id = row.transfer_id;
            let kind = row.new.kind();
            let want_hash = row.new.content_hash();
            let checkout_id = row.checkout_id.clone();
            let path = row.path.clone();
            let skip_live = row
                .extra
                .previous
                .as_ref()
                .is_some_and(|live| live.kind() != kind);
            let host = canonical_to_host(&self.central_root, &path);
            self.status.outbound(
                Some(slave.as_str()),
                &ProtocolMessage::SignatureRequest {
                    transfer_id,
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    want_hash,
                    signature: Vec::new(),
                },
            );
            jobs.push(SignatureJob {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                kind,
                host,
                skip_live,
            });
        }
        if !jobs.is_empty() {
            log::warn!("reask idle origin_bytes slave={} count={}", slave.as_str(), jobs.len());
        }
        jobs
    }

    /// Re-send `SignatureRequest`s for pending origin-bytes rows that have no
    /// active bulk stream in flight and have waited at least one re-ask interval.
    pub fn reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<ProtocolMessage> {
        self.plan_reask_idle(peer, now)
            .into_iter()
            .map(SignatureJob::build)
            .collect()
    }

    pub(super) fn on_signature_request(
        &self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<MasterStep, MasterError> {
        if let Err(failure) = self.check_session_path_failure(&peer, &checkout_id, &path, true) {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::transfer_failed(transfer_id, checkout_id, path, failure),
            )));
        }
        let size = self.meta(&path)?.map(|m| m.size());
        Ok(MasterStep::FulfillBulk {
            job: FulfillJob {
                transfer_id,
                host: canonical_to_host(&self.central_root, &path),
                checkout_id,
                path,
                want_hash,
                signature,
            },
            size,
        })
    }
}
