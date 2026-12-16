use std::time::Instant;

use crate::apply;
use crate::bulk_tracker::{FinishDecision, PendingEntry};
use crate::hash::ContentHash;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
};

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, FulfillJob, Master, MasterError,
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
        let reply = match self.prepare_apply_bulk(peer, header)? {
            ApplyBulkPlan::Done(reply) => reply,
            ApplyBulkPlan::Reconstruct(job) => {
                let outcome = job.run_slice(body)?;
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
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                header.transfer_id,
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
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
            self.pending.remove(&key);
            self.active_bulks.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(
                ProtocolMessage::transfer_failed(
                    reply_id,
                    header.checkout_id,
                    header.path,
                    failure,
                ),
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
        self.active_bulks.insert(key, header.path);
        Ok(ApplyBulkPlan::Reconstruct(job))
    }

    pub fn cancel_apply_bulk(&mut self, key: &PendingKey) {
        self.active_bulks.remove(key);
    }

    pub fn finish_apply_bulk(
        &mut self,
        peer: [u8; 32],
        outcome: ApplyBulkOutcome,
    ) -> Result<Reply, MasterError> {
        let (key, transfer_id, checkout_id, path, want_hash) = match &outcome {
            ApplyBulkOutcome::Ready {
                key,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            }
            | ApplyBulkOutcome::Failed {
                key,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } => (*key, *transfer_id, checkout_id.clone(), path.clone(), *want_hash),
        };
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
            return match outcome {
                ApplyBulkOutcome::Ready { want_hash, .. } => {
                    self.accept_if_live_matches(transfer_id, &checkout_id, &path, want_hash)
                }
                ApplyBulkOutcome::Failed { .. } => Ok(Reply::Send(
                    ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        path,
                        TransferFailure::UnknownTransfer,
                    ),
                )),
            };
        }
        let matched_reply_id = self
            .pending
            .get(&key)
            .filter(|entry| {
                entry.transfer_id == transfer_id
                    && entry.checkout_id == checkout_id
                    && entry.path == path
                    && entry.new.content_hash() == want_hash
            })
            .map(|entry| entry.extra.reply_id);
        if matched_reply_id.is_some() {
            self.active_bulks.remove(&key);
        }
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let reply_id = entry.extra.reply_id;
                if let Err(failure) = self.recheck_authority_failure(
                    &session.slave,
                    &checkout,
                    &entry.path,
                    &entry.extra.authority,
                ) {
                    return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                        reply_id,
                        entry.checkout_id,
                        entry.path,
                        failure,
                    )));
                }
                let live = self.meta(&entry.path)?;
                if let WriteAuthority::SteadyCas { basis } = entry.extra.authority {
                    if let Some(reject) = self.check_cas_replace(
                        reply_id,
                        &entry.checkout_id,
                        &entry.path,
                        live.as_ref(),
                        basis,
                        entry.new.kind(),
                    )? {
                        return Ok(Reply::Send(reject));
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
                let validated = match apply::PreparedMutation::execute(
                    &self.central_root,
                    &entry.path,
                    mutation,
                    disposition,
                    None,
                )? {
                    apply::TxOutcome::Ready(validated) => validated,
                    apply::TxOutcome::Diverged(obs) => {
                        self.clear_recovery_intent_if_clean(&entry.extra.authority, wrote_intent)?;
                        self.note_central_change(&entry.path);
                        return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                            reply_id,
                            entry.checkout_id,
                            entry.path,
                            obs.into_meta(),
                        )));
                    }
                };
                if let Err(err) = self.commit_applied_write(
                    &entry.extra.origin,
                    &entry.path,
                    &entry.new,
                    live.as_ref(),
                    &entry.extra.authority,
                    validated.mutation_id(),
                ) {
                    if let Err(rb_err) = validated.rollback() {
                        log::error!("master bulk write rollback failed after {err}: {rb_err}");
                    }
                    return Err(err);
                }
                validated.commit().reclaim_with_store(&self.store)?;
                Ok(Reply::Send(ProtocolMessage::transfer_accepted(
                    reply_id,
                    entry.checkout_id,
                    entry.path,
                    Some(file_node(&entry.new)),
                )))
            }
            FinishDecision::CheckLive {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            } => self.accept_if_live_matches(transfer_id, &checkout_id, &path, want_hash),
            FinishDecision::Retry(msg) => Ok(Reply::Send(msg)),
            FinishDecision::Failed {
                id,
                checkout_id,
                path,
                failure,
            } => Ok(Reply::Send(ProtocolMessage::transfer_failed(
                matched_reply_id.unwrap_or(id),
                checkout_id,
                path,
                failure,
            ))),
        }
    }

    fn accept_if_live_matches(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Reply, MasterError> {
        let host = canonical_to_host(&self.central_root, path);
        if apply::content_matches(&host, want_hash).map_err(MasterError::io(&host))? {
            let node = self.meta(path)?.as_ref().map(file_node);
            return Ok(Reply::Send(ProtocolMessage::transfer_accepted(
                transfer_id,
                checkout_id,
                path.clone(),
                node,
            )));
        }
        Ok(Reply::Send(ProtocolMessage::transfer_failed(
            transfer_id,
            checkout_id,
            path.clone(),
            TransferFailure::UnknownTransfer,
        )))
    }

    pub(super) fn retain_pending(
        &mut self,
        keep: impl FnMut(&PendingKey, &PendingEntry<MasterPendingMeta>) -> bool,
    ) {
        for key in self.pending.retain(keep) {
            self.active_bulks.remove(&key);
        }
    }

    /// Drop in-flight applies for `peer` without touching the roster.
    ///
    /// A replaced session must not call [`Self::disconnect`]: the new task may
    /// already own this peer. The old bulk is dead either way.
    pub fn drop_pending(&mut self, peer: [u8; 32]) {
        for key in self.pending.remove_by_scope(&peer) {
            self.active_bulks.remove(&key);
        }
    }

    pub(super) fn drop_pending_checkout(&mut self, peer: [u8; 32], checkout: &str) {
        for (key, _) in self.pending.remove_by_checkout(&peer, checkout) {
            self.active_bulks.remove(&key);
        }
    }

    pub(super) fn drop_pending_peer_checkout_path(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        path: &CanonicalPath,
    ) {
        for key in self.pending.remove_by_slot(&peer, checkout, path) {
            self.active_bulks.remove(&key);
        }
    }

    pub(super) fn drop_pending_peer_checkout_under(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        prefix: &CanonicalPath,
    ) {
        for (key, _) in self
            .pending
            .remove_by_checkout_under(&peer, checkout, prefix)
        {
            self.active_bulks.remove(&key);
        }
    }

    pub(super) fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.retain_pending(|_, entry| !prefix.covers(&entry.path));
    }

    #[cfg(test)]
    pub(crate) fn assert_pending_invariants(&self) {
        self.pending.assert_index_invariants();
        for (key, path) in &self.active_bulks {
            let entry = self
                .pending
                .get(key)
                .unwrap_or_else(|| panic!("active_bulks key {key:?} missing from pending"));
            assert_eq!(
                &entry.path, path,
                "active_bulks path diverged from pending for {key:?}"
            );
        }
    }

    /// Plan off-lock `SignatureRequest` re-asks for pending origin-bytes rows
    /// that have no active bulk stream in flight and have waited at least one
    /// re-ask interval. Pure protocol-level liveness: independent of telemetry.
    pub fn plan_reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<SignatureJob> {
        let Some(slave) = self.roster.slave_of(&peer).cloned() else {
            return Vec::new();
        };
        let gap = self.reask_interval();
        let due: Vec<PendingKey> = self
            .pending
            .keys_for_scope(&peer)
            .filter(|&key| {
                self.pending.get(key).is_some_and(|row| {
                    !self.active_bulks.contains_key(key)
                        && now.saturating_duration_since(row.asked_at) >= gap
                })
            })
            .copied()
            .collect();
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
        Ok(MasterStep::FulfillBulk(FulfillJob {
            transfer_id,
            host: canonical_to_host(&self.central_root, &path),
            checkout_id,
            path,
            want_hash,
            signature,
        }))
    }
}
