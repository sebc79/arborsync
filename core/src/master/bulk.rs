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
        let (_session, _checkout) =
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
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                header.transfer_id,
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        };
        let entry_kind = entry.new.kind();
        let kind_changed = entry
            .extra
            .previous
            .as_ref()
            .is_some_and(|prev| prev.kind() != entry_kind);
        let host = canonical_to_host(&self.central_root, &header.path);
        let job = ApplyBulkJob::prepare(
            key,
            &header,
            entry_kind,
            self.central_root.clone(),
            &host,
            kind_changed,
        )?;
        self.active_bulks.insert(key);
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
        self.active_bulks.remove(&key);
        let (_session, _checkout) =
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
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let reply_id = entry.extra.reply_id;
                if let Some(existing) = self.find_case_collision(&entry.path, None)? {
                    return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                        reply_id,
                        entry.checkout_id,
                        entry.path,
                        TransferFailure::CaseCollision {
                            existing: existing.as_str().into(),
                        },
                    )));
                }
                let live = self.meta(&entry.path)?;
                let mut target = entry.new.clone();
                let mut meta_only = false;
                if let WriteAuthority::SteadyCas {
                    basis,
                    basis_meta,
                    base_seq,
                } = &entry.extra.authority
                {
                    if live.as_ref() == Some(&entry.extra.announced) {
                        let live_seq = self
                            .store
                            .entry_seq(&entry.path)
                            .map_err(MasterError::index)?
                            .unwrap_or(0);
                        return Ok(Self::accept_announce_reply(
                            reply_id,
                            entry.checkout_id,
                            entry.path,
                            &entry.extra.announced,
                            &entry.extra.announced,
                            live_seq,
                        ));
                    }
                    let seq_matched = base_seq.is_some()
                        && live.is_some()
                        && self
                            .store
                            .entry_seq(&entry.path)
                            .map_err(MasterError::index)?
                            == *base_seq;
                    let (merged, needs_content) = if seq_matched {
                        let same_content = live.as_ref().is_some_and(|l| {
                            l.kind() == entry.extra.announced.kind()
                                && l.content() == entry.extra.announced.content()
                        });
                        (entry.extra.announced.clone(), !same_content)
                    } else {
                        match self.check_cas_merge(
                            reply_id,
                            &entry.checkout_id,
                            &entry.path,
                            live.as_ref(),
                            *basis,
                            basis_meta.as_ref(),
                            &entry.extra.announced,
                        )? {
                            Ok(pair) => pair,
                            Err(reject) => return Ok(Reply::Send(reject)),
                        }
                    };
                    target = merged;
                    if !needs_content {
                        if live.as_ref() == Some(&target) {
                            let live_seq = self
                                .store
                                .entry_seq(&entry.path)
                                .map_err(MasterError::index)?
                                .unwrap_or(0);
                            return Ok(Self::accept_announce_reply(
                                reply_id,
                                entry.checkout_id,
                                entry.path,
                                &target,
                                &entry.extra.announced,
                                live_seq,
                            ));
                        }
                        meta_only = true;
                    }
                }
                let mutation = if meta_only {
                    apply::Mutation::ForceInstall(apply::PreparedEntry::MetaOnly(target.clone()))
                } else {
                    let prepared = apply::PreparedEntry::from_source(
                        target.clone(),
                        apply::LiveSource::Verified(verified),
                    );
                    match &entry.extra.authority {
                        WriteAuthority::SteadyCas { basis: None, .. } => {
                            apply::Mutation::Create(prepared)
                        }
                        WriteAuthority::SteadyCas { basis: Some(_), .. } => {
                            apply::Mutation::Replace {
                                expected: apply::ExpectedEntry::from_meta(
                                    live.as_ref()
                                        .expect("SteadyCas replace has indexed live"),
                                ),
                                new: prepared,
                            }
                        }
                        WriteAuthority::Authoritative => apply::Mutation::ForceInstall(prepared),
                    }
                };
                let committed =
                    match apply::mutate(&self.central_root, &entry.path, mutation, None)? {
                        apply::MutationResult::Applied(committed) => committed,
                        apply::MutationResult::Diverged(obs) => {
                            return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                                reply_id,
                                entry.checkout_id,
                                entry.path,
                                obs.into_meta(),
                            )));
                        }
                    };
                let seq = match self.commit_applied_write(&entry.extra.origin, &entry.path, &target) {
                    Ok(seq) => seq,
                    Err(err) => {
                        committed.rollback();
                        return Err(err);
                    }
                };
                Ok(Self::accept_announce_reply(
                    reply_id,
                    entry.checkout_id,
                    entry.path,
                    &target,
                    &entry.extra.announced,
                    seq,
                ))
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
            let live_seq = self
                .store
                .entry_seq(path)
                .map_err(MasterError::index)?
                .unwrap_or(0);
            return Ok(Reply::Send(ProtocolMessage::transfer_accepted_seq(
                transfer_id,
                checkout_id,
                path.clone(),
                node,
                live_seq,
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
        mut keep: impl FnMut(&PendingKey, &mut PendingEntry<MasterPendingMeta>) -> bool,
    ) {
        let active = &mut self.active_bulks;
        self.pending.retain(|key, entry| {
            let kept = keep(key, entry);
            if !kept {
                active.remove(key);
            }
            kept
        });
    }

    /// Drop in-flight applies for `peer` without touching the roster.
    ///
    /// A replaced session must not call [`Self::disconnect`]: the new task may
    /// already own this peer. The old bulk is dead either way.
    pub fn drop_pending(&mut self, peer: [u8; 32]) {
        self.pending.retain(|(p, _), _| *p != peer);
        self.active_bulks.retain(|(p, _)| *p != peer);
    }

    pub(super) fn drop_pending_checkout(&mut self, peer: [u8; 32], checkout: &str) {
        self.retain_pending(|(p, _), entry| !(*p == peer && entry.checkout_id == checkout));
    }

    pub(super) fn drop_pending_peer_checkout_path(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        path: &CanonicalPath,
    ) {
        self.retain_pending(|(p, _), entry| {
            !(*p == peer && entry.checkout_id == checkout && &entry.path == path)
        });
    }

    pub(super) fn drop_pending_peer_checkout_under(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        prefix: &CanonicalPath,
    ) {
        self.retain_pending(|(p, _), entry| {
            !(*p == peer && entry.checkout_id == checkout && prefix.covers(&entry.path))
        });
    }

    pub(super) fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.retain_pending(|_, entry| !prefix.covers(&entry.path));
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
            .keys()
            .filter(|&key| {
                self.pending.get(key).is_some_and(|row| {
                    key.0 == peer
                        && !self.active_bulks.contains(key)
                        && now.saturating_duration_since(row.asked_at) >= gap
                })
            })
            .copied()
            .collect();
        let mut jobs = Vec::with_capacity(due.len());
        for key in due {
            let Some(row) = self.pending.get_mut(&key) else {
                continue;
            };
            row.asked_at = now;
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
