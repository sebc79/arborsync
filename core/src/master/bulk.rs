use std::time::Instant;

use crate::apply;
use crate::bulk_tracker::FinishDecision;
use crate::hash::ContentHash;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::{BulkHeader, ProtocolMessage};

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, FulfillJob, Master, MasterError, MasterStep,
    PendingKey, Reply, SignatureJob, WriteAuthority,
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
            Reply::Send(ProtocolMessage::CasAccept { .. }) => {
                self.status.apply_ok(slave.as_deref());
            }
            Reply::Send(ProtocolMessage::Error { .. }) => {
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
            match self.check_session_path(&peer, &header.checkout_id, &header.path, true) {
                Ok(pair) => pair,
                Err(msg) => return Ok(ApplyBulkPlan::Done(Reply::Send(msg))),
            };
        let key = (peer, header.checkout_id.clone(), header.path.clone());
        let Some(entry) = self.pending.matching_pending(&key, &header) else {
            if let Some(msg) = self.check_steady_write(&session.slave, &checkout, &[&header.path]) {
                return Ok(ApplyBulkPlan::Done(Reply::Send(msg)));
            }
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        };
        let authority = entry.extra.authority.clone();
        let entry_kind = entry.new.kind();
        let kind_changed = entry
            .extra
            .previous
            .as_ref()
            .is_some_and(|prev| prev.kind() != entry_kind);
        if let Err(msg) =
            self.recheck_authority(&session.slave, &checkout, &header.path, &authority)
        {
            self.pending.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(msg)));
        }
        let host = canonical_to_host(&self.central_root, &header.path);
        let job = ApplyBulkJob::prepare(
            key.clone(),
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
        let (key_peer, checkout_id, path) = match &outcome {
            ApplyBulkOutcome::Ready { key, .. } => (key.0, key.1.clone(), key.2.clone()),
            ApplyBulkOutcome::Failed { key, .. } => (key.0, key.1.clone(), key.2.clone()),
        };
        self.active_bulks
            .remove(&(key_peer, checkout_id.clone(), path.clone()));
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(Reply::Send(msg)),
        };
        if key_peer != peer {
            return match outcome {
                ApplyBulkOutcome::Ready { want_hash, .. } => {
                    self.accept_if_live_matches(&checkout_id, &path, want_hash)
                }
                ApplyBulkOutcome::Failed { .. } => Ok(Reply::Send(ProtocolMessage::error(
                    "unknown_transfer",
                    path.as_str(),
                ))),
            };
        }
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                if let Err(msg) = self.recheck_authority(
                    &session.slave,
                    &checkout,
                    &entry.path,
                    &entry.extra.authority,
                ) {
                    return Ok(Reply::Send(msg));
                }
                let live = self.meta(&entry.path)?;
                if let WriteAuthority::SteadyCas { basis } = entry.extra.authority {
                    if let Some(reject) = self.check_cas_replace(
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
                self.inflight
                    .arm(entry.path.clone(), entry.new.inflight_hash());
                let committed = match apply::mutate(&self.central_root, &entry.path, mutation, None)
                {
                    Ok(apply::MutationResult::Applied(committed)) => committed,
                    Ok(apply::MutationResult::Diverged(obs)) => {
                        self.inflight.disarm(&entry.path);
                        return Ok(Reply::Send(ProtocolMessage::CasReject {
                            checkout_id: entry.checkout_id,
                            path: entry.path,
                            current: obs.into_meta(),
                        }));
                    }
                    Err(err) => {
                        self.inflight.disarm(&entry.path);
                        return Err(err.into());
                    }
                };
                let db_res = self
                    .index_ancestors(&entry.path)
                    .and_then(|()| {
                        self.commit(
                            &entry.extra.origin,
                            &entry.path,
                            Some(&entry.new),
                            live.as_ref(),
                        )
                    })
                    .and_then(|()| match &entry.extra.authority {
                        WriteAuthority::Recovery { prefix, .. } => {
                            self.bump_recovery_writes(prefix)
                        }
                        WriteAuthority::SteadyCas { .. } => Ok(()),
                    });
                if let Err(err) = db_res {
                    committed.rollback();
                    self.inflight.disarm(&entry.path);
                    return Err(err);
                }
                Ok(Reply::Send(ProtocolMessage::CasAccept {
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                    file_node: Some(file_node(&entry.new)),
                }))
            }
            FinishDecision::CheckLive { key, want_hash } => {
                self.accept_if_live_matches(&key.1, &key.2, want_hash)
            }
            FinishDecision::Retry(msg) | FinishDecision::Error(msg) => Ok(Reply::Send(msg)),
        }
    }

    fn accept_if_live_matches(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Reply, MasterError> {
        let host = canonical_to_host(&self.central_root, path);
        if apply::content_matches(&host, want_hash).map_err(MasterError::io(&host))? {
            let node = self.meta(path)?.as_ref().map(file_node);
            return Ok(Reply::Send(ProtocolMessage::CasAccept {
                checkout_id: checkout_id.into(),
                path: path.clone(),
                file_node: node,
            }));
        }
        Ok(Reply::Send(ProtocolMessage::error(
            "unknown_transfer",
            path.as_str(),
        )))
    }

    /// Drop in-flight applies for `peer` without touching the roster.
    ///
    /// A replaced session must not call [`Self::disconnect`]: the new task may
    /// already own this peer. The old bulk is dead either way.
    pub fn drop_pending(&mut self, peer: [u8; 32]) {
        self.pending.retain(|(p, _, _), _| *p != peer);
        self.active_bulks.retain(|(p, _, _)| *p != peer);
    }

    pub(super) fn drop_pending_checkout(&mut self, peer: [u8; 32], checkout: &str) {
        self.pending
            .retain(|(p, ck, _), _| !(*p == peer && ck == checkout));
        self.active_bulks
            .retain(|(p, ck, _)| !(*p == peer && ck == checkout));
    }

    pub(super) fn drop_pending_peer_path(&mut self, peer: [u8; 32], path: &CanonicalPath) {
        self.pending
            .retain(|(p, _, pending_path), _| !(*p == peer && pending_path == path));
        self.active_bulks
            .retain(|(p, _, pending_path)| !(*p == peer && pending_path == path));
    }

    pub(super) fn drop_pending_peer_checkout_under(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        prefix: &CanonicalPath,
    ) {
        self.pending
            .retain(|(p, ck, pending_path), _| !(*p == peer && ck == checkout && prefix.covers(pending_path)));
        self.active_bulks
            .retain(|(p, ck, pending_path)| !(*p == peer && ck == checkout && prefix.covers(pending_path)));
    }

    pub(super) fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.pending
            .retain(|(_, _, pending_path), _| !prefix.covers(pending_path));
        self.active_bulks
            .retain(|(_, _, pending_path)| !prefix.covers(pending_path));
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
            .cloned()
            .collect();
        let mut jobs = Vec::with_capacity(due.len());
        for key in due {
            let Some(row) = self.pending.get_mut(&key) else {
                continue;
            };
            row.asked_at = now;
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
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    want_hash,
                    signature: Vec::new(),
                },
            );
            jobs.push(SignatureJob {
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
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<MasterStep, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, true) {
            return Ok(MasterStep::Reply(Reply::Send(msg)));
        }
        Ok(MasterStep::FulfillBulk(FulfillJob {
            host: canonical_to_host(&self.central_root, &path),
            checkout_id,
            path,
            want_hash,
            signature,
        }))
    }
}
