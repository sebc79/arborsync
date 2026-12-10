use std::time::Instant;

use crate::apply::{self, ContentHook};
use crate::bulk_tracker::FinishDecision;
use crate::hash::ContentHash;
use crate::merkle::file_node;
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::{BulkHeader, ProtocolMessage};
use crate::transfer;

use super::{
    ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, FulfillPlan, Master, MasterError, PendingKey,
    PreparedFulfill, Reply, SignatureJob,
};

impl FulfillPlan {
    pub fn run(self) -> Result<Reply, MasterError> {
        match self {
            Self::Send(msg) => Ok(Reply::Send(msg)),
            Self::BulkHost {
                host,
                checkout_id,
                path,
                want_hash,
                signature,
            } => match transfer::fulfill_host(checkout_id, path, want_hash, &signature, &host)
                .map_err(MasterError::io(&host))?
            {
                transfer::FulfillOutcome::Bulk(xfer) => Ok(Reply::Bulk(xfer)),
                transfer::FulfillOutcome::Control(msg) => Ok(Reply::Send(msg)),
            },
        }
    }

    /// Prepare a streaming bulk send without loading a whole regular file into
    /// RAM. Intended to run on a blocking thread off the engine mutex.
    pub fn prepare_stream(self) -> Result<PreparedFulfill, MasterError> {
        match self {
            Self::Send(msg) => Ok(PreparedFulfill::Control(msg)),
            Self::BulkHost {
                host,
                checkout_id,
                path,
                want_hash,
                signature,
            } => transfer::prepare_fulfill_host(checkout_id, path, want_hash, &signature, &host)
                .map_err(MasterError::io(&host)),
        }
    }
}

impl<C: ContentHook> Master<C> {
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
        if self.overlaps_wipe(&header.path) {
            self.pending.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::error(
                "wiping",
                header.path.as_str(),
            ))));
        }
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
        let recovery_epoch = entry.extra.recovery_epoch.clone();
        let entry_kind = entry.new.kind;
        let kind_changed = entry
            .extra
            .previous
            .as_ref()
            .is_some_and(|prev| prev.kind != entry_kind);
        if let Some((_, epoch_id)) = recovery_epoch {
            if let Err(msg) =
                self.check_recovery_source_write(&session.slave, &checkout, epoch_id, &header.path)
            {
                self.pending.remove(&key);
                return Ok(ApplyBulkPlan::Done(Reply::Send(msg)));
            }
        } else if let Some(msg) =
            self.check_steady_write(&session.slave, &checkout, &[&header.path])
        {
            self.pending.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(msg)));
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
        Ok(ApplyBulkPlan::Reconstruct(job))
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
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(Reply::Send(msg)),
        };
        if self.overlaps_wipe(&path) {
            self.pending.remove(&(key_peer, checkout_id, path.clone()));
            return Ok(Reply::Send(ProtocolMessage::error("wiping", path.as_str())));
        }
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
                let recovery_prefix =
                    if let Some((ref prefix, epoch_id)) = entry.extra.recovery_epoch {
                        if let Err(msg) = self.check_recovery_source_write(
                            &session.slave,
                            &checkout,
                            epoch_id,
                            &entry.path,
                        ) {
                            return Ok(Reply::Send(msg));
                        }
                        Some(prefix.clone())
                    } else {
                        if let Some(msg) =
                            self.check_steady_write(&session.slave, &checkout, &[&entry.path])
                        {
                            return Ok(Reply::Send(msg));
                        }
                        None
                    };
                let live = self.meta(&entry.path)?;
                if recovery_prefix.is_none() {
                    if let Some(reject) = self.check_cas_replace(
                        &entry.checkout_id,
                        &entry.path,
                        live.as_ref(),
                        entry.extra.basis,
                        entry.new.kind,
                    )? {
                        return Ok(Reply::Send(reject));
                    }
                }
                self.publish_with(&entry.path, &entry.new, |root| {
                    apply::install_verified(
                        root,
                        &entry.path,
                        &entry.new,
                        live.as_ref(),
                        verified,
                    )
                })?;
                self.commit(
                    &entry.extra.origin,
                    &entry.path,
                    Some(&entry.new),
                    live.as_ref(),
                )?;
                if let Some(prefix) = recovery_prefix {
                    self.bump_recovery_writes(&prefix)?;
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
    }

    pub(super) fn drop_pending_checkout(&mut self, peer: [u8; 32], checkout: &str) {
        self.pending
            .retain(|(p, ck, _), _| !(*p == peer && ck == checkout));
    }

    pub(super) fn drop_pending_peer_path(&mut self, peer: [u8; 32], path: &CanonicalPath) {
        self.pending
            .retain(|(p, _, pending_path), _| !(*p == peer && pending_path == path));
    }

    pub(super) fn drop_pending_peer_checkout_under(
        &mut self,
        peer: [u8; 32],
        checkout: &str,
        prefix: &CanonicalPath,
    ) {
        self.pending
            .retain(|(p, ck, pending_path), _| !(*p == peer && ck == checkout && prefix.covers(pending_path)));
    }

    pub(super) fn drop_pending_under(&mut self, prefix: &CanonicalPath) {
        self.pending
            .retain(|(_, _, pending_path), _| !prefix.covers(pending_path));
    }

    /// Plan off-lock `SignatureRequest` re-asks when this peer's gauge is fresh,
    /// idle, and the origin-bytes row is older than one status interval.
    pub fn plan_reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<SignatureJob> {
        let Some(slave) = self.live_slave_id(&peer) else {
            return Vec::new();
        };
        let interval = self.cfg.status_interval_seconds();
        if !self.status.peer_idle_fulfill(&slave, now, interval) {
            return Vec::new();
        }
        let gap = self.reask_interval();
        let due: Vec<PendingKey> = self
            .pending
            .keys()
            .cloned()
            .filter(|key| {
                self.pending.get(key).is_some_and(|row| {
                    key.0 == peer
                        && !self.overlaps_wipe(&row.path)
                        && now.saturating_duration_since(row.asked_at) >= gap
                })
            })
            .collect();
        let mut jobs = Vec::with_capacity(due.len());
        for key in due {
            let Some(row) = self.pending.get_mut(&key) else {
                continue;
            };
            row.asked_at = now;
            let kind = row.new.kind;
            let want_hash = row.new.content_hash;
            let checkout_id = row.checkout_id.clone();
            let path = row.path.clone();
            let skip_live = row
                .extra
                .previous
                .as_ref()
                .is_some_and(|live| live.kind != kind);
            let host = canonical_to_host(&self.central_root, &path);
            self.status.outbound(
                Some(&slave),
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
            log::warn!("reask idle origin_bytes slave={slave} count={}", jobs.len());
        }
        jobs
    }

    /// Re-send `SignatureRequest`s when this peer's gauge is fresh, idle, and
    /// the origin-bytes row is older than one status interval.
    ///
    /// A finished bulk does not clear `pending` until apply. The slave drops a
    /// second ask only while that ask is parked or in flight, so a row that
    /// outlives the send stays stuck unless the master asks again. A gauge that
    /// still names fulfill work, or no gauge at all, is left alone.
    pub fn reask_idle(&mut self, peer: [u8; 32], now: Instant) -> Vec<ProtocolMessage> {
        self.plan_reask_idle(peer, now)
            .into_iter()
            .map(SignatureJob::build)
            .collect()
    }

    pub fn plan_fulfill(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<FulfillPlan, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::SignatureRequest {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                want_hash,
                signature: signature.clone(),
            },
        );
        let plan = self.plan_fulfill_inner(peer, checkout_id, path, want_hash, signature)?;
        if let FulfillPlan::Send(msg) = &plan {
            self.status.outbound(slave.as_deref(), msg);
        }
        Ok(plan)
    }

    pub(super) fn plan_fulfill_inner(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<FulfillPlan, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, true) {
            return Ok(FulfillPlan::Send(msg));
        }
        if self.inside_wipe(&path) {
            return Ok(FulfillPlan::Send(ProtocolMessage::error(
                "missing_hash",
                path.as_str(),
            )));
        }
        Ok(FulfillPlan::BulkHost {
            host: canonical_to_host(&self.central_root, &path),
            checkout_id,
            path,
            want_hash,
            signature,
        })
    }
}
