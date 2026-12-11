use std::path::{Path, PathBuf};

use crate::apply::{self, ContentHook};
use crate::bulk_tracker::FinishDecision;
use crate::hash::ContentHash;
use crate::meta::{EntryKind, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host, conflict_sidecar_path};
use crate::protocol::{BulkHeader, ProtocolMessage};
use crate::transfer;

use super::{ApplyBulkJob, ApplyBulkOutcome, ApplyBulkPlan, Reply, Slave, SlaveError};

impl<C: ContentHook> Slave<C> {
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
                if msgs
                    .iter()
                    .any(|msg| matches!(msg, ProtocolMessage::Error { .. }))
                {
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
        let key = (header.checkout_id.clone(), header.path.clone());
        if self.is_inbound_blocked(&header.checkout_id, &header.path) {
            self.pending.remove(&key);
            return Ok(ApplyBulkPlan::Done(Reply::Send(Vec::new())));
        }
        let Some(entry) = self.pending.matching_pending(&key, &header) else {
            return Ok(ApplyBulkPlan::Done(self.accept_if_live_matches(
                &header.checkout_id,
                &header.path,
                header.want_hash,
            )?));
        };
        let new_kind = entry.new.kind;
        let host = self.host_for(&header.checkout_id, &header.path)?;
        let previous = self.meta(&header.checkout_id, &header.path)?;
        let stage_root = self.checkout(&header.checkout_id)?.local.clone();
        let kind_changed = previous.as_ref().is_some_and(|prev| prev.kind != new_kind);
        let job = ApplyBulkJob::prepare(key, &header, new_kind, stage_root, &host, kind_changed)?;
        Ok(ApplyBulkPlan::Reconstruct(job))
    }

    pub fn finish_apply_bulk(&mut self, outcome: ApplyBulkOutcome) -> Result<Reply, SlaveError> {
        match self.pending.finish(outcome) {
            FinishDecision::Commit { entry, verified } => self.finish_verified(
                &entry.checkout_id,
                entry.path,
                entry.new,
                entry.extra.accepted_content,
                verified,
            ),
            FinishDecision::CheckLive { key, want_hash } => {
                self.accept_if_live_matches(&key.0, &key.1, want_hash)
            }
            FinishDecision::Retry(msg) | FinishDecision::Error(msg) => Ok(Reply::Send(vec![msg])),
        }
    }

    fn accept_if_live_matches(
        &self,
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
        Ok(Reply::Send(vec![ProtocolMessage::error(
            "unknown_transfer",
            path.as_str(),
        )]))
    }

    fn finish_verified(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        accepted_content: Option<ContentHash>,
        verified: apply::VerifiedContent,
    ) -> Result<Reply, SlaveError> {
        if self.is_inbound_blocked(checkout_id, &path) {
            return Ok(Reply::Send(Vec::new()));
        }
        let previous = self.meta(checkout_id, &path)?;
        let live_now = self.live_meta(checkout_id, &path, previous.as_ref())?;
        if let Some(live) = &live_now {
            if live.kind == EntryKind::Dir && new.kind != EntryKind::Dir {
                self.sidecar_dir_contents(checkout_id, &path)?;
            } else if live.kind != EntryKind::Dir
                && live.content_hash != new.content_hash
                && !self.suppress_sidecar(checkout_id, &path)
            {
                let agreed = self.last_synced_content(checkout_id, &path)?;
                if accepted_content != Some(live.content_hash) && agreed != Some(live.content_hash)
                {
                    let (local, relative) = self.checkout_target(checkout_id, &path)?;
                    let host = canonical_to_host(&local, &relative);
                    let sidecar = conflict_sidecar_path(&local, &path, &live.content_hash);
                    apply::write_sidecar(&host, &sidecar, live.kind)?;
                }
            }
        } else if previous
            .as_ref()
            .is_some_and(|prev| prev.kind == EntryKind::Dir)
            && new.kind != EntryKind::Dir
        {
            self.sidecar_dir_contents(checkout_id, &path)?;
        }
        self.publish_to_checkout(checkout_id, &path, &new, true, |local, relative| {
            apply::install_verified(local, relative, &new, previous.as_ref(), verified)
        })?;
        self.outbound
            .clear_dirty_for_path(checkout_id, &path, new.kind == EntryKind::Dir);
        self.clear_convergence_cache(checkout_id);
        let mut out = self.pump_outbound_to_pending()?;
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(Reply::Send(out))
    }

    pub(super) fn on_signature_request(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    ) -> Result<Reply, SlaveError> {
        let host = self.host_for(&checkout_id, &path)?;
        match fulfill_from_host(
            checkout_id.clone(),
            path.clone(),
            want_hash,
            &signature,
            &host,
        )? {
            Reply::Send(mut msgs) => {
                let aborted = msgs.iter().any(|msg| {
                    matches!(msg, ProtocolMessage::Error { code, .. } if code == "missing_hash")
                });
                if aborted {
                    msgs.extend(self.on_outbound_fulfill_aborted_inner(
                        &checkout_id,
                        &path,
                        want_hash,
                    )?);
                }
                Ok(Reply::Send(msgs))
            }
            other => Ok(other),
        }
    }

    pub fn bulk_host(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<PathBuf, SlaveError> {
        self.host_for(checkout_id, path)
    }

    pub fn announced_size(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<u64>, SlaveError> {
        Ok(self.meta(checkout_id, path)?.map(|meta| meta.size))
    }

    pub(super) fn clear_pending_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.pending
            .retain(|(ck, path), _| !(ck == checkout_id && prefix.covers(path)));
        self.pending_pulls
            .retain(|(ck, path), _| !(ck == checkout_id && prefix.covers(path)));
    }

    pub(super) fn clear_pending_for_path(&mut self, path: &CanonicalPath) {
        self.pending.retain(|(_, p), _| p != path);
        self.pending_pulls.retain(|(_, p), _| p != path);
    }
}

pub fn fulfill_from_host(
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> Result<Reply, SlaveError> {
    match transfer::fulfill_host(checkout_id, path, want_hash, signature, host)
        .map_err(SlaveError::io(host))?
    {
        transfer::FulfillOutcome::Bulk(xfer) => Ok(Reply::Bulk(xfer)),
        transfer::FulfillOutcome::Control(msg) => Ok(Reply::Send(vec![msg])),
    }
}

/// Prepare a streaming bulk send from `host` without buffering a whole regular
/// file into RAM.
pub fn prepare_fulfill_from_host(
    checkout_id: String,
    path: CanonicalPath,
    want_hash: ContentHash,
    signature: &[u8],
    host: &Path,
) -> Result<transfer::PreparedFulfill, SlaveError> {
    transfer::prepare_fulfill_host(checkout_id, path, want_hash, signature, host)
        .map_err(SlaveError::io(host))
}
