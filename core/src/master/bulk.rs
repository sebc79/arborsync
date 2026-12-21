use crate::apply;
use crate::cdc::{self, BlobManifest, ChunkHash, ChunkRef, FastCdc, PartBuilder};
use crate::hash::ContentHash;
use crate::meta::EntryKind;
use crate::path::{CanonicalPath, HostPath};
use crate::protocol::{BulkHeader, ProtocolMessage, TransferOutcome, TransferResult};
use crate::storage::CheckoutId;
use crate::transfer::{FulfillJob, ReceiveBulkJob, ReceiveBulkOutcome, ReceiveBulkPlan};

use super::{Master, MasterError, MasterStep, Reply};

impl Master {
    pub fn apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
        body: &[u8],
    ) -> Result<Reply, MasterError> {
        self.begin_apply_bulk(peer, body.len() as u64);
        let reply = match self.prepare_apply_bulk(peer, header)? {
            ReceiveBulkPlan::Done(reply) => reply,
            ReceiveBulkPlan::Receive(job) => {
                let outcome = job.run_slice(body).map_err(MasterError::io(&self.central_root))?;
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
            Reply::Send(ProtocolMessage::BlobReady { .. }) => {
                self.status.apply_ok(slave.as_deref());
            }
            Reply::Send(
                ProtocolMessage::Error { .. }
                | ProtocolMessage::BlobMissing { .. }
                | ProtocolMessage::TransferResult(TransferResult { outcome: TransferOutcome::Failed(_), .. }),
            ) => {
                self.status.apply_fail(slave.as_deref());
            }
            _ => {}
        }
        self.record_reply(slave.as_deref(), reply);
    }

    /// Validate peer authorization and hand the peer's in-flight `.part` file
    /// to an off-actor [`ReceiveBulkJob`].
    pub fn prepare_apply_bulk(
        &mut self,
        peer: [u8; 32],
        header: BulkHeader,
    ) -> Result<ReceiveBulkPlan<Reply>, MasterError> {
        if self.cfg.acl_for_public_key(&peer).is_none() {
            return Ok(ReceiveBulkPlan::Done(Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            }));
        }
        let Some(part) = self.in_flight_parts.remove(&(peer, header.content_hash)) else {
            return Ok(ReceiveBulkPlan::Done(Reply::Quiet));
        };
        Ok(ReceiveBulkPlan::Receive(ReceiveBulkJob {
            part: Box::new(part),
            session_gen: self.roster.generation(&peer),
        }))
    }

    pub fn finish_apply_bulk(
        &mut self,
        peer: [u8; 32],
        outcome: ReceiveBulkOutcome,
    ) -> Result<Reply, MasterError> {
        if self.cfg.acl_for_public_key(&peer).is_none() {
            return Ok(Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            });
        }
        match outcome {
            ReceiveBulkOutcome::Ready { part, session_gen } => {
                if self.roster.generation(&peer) != session_gen {
                    return Ok(Reply::Quiet);
                }
                let content_hash = part.content_hash();
                self.staged_uploads.insert((peer, content_hash), part);
                Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }))
            }
            ReceiveBulkOutcome::Partial { part, session_gen } => {
                if self.roster.generation(&peer) != session_gen {
                    return Ok(Reply::Quiet);
                }
                let content_hash = part.content_hash();
                let missing = part.missing_chunks();
                self.in_flight_parts.insert((peer, content_hash), *part);
                Ok(Reply::Send(ProtocolMessage::NeedChunks {
                    content_hash,
                    missing,
                }))
            }
            ReceiveBulkOutcome::Failed { content_hash } => {
                self.in_flight_parts.remove(&(peer, content_hash));
                Ok(Reply::Send(ProtocolMessage::BlobMissing { content_hash }))
            }
            ReceiveBulkOutcome::NoSpace { content_hash, .. } => {
                self.in_flight_parts.remove(&(peer, content_hash));
                Ok(self.peer_no_space(peer, None, self.central_root.clone()))
            }
        }
    }

    /// Handle `BlobOffer` (upload-then-commit): reply `BlobReady` immediately if
    /// master already has `content_hash` staged for `peer` or in live `CONTENT_INDEX`,
    /// otherwise allocate a single `.part` file, `pwrite` any matching chunks from an
    /// ACL-allowed basis file, and request only the truly missing chunks.
    pub(super) fn on_blob_offer(
        &mut self,
        peer: [u8; 32],
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
        hint_path: Option<CanonicalPath>,
    ) -> Result<Reply, MasterError> {
        if size == 0 {
            return Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }));
        }
        if self.disk_full.is_some() {
            return Ok(self.peer_no_space(peer, hint_path, self.central_root.clone()));
        }
        if self.has_local_blob(peer, content_hash, size)? {
            return Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }));
        }
        let res = (|| -> Result<Reply, MasterError> {
            crate::disk::check_space(&self.central_root, size).map_err(MasterError::io(&self.central_root))?;
            let manifest = BlobManifest { content_hash, size, chunks };
            let Some(mut part) = PartBuilder::create(&self.central_root, &manifest).map_err(MasterError::io(&self.central_root))? else {
                return Ok(Reply::Send(ProtocolMessage::BlobMissing { content_hash }));
            };
            if let Some(ref hint) = hint_path {
                if self.cfg.acl_for_public_key(&peer).is_some_and(|acl| acl.allows_central(hint) && !self.cfg.ignores().is_ignored(hint, false)) {
                    if let Some(host) = self.central_host(hint) {
                        part.fill_from_basis(&[host]).map_err(MasterError::io(&self.central_root))?;
                    }
                }
            }
            if part.is_complete() {
                return match part.finalize().map_err(MasterError::io(&self.central_root))? {
                    Some(staged) => {
                        self.in_flight_parts.remove(&(peer, content_hash));
                        self.staged_uploads.insert((peer, content_hash), staged);
                        Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }))
                    }
                    None => Ok(Reply::Send(ProtocolMessage::BlobMissing { content_hash })),
                };
            }
            let missing = part.missing_chunks();
            self.in_flight_parts.insert((peer, content_hash), part);
            Ok(Reply::Send(ProtocolMessage::NeedChunks { content_hash, missing }))
        })();
        match res {
            Err(MasterError::NoSpace { dir }) => Ok(self.peer_no_space(peer, hint_path, dir)),
            other => other,
        }
    }

    /// Handle `NeedBlob` (download): ACL-check `CONTENT_INDEX` for `peer` and
    /// return the FastCDC [`ProtocolMessage::BlobManifest`] (or `BlobMissing`).
    pub(super) fn on_need_blob(
        &self,
        peer: [u8; 32],
        content_hash: ContentHash,
    ) -> Result<Reply, MasterError> {
        let sources = self.allowed_blob_sources(&peer, content_hash)?;
        let cdc = FastCdc::default();
        for src in sources {
            if let Some(manifest) =
                cdc::manifest_for_host(&src, content_hash, cdc).map_err(MasterError::io(&src))?
            {
                return Ok(Reply::Send(ProtocolMessage::BlobManifest {
                    content_hash: manifest.content_hash,
                    size: manifest.size,
                    chunks: manifest.chunks,
                }));
            }
        }
        Ok(Reply::Send(ProtocolMessage::BlobMissing { content_hash }))
    }

    /// Handle `NeedChunks`: ACL-check sources for `peer` and return a streaming [`FulfillJob`].
    pub(super) fn on_need_chunks(
        &self,
        peer: [u8; 32],
        content_hash: ContentHash,
        missing: Vec<ChunkHash>,
    ) -> Result<MasterStep, MasterError> {
        let sources = self.allowed_blob_sources(&peer, content_hash)?;
        if sources.is_empty() || missing.is_empty() {
            return Ok(MasterStep::Reply(Reply::Send(
                ProtocolMessage::BlobMissing { content_hash },
            )));
        }
        let size = sources
            .first()
            .and_then(|p| std::fs::symlink_metadata(p).ok())
            .map(|md| md.len());
        Ok(MasterStep::FulfillBulk {
            job: FulfillJob {
                content_hash,
                missing,
                sources,
            },
            size,
        })
    }

    /// Check whether master already has `content_hash` staged for `peer` or in live `CONTENT_INDEX`.
    fn has_local_blob(
        &self,
        peer: [u8; 32],
        content_hash: ContentHash,
        expected_size: u64,
    ) -> Result<bool, MasterError> {
        if self
            .staged_uploads
            .get(&(peer, content_hash))
            .is_some_and(|p| p.size() == expected_size)
        {
            return Ok(true);
        }
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), content_hash)
            .map_err(MasterError::index)?;
        for path in paths {
            let Some(host) = self.central_host(&path) else {
                continue;
            };
            if apply::content_matches(&host, content_hash).map_err(MasterError::io(&host))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Stage verified content for `want_hash` from a live `CONTENT_INDEX` file via CoW/copy.
    pub(super) fn stage_local_blob(
        &self,
        want_hash: ContentHash,
        kind: EntryKind,
        expected_size: u64,
    ) -> Result<Option<apply::LiveSource<'static>>, MasterError> {
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), want_hash)
            .map_err(MasterError::index)?;
        for path in paths {
            let Some(host) = self.central_host(&path) else {
                continue;
            };
            if let Some(source) =
                apply::stage_verified_from_path(&self.central_root, &host, kind, want_hash)?
            {
                if source.size() == expected_size {
                    return Ok(Some(source));
                }
            }
        }
        Ok(None)
    }

    /// Return candidate live host paths for `content_hash` authorized under `peer`'s ACL.
    fn allowed_blob_sources(
        &self,
        peer: &[u8; 32],
        content_hash: ContentHash,
    ) -> Result<Vec<HostPath>, MasterError> {
        let Some(acl) = self.cfg.acl_for_public_key(peer) else {
            return Ok(Vec::new());
        };
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), content_hash)
            .map_err(MasterError::index)?;
        Ok(paths
            .into_iter()
            .filter(|p| acl.allows_central(p))
            .filter_map(|p| self.central_host(&p))
            .collect())
    }
}
