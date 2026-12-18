use std::collections::HashSet;
use std::path::PathBuf;

use crate::apply;
use crate::cdc::{self, AssembleOutcome, BlobManifest, ChunkHash, ChunkRef, FastCdc};
use crate::hash::ContentHash;
use crate::meta::EntryKind;
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::{BulkHeader, ProtocolMessage};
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
                ProtocolMessage::Error { .. } | ProtocolMessage::BlobMissing { .. },
            ) => {
                self.status.apply_fail(slave.as_deref());
            }
            _ => {}
        }
        self.record_reply(slave.as_deref(), reply);
    }

    /// Validate peer authorization and build an off-actor [`ReceiveBulkJob`] to
    /// ingest chunks into `.arborsync-tmp/chunks/` and assemble `.arborsync-tmp/blobs/<H>`.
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
        let manifest = self.staged_manifests.get(&header.content_hash).cloned();
        Ok(ReceiveBulkPlan::Receive(ReceiveBulkJob {
            content_hash: header.content_hash,
            stage_root: self.central_root.clone(),
            manifest,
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
            ReceiveBulkOutcome::Assembled { content_hash, .. } => {
                self.staged_manifests.remove(&content_hash);
                Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }))
            }
            ReceiveBulkOutcome::Partial { content_hash, .. } => {
                if let Some(manifest) = self.staged_manifests.get(&content_hash) {
                    let missing = cdc::missing_chunks(&self.central_root, manifest);
                    if missing.is_empty() {
                        if let AssembleOutcome::Assembled(_) =
                            cdc::assemble_blob(&self.central_root, manifest)
                                .map_err(MasterError::io(&self.central_root))?
                        {
                            self.staged_manifests.remove(&content_hash);
                            return Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }));
                        }
                    } else {
                        return Ok(Reply::Send(ProtocolMessage::NeedChunks {
                            content_hash,
                            missing,
                        }));
                    }
                }
                Ok(Reply::Quiet)
            }
            ReceiveBulkOutcome::Failed { content_hash } => {
                self.staged_manifests.remove(&content_hash);
                Ok(Reply::Send(ProtocolMessage::BlobMissing { content_hash }))
            }
        }
    }

    /// Handle `BlobOffer` (upload-then-commit): reply `BlobReady` immediately if
    /// master already has `content_hash` in `.arborsync-tmp/blobs/` or `CONTENT_INDEX`,
    /// otherwise extract any matching chunks from an ACL-allowed basis file and ask
    /// only for the truly missing chunks.
    pub(super) fn on_blob_offer(
        &mut self,
        peer: [u8; 32],
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
        hint_path: Option<CanonicalPath>,
    ) -> Result<Reply, MasterError> {
        if size == 0 || self.has_local_blob(content_hash, size)? {
            return Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }));
        }
        let manifest = BlobManifest {
            content_hash,
            size,
            chunks,
        };
        if let Some(ref hint) = hint_path {
            if self
                .cfg
                .acl_for_public_key(&peer)
                .is_some_and(|acl| acl.allows_central(hint))
            {
                let host = canonical_to_host(&self.central_root, hint);
                let want: HashSet<ChunkHash> = manifest.chunks.iter().map(|c| c.hash).collect();
                let _ = FastCdc::default().extract_matching_chunks(
                    &host,
                    &self.central_root,
                    &want,
                );
            }
        }
        let missing = cdc::missing_chunks(&self.central_root, &manifest);
        if missing.is_empty() {
            match cdc::assemble_blob(&self.central_root, &manifest)
                .map_err(MasterError::io(&self.central_root))?
            {
                AssembleOutcome::Assembled(_) => {
                    self.staged_manifests.remove(&content_hash);
                    return Ok(Reply::Send(ProtocolMessage::BlobReady { content_hash }));
                }
                AssembleOutcome::MissingChunks(m) => {
                    self.staged_manifests.insert(content_hash, manifest);
                    return Ok(Reply::Send(ProtocolMessage::NeedChunks {
                        content_hash,
                        missing: m,
                    }));
                }
                AssembleOutcome::Corrupt => {
                    self.staged_manifests.insert(content_hash, manifest.clone());
                    let all: Vec<ChunkHash> = manifest
                        .chunks
                        .iter()
                        .map(|c| c.hash)
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    return Ok(Reply::Send(ProtocolMessage::NeedChunks {
                        content_hash,
                        missing: all,
                    }));
                }
            }
        }
        self.staged_manifests.insert(content_hash, manifest);
        Ok(Reply::Send(ProtocolMessage::NeedChunks {
            content_hash,
            missing,
        }))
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

    /// Check whether master already has `content_hash` (in `.arborsync-tmp/blobs/` or `CONTENT_INDEX`).
    pub(super) fn has_local_blob(
        &self,
        content_hash: ContentHash,
        expected_size: u64,
    ) -> Result<bool, MasterError> {
        let staged = cdc::blob_path(&self.central_root, content_hash);
        if cdc::verify_blob_file(&staged, content_hash, expected_size)
            .map_err(MasterError::io(&staged))?
        {
            return Ok(true);
        }
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), content_hash)
            .map_err(MasterError::index)?;
        for path in paths {
            let host = canonical_to_host(&self.central_root, &path);
            if apply::content_matches(&host, content_hash).map_err(MasterError::io(&host))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Stage verified content for `want_hash` from `.arborsync-tmp/blobs/<H>` or `CONTENT_INDEX`.
    pub(super) fn stage_local_blob(
        &self,
        want_hash: ContentHash,
        kind: EntryKind,
        expected_size: u64,
    ) -> Result<Option<apply::VerifiedContent>, MasterError> {
        let staged = cdc::blob_path(&self.central_root, want_hash);
        if let Some(verified) =
            apply::stage_verified_from_path(&self.central_root, &staged, kind, want_hash)?
        {
            if verified.len() == expected_size {
                return Ok(Some(verified));
            }
        }
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), want_hash)
            .map_err(MasterError::index)?;
        for path in paths {
            let host = canonical_to_host(&self.central_root, &path);
            if let Some(verified) =
                apply::stage_verified_from_path(&self.central_root, &host, kind, want_hash)?
            {
                if verified.len() == expected_size {
                    return Ok(Some(verified));
                }
            }
        }
        Ok(None)
    }

    /// Return candidate host paths for `content_hash` that are authorized under `peer`'s ACL.
    fn allowed_blob_sources(
        &self,
        peer: &[u8; 32],
        content_hash: ContentHash,
    ) -> Result<Vec<PathBuf>, MasterError> {
        let Some(acl) = self.cfg.acl_for_public_key(peer) else {
            return Ok(Vec::new());
        };
        let paths = self
            .store
            .find_paths_by_content_hash(&CheckoutId::master(), content_hash)
            .map_err(MasterError::index)?;
        let mut sources: Vec<PathBuf> = paths
            .into_iter()
            .filter(|p| acl.allows_central(p))
            .map(|p| canonical_to_host(&self.central_root, &p))
            .collect();
        if !sources.is_empty() {
            let staged = cdc::blob_path(&self.central_root, content_hash);
            if cdc::has_blob(&self.central_root, content_hash) {
                sources.push(staged);
            }
        }
        Ok(sources)
    }
}
