use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::apply;
use crate::cdc::{self, AssembleOutcome, BlobManifest, ChunkHash, ChunkRef, FastCdc};
use crate::hash::ContentHash;
use crate::merkle::file_node;
use crate::meta::{EntryKind, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::{BulkHeader, ProtocolMessage, TransferId};
use crate::transfer::{FulfillJob, ReceiveBulkJob, ReceiveBulkOutcome, ReceiveBulkPlan};

use super::cycle::DirtyMode;
use super::{Reply, SidecarPolicy, Slave, SlaveError, SlaveStep};

pub(super) struct PendingUpload {
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub transfer_id: TransferId,
    pub announce: ProtocolMessage,
}

pub(super) struct PendingInstall {
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub new: FileMetadata,
    pub sidecar_policy: SidecarPolicy,
    pub incoming_seq: Option<u64>,
}

pub(super) struct PendingDownload {
    pub manifest: Option<BlobManifest>,
    pub stage_root: PathBuf,
    pub waiters: Vec<PendingInstall>,
}

impl Slave {
    pub fn apply_bulk(&mut self, header: BulkHeader, body: &[u8]) -> Result<Reply, SlaveError> {
        self.begin_apply_bulk(body.len() as u64);
        let reply = match self.prepare_apply_bulk(header)? {
            ReceiveBulkPlan::Done(reply) => reply,
            ReceiveBulkPlan::Receive(job) => {
                let stage_root = job.stage_root.clone();
                let outcome = job.run_slice(body).map_err(SlaveError::io(&stage_root))?;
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
                        ProtocolMessage::Error { .. } | ProtocolMessage::BlobMissing { .. }
                    )
                }) {
                    self.status.apply_fail(None);
                } else {
                    self.status.apply_ok(None);
                }
            }
            _ => {}
        }
        self.record_reply(reply);
    }

    pub fn prepare_apply_bulk(
        &mut self,
        header: BulkHeader,
    ) -> Result<ReceiveBulkPlan<Reply>, SlaveError> {
        let Some(dl) = self.pending_downloads.get(&header.content_hash) else {
            return Ok(ReceiveBulkPlan::Done(Reply::Send(Vec::new())));
        };
        Ok(ReceiveBulkPlan::Receive(ReceiveBulkJob {
            content_hash: header.content_hash,
            stage_root: dl.stage_root.clone(),
            manifest: dl.manifest.clone(),
        }))
    }

    pub fn finish_apply_bulk(&mut self, outcome: ReceiveBulkOutcome) -> Result<Reply, SlaveError> {
        match outcome {
            ReceiveBulkOutcome::Assembled {
                content_hash,
                blob_path,
            } => self.install_assembled_blob(content_hash, &blob_path),
            ReceiveBulkOutcome::Partial { content_hash, .. } => {
                let Some(dl) = self.pending_downloads.get(&content_hash) else {
                    return Ok(Reply::Send(Vec::new()));
                };
                let Some(manifest) = dl.manifest.clone() else {
                    return Ok(Reply::Send(Vec::new()));
                };
                let stage_root = dl.stage_root.clone();
                let missing = cdc::missing_chunks(&stage_root, &manifest);
                if missing.is_empty() {
                    if let AssembleOutcome::Assembled(blob_path) =
                        cdc::assemble_blob(&stage_root, &manifest)
                            .map_err(SlaveError::io(&stage_root))?
                    {
                        return self.install_assembled_blob(content_hash, &blob_path);
                    }
                    self.fail_pending_download(content_hash);
                    return Ok(Reply::Send(self.advance_cycles_to_pending()?));
                }
                Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
                    content_hash,
                    missing,
                }]))
            }
            ReceiveBulkOutcome::Failed { content_hash } => {
                self.fail_pending_download(content_hash);
                Ok(Reply::Send(self.advance_cycles_to_pending()?))
            }
        }
    }

    fn install_assembled_blob(
        &mut self,
        content_hash: ContentHash,
        blob_path: &Path,
    ) -> Result<Reply, SlaveError> {
        let Some(dl) = self.pending_downloads.remove(&content_hash) else {
            return Ok(Reply::Send(Vec::new()));
        };
        let mut touched_checkouts = HashSet::new();
        for waiter in dl.waiters {
            if let Some(ck) = self.checkouts.get_mut(&waiter.checkout_id) {
                ck.cycle.remove_inbound(&waiter.path);
            }
            if !self.checkouts.contains_key(&waiter.checkout_id) {
                continue;
            }
            let stage_root = self.checkout(&waiter.checkout_id)?.local.clone();
            let Some(verified) = apply::stage_verified_from_path(
                &stage_root,
                blob_path,
                waiter.new.kind(),
                content_hash,
            )?
            else {
                continue;
            };
            if verified.len() != waiter.new.size() {
                continue;
            }
            self.install_to_checkout(
                &waiter.checkout_id,
                &waiter.path,
                &waiter.new,
                apply::LiveSource::Verified(verified),
                waiter.sidecar_policy,
            )?;
            if waiter.incoming_seq.is_some() {
                self.write_last_synced_seq(
                    &waiter.checkout_id,
                    &waiter.path,
                    Some(file_node(&waiter.new)),
                    Some(waiter.new.content_hash()),
                    Some(&waiter.new),
                    waiter.incoming_seq,
                )?;
            }
            self.clear_dirty_for_path(&waiter.checkout_id, &waiter.path, waiter.new.is_dir());
            touched_checkouts.insert(waiter.checkout_id);
        }
        let mut out = self.advance_cycles_to_pending()?;
        let mut sorted: Vec<String> = touched_checkouts.into_iter().collect();
        sorted.sort();
        for ck in sorted {
            self.maybe_confirm_merkle_convergence(&ck, &mut out)?;
        }
        Ok(Reply::Send(out))
    }

    fn fail_pending_download(&mut self, content_hash: ContentHash) {
        if let Some(dl) = self.pending_downloads.remove(&content_hash) {
            for waiter in dl.waiters {
                if let Some(ck) = self.checkouts.get_mut(&waiter.checkout_id) {
                    ck.cycle.remove_inbound(&waiter.path);
                }
                self.remove_pending_pull(&waiter.checkout_id, &waiter.path);
            }
        }
    }

    /// Handle `BlobManifest` from master (response to `NeedBlob`): extract any
    /// matching FastCDC chunks from live basis files, then request only missing
    /// chunks via `NeedChunks` (or assemble & install immediately if none missing!).
    pub(super) fn on_blob_manifest(
        &mut self,
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
    ) -> Result<Reply, SlaveError> {
        let Some(dl) = self.pending_downloads.get_mut(&content_hash) else {
            return Ok(Reply::Send(Vec::new()));
        };
        let manifest = BlobManifest {
            content_hash,
            size,
            chunks,
        };
        let stage_root = dl.stage_root.clone();
        let waiter_targets: Vec<(String, CanonicalPath, EntryKind)> = dl
            .waiters
            .iter()
            .map(|w| (w.checkout_id.clone(), w.path.clone(), w.new.kind()))
            .collect();
        dl.manifest = Some(manifest.clone());

        let want: HashSet<ChunkHash> = manifest.chunks.iter().map(|c| c.hash).collect();
        let cdc = FastCdc::default();
        for (ck_id, path, kind) in waiter_targets {
            if kind != EntryKind::File {
                continue;
            }
            if let Ok(host) = self.host_for(&ck_id, &path) {
                let _ = cdc.extract_matching_chunks(&host, &stage_root, &want);
            }
        }

        let missing = cdc::missing_chunks(&stage_root, &manifest);
        if missing.is_empty() {
            match cdc::assemble_blob(&stage_root, &manifest)
                .map_err(SlaveError::io(&stage_root))?
            {
                AssembleOutcome::Assembled(blob_path) => {
                    return self.install_assembled_blob(content_hash, &blob_path);
                }
                AssembleOutcome::MissingChunks(m) => {
                    return Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
                        content_hash,
                        missing: m,
                    }]));
                }
                AssembleOutcome::Corrupt => {
                    let all: Vec<ChunkHash> = manifest
                        .chunks
                        .iter()
                        .map(|c| c.hash)
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    return Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
                        content_hash,
                        missing: all,
                    }]));
                }
            }
        }
        Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
            content_hash,
            missing,
        }]))
    }

    /// Handle `BlobReady` from master: record that master has `content_hash` and
    /// release all queued upload-then-commit `FileAnnounce` messages for it.
    pub(super) fn on_blob_ready(&mut self, content_hash: ContentHash) -> Result<Reply, SlaveError> {
        self.master_has_blobs.insert(content_hash);
        let out = self
            .pending_uploads
            .remove(&content_hash)
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.announce)
            .collect();
        Ok(Reply::Send(out))
    }

    /// Handle `NeedChunks` from master (during upload-then-commit): stream only
    /// the requested missing chunks from local files / staged blobs.
    pub(super) fn on_need_chunks(
        &self,
        content_hash: ContentHash,
        missing: Vec<ChunkHash>,
    ) -> Result<SlaveStep, SlaveError> {
        let sources = self.local_blob_sources(content_hash)?;
        let size = sources
            .first()
            .and_then(|p| std::fs::symlink_metadata(p).ok())
            .map(|md| md.len());
        Ok(SlaveStep::FulfillBulk {
            job: FulfillJob {
                content_hash,
                missing,
                sources,
            },
            size,
        })
    }

    /// Handle `BlobMissing` from master (either download source disappeared or
    /// upload assembly failed).
    pub(super) fn on_blob_missing(
        &mut self,
        content_hash: ContentHash,
    ) -> Result<Reply, SlaveError> {
        self.fail_pending_download(content_hash);
        self.abort_pending_uploads(content_hash);
        Ok(Reply::Send(self.advance_cycles_to_pending()?))
    }

    /// Notify the slave that fulfilling a master `NeedChunks` for `content_hash`
    /// aborted because the local file changed or disappeared.
    pub fn on_outbound_blob_aborted(
        &mut self,
        content_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.abort_pending_uploads(content_hash);
        self.advance_cycles_to_pending()
    }

    pub(super) fn abort_pending_uploads(&mut self, content_hash: ContentHash) {
        self.master_has_blobs.remove(&content_hash);
        if let Some(uploads) = self.pending_uploads.remove(&content_hash) {
            for u in uploads {
                let _ = self.take_in_flight_op(&u.checkout_id, u.transfer_id);
                self.mark_dirty(&u.checkout_id, u.path, DirtyMode::CHANGED);
            }
        }
    }

    pub(super) fn run_fulfill_sync(&mut self, job: FulfillJob) -> Result<Reply, SlaveError> {
        let content_hash = job.content_hash;
        let fallback_root = job
            .sources
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("."));
        match job
            .into_bulk_or_control()
            .map_err(SlaveError::io(&fallback_root))?
        {
            Ok(xfer) => Ok(Reply::Bulk(Box::new(xfer))),
            Err(msg) => {
                let mut msgs = vec![msg];
                msgs.extend(self.on_outbound_blob_aborted(content_hash)?);
                Ok(Reply::Send(msgs))
            }
        }
    }

    /// Search `.arborsync-tmp/blobs/<H>` and `CONTENT_INDEX` across ALL checkouts
    /// on this slave for a verified local copy of `want_hash`. Enables zero-transfer
    /// dedup for renames, copies, and cross-checkout moves!
    pub(super) fn stage_local_blob(
        &self,
        target_checkout_id: &str,
        want_hash: ContentHash,
        kind: EntryKind,
        expected_size: u64,
    ) -> Result<Option<apply::VerifiedContent>, SlaveError> {
        let stage_root = self.checkout(target_checkout_id)?.local.clone();
        for src in self.local_blob_sources(want_hash)? {
            if let Some(verified) =
                apply::stage_verified_from_path(&stage_root, &src, kind, want_hash)?
            {
                if verified.len() == expected_size {
                    return Ok(Some(verified));
                }
            }
        }
        Ok(None)
    }

    /// Collect candidate local file paths holding `content_hash` across all checkouts:
    /// pending uploads, `.arborsync-tmp/blobs/<H>`, and `CONTENT_INDEX`.
    pub(super) fn local_blob_sources(
        &self,
        content_hash: ContentHash,
    ) -> Result<Vec<PathBuf>, SlaveError> {
        let mut sources = Vec::new();
        let mut seen = HashSet::new();

        if let Some(uploads) = self.pending_uploads.get(&content_hash) {
            for u in uploads {
                if let Ok(host) = self.host_for(&u.checkout_id, &u.path) {
                    if seen.insert(host.clone()) {
                        sources.push(host);
                    }
                }
            }
        }
        for id in self.sorted_checkout_ids() {
            if let Some(ck) = self.checkouts.get(&id) {
                let staged = cdc::blob_path(&ck.local, content_hash);
                if cdc::has_blob(&ck.local, content_hash) && seen.insert(staged.clone()) {
                    sources.push(staged);
                }
                let paths = self
                    .store
                    .find_paths_by_content_hash(&ck.id, content_hash)
                    .map_err(SlaveError::index)?;
                for path in paths {
                    if let Ok(host) = self.host_for(&id, &path) {
                        if seen.insert(host.clone()) {
                            sources.push(host);
                        }
                    }
                }
            }
        }
        Ok(sources)
    }

    pub fn bulk_host(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<PathBuf, SlaveError> {
        self.host_for(checkout_id, path)
    }

    /// Track a pending inbound install waiting on `want_hash`.
    /// Returns `true` if this is the first waiter for `want_hash` (caller should send `NeedBlob`).
    pub(super) fn track_pending_download(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        incoming_seq: Option<u64>,
    ) -> Result<bool, SlaveError> {
        self.drop_pending_checkout_path(checkout_id, &path);
        let want_hash = new.content_hash();
        let stage_root = self.checkout(checkout_id)?.local.clone();
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.cycle.add_inbound(&path);
        }
        let waiter = PendingInstall {
            checkout_id: checkout_id.into(),
            path,
            new,
            sidecar_policy,
            incoming_seq,
        };
        if let Some(dl) = self.pending_downloads.get_mut(&want_hash) {
            dl.waiters.push(waiter);
            Ok(false)
        } else {
            self.pending_downloads.insert(
                want_hash,
                PendingDownload {
                    manifest: None,
                    stage_root,
                    waiters: vec![waiter],
                },
            );
            Ok(true)
        }
    }

    pub(super) fn drop_pending_checkout_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        let checkouts = &mut self.checkouts;
        self.pending_downloads.retain(|_, dl| {
            dl.waiters.retain(|w| {
                if w.checkout_id == checkout_id && &w.path == path {
                    if let Some(ck) = checkouts.get_mut(&w.checkout_id) {
                        ck.cycle.remove_inbound(&w.path);
                    }
                    false
                } else {
                    true
                }
            });
            !dl.waiters.is_empty()
        });
    }

    pub(super) fn clear_pending_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        let checkouts = &mut self.checkouts;
        self.pending_downloads.retain(|_, dl| {
            dl.waiters.retain(|w| {
                if w.checkout_id == checkout_id && prefix.covers(&w.path) {
                    if let Some(ck) = checkouts.get_mut(&w.checkout_id) {
                        ck.cycle.remove_inbound(&w.path);
                    }
                    false
                } else {
                    true
                }
            });
            !dl.waiters.is_empty()
        });
        self.pending_uploads.retain(|_, uploads| {
            uploads.retain(|u| {
                if u.checkout_id == checkout_id && prefix.covers(&u.path) {
                    if let Some(ck) = checkouts.get_mut(&u.checkout_id) {
                        let _ = ck.cycle.take_in_flight(u.transfer_id);
                    }
                    false
                } else {
                    true
                }
            });
            !uploads.is_empty()
        });
        if !self.pending_pulls.is_empty() {
            self.pending_pulls.retain(|(ck_id, path)| {
                if ck_id == checkout_id && prefix.covers(path) {
                    if let Some(ck) = checkouts.get_mut(ck_id) {
                        ck.cycle.remove_inbound(path);
                    }
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn drop_pending_checkout(&mut self, checkout_id: &str) {
        let checkouts = &mut self.checkouts;
        self.pending_downloads.retain(|_, dl| {
            dl.waiters.retain(|w| {
                if w.checkout_id == checkout_id {
                    if let Some(ck) = checkouts.get_mut(&w.checkout_id) {
                        ck.cycle.remove_inbound(&w.path);
                    }
                    false
                } else {
                    true
                }
            });
            !dl.waiters.is_empty()
        });
        self.pending_uploads.retain(|_, uploads| {
            uploads.retain(|u| {
                if u.checkout_id == checkout_id {
                    if let Some(ck) = checkouts.get_mut(&u.checkout_id) {
                        let _ = ck.cycle.take_in_flight(u.transfer_id);
                    }
                    false
                } else {
                    true
                }
            });
            !uploads.is_empty()
        });
        if !self.pending_pulls.is_empty() {
            self.pending_pulls.retain(|(ck_id, path)| {
                if ck_id == checkout_id {
                    if let Some(ck) = checkouts.get_mut(ck_id) {
                        ck.cycle.remove_inbound(path);
                    }
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn clear_all_inflight(&mut self) {
        self.pending_downloads.clear();
        self.pending_uploads.clear();
        self.master_has_blobs.clear();
        self.pending_pulls.clear();
        for ck in self.checkouts.values_mut() {
            ck.cycle.clear();
        }
    }

    pub(super) fn insert_pending_pull(&mut self, checkout_id: &str, path: CanonicalPath) {
        if self.pending_pulls.insert((checkout_id.into(), path.clone())) {
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.cycle.add_inbound(&path);
            }
        }
    }

    pub(super) fn remove_pending_pull(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        if self.pending_pulls.remove(&(checkout_id.into(), path.clone())) {
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.cycle.remove_inbound(path);
            }
            true
        } else {
            false
        }
    }
}
