use std::collections::HashSet;
use std::path::PathBuf;

use crate::apply;
use crate::cdc::{BlobManifest, ChunkHash, ChunkRef, PartBuilder, StagedPart};
use crate::hash::ContentHash;
use crate::meta::{EntryKind, FileMetadata};
use crate::path::{CanonicalPath, HostPath};
use crate::protocol::{BulkHeader, ProtocolMessage, TransferId};
use crate::transfer::{FulfillJob, ReceiveBulkJob, ReceiveBulkOutcome, ReceiveBulkPlan};

use super::cycle::DirtyMode;
use super::{Reply, SidecarPolicy, Slave, SlaveError, SlaveStep};

pub(super) struct PendingUpload {
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub transfer_id: TransferId,
    pub commit: ProtocolMessage,
}

pub(super) struct PendingInstall {
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub new: FileMetadata,
    pub sidecar_policy: SidecarPolicy,
    pub incoming_seq: Option<u64>,
}

pub(super) struct PendingDownload {
    pub part: Option<PartBuilder>,
    pub stage_root: PathBuf,
    pub waiters: Vec<PendingInstall>,
}

impl Slave {
    pub fn apply_bulk(&mut self, header: BulkHeader, body: &[u8]) -> Result<Reply, SlaveError> {
        self.begin_apply_bulk(body.len() as u64);
        let reply = match self.prepare_apply_bulk(header)? {
            ReceiveBulkPlan::Done(reply) => reply,
            ReceiveBulkPlan::Receive(job) => {
                let stage_root = self
                    .pending_downloads
                    .get(&job.part.content_hash())
                    .map(|dl| dl.stage_root.clone())
                    .unwrap_or_else(|| PathBuf::from("."));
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
        let Some(part) = self
            .pending_downloads
            .get_mut(&header.content_hash)
            .and_then(|dl| dl.part.take())
        else {
            return Ok(ReceiveBulkPlan::Done(Reply::Send(Vec::new())));
        };
        Ok(ReceiveBulkPlan::Receive(ReceiveBulkJob {
            part: Box::new(part),
            session_gen: None,
        }))
    }

    pub fn finish_apply_bulk(&mut self, outcome: ReceiveBulkOutcome) -> Result<Reply, SlaveError> {
        match outcome {
            ReceiveBulkOutcome::Ready { part, .. } => self.install_staged_part(part),
            ReceiveBulkOutcome::Partial { part, .. } => {
                let content_hash = part.content_hash();
                let Some(dl) = self.pending_downloads.get_mut(&content_hash) else {
                    return Ok(Reply::Send(Vec::new()));
                };
                if dl.part.is_some() {
                    return Ok(Reply::Send(Vec::new()));
                }
                let missing = part.missing_chunks();
                dl.part = Some(*part);
                Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
                    content_hash,
                    missing,
                }]))
            }
            ReceiveBulkOutcome::Failed { content_hash } => self.finish_failed_download(content_hash),
        }
    }

    fn finish_failed_download(&mut self, content_hash: ContentHash) -> Result<Reply, SlaveError> {
        let touched = self.fail_pending_download(content_hash);
        let mut out = self.advance_cycles_to_pending()?;
        for ck in touched {
            self.maybe_emit_root_report(&ck, &mut out)?;
        }
        Ok(Reply::Send(out))
    }

    fn install_staged_part(&mut self, part: StagedPart) -> Result<Reply, SlaveError> {
        let content_hash = part.content_hash();
        let Some(dl) = self.pending_downloads.remove(&content_hash) else {
            return Ok(Reply::Send(Vec::new()));
        };
        let mut active_waiters = Vec::with_capacity(dl.waiters.len());
        for waiter in dl.waiters {
            if let Some(ck) = self.checkouts.get_mut(&waiter.checkout_id) {
                ck.cycle.remove_inbound(&waiter.path);
            }
            if self.checkouts.contains_key(&waiter.checkout_id) {
                active_waiters.push(waiter);
            }
        }
        // Place a direct-rename candidate last so any other waiters CoW-clone from
        // `part` first, then the final waiter renames `part` directly with zero copy.
        if let Some(idx) = active_waiters.iter().position(|w| {
            w.new.kind() == EntryKind::File
                && self
                    .checkouts
                    .get(&w.checkout_id)
                    .is_some_and(|ck| Some(ck.local.as_path()) == part.stage_root())
        }) {
            let last = active_waiters.len() - 1;
            active_waiters.swap(idx, last);
        }

        let mut part = Some(part);
        let mut touched_checkouts = HashSet::new();
        let last_idx = active_waiters.len().saturating_sub(1);
        for (idx, waiter) in active_waiters.into_iter().enumerate() {
            let Some(staged_ref) = part.as_ref() else {
                break;
            };
            if staged_ref.size() != waiter.new.size() {
                continue;
            }
            let stage_root = self.checkout(&waiter.checkout_id)?.local.clone();
            let direct = idx == last_idx
                && (waiter.new.kind() == EntryKind::Symlink
                    || Some(stage_root.as_path()) == staged_ref.stage_root());
            let source = if direct {
                apply::LiveSource::Part(part.take().unwrap())
            } else {
                let Some(s) = apply::stage_verified_from_path(
                    &stage_root,
                    staged_ref.path(),
                    waiter.new.kind(),
                    content_hash,
                )?
                else {
                    continue;
                };
                s
            };
            self.install_to_checkout(
                &waiter.checkout_id,
                &waiter.path,
                &waiter.new,
                source,
                waiter.sidecar_policy,
            )?;
            if waiter.incoming_seq.is_some() {
                self.set_last_synced(
                    &waiter.checkout_id,
                    &waiter.path,
                    &waiter.new,
                    waiter.incoming_seq,
                )?;
            }
            self.clear_dirty_for_path(&waiter.checkout_id, &waiter.path, waiter.new.is_dir());
            touched_checkouts.insert(waiter.checkout_id);
        }
        drop(part);

        let mut out = self.advance_cycles_to_pending()?;
        let mut sorted: Vec<String> = touched_checkouts.into_iter().collect();
        sorted.sort();
        for ck in sorted {
            self.maybe_emit_root_report(&ck, &mut out)?;
        }
        Ok(Reply::Send(out))
    }

    fn fail_pending_download(&mut self, content_hash: ContentHash) -> Vec<String> {
        let mut touched = HashSet::new();
        if let Some(dl) = self.pending_downloads.remove(&content_hash) {
            for waiter in dl.waiters {
                if let Some(ck) = self.checkouts.get_mut(&waiter.checkout_id) {
                    ck.cycle.remove_inbound(&waiter.path);
                }
                touched.insert(waiter.checkout_id);
            }
        }
        let mut sorted: Vec<String> = touched.into_iter().collect();
        sorted.sort();
        sorted
    }

    /// Handle `BlobManifest` from master (response to `NeedBlob`): allocate one
    /// `.part` file, `pwrite` any matching FastCDC chunks from live basis files,
    /// then request only missing chunks via `NeedChunks` (or finalize & install
    /// immediately if all chunks were already in the local basis).
    pub(super) fn on_blob_manifest(
        &mut self,
        content_hash: ContentHash,
        size: u64,
        chunks: Vec<ChunkRef>,
    ) -> Result<Reply, SlaveError> {
        let Some(dl) = self.pending_downloads.get(&content_hash) else {
            return Ok(Reply::Send(Vec::new()));
        };
        let manifest = BlobManifest {
            content_hash,
            size,
            chunks,
        };
        let stage_root = dl.stage_root.clone();
        let basis_paths: Vec<HostPath> = dl
            .waiters
            .iter()
            .filter(|w| w.new.kind() == EntryKind::File)
            .filter_map(|w| self.host_for(&w.checkout_id, &w.path).ok())
            .collect();

        let Some(mut part) =
            PartBuilder::create(&stage_root, &manifest).map_err(SlaveError::io(&stage_root))?
        else {
            return self.finish_failed_download(content_hash);
        };
        part.fill_from_basis(&basis_paths)
            .map_err(SlaveError::io(&stage_root))?;

        if part.is_complete() {
            return match part.finalize().map_err(SlaveError::io(&stage_root))? {
                Some(staged) => self.install_staged_part(staged),
                None => self.finish_failed_download(content_hash),
            };
        }
        let missing = part.missing_chunks();
        if let Some(dl) = self.pending_downloads.get_mut(&content_hash) {
            dl.part = Some(part);
        }
        Ok(Reply::Send(vec![ProtocolMessage::NeedChunks {
            content_hash,
            missing,
        }]))
    }

    /// Handle `BlobReady` from master: release all queued upload-then-commit
    /// `Commit` messages for `content_hash`.
    pub(super) fn on_blob_ready(&mut self, content_hash: ContentHash) -> Result<Reply, SlaveError> {
        let out = self
            .pending_uploads
            .remove(&content_hash)
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.commit)
            .collect();
        Ok(Reply::Send(out))
    }

    /// Handle `NeedChunks` from master (during upload-then-commit): stream only
    /// the requested missing chunks from live local files.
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
        self.abort_pending_uploads(content_hash);
        self.finish_failed_download(content_hash)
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

    pub(super) fn has_pending_upload(&self, checkout_id: &str, path: &CanonicalPath, hash: ContentHash) -> bool {
        self.pending_uploads
            .get(&hash)
            .is_some_and(|ups| ups.iter().any(|u| u.checkout_id == checkout_id && &u.path == path))
    }

    pub(super) fn cancel_pending_upload(&mut self, checkout_id: &str, path: &CanonicalPath, hash: ContentHash) {
        let mut removed = Vec::new();
        if let Some(ups) = self.pending_uploads.get_mut(&hash) {
            ups.retain(|u| if u.checkout_id == checkout_id && &u.path == path { removed.push(u.transfer_id); false } else { true });
        }
        for tid in removed {
            let _ = self.take_in_flight_op(checkout_id, tid);
        }
    }

    pub(super) fn has_synced_blob_on_master(&self, hash: ContentHash) -> Result<bool, SlaveError> {
        let txn = self.store.begin_read().map_err(SlaveError::index)?;
        for ck in self.checkouts.values() {
            for path in txn.find_paths_by_content_hash(&ck.id, hash).map_err(SlaveError::index)? {
                if txn.get_last_synced_row(&ck.id, &path).map_err(SlaveError::index)?
                    .is_some_and(|r| r.base_seq.is_some() && r.content_hash == Some(hash))
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn abort_pending_uploads(&mut self, content_hash: ContentHash) {
        for u in self.pending_uploads.remove(&content_hash).unwrap_or_default() {
            if let Some((ck, commit)) = self.take_in_flight_op(&u.checkout_id, u.transfer_id) {
                for entry in commit.ops {
                    self.mark_dirty(&ck, entry.path().clone(), DirtyMode::CHANGED);
                }
            } else {
                self.mark_dirty(&u.checkout_id, u.path, DirtyMode::CHANGED);
            }
        }
    }

    pub(super) fn run_fulfill_sync(&mut self, job: FulfillJob) -> Result<Reply, SlaveError> {
        let content_hash = job.content_hash;
        let fallback_root = job
            .sources
            .first()
            .map(|p| p.as_path().to_path_buf())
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

    /// Search `CONTENT_INDEX` and active catch-up trash across ALL checkouts on
    /// this slave for a verified local copy of `want_hash` (zero-transfer dedup).
    pub(super) fn stage_local_blob(
        &self,
        target_checkout_id: &str,
        want_hash: ContentHash,
        kind: EntryKind,
        expected_size: u64,
    ) -> Result<Option<apply::LiveSource<'static>>, SlaveError> {
        let stage_root = self.checkout(target_checkout_id)?.local.clone();
        let live = self.local_blob_sources(want_hash)?;
        let trash = self.sorted_checkout_ids().into_iter().flat_map(|id| {
            self.checkouts
                .get(&id)
                .and_then(|ck| ck.catchup_trash.get(&want_hash))
                .into_iter()
                .flat_map(move |entries| {
                    entries.iter().filter_map(move |&(sz, ref p)| (sz == expected_size).then_some(p.as_path()))
                })
        });
        for src in live.iter().map(HostPath::as_path).chain(trash) {
            if let Some(source) = apply::stage_verified_from_path(&stage_root, src, kind, want_hash)? {
                if source.size() == expected_size {
                    return Ok(Some(source));
                }
            }
        }
        Ok(None)
    }

    /// Collect candidate live local file paths holding `content_hash` across all
    /// checkouts: pending uploads and `CONTENT_INDEX`.
    pub(super) fn local_blob_sources(
        &self,
        content_hash: ContentHash,
    ) -> Result<Vec<HostPath>, SlaveError> {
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
                    part: None,
                    stage_root,
                    waiters: vec![waiter],
                },
            );
            Ok(true)
        }
    }

    fn retain_pending(&mut self, drop_uploads: bool, pred: impl Fn(&str, &CanonicalPath) -> bool) {
        let checkouts = &mut self.checkouts;
        self.pending_downloads.retain(|_, dl| {
            dl.waiters.retain(|w| {
                if pred(&w.checkout_id, &w.path) {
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
        if drop_uploads {
            self.pending_uploads.retain(|_, uploads| {
                uploads.retain(|u| {
                    if pred(&u.checkout_id, &u.path) {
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
        }
    }

    pub(super) fn drop_pending_checkout_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        self.retain_pending(false, |ck, p| ck == checkout_id && p == path);
    }

    pub(super) fn clear_pending_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        self.retain_pending(true, |ck, p| ck == checkout_id && prefix.covers(p));
    }

    pub(super) fn drop_pending_checkout(&mut self, checkout_id: &str) {
        self.retain_pending(true, |ck, _| ck == checkout_id);
    }

    pub(super) fn clear_all_inflight(&mut self) {
        self.pending_downloads.clear();
        self.pending_uploads.clear();
        for ck in self.checkouts.values_mut() {
            ck.cycle.clear();
        }
    }
}
