//! Shared pending bulk-apply tracking, retry, and verification state machine
//! used by both [`crate::master::Master`] and [`crate::slave::Slave`].

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Instant;

use crate::apply::{ApplyBulkOutcome, VerifiedContent};
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{BulkHeader, ProtocolMessage, TransferFailure, TransferId};

pub(crate) struct PendingEntry<M> {
    pub transfer_id: TransferId,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub new: FileMetadata,
    pub extra: M,
    pub retried: bool,
    /// When the last `SignatureRequest` for this row went out. The origin-bytes
    /// wait keeps its original stamp; this clock only gates a re-ask.
    pub asked_at: Instant,
}

pub(crate) enum FinishDecision<K, M> {
    /// Verified bytes matched the pending entry's hash and announced size.
    /// The entry has been removed from the tracker.
    Commit {
        entry: PendingEntry<M>,
        verified: VerifiedContent,
    },
    /// No matching pending entry (absent or mismatched transfer/hash).
    /// Caller should check whether the live path already matches `want_hash`.
    CheckLive {
        #[allow(dead_code)]
        key: K,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
    /// Reconstruction or hash check failed on first try; ask once for whole file.
    Retry(ProtocolMessage),
    /// Terminal failure (`SizeMismatch`, `KeepLive`, or `UnknownTransfer`).
    Failed {
        id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        failure: TransferFailure,
    },
}

pub(crate) struct BulkApplyTracker<K, M> {
    waiting: HashMap<K, PendingEntry<M>>,
}

impl<K: Eq + Hash + Clone, M> BulkApplyTracker<K, M> {
    pub(crate) fn new() -> Self {
        Self {
            waiting: HashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn track(
        &mut self,
        key: K,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        extra: M,
        now: Instant,
    ) {
        self.waiting.insert(
            key,
            PendingEntry {
                transfer_id,
                checkout_id,
                path,
                new,
                extra,
                retried: false,
                asked_at: now,
            },
        );
    }

    pub(crate) fn matching_pending(
        &self,
        key: &K,
        header: &BulkHeader,
    ) -> Option<&PendingEntry<M>> {
        self.waiting.get(key).filter(|entry| {
            entry.transfer_id == header.transfer_id
                && entry.checkout_id == header.checkout_id
                && entry.path == header.path
                && entry.new.content_hash() == header.want_hash
        })
    }

    pub(crate) fn finish(&mut self, outcome: ApplyBulkOutcome<K>) -> FinishDecision<K, M> {
        match outcome {
            ApplyBulkOutcome::Ready {
                key,
                transfer_id,
                checkout_id,
                path,
                verified,
                want_hash,
            } => {
                let Some(pending) = self.waiting.get(&key) else {
                    return FinishDecision::CheckLive {
                        key,
                        transfer_id,
                        checkout_id,
                        path,
                        want_hash,
                    };
                };
                if pending.transfer_id != transfer_id
                    || pending.checkout_id != checkout_id
                    || pending.path != path
                    || want_hash != pending.new.content_hash()
                {
                    return FinishDecision::CheckLive {
                        key,
                        transfer_id,
                        checkout_id,
                        path,
                        want_hash,
                    };
                }
                if verified.len() != pending.new.size() {
                    let id = pending.transfer_id;
                    let checkout_id = pending.checkout_id.clone();
                    let path = pending.path.clone();
                    let want = pending.new.size();
                    let got = verified.len();
                    self.waiting.remove(&key);
                    return FinishDecision::Failed {
                        id,
                        checkout_id,
                        path,
                        failure: TransferFailure::SizeMismatch { got, want },
                    };
                }
                let entry = self.waiting.remove(&key).expect("pending");
                FinishDecision::Commit { entry, verified }
            }
            ApplyBulkOutcome::Failed {
                key,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            } => {
                let Some(pending) = self.waiting.get_mut(&key) else {
                    return FinishDecision::Failed {
                        id: transfer_id,
                        checkout_id,
                        path,
                        failure: TransferFailure::UnknownTransfer,
                    };
                };
                if pending.transfer_id != transfer_id
                    || pending.checkout_id != checkout_id
                    || pending.path != path
                    || want_hash != pending.new.content_hash()
                {
                    return FinishDecision::Failed {
                        id: transfer_id,
                        checkout_id,
                        path,
                        failure: TransferFailure::UnknownTransfer,
                    };
                }
                if pending.retried {
                    let entry = self.waiting.remove(&key).expect("pending");
                    return FinishDecision::Failed {
                        id: entry.transfer_id,
                        checkout_id: entry.checkout_id,
                        path: entry.path,
                        failure: TransferFailure::KeepLive,
                    };
                }
                pending.retried = true;
                pending.asked_at = Instant::now();
                FinishDecision::Retry(ProtocolMessage::SignatureRequest {
                    transfer_id: pending.transfer_id,
                    checkout_id: pending.checkout_id.clone(),
                    path: pending.path.clone(),
                    want_hash: pending.new.content_hash(),
                    signature: Vec::new(),
                })
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<PendingEntry<M>> {
        self.waiting.remove(key)
    }

    pub(crate) fn get(&self, key: &K) -> Option<&PendingEntry<M>> {
        self.waiting.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut PendingEntry<M>> {
        self.waiting.get_mut(key)
    }

    pub(crate) fn retain(&mut self, keep: impl FnMut(&K, &mut PendingEntry<M>) -> bool) {
        self.waiting.retain(keep);
    }

    pub(crate) fn clear(&mut self) {
        self.waiting.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.waiting.len()
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.waiting.keys()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &PendingEntry<M>> {
        self.waiting.values()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::Instant;

    use super::*;
    use crate::apply::{ApplyBulkJob, BulkStage};
    use crate::meta::hash_bytes;
    use crate::protocol::BulkEncoding;

    fn p(s: &str) -> CanonicalPath {
        CanonicalPath::parse(s).unwrap()
    }

    #[test]
    fn tracker_commits_verified_content_matching_hash_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"hello-world";
        let hash = hash_bytes(body);
        let meta = FileMetadata::file(body.len() as u64, 100, 0o100644, hash);
        let id = TransferId(1);

        let mut tracker: BulkApplyTracker<TransferId, u32> = BulkApplyTracker::new();
        tracker.track(id, id, "src".into(), p("/src/a.txt"), meta, 7, Instant::now());

        let header = BulkHeader {
            transfer_id: id,
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        assert!(tracker.matching_pending(&id, &header).is_some());

        let mut stage = BulkStage::create(dir.path()).unwrap();
        stage.write_all(body).unwrap();
        let verified = stage.finish(hash).unwrap();
        assert_eq!(verified.len(), body.len() as u64);

        match tracker.finish(ApplyBulkOutcome::Ready {
            key: id,
            transfer_id: id,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            verified,
            want_hash: hash,
        }) {
            FinishDecision::Commit { entry, verified } => {
                assert_eq!(entry.extra, 7);
                assert_eq!(verified.read_bytes().unwrap(), body);
            }
            _ => panic!("expected Commit"),
        }
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn tracker_rejects_verified_length_mismatch_and_drops_pending() {
        let dir = tempfile::tempdir().unwrap();
        let body = b"hello";
        let hash = hash_bytes(body);
        let bogus_meta = FileMetadata::file(999, 100, 0o100644, hash);
        let id = TransferId(1);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/a.txt"),
            bogus_meta,
            (),
            Instant::now(),
        );

        let mut stage = BulkStage::create(dir.path()).unwrap();
        stage.write_all(body).unwrap();
        let verified = stage.finish(hash).unwrap();

        match tracker.finish(ApplyBulkOutcome::Ready {
            key: id,
            transfer_id: id,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            verified,
            want_hash: hash,
        }) {
            FinishDecision::Failed {
                id: fid,
                failure: TransferFailure::SizeMismatch { got, want },
                ..
            } => {
                assert_eq!(fid, id);
                assert_eq!((got, want), (body.len() as u64, 999));
            }
            _ => panic!("expected SizeMismatch Failed"),
        }
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn tracker_passes_want_hash_on_mismatch_and_ignores_stale_failure() {
        let dir = tempfile::tempdir().unwrap();
        let body1 = b"v1";
        let hash1 = hash_bytes(body1);
        let body2 = b"v2-newer";
        let hash2 = hash_bytes(body2);
        let meta2 = FileMetadata::file(body2.len() as u64, 200, 0o100644, hash2);
        let id = TransferId(2);

        let mut tracker: BulkApplyTracker<TransferId, ()> = BulkApplyTracker::new();
        tracker.track(
            id,
            id,
            "src".into(),
            p("/src/a.txt"),
            meta2,
            (),
            Instant::now(),
        );

        let mut stage = BulkStage::create(dir.path()).unwrap();
        stage.write_all(body1).unwrap();
        let verified1 = stage.finish(hash1).unwrap();

        match tracker.finish(ApplyBulkOutcome::Ready {
            key: id,
            transfer_id: id,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            verified: verified1,
            want_hash: hash1,
        }) {
            FinishDecision::CheckLive { want_hash, .. } => {
                assert_eq!(want_hash, hash1, "must pass want_hash, not pending hash");
            }
            _ => panic!("expected CheckLive"),
        }
        assert_eq!(tracker.len(), 1);

        // Stale failure for hash1 must not consume retry budget for hash2.
        match tracker.finish(ApplyBulkOutcome::Failed {
            key: id,
            transfer_id: id,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            want_hash: hash1,
        }) {
            FinishDecision::Failed {
                failure: TransferFailure::UnknownTransfer,
                ..
            } => {}
            _ => panic!("expected UnknownTransfer"),
        }
        assert!(!tracker.get(&id).unwrap().retried);

        // Real failure for hash2 retries once, then fails with KeepLive.
        let header2 = BulkHeader {
            transfer_id: id,
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash2,
            encoding: BulkEncoding::Whole,
            size: 3,
        };
        let job = ApplyBulkJob::prepare(
            id,
            &header2,
            crate::meta::EntryKind::File,
            dir.path().to_path_buf(),
            &dir.path().join("a.txt"),
            false,
        )
        .unwrap();
        let outcome = job.run_slice(b"bad").unwrap();
        match tracker.finish(outcome) {
            FinishDecision::Retry(ProtocolMessage::SignatureRequest {
                transfer_id,
                want_hash,
                signature,
                ..
            }) => {
                assert_eq!(transfer_id, id);
                assert_eq!(want_hash, hash2);
                assert!(signature.is_empty());
            }
            _ => panic!("expected Retry"),
        }
        assert!(tracker.get(&id).unwrap().retried);

        match tracker.finish(ApplyBulkOutcome::Failed {
            key: id,
            transfer_id: id,
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            want_hash: hash2,
        }) {
            FinishDecision::Failed {
                id: fid,
                failure: TransferFailure::KeepLive,
                ..
            } => {
                assert_eq!(fid, id);
            }
            _ => panic!("expected KeepLive"),
        }
        assert_eq!(tracker.len(), 0);
    }
}
