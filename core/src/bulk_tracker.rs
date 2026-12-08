//! Shared pending bulk-apply tracking, retry, and verification state machine
//! used by both [`crate::master::Master`] and [`crate::slave::Slave`].

use std::hash::Hash;
use std::time::Instant;

use crate::apply::{ApplyBulkOutcome, VerifiedContent};
use crate::bottleneck::{Stage, Wait, Waiting};
use crate::hash::ContentHash;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::protocol::{BulkHeader, ProtocolMessage};

pub(crate) struct PendingEntry<M> {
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
    /// No matching pending entry (absent or `want_hash != pending.new.content_hash`).
    /// Caller should check whether the live path already matches `want_hash`.
    CheckLive { key: K, want_hash: ContentHash },
    /// Reconstruction or hash check failed on first try; ask once for whole file.
    Retry(ProtocolMessage),
    /// Terminal error (`size_mismatch`, `keep_live`, or `unknown_transfer`).
    Error(ProtocolMessage),
}

pub(crate) struct BulkApplyTracker<K, M> {
    waiting: Waiting<K, PendingEntry<M>>,
}

impl<K: Eq + Hash + Clone, M> BulkApplyTracker<K, M> {
    pub(crate) fn new() -> Self {
        Self {
            waiting: Waiting::new(Stage::OriginBytes),
        }
    }

    pub(crate) fn track(
        &mut self,
        key: K,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        extra: M,
        now: Instant,
    ) {
        self.waiting.insert(
            key,
            PendingEntry {
                checkout_id,
                path,
                new,
                extra,
                retried: false,
                asked_at: now,
            },
            now,
        );
    }

    pub(crate) fn matching_pending(
        &self,
        key: &K,
        header: &BulkHeader,
    ) -> Option<&PendingEntry<M>> {
        self.waiting
            .get(key)
            .filter(|entry| entry.new.content_hash == header.want_hash)
    }

    pub(crate) fn finish(&mut self, outcome: ApplyBulkOutcome<K>) -> FinishDecision<K, M> {
        match outcome {
            ApplyBulkOutcome::Ready {
                key,
                verified,
                want_hash,
            } => {
                let Some(pending) = self.waiting.get(&key) else {
                    return FinishDecision::CheckLive { key, want_hash };
                };
                if want_hash != pending.new.content_hash {
                    return FinishDecision::CheckLive { key, want_hash };
                }
                if verified.len() != pending.new.size {
                    let path = pending.path.clone();
                    let want = pending.new.size;
                    let got = verified.len();
                    self.waiting.remove(&key);
                    return FinishDecision::Error(ProtocolMessage::error(
                        "size_mismatch",
                        format!(
                            "{}: verified {got} bytes, announced {want}",
                            path.as_str()
                        ),
                    ));
                }
                let entry = self.waiting.remove(&key).expect("pending");
                FinishDecision::Commit { entry, verified }
            }
            ApplyBulkOutcome::Failed {
                key,
                path,
                want_hash,
            } => {
                let Some(pending) = self.waiting.get_mut(&key) else {
                    return FinishDecision::Error(ProtocolMessage::error(
                        "unknown_transfer",
                        path.as_str(),
                    ));
                };
                if want_hash != pending.new.content_hash {
                    return FinishDecision::Error(ProtocolMessage::error(
                        "unknown_transfer",
                        path.as_str(),
                    ));
                }
                if pending.retried {
                    self.waiting.remove(&key);
                    return FinishDecision::Error(ProtocolMessage::error(
                        "keep_live",
                        path.as_str(),
                    ));
                }
                pending.retried = true;
                pending.asked_at = Instant::now();
                FinishDecision::Retry(ProtocolMessage::SignatureRequest {
                    checkout_id: pending.checkout_id.clone(),
                    path: pending.path.clone(),
                    want_hash: pending.new.content_hash,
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

    pub(crate) fn oldest(&self) -> Option<Wait> {
        self.waiting.oldest()
    }

    pub(crate) fn oldest_where(
        &self,
        matches: impl FnMut(&K, &PendingEntry<M>) -> bool,
    ) -> Option<Wait> {
        self.waiting.oldest_where(matches)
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
        let key = ("src".to_string(), p("/src/a.txt"));

        let mut tracker: BulkApplyTracker<(String, CanonicalPath), u32> = BulkApplyTracker::new();
        tracker.track(
            key.clone(),
            "src".into(),
            p("/src/a.txt"),
            meta,
            7,
            Instant::now(),
        );

        let header = BulkHeader {
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        };
        assert!(tracker.matching_pending(&key, &header).is_some());

        let mut stage = BulkStage::create(dir.path()).unwrap();
        stage.write_all(body).unwrap();
        let verified = stage.finish(hash).unwrap();
        assert_eq!(verified.len(), body.len() as u64);

        match tracker.finish(ApplyBulkOutcome::Ready {
            key: key.clone(),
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
        let key = ("src".to_string(), p("/src/a.txt"));

        let mut tracker: BulkApplyTracker<(String, CanonicalPath), ()> = BulkApplyTracker::new();
        tracker.track(
            key.clone(),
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
            key,
            verified,
            want_hash: hash,
        }) {
            FinishDecision::Error(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "size_mismatch");
            }
            _ => panic!("expected size_mismatch Error"),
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
        let key = ("src".to_string(), p("/src/a.txt"));

        let mut tracker: BulkApplyTracker<(String, CanonicalPath), ()> = BulkApplyTracker::new();
        tracker.track(
            key.clone(),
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
            key: key.clone(),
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
            key: key.clone(),
            path: p("/src/a.txt"),
            want_hash: hash1,
        }) {
            FinishDecision::Error(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "unknown_transfer");
            }
            _ => panic!("expected unknown_transfer"),
        }
        assert!(!tracker.get(&key).unwrap().retried);

        // Real failure for hash2 retries once, then fails with keep_live.
        let header2 = BulkHeader {
            path: p("/src/a.txt"),
            checkout_id: "src".into(),
            want_hash: hash2,
            encoding: BulkEncoding::Whole,
            size: 3,
        };
        let job = ApplyBulkJob::prepare(
            key.clone(),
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
                want_hash,
                signature,
                ..
            }) => {
                assert_eq!(want_hash, hash2);
                assert!(signature.is_empty());
            }
            _ => panic!("expected Retry"),
        }
        assert!(tracker.get(&key).unwrap().retried);

        match tracker.finish(ApplyBulkOutcome::Failed {
            key,
            path: p("/src/a.txt"),
            want_hash: hash2,
        }) {
            FinishDecision::Error(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "keep_live");
            }
            _ => panic!("expected keep_live"),
        }
        assert_eq!(tracker.len(), 0);
    }
}
