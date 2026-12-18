use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::meta::FileMetadata;
use crate::path::CanonicalPath;

/// Planned sync action for one path in `--safe` preview mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PlanAction {
    Pull,
    DeleteLocal,
    UpdateMode,
    Conflict,
    PushEdit,
    PushDelete,
}

impl PlanAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pull => "PULL",
            Self::DeleteLocal => "DELETE_LOCAL",
            Self::UpdateMode => "UPDATE_MODE",
            Self::Conflict => "CONFLICT",
            Self::PushEdit => "PUSH_EDIT",
            Self::PushDelete => "PUSH_DELETE",
        }
    }
}

impl fmt::Display for PlanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One line in a [`SyncPlan`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PlanEntry {
    pub path: CanonicalPath,
    pub action: PlanAction,
}

/// Lightweight stat fingerprint of a local entry used to detect local changes
/// between a `--safe` preview and a subsequent live run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalFingerprint {
    pub size: u64,
    pub mtime_ns: i64,
    pub mode: u32,
}

impl LocalFingerprint {
    /// Observe the current stat fingerprint of `host` without following symlinks.
    /// Returns `Ok(None)` when the path does not exist.
    pub fn observe(host: &Path) -> io::Result<Option<Self>> {
        match fs::symlink_metadata(host) {
            Ok(st) => {
                let mtime_ns = st
                    .mtime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(st.mtime_nsec());
                Ok(Some(Self {
                    size: if st.is_dir() { 0 } else { st.len() },
                    mtime_ns: if st.is_dir() { 0 } else { mtime_ns },
                    mode: st.mode() & 0o177_777,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn from_meta(meta: &FileMetadata) -> Self {
        match meta {
            FileMetadata::File(f) => Self {
                size: f.size(),
                mtime_ns: f.mtime_ns(),
                mode: f.mode() & 0o177_777,
            },
            FileMetadata::Symlink(s) => Self {
                size: s.size(),
                mtime_ns: s.mtime_ns(),
                mode: s.mode() & 0o177_777,
            },
            FileMetadata::Dir(d) => Self {
                size: 0,
                mtime_ns: 0,
                mode: d.mode() & 0o177_777,
            },
        }
    }
}

/// Computed sync plan for a single checkout at `master_seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlan {
    pub checkout_id: String,
    pub master_seq: u64,
    pub plan_hash: [u8; 32],
    pub entries: Vec<PlanEntry>,
    pub fingerprints: BTreeMap<CanonicalPath, Option<LocalFingerprint>>,
}

impl SyncPlan {
    pub fn build(
        checkout_id: String,
        master_seq: u64,
        mut entries: Vec<PlanEntry>,
        fingerprints: BTreeMap<CanonicalPath, Option<LocalFingerprint>>,
    ) -> Self {
        entries.sort();
        entries.dedup();
        let plan_hash = compute_plan_hash(&checkout_id, master_seq, &entries);
        Self {
            checkout_id,
            master_seq,
            plan_hash,
            entries,
            fingerprints,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hash_hex(&self) -> String {
        encode_hex(&self.plan_hash)
    }

    pub fn to_saved(&self) -> SavedSyncPlan {
        SavedSyncPlan {
            master_seq: self.master_seq,
            plan_hash: self.plan_hash,
            entries: self.entries.clone(),
            fingerprints: self.fingerprints.clone(),
        }
    }

    pub fn format_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "plan checkout={} master_seq={} entries={}",
            self.checkout_id,
            self.master_seq,
            self.entries.len()
        );
        let mut pulls = 0usize;
        let mut deletes = 0usize;
        let mut modes = 0usize;
        let mut conflicts = 0usize;
        let mut push_edits = 0usize;
        let mut push_deletes = 0usize;
        for entry in &self.entries {
            let _ = writeln!(out, "{} {}", entry.action, entry.path.as_str());
            match entry.action {
                PlanAction::Pull => pulls += 1,
                PlanAction::DeleteLocal => deletes += 1,
                PlanAction::UpdateMode => modes += 1,
                PlanAction::Conflict => conflicts += 1,
                PlanAction::PushEdit => push_edits += 1,
                PlanAction::PushDelete => push_deletes += 1,
            }
        }
        let _ = writeln!(
            out,
            "summary pull={pulls} delete_local={deletes} update_mode={modes} conflict={conflicts} push_edit={push_edits} push_delete={push_deletes} plan_hash={}",
            self.hash_hex()
        );
        out
    }
}

/// Persisted plan saved in redb (`SAVED_PLAN`) by `arborsync slave --safe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSyncPlan {
    pub master_seq: u64,
    pub plan_hash: [u8; 32],
    pub entries: Vec<PlanEntry>,
    pub fingerprints: BTreeMap<CanonicalPath, Option<LocalFingerprint>>,
}

impl SavedSyncPlan {
    pub fn matches(&self, fresh: &SyncPlan) -> bool {
        self.master_seq == fresh.master_seq
            && self.plan_hash == fresh.plan_hash
            && self.fingerprints == fresh.fingerprints
    }

    pub fn hash_hex(&self) -> String {
        encode_hex(&self.plan_hash)
    }
}

pub fn compute_plan_hash(checkout_id: &str, master_seq: u64, entries: &[PlanEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arborsync-plan-v1\0");
    hasher.update(checkout_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(&master_seq.to_le_bytes());
    for entry in entries {
        hasher.update(entry.action.as_str().as_bytes());
        hasher.update(&[0]);
        hasher.update(entry.path.as_str().as_bytes());
        hasher.update(&[0]);
    }
    *hasher.finalize().as_bytes()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
