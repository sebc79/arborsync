use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::meta::StatFingerprint;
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
    pub seq: Option<u64>,
}

/// Computed sync plan for a single checkout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlan {
    pub checkout_id: String,
    pub plan_hash: [u8; 32],
    pub entries: Vec<PlanEntry>,
    pub fingerprints: BTreeMap<CanonicalPath, Option<StatFingerprint>>,
}

impl SyncPlan {
    pub fn build(
        checkout_id: String,
        mut entries: Vec<PlanEntry>,
        fingerprints: BTreeMap<CanonicalPath, Option<StatFingerprint>>,
    ) -> Self {
        entries.sort();
        entries.dedup();
        let plan_hash = compute_plan_hash(&checkout_id, &entries);
        Self {
            checkout_id,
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
            plan_hash: self.plan_hash,
            entries: self.entries.clone(),
            fingerprints: self.fingerprints.clone(),
        }
    }

    pub fn format_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "plan checkout={} entries={}",
            self.checkout_id,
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
    pub plan_hash: [u8; 32],
    pub entries: Vec<PlanEntry>,
    pub fingerprints: BTreeMap<CanonicalPath, Option<StatFingerprint>>,
}

impl SavedSyncPlan {
    pub fn matches(&self, fresh: &SyncPlan) -> bool {
        self.plan_hash == fresh.plan_hash && self.fingerprints == fresh.fingerprints
    }

    pub fn hash_hex(&self) -> String {
        encode_hex(&self.plan_hash)
    }
}

pub fn compute_plan_hash(checkout_id: &str, entries: &[PlanEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arborsync-plan-v2\0");
    hasher.update(checkout_id.as_bytes());
    hasher.update(&[0]);
    for entry in entries {
        hasher.update(entry.action.as_str().as_bytes());
        hasher.update(&[0]);
        hasher.update(entry.path.as_str().as_bytes());
        hasher.update(&[0]);
        if let Some(seq) = entry.seq {
            hasher.update(&[1]);
            hasher.update(&seq.to_le_bytes());
        } else {
            hasher.update(&[0]);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> CanonicalPath {
        CanonicalPath::parse(s).unwrap()
    }

    fn fp(ino: u64) -> StatFingerprint {
        StatFingerprint {
            dev: 1,
            ino,
            size: 10,
            mtime_ns: 100,
            ctime_ns: 100,
        }
    }

    #[test]
    fn plan_hash_and_matches_track_per_entry_seq_and_fingerprints() {
        let base_entries = vec![
            PlanEntry { path: p("/src/a.txt"), action: PlanAction::Pull, seq: Some(3) },
            PlanEntry { path: p("/src/b.txt"), action: PlanAction::PushEdit, seq: Some(1) },
            PlanEntry { path: p("/src/c.txt"), action: PlanAction::DeleteLocal, seq: None },
        ];
        let mut fps = BTreeMap::new();
        fps.insert(p("/src/a.txt"), None);
        fps.insert(p("/src/b.txt"), Some(fp(10)));
        fps.insert(p("/src/c.txt"), Some(fp(20)));

        let plan = SyncPlan::build("src".into(), base_entries.clone(), fps.clone());
        let saved = plan.to_saved();

        // Identical entries (even unsorted input) and fingerprints match.
        let reversed: Vec<PlanEntry> = base_entries.iter().rev().cloned().collect();
        let same = SyncPlan::build("src".into(), reversed, fps.clone());
        assert!(saved.matches(&same));
        assert_eq!(plan.plan_hash, same.plan_hash);

        // Changing a planned entry's seq (same path & action) invalidates the plan hash.
        let mut bumped_seq = base_entries.clone();
        bumped_seq[0].seq = Some(4);
        let diff_seq = SyncPlan::build("src".into(), bumped_seq, fps.clone());
        assert_ne!(diff_seq.plan_hash, plan.plan_hash);
        assert!(!saved.matches(&diff_seq));

        // None vs Some(0) must produce distinct hashes.
        let mut zero_seq = base_entries.clone();
        zero_seq[2].seq = Some(0);
        let diff_zero = SyncPlan::build("src".into(), zero_seq, fps.clone());
        assert_ne!(diff_zero.plan_hash, plan.plan_hash);
        assert!(!saved.matches(&diff_zero));

        // Changing a local StatFingerprint invalidates matches even with identical plan_hash.
        let mut diff_fps = fps.clone();
        diff_fps.insert(p("/src/b.txt"), Some(fp(11)));
        let changed_fp = SyncPlan::build("src".into(), base_entries, diff_fps);
        assert_eq!(changed_fp.plan_hash, plan.plan_hash);
        assert!(!saved.matches(&changed_fp));

        // Report formatting omits stale global master_seq and includes plan_hash.
        let report = plan.format_report();
        assert!(report.starts_with("plan checkout=src entries=3\n"));
        assert!(!report.contains("master_seq="));
        assert!(report.contains(&plan.hash_hex()));
    }
}
