use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use x25519_dalek::StaticSecret;

use crate::hash::SubtreeRoot;
use crate::path::CanonicalPath;

/// Random 128-bit identifier unique to a single recovery epoch.
///
/// Pairing `EpochId` with a monotonically increasing `seq` prevents false
/// matches if a master index is recreated or generation numbers are reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EpochId([u8; 16]);

impl EpochId {
    pub const ZERO: Self = Self([0; 16]);

    pub fn random() -> Self {
        let secret = StaticSecret::random();
        let hash = blake3::hash(secret.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        Self(out)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Deterministic migration ID for a legacy `restore_epochs` row so an
    /// upgraded master assigns a stable ID to pre-existing sealed restores.
    pub fn legacy_migration(prefix: &CanonicalPath, generation: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arborsync-legacy-restore-epoch-v1\0");
        hasher.update(prefix.as_str().as_bytes());
        hasher.update(&generation.to_le_bytes());
        let hash = hasher.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        Self(out)
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }

    pub fn short_hex(self) -> String {
        encode_hex(&self.0[..4])
    }
}

impl fmt::Debug for EpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EpochId({})", self.short_hex())
    }
}

impl fmt::Display for EpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short_hex())
    }
}

pub fn random_token() -> String {
    let id = EpochId::random();
    format!("rec-{}", id.short_hex())
}

pub fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Sealed epoch metadata stored in master's `recovery_epochs` table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEpoch {
    pub seq: u64,
    pub epoch_id: EpochId,
    pub sealed_root: Option<SubtreeRoot>,
    pub sealed_at_unix: u64,
}

/// Persisted per-prefix recovery record on the master.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MasterRecoveryMark {
    Recovering {
        seq: u64,
        epoch_id: EpochId,
        source_slave: String,
        source_checkout: String,
        token: Option<String>,
        hold: bool,
        writes_applied: u64,
        previous_sealed: Option<SealedEpoch>,
        started_at_unix: u64,
    },
    Sealed(SealedEpoch),
}

impl MasterRecoveryMark {
    pub fn seq(&self) -> u64 {
        match self {
            Self::Recovering { seq, .. } => *seq,
            Self::Sealed(s) => s.seq,
        }
    }

    pub fn epoch_id(&self) -> EpochId {
        match self {
            Self::Recovering { epoch_id, .. } => *epoch_id,
            Self::Sealed(s) => s.epoch_id,
        }
    }

    pub fn is_recovering(&self) -> bool {
        matches!(self, Self::Recovering { .. })
    }
}

/// Persisted master-side clearance record for one `(slave_id, checkout_id, prefix)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaveEpochRecord {
    pub epoch_id: EpochId,
    pub seq: u64,
    pub converged_at_unix: u64,
}

/// Persisted slave-side clearance record for one `(checkout_id, prefix)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedEpochRecord {
    pub epoch_id: EpochId,
    pub seq: u64,
}

/// Persisted slave-side authoritative push shield for one checkout.
///
/// Survives disconnects, reconnects, restarts, and config reloads until the
/// operator explicitly cancels it or the matching epoch seals on master.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecovery {
    pub checkout_id: String,
    pub prefix: CanonicalPath,
    pub token: String,
    pub active_epoch_id: Option<EpochId>,
}

/// Wire state for one recovery prefix sent from master to slave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireRecoveryKind {
    /// Active recovery. If `source_checkout == Some(ck_id)`, that checkout on
    /// this slave is the authorized source; every other overlapping checkout is
    /// a follower.
    Recovering {
        source_checkout: Option<String>,
        hold: bool,
    },
    /// Sealed epoch. Followers that have not cleared `(epoch_id, seq)` must
    /// converge under `TreeAuthority::Restore` (or quarantine if fresh & non-empty).
    Sealed { sealed_root: Option<SubtreeRoot> },
    /// Active recovery aborted before sealing. Followers lift the temporary
    /// fence; the source checkout keeps its local push-only shield until cancelled.
    Aborted,
    /// Read-only dry-run preview requested from `source_checkout`.
    Preview {
        preview_id: EpochId,
        source_checkout: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEntry {
    pub prefix: CanonicalPath,
    pub epoch_id: EpochId,
    pub seq: u64,
    pub kind: WireRecoveryKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedEpochEntry {
    pub prefix: CanonicalPath,
    pub epoch_id: EpochId,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutEpochReport {
    pub checkout_id: String,
    pub applied: Vec<AppliedEpochEntry>,
    pub quarantined_prefixes: Vec<CanonicalPath>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryClaim {
    pub checkout_id: String,
    pub prefix: CanonicalPath,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearedEpoch {
    pub prefix: CanonicalPath,
    pub epoch_id: EpochId,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreviewAction {
    Create,
    Replace,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewChange {
    pub path: CanonicalPath,
    pub action: PreviewAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPreview {
    pub prefix: CanonicalPath,
    pub source_slave: String,
    pub source_checkout: String,
    pub creates: u64,
    pub replaces: u64,
    pub deletes: u64,
    pub sample: Vec<PreviewChange>,
}

/// Resolution policy when aborting an active recovery that has already written to central.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbortPolicy {
    /// Only allow abort if zero writes landed on central.
    CleanOnly,
    /// Seal central's current partial tree as a new epoch so slaves converge to it.
    SealPartial,
    /// Drop the recovery lock and resume normal 3-way CAS merge.
    ResumeSteady,
}

/// Phase reported by master's recovery status query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryPhaseView {
    WaitingForSource,
    Surveying,
    Syncing,
    Converged,
    Sealed,
}

impl RecoveryPhaseView {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WaitingForSource => "waiting-for-source",
            Self::Surveying => "surveying",
            Self::Syncing => "syncing",
            Self::Converged => "converged",
            Self::Sealed => "sealed",
        }
    }
}

/// Per-slave status relative to a recovery epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaveConvergenceView {
    pub slave_id: String,
    pub connected: bool,
    pub role: String,
    pub state: String,
    pub cleared_seq: Option<u64>,
    pub quarantined: bool,
}

/// Snapshot of one active or sealed recovery prefix on master.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterRecoveryView {
    pub prefix: CanonicalPath,
    pub seq: u64,
    pub epoch_id: EpochId,
    pub phase: RecoveryPhaseView,
    pub source_slave: Option<String>,
    pub source_checkout: Option<String>,
    pub hold: bool,
    pub writes_applied: u64,
    pub pending_bulks: usize,
    pub active_wipes: usize,
    pub slaves: Vec<SlaveConvergenceView>,
}

/// Snapshot of one checkout's recovery/fence/quarantine status on a slave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaveCheckoutRecoveryView {
    pub checkout_id: String,
    pub central: CanonicalPath,
    pub source: Option<SourceRecovery>,
    pub fenced_prefixes: Vec<(CanonicalPath, u64)>,
    pub quarantined_prefixes: Vec<CanonicalPath>,
    pub applied_epochs: Vec<AppliedEpochEntry>,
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

/// Two prefixes overlap when either covers the other.
pub fn prefixes_overlap(a: &CanonicalPath, b: &CanonicalPath) -> bool {
    a.covers(b) || b.covers(a)
}

/// Read the master's optional subtree root for `path` (`None` when absent,
/// except `/` which is always `Some`).
pub fn master_subtree_root_opt(
    store: &crate::storage::RedbStorage,
    path: &CanonicalPath,
) -> Result<Option<SubtreeRoot>, crate::storage::RedbStoreError> {
    crate::index::subtree_root_opt(store, &crate::storage::CheckoutId::master(), path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_epoch_ids_and_tokens_are_distinct_and_valid() {
        let a = EpochId::random();
        let b = EpochId::random();
        assert_ne!(a, b);
        assert_eq!(a.to_hex().len(), 32);
        assert_eq!(a.short_hex().len(), 8);

        let t1 = random_token();
        let t2 = random_token();
        assert_ne!(t1, t2);
        assert!(t1.starts_with("rec-"));
        assert!(valid_token(&t1));
        assert!(!valid_token(""));
        assert!(!valid_token("bad token"));
    }

    #[test]
    fn legacy_migration_id_is_deterministic() {
        let p = CanonicalPath::parse("/src").unwrap();
        assert_eq!(
            EpochId::legacy_migration(&p, 3),
            EpochId::legacy_migration(&p, 3)
        );
        assert_ne!(
            EpochId::legacy_migration(&p, 3),
            EpochId::legacy_migration(&p, 4)
        );
    }
}
