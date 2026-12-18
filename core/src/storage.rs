use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicUsize;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, DirNode, FileNode};
use crate::merkle::{
    DirChild, empty_dir_node, file_node, file_node_with_raw_mode, hash_dir_entry_bytes,
};
use crate::meta::{EntryKind, FileMetadata, decode_wire_with_raw_mode};
use crate::path::{CanonicalPath, EntryName, PathScopes, strip_central};
use crate::protocol::{JournalPosition, OperationId, ProtocolMessage, TransferId};
use crate::recovery::{
    AppliedEpochRecord, EpochId, MasterRecoveryMark, RecoveryWriteIntent, SealedEpoch,
    SlaveEpochRecord, SourceRecovery,
};

/// Previous layout that permitted non-canonical POSIX file-type bits in `meta`.
const LEGACY_META_SCHEMA_VERSION: u16 = 2;
/// Current layout: canonical POSIX file-type bits in `meta` with matching
/// derived `children` and `dir_nodes` hashes.
const META_SCHEMA_VERSION: u16 = 3;
/// Key inside [`SCHEMA_META`] storing the completed `meta` schema version (`u16le`).
const SCHEMA_META_VERSION_KEY: &[u8] = b"meta_schema_version";
/// Record envelope magic prefix for versioned `PENDING_OUTBOUND` rows.
const PENDING_OUTBOUND_MAGIC: [u8; 4] = *b"ASPO";
/// Current schema version for persisted `PENDING_OUTBOUND` rows (and `0x02`
/// rename-destination secondary index coverage in `PENDING_OUTBOUND_SEQ`).
const PENDING_OUTBOUND_SCHEMA_VERSION: u16 = 5;
/// Key inside [`SCHEMA_META`] storing the completed `pending_outbound` schema version (`u16le`).
const SCHEMA_PENDING_OUTBOUND_VERSION_KEY: &[u8] = b"pending_outbound_schema_version";
/// Key prefix inside [`SCHEMA_META`] storing per-checkout `(generation_le[8] || next_seq_le[8])`.
const SCHEMA_OUTBOUND_OP_SEQ_PREFIX: &[u8] = b"outbound_op_seq\0";
/// Record envelope magic prefix for versioned `COMMITTED_OPERATIONS` rows.
const COMMITTED_OP_MAGIC: [u8; 4] = *b"ASCO";
/// Current schema version for persisted `COMMITTED_OPERATIONS` rows.
const COMMITTED_OPS_SCHEMA_VERSION: u16 = 3;
/// Key inside [`SCHEMA_META`] storing the completed `committed_operations` schema version (`u16le`).
const SCHEMA_COMMITTED_OPS_VERSION_KEY: &[u8] = b"committed_ops_schema_version";
/// Maximum number of `META` rows inspected per batch during v2 -> v3 migration.
const MIGRATION_BATCH_SIZE: usize = 1024;

fn encode_meta(meta: &FileMetadata) -> Result<Vec<u8>, RedbStoreError> {
    let mut out = META_SCHEMA_VERSION.to_le_bytes().to_vec();
    out.extend(
        bincode::serde::encode_to_vec(meta, bincode::config::standard())
            .map_err(|e| RedbStoreError::Bincode(e.to_string()))?,
    );
    Ok(out)
}

fn split_meta_version(bytes: &[u8]) -> Result<(u16, &[u8]), RedbStoreError> {
    let (prefix, body) = bytes
        .split_at_checked(2)
        .ok_or_else(|| RedbStoreError::Bincode("meta row has no schema prefix".into()))?;
    Ok((u16::from_le_bytes([prefix[0], prefix[1]]), body))
}

fn decode_schema_version(bytes: &[u8]) -> Result<u16, RedbStoreError> {
    let raw: [u8; 2] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("schema_meta version is not 2 bytes".into()))?;
    Ok(u16::from_le_bytes(raw))
}

fn decode_meta(bytes: &[u8]) -> Result<FileMetadata, RedbStoreError> {
    decode_meta_with_flag(bytes, None)
}

fn decode_meta_with_flag(
    bytes: &[u8],
    saw_legacy_meta: Option<&AtomicBool>,
) -> Result<FileMetadata, RedbStoreError> {
    let (version, body) = split_meta_version(bytes)?;
    match version {
        META_SCHEMA_VERSION => {}
        LEGACY_META_SCHEMA_VERSION => {
            if let Some(flag) = saw_legacy_meta {
                flag.store(true, Ordering::Relaxed);
            }
        }
        other => return Err(RedbStoreError::UnsupportedMetaSchema(other)),
    }
    let (meta, _) = bincode::serde::decode_from_slice(body, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    Ok(meta)
}

/// Master uses the empty string. Slaves pass the checkout’s stable id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckoutId(String);

impl CheckoutId {
    pub fn master() -> Self {
        Self(String::new())
    }

    pub fn new(id: impl Into<String>) -> Self {
        let id = id.into();
        assert!(
            !id.bytes().any(|b| b == 0 || b == 1),
            "checkout id must not contain NUL (0x00) or SOH (0x01)"
        );
        Self(id)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Random 128-bit identifier linking a durable filesystem displacement record
/// to the `redb` write transaction that commits its index outcome.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MutationId(pub [u8; 16]);

impl MutationId {
    pub const ZERO: Self = Self([0; 16]);

    pub fn random() -> Self {
        let mut out = [0u8; 16];
        SystemRandom::new()
            .fill(&mut out)
            .expect("system CSPRNG failed");
        Self(out)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

const SCHEMA_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const DIR_NODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dir_nodes");
const CHILDREN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("children");
const LAST_SYNCED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("last_synced");
/// `(checkout_id, canonical_path)` keys whose cached regular-file content
/// hash is suspect/unresolved and MUST NOT be reused by stat-cache lookups
/// until a verified observation supersedes or deletes the entry.
const UNVERIFIED_HASHES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("unverified_hashes");
/// Durable per-checkout pending outbound delete and rename operations keyed by
/// `(checkout_id, key_path)` (`root` for `Delete`, `from` for `Rename`) so
/// crash/restart/reconnect cannot lose uncommitted outbound CAS intent.
const PENDING_OUTBOUND: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pending_outbound");
/// Secondary index over [`PENDING_OUTBOUND`] ordered by `(checkout_id, generation, seq)`
/// (`0x00` prefix), tracking unsettled [`OperationId::Legacy`] rows (`0x01` prefix),
/// and tracking unsettled [`PendingRename`] destinations (`0x02` prefix) so
/// contiguous watermark computation and unsettled-journal coverage checks are
/// strictly `O(log N)` with zero `PENDING_OUTBOUND` row decodes.
const PENDING_OUTBOUND_SEQ: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("pending_outbound_seq");
const RECOVERY_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("recovery_epochs");
const SLAVE_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slave_epochs");
const APPLIED_RECOVERY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("applied_recovery");
const SOURCE_RECOVERY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("source_recovery");
const RECOVERY_INTENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("recovery_intents");
const COMMITTED_MUTATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("committed_mutations");
/// Persistent master outcome ledger mapping `(slave_id, checkout_id, op_id)`
/// to committed `Delete` / `Rename` outcomes, reclaimed exclusively via
/// slave-acknowledged contiguous sequence watermarks.
const COMMITTED_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("committed_operations");
const ALL_TABLES: [TableDefinition<'static, &'static [u8], &'static [u8]>; 15] = [
    SCHEMA_META,
    META,
    DIR_NODES,
    CHILDREN,
    LAST_SYNCED,
    UNVERIFIED_HASHES,
    PENDING_OUTBOUND,
    PENDING_OUTBOUND_SEQ,
    RECOVERY_EPOCHS,
    SLAVE_EPOCHS,
    APPLIED_RECOVERY,
    SOURCE_RECOVERY,
    RECOVERY_INTENTS,
    COMMITTED_MUTATIONS,
    COMMITTED_OPERATIONS,
];
/// Transaction-local temporary table storing pending parent directories
/// needing bottom-up Merkle repair during `migrate_meta_v2_to_v3`, keyed by
/// `(depth_be_u64, checkout_id, 0x00, canonical_path)`. Opened lazily only
/// when a dirty directory is queued and deleted via `txn.delete_table`
/// inside the same write transaction before commit so zero persistent
/// trace remains and peak migration memory stays strictly O(`MIGRATION_BATCH_SIZE`).
const MIGRATION_DIRTY_DIRS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("_migration_dirty_dirs_tmp");

const RECOVERY_SEQ_KEY: &[u8] = b"\0next_seq";

#[derive(Debug, thiserror::Error)]
pub enum RedbStoreError {
    #[error(transparent)]
    Redb(Box<redb::Error>),
    #[error("bincode: {0}")]
    Bincode(String),
    #[error("unsupported meta schema version {0}")]
    UnsupportedMetaSchema(u16),
    #[error("unsupported pending_outbound journal schema version {0}")]
    UnsupportedJournalSchema(u16),
    #[error("unsupported committed_operations schema version {0}")]
    UnsupportedCommittedOpsSchema(u16),
    #[error("pending outbound journal invariant violated: {0}")]
    JournalInvariant(String),
    #[error("stored hash is not 32 bytes")]
    BadHash,
}

/// Verified durable watermark state for one checkout's outbound journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckoutWatermark {
    pub generation: u64,
    pub settled_seq: u64,
    pub legacy_ops_settled: bool,
}

impl CheckoutWatermark {
    /// Conservative fallback used only when storage cannot be inspected:
    /// authorizes ZERO positioned reclamation and ZERO legacy reclamation.
    pub const UNVERIFIED: Self = Self {
        generation: 0,
        settled_seq: 0,
        legacy_ops_settled: false,
    };
}

/// Outcome of an atomic exact-ID settlement against `PENDING_OUTBOUND`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalSettlement<T> {
    /// Matching journal row was found and atomically removed.
    Settled(T),
    /// Journal row was absent or held a different operation; the original
    /// operation has already been superseded.
    Superseded,
}

impl<T> JournalSettlement<T> {
    pub const fn is_settled(&self) -> bool {
        matches!(self, Self::Settled(_))
    }
}

/// Outcome of an atomic directory-CAS retry replacement against `PENDING_OUTBOUND`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetryOutcome<T> {
    /// Original operation was absent, mismatched, or already retried;
    /// caller must NOT transmit a retry.
    Superseded,
    /// Original operation was atomically retired and replaced in storage
    /// with this newly persisted retry operation.
    Persisted(T),
}

impl RedbStoreError {
    pub fn is_index_locked(&self) -> bool {
        matches!(
            self,
            Self::Redb(err) if matches!(err.as_ref(), redb::Error::DatabaseAlreadyOpen)
        )
    }
}

macro_rules! from_redb {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for RedbStoreError {
                fn from(err: $ty) -> Self {
                    Self::Redb(Box::new(redb::Error::from(err)))
                }
            }
        )+
    };
}

from_redb!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
);

/// Result of looking up an indexed row together with whether its cached
/// content hash is safe to reuse for `(size, mtime)` stat-cache hits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexedMeta {
    /// No indexed row for this path.
    Absent,
    /// Indexed row whose cached content hash is safe to reuse when stat
    /// attributes match.
    Cached(FileMetadata),
    /// Indexed row whose cached content hash is invalidated/suspect and
    /// MUST NOT be reused as a stat-cache hint until superseded by a
    /// verified observation.
    NeedsVerification(FileMetadata),
}

impl IndexedMeta {
    pub fn meta(&self) -> Option<&FileMetadata> {
        match self {
            Self::Absent => None,
            Self::Cached(meta) | Self::NeedsVerification(meta) => Some(meta),
        }
    }

    pub fn into_meta(self) -> Option<FileMetadata> {
        match self {
            Self::Absent => None,
            Self::Cached(meta) | Self::NeedsVerification(meta) => Some(meta),
        }
    }

    /// Metadata usable as a cached-hash hint for `meta::inspect_for_hash`
    /// or `meta::collect_for_rescan_status`. Returns `None` for both
    /// `Absent` and `NeedsVerification`.
    pub fn cache_hint(&self) -> Option<&FileMetadata> {
        match self {
            Self::Cached(meta) => Some(meta),
            Self::Absent | Self::NeedsVerification(_) => None,
        }
    }

    pub fn needs_verification(&self) -> bool {
        matches!(self, Self::NeedsVerification(_))
    }
}

/// Specifies how an entry in `UNVERIFIED_HASHES` should be cleared in a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnverifiedClear<'a> {
    Exact(&'a CanonicalPath),
    Prefix(&'a CanonicalPath),
}

/// Owned clear operation for the persistent `UNVERIFIED_HASHES` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnverifiedClearOp {
    Exact {
        ck: CheckoutId,
        path: CanonicalPath,
    },
    Prefix {
        ck: CheckoutId,
        prefix: CanonicalPath,
    },
}

/// Owned batch of pending `UNVERIFIED_HASHES` mark and clear operations.
///
/// Invariant: pending entries are discarded **only** after the `redb` write
/// transaction returns `Ok(())`. If a commit fails, the batch retains all
/// uncommitted obligations for error recovery.
#[derive(Clone, Debug, Default)]
pub struct VerificationBatch {
    marks: Vec<(CheckoutId, CanonicalPath)>,
    clears: Vec<UnverifiedClearOp>,
}

impl VerificationBatch {
    pub fn mark(&mut self, ck: CheckoutId, path: CanonicalPath) {
        if !self.clears.is_empty() {
            self.clears.retain(|op| match op {
                UnverifiedClearOp::Exact { ck: c, path: p } => !(c == &ck && p == &path),
                UnverifiedClearOp::Prefix { ck: c, prefix } => {
                    !(c == &ck && prefix.covers(&path))
                }
            });
        }
        self.marks.push((ck, path));
    }

    pub fn clear_exact(&mut self, ck: CheckoutId, path: CanonicalPath) {
        self.clears.push(UnverifiedClearOp::Exact { ck, path });
    }

    pub fn clear_prefix(&mut self, ck: CheckoutId, prefix: CanonicalPath) {
        self.clears.push(UnverifiedClearOp::Prefix { ck, prefix });
    }

    pub fn clear_for_meta(&mut self, ck: CheckoutId, path: CanonicalPath, is_dir: bool) {
        if is_dir {
            self.clear_exact(ck, path);
        } else {
            self.clear_prefix(ck, path);
        }
    }

    pub fn has_marks(&self) -> bool {
        !self.marks.is_empty()
    }

    pub fn has_clears(&self) -> bool {
        !self.clears.is_empty()
    }

    pub fn marks_len(&self) -> usize {
        self.marks.len()
    }

    pub fn clears_len(&self) -> usize {
        self.clears.len()
    }

    pub fn extend_marks(&mut self, iter: impl IntoIterator<Item = (CheckoutId, CanonicalPath)>) {
        for (ck, path) in iter {
            self.mark(ck, path);
        }
    }

    pub fn commit_marks(&mut self, store: &RedbStorage) -> Result<(), RedbStoreError> {
        if self.marks.is_empty() {
            return Ok(());
        }
        store.mark_hashes_unverified_slice(&self.marks)?;
        self.marks.clear();
        Ok(())
    }

    pub fn commit_clears(&mut self, store: &RedbStorage) -> Result<(), RedbStoreError> {
        if self.clears.is_empty() {
            return Ok(());
        }
        store.clear_hashes_unverified_ops(&self.clears)?;
        self.clears.clear();
        Ok(())
    }
}

/// Saved CAS basis for one entry inside a durable pending outbound deletion.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableDeleteBasis {
    Leaf(FileNode),
    Directory {
        basis: FileNode,
        mode: u32,
        retried: bool,
    },
}

impl DurableDeleteBasis {
    pub const fn basis_node(&self) -> FileNode {
        match self {
            Self::Leaf(node) => *node,
            Self::Directory { basis, .. } => *basis,
        }
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }

    pub const fn dir_mode(&self) -> Option<u32> {
        match self {
            Self::Leaf(_) => None,
            Self::Directory { mode, .. } => Some(*mode),
        }
    }

    pub const fn retried(&self) -> bool {
        match self {
            Self::Leaf(_) => false,
            Self::Directory { retried, .. } => *retried,
        }
    }
}

/// Source-side fallback delete entry template stored inside a
/// [`DirectoryRename`] without pre-allocating a monotonic [`JournalPosition`].
///
/// A [`JournalPosition`] is allocated monotonically only if/when the rename is
/// degraded into individual `PENDING_OUTBOUND` deletes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingDeleteSpec {
    path: CanonicalPath,
    basis: DurableDeleteBasis,
}

impl PendingDeleteSpec {
    pub fn new(path: CanonicalPath, basis: DurableDeleteBasis) -> Self {
        Self { path, basis }
    }

    pub fn path(&self) -> &CanonicalPath {
        &self.path
    }

    pub const fn basis(&self) -> DurableDeleteBasis {
        self.basis
    }
}

/// Durable pending outbound deletion for a single canonical path.
///
/// Stored in `PENDING_OUTBOUND` individually keyed by `(checkout_id, path)`.
/// Separates immutable wire identity ([`OperationId`]) from local monotonic
/// journal ordering ([`JournalPosition`]).
#[must_use = "committed journal operations must be scheduled for dispatch"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDelete {
    identity: OperationId,
    position: JournalPosition,
    path: CanonicalPath,
    basis: DurableDeleteBasis,
}

impl PendingDelete {
    pub fn new(position: JournalPosition, path: CanonicalPath, basis: DurableDeleteBasis) -> Self {
        Self {
            identity: OperationId::Positioned(position),
            position,
            path,
            basis,
        }
    }

    pub fn with_identity(
        identity: OperationId,
        position: JournalPosition,
        path: CanonicalPath,
        basis: DurableDeleteBasis,
    ) -> Self {
        Self {
            identity,
            position,
            path,
            basis,
        }
    }

    pub const fn op_id(&self) -> OperationId {
        self.identity
    }

    pub const fn position(&self) -> JournalPosition {
        self.position
    }

    pub fn path(&self) -> &CanonicalPath {
        &self.path
    }

    pub const fn basis(&self) -> DurableDeleteBasis {
        self.basis
    }

    pub fn to_wire_message(
        &self,
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
    ) -> ProtocolMessage {
        ProtocolMessage::Delete {
            transfer_id,
            op_id: Some(self.identity),
            checkout_id: checkout_id.into(),
            path: self.path.clone(),
            basis: self.basis.basis_node(),
        }
    }

    /// Build a one-shot directory mtime-drift retry with a fresh monotonic
    /// [`JournalPosition`] and updated directory `basis`. Only succeeds when
    /// `self.basis` is `DurableDeleteBasis::Directory { retried: false, .. }`.
    pub fn retry_with_basis(
        &self,
        new_position: JournalPosition,
        new_basis: FileNode,
    ) -> Option<Self> {
        match self.basis {
            DurableDeleteBasis::Directory {
                mode,
                retried: false,
                ..
            } => Some(Self {
                identity: OperationId::Positioned(new_position),
                position: new_position,
                path: self.path.clone(),
                basis: DurableDeleteBasis::Directory {
                    basis: new_basis,
                    mode,
                    retried: true,
                },
            }),
            _ => None,
        }
    }
}

/// Immutable wire payload captured when a local rename is journaled.
///
/// Wraps [`FileMetadata`] with a private field so a rename request's wire
/// payload stays immutable across reconnects while remaining structurally
/// impossible to pass as a stat-cache hint to filesystem metadata collection.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ImmutableRenamePayload(FileMetadata);

impl ImmutableRenamePayload {
    pub fn new(meta: FileMetadata) -> Self {
        Self(meta)
    }

    /// Clone the immutable destination metadata strictly for constructing
    /// `ProtocolMessage::Rename.to_new`.
    pub fn to_wire_metadata(&self) -> FileMetadata {
        self.0.clone()
    }

    pub fn expected_to_node(&self) -> FileNode {
        file_node(&self.0)
    }

    pub const fn kind(&self) -> EntryKind {
        self.0.kind()
    }

    pub const fn mode(&self) -> u32 {
        self.0.mode()
    }

    pub fn evidence(&self) -> RenameEvidence {
        RenameEvidence::from_metadata(&self.0)
    }
}

/// Minimal content-identity evidence captured when a local rename is journaled.
///
/// Intentionally NOT a [`FileMetadata`] so it cannot be passed as a stat-cache
/// hint to filesystem metadata collection.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenameEvidence {
    kind: EntryKind,
    content_hash: ContentHash,
}

impl RenameEvidence {
    pub fn from_metadata(meta: &FileMetadata) -> Self {
        Self {
            kind: meta.kind(),
            content_hash: meta.content_hash(),
        }
    }

    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    pub fn matches_live(&self, live: &FileMetadata) -> bool {
        live.kind() == self.kind && live.content_hash() == self.content_hash
    }
}

/// Source-side fallback delete strategy for a [`DirectoryRename`] (and
/// [`PendingRename::fallback`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubtreeFallback {
    /// Complete validated source-side fallback entries (deepest-first, non-empty,
    /// containing `from` with matching `Directory { basis, mode, .. }`).
    Complete(Vec<PendingDeleteSpec>),
    /// Migrated from a historical database that lacked complete metadata for
    /// moved descendants; on rejection with absent destination, defer to full
    /// remote reconciliation rather than issuing a partial subtree delete.
    RequiresReconciliation,
}

fn validate_subtree_fallback(
    from: &CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: u32,
    mut source_deletes: Vec<PendingDeleteSpec>,
) -> Option<Vec<PendingDeleteSpec>> {
    source_deletes.retain(|entry| from.covers(entry.path()));
    source_deletes.sort_by(|a, b| {
        b.path()
            .depth()
            .cmp(&a.path().depth())
            .then_with(|| a.path().cmp(b.path()))
    });
    source_deletes.dedup_by(|a, b| a.path() == b.path());
    let root_entry = source_deletes.last()?;
    let root_matches = matches!(
        root_entry.basis(),
        DurableDeleteBasis::Directory { basis, mode, .. }
            if basis == from_basis && mode == from_dir_mode
    );
    if root_entry.path() != from || !root_matches {
        return None;
    }
    Some(source_deletes)
}

/// Validated, unpositioned rename specification that cannot carry a
/// caller-assigned [`JournalPosition`].
///
/// Monotonic [`JournalPosition`] allocation and insertion into
/// `PENDING_OUTBOUND` / `PENDING_OUTBOUND_SEQ` happen inseparably inside
/// [`RedbWriteBatch::enqueue_pending_rename`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRenameSpec {
    kind: PendingRenameSpecKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PendingRenameSpecKind {
    Leaf {
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    },
    Subtree {
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        source_deletes: Vec<PendingDeleteSpec>,
    },
}

impl PendingRenameSpec {
    pub fn leaf(
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        if from == to
            || from.covers(&to)
            || to.covers(&from)
            || to_payload.kind() == EntryKind::Dir
        {
            return None;
        }
        Some(Self {
            kind: PendingRenameSpecKind::Leaf {
                from,
                to,
                from_basis,
                to_payload,
            },
        })
    }

    pub fn subtree(
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        source_deletes: Vec<PendingDeleteSpec>,
    ) -> Option<Self> {
        if from == to
            || from.covers(&to)
            || to.covers(&from)
            || to_payload.kind() != EntryKind::Dir
        {
            return None;
        }
        let source_deletes =
            validate_subtree_fallback(&from, from_basis, from_dir_mode, source_deletes)?;
        Some(Self {
            kind: PendingRenameSpecKind::Subtree {
                from,
                to,
                from_basis,
                from_dir_mode,
                to_payload,
                source_deletes,
            },
        })
    }

    pub fn from(&self) -> &CanonicalPath {
        match &self.kind {
            PendingRenameSpecKind::Leaf { from, .. }
            | PendingRenameSpecKind::Subtree { from, .. } => from,
        }
    }

    pub fn to(&self) -> &CanonicalPath {
        match &self.kind {
            PendingRenameSpecKind::Leaf { to, .. } | PendingRenameSpecKind::Subtree { to, .. } => {
                to
            }
        }
    }

    pub const fn from_basis(&self) -> FileNode {
        match &self.kind {
            PendingRenameSpecKind::Leaf { from_basis, .. }
            | PendingRenameSpecKind::Subtree { from_basis, .. } => *from_basis,
        }
    }

    pub const fn from_dir_mode(&self) -> Option<u32> {
        match &self.kind {
            PendingRenameSpecKind::Leaf { .. } => None,
            PendingRenameSpecKind::Subtree { from_dir_mode, .. } => Some(*from_dir_mode),
        }
    }

    pub fn to_payload(&self) -> &ImmutableRenamePayload {
        match &self.kind {
            PendingRenameSpecKind::Leaf { to_payload, .. }
            | PendingRenameSpecKind::Subtree { to_payload, .. } => to_payload,
        }
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self.kind, PendingRenameSpecKind::Subtree { .. })
    }

    pub(crate) fn into_pending_rename(self, pos: JournalPosition) -> PendingRename {
        match self.kind {
            PendingRenameSpecKind::Leaf {
                from,
                to,
                from_basis,
                to_payload,
            } => PendingRename::Leaf(LeafRename {
                identity: OperationId::Positioned(pos),
                position: pos,
                from,
                to,
                from_basis,
                to_payload,
            }),
            PendingRenameSpecKind::Subtree {
                from,
                to,
                from_basis,
                from_dir_mode,
                to_payload,
                source_deletes,
            } => PendingRename::Subtree(DirectoryRename {
                identity: OperationId::Positioned(pos),
                position: pos,
                from,
                to,
                from_basis,
                from_dir_mode,
                to_payload,
                fallback: SubtreeFallback::Complete(source_deletes),
                retried: false,
            }),
        }
    }
}

/// Durable pending outbound rename of a non-directory entry (file or symlink).
///
/// Construction enforces disjoint non-overlapping `from` and `to`, and
/// `to_payload.kind() != EntryKind::Dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafRename {
    identity: OperationId,
    position: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    to_payload: ImmutableRenamePayload,
}

impl LeafRename {
    pub fn new(
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        Self::with_identity(
            OperationId::Positioned(position),
            position,
            from,
            to,
            from_basis,
            to_payload,
        )
    }

    pub fn with_identity(
        identity: OperationId,
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        if from == to
            || from.covers(&to)
            || to.covers(&from)
            || to_payload.kind() == EntryKind::Dir
        {
            return None;
        }
        Some(Self {
            identity,
            position,
            from,
            to,
            from_basis,
            to_payload,
        })
    }

    pub const fn op_id(&self) -> OperationId {
        self.identity
    }

    pub const fn position(&self) -> JournalPosition {
        self.position
    }

    pub fn from(&self) -> &CanonicalPath {
        &self.from
    }

    pub fn to(&self) -> &CanonicalPath {
        &self.to
    }

    pub const fn from_basis(&self) -> FileNode {
        self.from_basis
    }

    pub fn to_payload(&self) -> &ImmutableRenamePayload {
        &self.to_payload
    }

    pub fn expected_to_node(&self) -> FileNode {
        self.to_payload.expected_to_node()
    }

    pub fn evidence(&self) -> RenameEvidence {
        self.to_payload.evidence()
    }

    pub fn to_wire_message(
        &self,
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
    ) -> ProtocolMessage {
        ProtocolMessage::Rename {
            transfer_id,
            op_id: Some(self.identity),
            checkout_id: checkout_id.into(),
            from: self.from.clone(),
            to: self.to.clone(),
            from_basis: self.from_basis,
            to_new: self.to_payload.to_wire_metadata(),
        }
    }
}

/// Durable pending outbound rename of a directory subtree.
///
/// Construction enforces disjoint non-overlapping `from` and `to`,
/// `to_payload.kind() == EntryKind::Dir`, and either:
/// - a complete deepest-first [`SubtreeFallback::Complete`] list rooted at
///   `from` containing `from` itself with
///   `DurableDeleteBasis::Directory { basis: from_basis, mode: from_dir_mode, .. }`,
///   or
/// - [`SubtreeFallback::RequiresReconciliation`] for historical migrations that
///   lacked complete metadata for moved descendants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryRename {
    identity: OperationId,
    position: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: u32,
    to_payload: ImmutableRenamePayload,
    fallback: SubtreeFallback,
    retried: bool,
}

impl DirectoryRename {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        source_deletes: Vec<PendingDeleteSpec>,
    ) -> Option<Self> {
        Self::with_identity_and_retried(
            OperationId::Positioned(position),
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
            SubtreeFallback::Complete(source_deletes),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_identity_and_retried(
        identity: OperationId,
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        fallback: SubtreeFallback,
        retried: bool,
    ) -> Option<Self> {
        if from == to
            || from.covers(&to)
            || to.covers(&from)
            || to_payload.kind() != EntryKind::Dir
        {
            return None;
        }
        let validated_fallback = match fallback {
            SubtreeFallback::Complete(source_deletes) => SubtreeFallback::Complete(
                validate_subtree_fallback(&from, from_basis, from_dir_mode, source_deletes)?,
            ),
            SubtreeFallback::RequiresReconciliation => SubtreeFallback::RequiresReconciliation,
        };
        Some(Self {
            identity,
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
            fallback: validated_fallback,
            retried,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn migrated_incomplete(
        identity: OperationId,
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        Self::with_identity_and_retried(
            identity,
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
            SubtreeFallback::RequiresReconciliation,
            false,
        )
    }

    pub const fn op_id(&self) -> OperationId {
        self.identity
    }

    pub const fn position(&self) -> JournalPosition {
        self.position
    }

    pub fn from(&self) -> &CanonicalPath {
        &self.from
    }

    pub fn to(&self) -> &CanonicalPath {
        &self.to
    }

    pub const fn from_basis(&self) -> FileNode {
        self.from_basis
    }

    pub const fn from_dir_mode(&self) -> u32 {
        self.from_dir_mode
    }

    pub fn to_payload(&self) -> &ImmutableRenamePayload {
        &self.to_payload
    }

    pub fn expected_to_node(&self) -> FileNode {
        self.to_payload.expected_to_node()
    }

    pub fn evidence(&self) -> RenameEvidence {
        self.to_payload.evidence()
    }

    pub fn fallback(&self) -> &SubtreeFallback {
        &self.fallback
    }

    pub const fn retried(&self) -> bool {
        self.retried
    }

    pub fn to_wire_message(
        &self,
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
    ) -> ProtocolMessage {
        ProtocolMessage::Rename {
            transfer_id,
            op_id: Some(self.identity),
            checkout_id: checkout_id.into(),
            from: self.from.clone(),
            to: self.to.clone(),
            from_basis: self.from_basis,
            to_new: self.to_payload.to_wire_metadata(),
        }
    }

    pub fn retry_with_basis(
        &self,
        new_position: JournalPosition,
        new_basis: FileNode,
    ) -> Option<Self> {
        if self.retried {
            return None;
        }
        let updated_fallback = match &self.fallback {
            SubtreeFallback::Complete(entries) => {
                let updated: Vec<PendingDeleteSpec> = entries
                    .iter()
                    .map(|spec| {
                        if spec.path() == &self.from {
                            PendingDeleteSpec::new(
                                self.from.clone(),
                                DurableDeleteBasis::Directory {
                                    basis: new_basis,
                                    mode: self.from_dir_mode,
                                    retried: false,
                                },
                            )
                        } else {
                            spec.clone()
                        }
                    })
                    .collect();
                SubtreeFallback::Complete(updated)
            }
            SubtreeFallback::RequiresReconciliation => SubtreeFallback::RequiresReconciliation,
        };
        Self::with_identity_and_retried(
            OperationId::Positioned(new_position),
            new_position,
            self.from.clone(),
            self.to.clone(),
            new_basis,
            self.from_dir_mode,
            self.to_payload.clone(),
            updated_fallback,
            true,
        )
    }
}

/// Durable pending outbound rename keyed by `(checkout_id, from)`.
///
/// Distinguishes non-directory renames ([`LeafRename`]) from directory subtree
/// renames ([`DirectoryRename`]) at the type level so directory renames always
/// carry a validated [`SubtreeFallback`].
#[must_use = "committed journal operations must be scheduled for dispatch"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingRename {
    Leaf(LeafRename),
    Subtree(DirectoryRename),
}

impl PendingRename {
    pub fn leaf(
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        LeafRename::new(position, from, to, from_basis, to_payload).map(Self::Leaf)
    }

    pub fn leaf_with_identity(
        identity: OperationId,
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        LeafRename::with_identity(identity, position, from, to, from_basis, to_payload)
            .map(Self::Leaf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn subtree(
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        source_deletes: Vec<PendingDeleteSpec>,
    ) -> Option<Self> {
        DirectoryRename::new(
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
            source_deletes,
        )
        .map(Self::Subtree)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn subtree_with_identity(
        identity: OperationId,
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
        fallback: SubtreeFallback,
        retried: bool,
    ) -> Option<Self> {
        DirectoryRename::with_identity_and_retried(
            identity,
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
            fallback,
            retried,
        )
        .map(Self::Subtree)
    }

    pub fn subtree_incomplete(
        position: JournalPosition,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: u32,
        to_payload: ImmutableRenamePayload,
    ) -> Option<Self> {
        DirectoryRename::migrated_incomplete(
            OperationId::Positioned(position),
            position,
            from,
            to,
            from_basis,
            from_dir_mode,
            to_payload,
        )
        .map(Self::Subtree)
    }

    pub const fn op_id(&self) -> OperationId {
        match self {
            Self::Leaf(leaf) => leaf.op_id(),
            Self::Subtree(dir) => dir.op_id(),
        }
    }

    pub const fn position(&self) -> JournalPosition {
        match self {
            Self::Leaf(leaf) => leaf.position(),
            Self::Subtree(dir) => dir.position(),
        }
    }

    pub const fn retried(&self) -> bool {
        match self {
            Self::Leaf(_) => false,
            Self::Subtree(dir) => dir.retried(),
        }
    }

    pub fn from(&self) -> &CanonicalPath {
        match self {
            Self::Leaf(leaf) => leaf.from(),
            Self::Subtree(dir) => dir.from(),
        }
    }

    pub fn to(&self) -> &CanonicalPath {
        match self {
            Self::Leaf(leaf) => leaf.to(),
            Self::Subtree(dir) => dir.to(),
        }
    }

    pub const fn from_basis(&self) -> FileNode {
        match self {
            Self::Leaf(leaf) => leaf.from_basis(),
            Self::Subtree(dir) => dir.from_basis(),
        }
    }

    pub const fn from_dir_mode(&self) -> Option<u32> {
        match self {
            Self::Leaf(_) => None,
            Self::Subtree(dir) => Some(dir.from_dir_mode()),
        }
    }

    pub fn to_payload(&self) -> &ImmutableRenamePayload {
        match self {
            Self::Leaf(leaf) => leaf.to_payload(),
            Self::Subtree(dir) => dir.to_payload(),
        }
    }

    pub fn expected_to_node(&self) -> FileNode {
        match self {
            Self::Leaf(leaf) => leaf.expected_to_node(),
            Self::Subtree(dir) => dir.expected_to_node(),
        }
    }

    pub fn evidence(&self) -> RenameEvidence {
        match self {
            Self::Leaf(leaf) => leaf.evidence(),
            Self::Subtree(dir) => dir.evidence(),
        }
    }

    pub fn fallback(&self) -> SubtreeFallback {
        match self {
            Self::Leaf(leaf) => SubtreeFallback::Complete(vec![PendingDeleteSpec::new(
                leaf.from.clone(),
                DurableDeleteBasis::Leaf(leaf.from_basis),
            )]),
            Self::Subtree(dir) => dir.fallback.clone(),
        }
    }

    pub fn to_wire_message(
        &self,
        transfer_id: TransferId,
        checkout_id: impl Into<String>,
    ) -> ProtocolMessage {
        match self {
            Self::Leaf(leaf) => leaf.to_wire_message(transfer_id, checkout_id),
            Self::Subtree(dir) => dir.to_wire_message(transfer_id, checkout_id),
        }
    }

    pub fn retry_with_basis(
        &self,
        new_position: JournalPosition,
        new_basis: FileNode,
    ) -> Option<Self> {
        match self {
            Self::Leaf(_) => None,
            Self::Subtree(dir) => dir.retry_with_basis(new_position, new_basis).map(Self::Subtree),
        }
    }
}

/// Durable representation of an outbound delete or rename whose local index
/// mutation has been committed and whose remote CAS settlement is still pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DurableOutboundOp {
    Delete(PendingDelete),
    Rename(PendingRename),
}

impl DurableOutboundOp {
    pub const fn op_id(&self) -> OperationId {
        match self {
            Self::Delete(delete) => delete.op_id(),
            Self::Rename(rename) => rename.op_id(),
        }
    }

    pub const fn position(&self) -> JournalPosition {
        match self {
            Self::Delete(delete) => delete.position(),
            Self::Rename(rename) => rename.position(),
        }
    }

    pub fn key_path(&self) -> &CanonicalPath {
        match self {
            Self::Delete(delete) => delete.path(),
            Self::Rename(rename) => rename.from(),
        }
    }

    pub const fn is_delete(&self) -> bool {
        matches!(self, Self::Delete(_))
    }

    pub const fn is_rename(&self) -> bool {
        matches!(self, Self::Rename(_))
    }
}

/// Committed master outcome persisted in `COMMITTED_OPERATIONS` so replayed
/// outbound `Delete` / `Rename` requests with the same [`OperationId`] can be
/// settled idempotently across reconnects and restarts.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum CommittedOpOutcome {
    RenameAccepted {
        from: CanonicalPath,
        to: CanonicalPath,
        to_node: FileNode,
    },
    DeleteAccepted {
        path: CanonicalPath,
    },
}

#[derive(Serialize, Deserialize)]
struct StoredPendingDeleteV4 {
    identity: OperationId,
    position: JournalPosition,
    path: CanonicalPath,
    basis: DurableDeleteBasis,
}

impl From<&PendingDelete> for StoredPendingDeleteV4 {
    fn from(value: &PendingDelete) -> Self {
        Self {
            identity: value.op_id(),
            position: value.position(),
            path: value.path().clone(),
            basis: value.basis(),
        }
    }
}

impl From<StoredPendingDeleteV4> for PendingDelete {
    fn from(raw: StoredPendingDeleteV4) -> Self {
        Self::with_identity(raw.identity, raw.position, raw.path, raw.basis)
    }
}

#[derive(Serialize, Deserialize)]
struct StoredLeafRenameV4 {
    identity: OperationId,
    position: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    to_payload: ImmutableRenamePayload,
}

#[derive(Serialize, Deserialize)]
enum StoredSubtreeFallbackV4 {
    Complete(Vec<PendingDeleteSpec>),
    RequiresReconciliation,
}

#[derive(Serialize, Deserialize)]
struct StoredDirectoryRenameV4 {
    identity: OperationId,
    position: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: u32,
    to_payload: ImmutableRenamePayload,
    fallback: StoredSubtreeFallbackV4,
    retried: bool,
}

#[derive(Serialize, Deserialize)]
enum StoredPendingOutboundV4 {
    Delete(StoredPendingDeleteV4),
    LeafRename(StoredLeafRenameV4),
    DirectoryRename(StoredDirectoryRenameV4),
}

impl From<&DurableOutboundOp> for StoredPendingOutboundV4 {
    fn from(op: &DurableOutboundOp) -> Self {
        match op {
            DurableOutboundOp::Delete(del) => Self::Delete(StoredPendingDeleteV4::from(del)),
            DurableOutboundOp::Rename(PendingRename::Leaf(leaf)) => {
                Self::LeafRename(StoredLeafRenameV4 {
                    identity: leaf.op_id(),
                    position: leaf.position(),
                    from: leaf.from().clone(),
                    to: leaf.to().clone(),
                    from_basis: leaf.from_basis(),
                    to_payload: leaf.to_payload().clone(),
                })
            }
            DurableOutboundOp::Rename(PendingRename::Subtree(dir)) => {
                Self::DirectoryRename(StoredDirectoryRenameV4 {
                    identity: dir.op_id(),
                    position: dir.position(),
                    from: dir.from().clone(),
                    to: dir.to().clone(),
                    from_basis: dir.from_basis(),
                    from_dir_mode: dir.from_dir_mode(),
                    to_payload: dir.to_payload().clone(),
                    fallback: match dir.fallback() {
                        SubtreeFallback::Complete(entries) => {
                            StoredSubtreeFallbackV4::Complete(entries.clone())
                        }
                        SubtreeFallback::RequiresReconciliation => {
                            StoredSubtreeFallbackV4::RequiresReconciliation
                        }
                    },
                    retried: dir.retried(),
                })
            }
        }
    }
}

impl TryFrom<StoredPendingOutboundV4> for DurableOutboundOp {
    type Error = RedbStoreError;

    fn try_from(raw: StoredPendingOutboundV4) -> Result<Self, Self::Error> {
        match raw {
            StoredPendingOutboundV4::Delete(del) => {
                Ok(DurableOutboundOp::Delete(PendingDelete::from(del)))
            }
            StoredPendingOutboundV4::LeafRename(leaf) => PendingRename::leaf_with_identity(
                leaf.identity,
                leaf.position,
                leaf.from,
                leaf.to,
                leaf.from_basis,
                leaf.to_payload,
            )
            .map(DurableOutboundOp::Rename)
            .ok_or_else(|| {
                RedbStoreError::Bincode("invalid stored LeafRename invariants".into())
            }),
            StoredPendingOutboundV4::DirectoryRename(dir) => {
                let fallback = match dir.fallback {
                    StoredSubtreeFallbackV4::Complete(source_deletes) => {
                        for item in &source_deletes {
                            if !dir.from.covers(item.path()) {
                                return Err(RedbStoreError::Bincode(
                                    "invalid stored DirectoryRename: source_delete outside source subtree"
                                        .into(),
                                ));
                            }
                        }
                        SubtreeFallback::Complete(source_deletes)
                    }
                    StoredSubtreeFallbackV4::RequiresReconciliation => {
                        SubtreeFallback::RequiresReconciliation
                    }
                };
                PendingRename::subtree_with_identity(
                    dir.identity,
                    dir.position,
                    dir.from,
                    dir.to,
                    dir.from_basis,
                    dir.from_dir_mode,
                    dir.to_payload,
                    fallback,
                    dir.retried,
                )
                .map(DurableOutboundOp::Rename)
                .ok_or_else(|| {
                    RedbStoreError::Bincode("invalid stored DirectoryRename invariants".into())
                })
            }
        }
    }
}

fn encode_pending_outbound(op: &DurableOutboundOp) -> Result<Vec<u8>, RedbStoreError> {
    let dto = StoredPendingOutboundV4::from(op);
    let payload = encode_bincode(&dto)?;
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
    out.extend_from_slice(&PENDING_OUTBOUND_SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_pending_outbound(bytes: &[u8]) -> Result<DurableOutboundOp, RedbStoreError> {
    if bytes.len() < 6 || &bytes[..4] != PENDING_OUTBOUND_MAGIC.as_slice() {
        return Err(RedbStoreError::Bincode(
            "pending_outbound row is missing ASPO schema header".into(),
        ));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != PENDING_OUTBOUND_SCHEMA_VERSION {
        return Err(RedbStoreError::UnsupportedJournalSchema(version));
    }
    let dto: StoredPendingOutboundV4 = decode_bincode(&bytes[6..])?;
    DurableOutboundOp::try_from(dto)
}

#[derive(Deserialize)]
struct StoredCommittedOpV1 {
    #[allow(dead_code)]
    seq: u64,
    outcome: CommittedOpOutcome,
}

fn encode_committed_op(outcome: &CommittedOpOutcome) -> Result<Vec<u8>, RedbStoreError> {
    let payload = encode_bincode(outcome)?;
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&COMMITTED_OP_MAGIC);
    out.extend_from_slice(&COMMITTED_OPS_SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_committed_op(bytes: &[u8]) -> Result<CommittedOpOutcome, RedbStoreError> {
    if bytes.len() < 6 || &bytes[..4] != COMMITTED_OP_MAGIC.as_slice() {
        return Err(RedbStoreError::Bincode(
            "committed_operations row is missing ASCO schema header".into(),
        ));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    match version {
        COMMITTED_OPS_SCHEMA_VERSION | 2 => decode_bincode(&bytes[6..]),
        1 => Ok(decode_bincode::<StoredCommittedOpV1>(&bytes[6..])?.outcome),
        other => Err(RedbStoreError::UnsupportedCommittedOpsSchema(other)),
    }
}

/// Policy bounding which paths a [`VerificationReceipt`] is permitted to
/// certify: only paths under `root`, never reserved root entries
/// (`.arborsync-tmp`, `.arborsync-conflicts`), and never excluded prefixes
/// (such as active recovery prefixes on the master).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationPolicy {
    root: CanonicalPath,
    excluded_prefixes: PathScopes,
}

impl VerificationPolicy {
    pub fn for_root(root: CanonicalPath) -> Self {
        Self {
            root,
            excluded_prefixes: PathScopes::default(),
        }
    }

    pub fn exclude_prefix(&mut self, prefix: CanonicalPath) {
        self.excluded_prefixes.add_subtree(prefix);
    }

    fn allows_root_relative(&self, path: &CanonicalPath) -> bool {
        strip_central(&self.root, path).is_ok_and(|relative| !relative.has_reserved_root_name())
    }

    /// True iff `path` is under `root`, is not a reserved root entry, and is
    /// not covered by any excluded prefix.
    pub fn allows_entry(&self, path: &CanonicalPath) -> bool {
        self.allows_root_relative(path) && !self.excluded_prefixes.covers_entry(path)
    }

    /// True iff the entire subtree rooted at `prefix` is under `root`, is not
    /// under a reserved root entry, and does not overlap any excluded prefix.
    pub fn allows_subtree(&self, prefix: &CanonicalPath) -> bool {
        self.allows_root_relative(prefix) && !self.excluded_prefixes.overlaps_subtree(prefix)
    }

    fn may_contain_allowed_entries(&self, prefix: &CanonicalPath) -> bool {
        if !self.root.covers(prefix) && !prefix.covers(&self.root) {
            return false;
        }
        if strip_central(&self.root, prefix).is_ok_and(|rel| rel.has_reserved_root_name()) {
            return false;
        }
        !self.excluded_prefixes.covers_subtree(prefix)
    }
}

/// Checkout-scoped normalized collection of verification requirements: minimal
/// non-overlapping subtree prefixes and exact paths not covered by any subtree
/// prefix.
///
/// Inserting a broader prefix removes any subsumed narrower prefixes and exact
/// entries via bounded `BTreeSet` range scans, and inserting a prefix or exact
/// entry already covered by an existing subtree prefix is a no-op.
/// [`Self::persist_for_checkout`] scans each minimal non-overlapping subtree
/// at most once in a single read transaction, commits all newly marked regular
/// files in a single write transaction, and returns a policy-bound, unforgeable
/// [`VerificationReceipt`] only after the write transaction commits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerificationScopes {
    scopes: PathScopes,
}

impl VerificationScopes {
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    pub fn clear(&mut self) {
        self.scopes.clear();
    }

    pub fn subtrees(&self) -> &BTreeSet<CanonicalPath> {
        self.scopes.subtrees()
    }

    pub fn entries(&self) -> &BTreeSet<CanonicalPath> {
        self.scopes.entries()
    }

    /// Add a subtree prefix, ignoring prefixes already covered by an existing
    /// subtree/ancestor and removing any subsumed narrower prefixes or exact
    /// entries via bounded `BTreeSet` range scans.
    pub fn add_subtree(&mut self, prefix: CanonicalPath) {
        self.scopes.add_subtree(prefix);
    }

    /// Add an exact entry path, ignoring paths already covered by a subtree
    /// prefix or already present.
    pub fn add_entry(&mut self, path: CanonicalPath) {
        self.scopes.add_entry(path);
    }

    pub fn merge(&mut self, other: &Self) {
        self.scopes.merge(&other.scopes);
    }

    pub fn covers_entry(&self, path: &CanonicalPath) -> bool {
        self.scopes.covers_entry(path)
    }

    pub fn covers_subtree(&self, prefix: &CanonicalPath) -> bool {
        self.scopes.covers_subtree(prefix)
    }

    pub fn overlaps_subtree(&self, prefix: &CanonicalPath) -> bool {
        self.scopes.overlaps_subtree(prefix)
    }

    /// Durably mark every indexed, currently-verified regular file covered by
    /// `self` and permitted by `policy` for checkout `ck`.
    ///
    /// Short-circuits with 0 read transactions and 0 write transactions when
    /// `self.is_empty()`. Otherwise opens ONE read transaction, scans each
    /// minimal non-overlapping subtree prefix once via `range_meta`, looks up
    /// each remaining exact entry once via `get_indexed_meta`, commits all
    /// newly marked regular files in ONE write transaction via
    /// [`VerificationBatch::commit_marks`], and returns a policy-bound
    /// [`VerificationReceipt`] only after `Ok(())`.
    pub fn persist_for_checkout(
        &self,
        store: &RedbStorage,
        ck: &CheckoutId,
        policy: VerificationPolicy,
    ) -> Result<VerificationReceipt, RedbStoreError> {
        if self.is_empty() {
            return Ok(VerificationReceipt {
                ck: ck.clone(),
                scopes: self.clone(),
                policy,
                newly_marked: HashSet::new(),
            });
        }
        let read_txn = store.begin_read()?;
        let mut batch = VerificationBatch::default();
        let mut newly_marked = HashSet::new();
        for prefix in self.scopes.subtrees() {
            if !policy.may_contain_allowed_entries(prefix) {
                continue;
            }
            for (desc_path, meta) in read_txn.range_meta(ck, prefix)? {
                if meta.is_file()
                    && policy.allows_entry(&desc_path)
                    && !read_txn.is_hash_unverified(ck, &desc_path)?
                    && newly_marked.insert(desc_path.clone())
                {
                    batch.mark(ck.clone(), desc_path);
                }
            }
        }
        for path in self.scopes.entries() {
            if policy.allows_entry(path) {
                if let IndexedMeta::Cached(meta) = read_txn.get_indexed_meta(ck, path)? {
                    if meta.is_file() && newly_marked.insert(path.clone()) {
                        batch.mark(ck.clone(), path.clone());
                    }
                }
            }
        }
        drop(read_txn);
        batch.commit_marks(store)?;
        Ok(VerificationReceipt {
            ck: ck.clone(),
            scopes: self.clone(),
            policy,
            newly_marked,
        })
    }
}

/// Unforgeable, policy-bound proof that `UNVERIFIED_HASHES` markers for every
/// eligible indexed regular file in `scopes` for `ck` have been durably
/// committed to `redb`.
///
/// All fields are private; instances are minted exclusively inside
/// `core/src/storage.rs` after a storage write transaction commits
/// ([`VerificationScopes::persist_for_checkout`] or
/// [`RedbStorage::write_batch_with_receipts`]).
#[derive(Clone, Debug)]
pub struct VerificationReceipt {
    ck: CheckoutId,
    scopes: VerificationScopes,
    policy: VerificationPolicy,
    newly_marked: HashSet<CanonicalPath>,
}

impl VerificationReceipt {
    pub fn covers_entry(&self, ck: &CheckoutId, path: &CanonicalPath) -> bool {
        &self.ck == ck && self.policy.allows_entry(path) && self.scopes.covers_entry(path)
    }

    pub fn covers_subtree(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> bool {
        &self.ck == ck && self.policy.allows_subtree(prefix) && self.scopes.covers_subtree(prefix)
    }

    pub fn was_newly_marked(&self, path: &CanonicalPath) -> bool {
        self.newly_marked.contains(path)
    }

    pub fn newly_marked(&self) -> &HashSet<CanonicalPath> {
        &self.newly_marked
    }
}

struct PendingCertification {
    ck: CheckoutId,
    scopes: VerificationScopes,
    policy: VerificationPolicy,
}

/// On-disk (or in-memory) storage backed by a single redb database (`spec.md` §13).
#[derive(Clone)]
pub struct RedbStorage {
    db: Arc<Database>,
    saw_legacy_meta: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    last_open_migration_rows_scanned: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    last_open_write_txns: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    write_txn_count: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    range_meta_calls: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    pending_outbound_decode_count: Arc<AtomicUsize>,
}

impl RedbStorage {
    pub fn open(path: &Path) -> Result<Self, RedbStoreError> {
        let db = Database::create(path)?;
        let (scanned, open_writes) = Self::ensure_tables(&db)?;
        let _ = (scanned, open_writes);
        Ok(Self {
            db: Arc::new(db),
            saw_legacy_meta: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_migration_rows_scanned: Arc::new(AtomicUsize::new(scanned)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_write_txns: Arc::new(AtomicUsize::new(open_writes)),
            #[cfg(any(test, feature = "test-support"))]
            write_txn_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            range_meta_calls: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Open a database that already exists without creating a file or writing table headers.
    pub fn open_existing(path: &Path) -> Result<Self, RedbStoreError> {
        Ok(Self {
            db: Arc::new(Database::open(path)?),
            saw_legacy_meta: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_migration_rows_scanned: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_write_txns: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            write_txn_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            range_meta_calls: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// In-memory redb database for tests.
    pub fn in_memory() -> Result<Self, RedbStoreError> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let (scanned, open_writes) = Self::ensure_tables(&db)?;
        let _ = (scanned, open_writes);
        Ok(Self {
            db: Arc::new(db),
            saw_legacy_meta: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_migration_rows_scanned: Arc::new(AtomicUsize::new(scanned)),
            #[cfg(any(test, feature = "test-support"))]
            last_open_write_txns: Arc::new(AtomicUsize::new(open_writes)),
            #[cfg(any(test, feature = "test-support"))]
            write_txn_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            range_meta_calls: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Number of `META` rows inspected during the most recent `open` / `in_memory`
    /// startup migration check (`0` when `SCHEMA_META` already matches v3).
    #[cfg(any(test, feature = "test-support"))]
    pub fn last_open_migration_rows_scanned(&self) -> usize {
        self.last_open_migration_rows_scanned
            .load(Ordering::Acquire)
    }

    /// Number of write transactions opened during the most recent `open` /
    /// `in_memory` startup check (`0` when tables and schemas are already current).
    #[cfg(any(test, feature = "test-support"))]
    pub fn last_open_write_txns(&self) -> usize {
        self.last_open_write_txns.load(Ordering::Acquire)
    }

    /// Total number of `write_batch` write transactions executed since creation
    /// or the most recent [`Self::reset_write_txn_count`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn write_txn_count(&self) -> usize {
        self.write_txn_count.load(Ordering::Relaxed)
    }

    /// Reset the [`Self::write_txn_count`] counter to zero.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_write_txn_count(&self) {
        self.write_txn_count.store(0, Ordering::Relaxed);
    }

    /// Total number of `range_meta` scans executed on this storage handle (via
    /// [`Self::range_meta`] or [`RedbReadTxn::range_meta`]) since creation or
    /// the most recent [`Self::reset_range_meta_calls`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn range_meta_calls(&self) -> usize {
        self.range_meta_calls.load(Ordering::Relaxed)
    }

    /// Reset the [`Self::range_meta_calls`] counter to zero.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_range_meta_calls(&self) {
        self.range_meta_calls.store(0, Ordering::Relaxed);
    }

    /// Total number of `PENDING_OUTBOUND` rows decoded via this storage handle
    /// since creation or the most recent [`Self::reset_pending_outbound_decode_count`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn pending_outbound_decode_count(&self) -> usize {
        self.pending_outbound_decode_count.load(Ordering::Relaxed)
    }

    /// Reset the [`Self::pending_outbound_decode_count`] counter to zero.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_pending_outbound_decode_count(&self) {
        self.pending_outbound_decode_count
            .store(0, Ordering::Relaxed);
    }

    /// Self-healing fallback: if any prior read on this storage handle decoded an
    /// unexpected schema-v2 `META` row (for example, an externally patched row in
    /// an already-v3 database), run the bounded-batch v2 -> v3 migration atomically
    /// and refresh `SCHEMA_META`. Returns `Ok(true)` when migration ran.
    pub fn repair_legacy_meta_if_seen(&self) -> Result<bool, RedbStoreError> {
        if !self.saw_legacy_meta.load(Ordering::Acquire) {
            return Ok(false);
        }
        if !self.saw_legacy_meta.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        let result = (|| -> Result<(), RedbStoreError> {
            let txn = self.db.begin_write()?;
            migrate_meta_v2_to_v3(&txn)?;
            {
                let mut schema_meta = txn.open_table(SCHEMA_META)?;
                schema_meta.insert(
                    SCHEMA_META_VERSION_KEY,
                    META_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )?;
            }
            txn.commit()?;
            Ok(())
        })();
        if let Err(err) = result {
            self.saw_legacy_meta.store(true, Ordering::Release);
            return Err(err);
        }
        Ok(true)
    }

    fn check_ready_readonly(db: &Database) -> Result<bool, RedbStoreError> {
        let txn = db.begin_read()?;
        let schema_meta = match txn.open_table(SCHEMA_META) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        let meta_version = schema_meta
            .get(SCHEMA_META_VERSION_KEY)?
            .map(|v| decode_schema_version(v.value()))
            .transpose()?;
        if let Some(version) = meta_version {
            if version != META_SCHEMA_VERSION && version != LEGACY_META_SCHEMA_VERSION {
                return Err(RedbStoreError::UnsupportedMetaSchema(version));
            }
        }
        let journal_version = schema_meta
            .get(SCHEMA_PENDING_OUTBOUND_VERSION_KEY)?
            .map(|v| decode_schema_version(v.value()))
            .transpose()?;
        if let Some(version) = journal_version {
            if !matches!(version, 1..=PENDING_OUTBOUND_SCHEMA_VERSION) {
                return Err(RedbStoreError::UnsupportedJournalSchema(version));
            }
        }
        let committed_ops_version = schema_meta
            .get(SCHEMA_COMMITTED_OPS_VERSION_KEY)?
            .map(|v| decode_schema_version(v.value()))
            .transpose()?;
        if let Some(version) = committed_ops_version {
            if !matches!(version, 1..=COMMITTED_OPS_SCHEMA_VERSION) {
                return Err(RedbStoreError::UnsupportedCommittedOpsSchema(version));
            }
        }
        if meta_version != Some(META_SCHEMA_VERSION)
            || journal_version != Some(PENDING_OUTBOUND_SCHEMA_VERSION)
            || committed_ops_version != Some(COMMITTED_OPS_SCHEMA_VERSION)
        {
            return Ok(false);
        }
        for table_def in ALL_TABLES {
            match txn.open_table(table_def) {
                Ok(_) => {}
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
                Err(err) => return Err(err.into()),
            }
        }
        let meta = txn.open_table(META)?;
        let children = txn.open_table(CHILDREN)?;
        if children.is_empty()? && !meta.is_empty()? {
            return Ok(false);
        }
        Ok(true)
    }

    fn ensure_tables(db: &Database) -> Result<(usize, usize), RedbStoreError> {
        if Self::check_ready_readonly(db)? {
            return Ok((0, 0));
        }
        let txn = db.begin_write()?;
        for table in ALL_TABLES {
            txn.open_table(table)?;
        }
        let (
            needs_meta_migration,
            write_meta_version,
            needs_journal_migration,
            write_journal_version,
            needs_committed_ops_migration,
            write_committed_ops_version,
        ) = {
            let schema_meta = txn.open_table(SCHEMA_META)?;
            let meta = txn.open_table(META)?;
            let dir_nodes = txn.open_table(DIR_NODES)?;
            let mut children = txn.open_table(CHILDREN)?;
            let pending_outbound = txn.open_table(PENDING_OUTBOUND)?;
            let pending_outbound_seq = txn.open_table(PENDING_OUTBOUND_SEQ)?;
            let committed_operations = txn.open_table(COMMITTED_OPERATIONS)?;

            let stored_meta_version = schema_meta
                .get(SCHEMA_META_VERSION_KEY)?
                .map(|v| decode_schema_version(v.value()))
                .transpose()?;
            if let Some(version) = stored_meta_version {
                if version != META_SCHEMA_VERSION && version != LEGACY_META_SCHEMA_VERSION {
                    return Err(RedbStoreError::UnsupportedMetaSchema(version));
                }
            }

            let stored_journal_version = schema_meta
                .get(SCHEMA_PENDING_OUTBOUND_VERSION_KEY)?
                .map(|v| decode_schema_version(v.value()))
                .transpose()?;
            if let Some(version) = stored_journal_version {
                if !matches!(version, 1..=PENDING_OUTBOUND_SCHEMA_VERSION) {
                    return Err(RedbStoreError::UnsupportedJournalSchema(version));
                }
            }

            let stored_committed_ops_version = schema_meta
                .get(SCHEMA_COMMITTED_OPS_VERSION_KEY)?
                .map(|v| decode_schema_version(v.value()))
                .transpose()?;
            if let Some(version) = stored_committed_ops_version {
                if !matches!(version, 1..=COMMITTED_OPS_SCHEMA_VERSION) {
                    return Err(RedbStoreError::UnsupportedCommittedOpsSchema(version));
                }
            }

            if children.is_empty()? && !meta.is_empty()? {
                backfill_children_from_meta(&meta, &dir_nodes, &mut children)?;
            }

            let (needs_meta, write_meta) = match stored_meta_version {
                Some(META_SCHEMA_VERSION) => (false, false),
                Some(LEGACY_META_SCHEMA_VERSION) => (true, true),
                None => (!meta.is_empty()?, true),
                Some(other) => return Err(RedbStoreError::UnsupportedMetaSchema(other)),
            };
            let (needs_journal, write_journal) = match stored_journal_version {
                Some(PENDING_OUTBOUND_SCHEMA_VERSION) => (false, false),
                Some(1..=4) | None => (
                    !pending_outbound.is_empty()? || !pending_outbound_seq.is_empty()?,
                    true,
                ),
                Some(other) => return Err(RedbStoreError::UnsupportedJournalSchema(other)),
            };
            let (needs_committed_ops, write_committed_ops) = match stored_committed_ops_version {
                Some(COMMITTED_OPS_SCHEMA_VERSION) => (false, false),
                Some(1 | 2) | None => (!committed_operations.is_empty()?, true),
                Some(other) => return Err(RedbStoreError::UnsupportedCommittedOpsSchema(other)),
            };
            (
                needs_meta,
                write_meta,
                needs_journal,
                write_journal,
                needs_committed_ops,
                write_committed_ops,
            )
        };
        let rows_scanned = if needs_meta_migration {
            migrate_meta_v2_to_v3(&txn)?
        } else {
            0
        };
        if needs_journal_migration {
            migrate_pending_outbound_to_v5(&txn)?;
        }
        if needs_committed_ops_migration {
            migrate_committed_operations_to_v3(&txn)?;
        }
        if write_meta_version || write_journal_version || write_committed_ops_version {
            let mut schema_meta = txn.open_table(SCHEMA_META)?;
            if write_meta_version {
                schema_meta.insert(
                    SCHEMA_META_VERSION_KEY,
                    META_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )?;
            }
            if write_journal_version {
                schema_meta.insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    PENDING_OUTBOUND_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )?;
            }
            if write_committed_ops_version {
                schema_meta.insert(
                    SCHEMA_COMMITTED_OPS_VERSION_KEY,
                    COMMITTED_OPS_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )?;
            }
        }
        txn.commit()?;
        Ok((rows_scanned, 1))
    }

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError> {
        Ok(RedbReadTxn::new(
            self.db.begin_read()?,
            Arc::clone(&self.saw_legacy_meta),
            #[cfg(any(test, feature = "test-support"))]
            Arc::clone(&self.range_meta_calls),
            #[cfg(any(test, feature = "test-support"))]
            Arc::clone(&self.pending_outbound_decode_count),
        ))
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        self.begin_read()?.get_meta(ck, path)
    }

    pub fn is_hash_unverified(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        self.begin_read()?.is_hash_unverified(ck, path)
    }

    pub fn get_indexed_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<IndexedMeta, RedbStoreError> {
        self.begin_read()?.get_indexed_meta(ck, path)
    }

    pub fn list_unverified_hashes(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        self.begin_read()?.list_unverified_hashes(ck)
    }

    pub fn range_unverified_hashes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        self.begin_read()?.range_unverified_hashes(ck, prefix)
    }

    pub fn mark_hash_unverified(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.write_batch(|batch| batch.mark_hash_unverified(ck, path))
    }

    pub fn mark_hashes_unverified<'a>(
        &self,
        ck: &CheckoutId,
        paths: impl IntoIterator<Item = &'a CanonicalPath>,
    ) -> Result<(), RedbStoreError> {
        let mut iter = paths.into_iter().peekable();
        if iter.peek().is_none() {
            return Ok(());
        }
        self.write_batch(|batch| {
            for path in iter {
                batch.mark_hash_unverified(ck, path)?;
            }
            Ok(())
        })
    }

    pub fn mark_hashes_unverified_slice(
        &self,
        entries: &[(CheckoutId, CanonicalPath)],
    ) -> Result<(), RedbStoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.write_batch(|batch| {
            for (ck, path) in entries {
                batch.mark_hash_unverified(ck, path)?;
            }
            Ok(())
        })
    }

    pub fn mark_hashes_unverified_multi(
        &self,
        entries: impl IntoIterator<Item = (CheckoutId, CanonicalPath)>,
    ) -> Result<(), RedbStoreError> {
        let mut iter = entries.into_iter().peekable();
        if iter.peek().is_none() {
            return Ok(());
        }
        self.write_batch(|batch| {
            for (ck, path) in iter {
                batch.mark_hash_unverified(&ck, &path)?;
            }
            Ok(())
        })
    }

    pub fn clear_hash_unverified(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        if !self.is_hash_unverified(ck, path)? {
            return Ok(());
        }
        self.write_batch(|batch| batch.clear_hash_unverified(ck, path))
    }

    pub fn clear_hash_unverified_prefix(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        if self.range_unverified_hashes(ck, prefix)?.is_empty() {
            return Ok(());
        }
        self.write_batch(|batch| batch.clear_hash_unverified_prefix(ck, prefix))
    }

    /// Clear multiple exact or prefix entries in `UNVERIFIED_HASHES` for `ck`.
    /// Checks all targets in a single read transaction and short-circuits with
    /// zero write transactions when none are currently unverified; otherwise
    /// clears all targets in a single write transaction.
    pub fn clear_hashes_unverified_batch(
        &self,
        ck: &CheckoutId,
        clears: &[UnverifiedClear<'_>],
    ) -> Result<(), RedbStoreError> {
        if clears.is_empty() {
            return Ok(());
        }
        let has_any = {
            let read = self.begin_read()?;
            let mut found = false;
            for clear in clears {
                let hit = match clear {
                    UnverifiedClear::Exact(path) => read.is_hash_unverified(ck, path)?,
                    UnverifiedClear::Prefix(prefix) => {
                        !read.range_unverified_hashes(ck, prefix)?.is_empty()
                    }
                };
                if hit {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_any {
            return Ok(());
        }
        self.write_batch(|batch| {
            for clear in clears {
                match clear {
                    UnverifiedClear::Exact(path) => batch.clear_hash_unverified(ck, path)?,
                    UnverifiedClear::Prefix(prefix) => {
                        batch.clear_hash_unverified_prefix(ck, prefix)?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Clear multiple typed exact or prefix entries in `UNVERIFIED_HASHES`
    /// across one or more checkouts.
    /// Checks all targets in a single read transaction and short-circuits with
    /// zero write transactions when none are currently unverified; otherwise
    /// clears all targets in a single write transaction.
    pub fn clear_hashes_unverified_ops(
        &self,
        ops: &[UnverifiedClearOp],
    ) -> Result<(), RedbStoreError> {
        if ops.is_empty() {
            return Ok(());
        }
        let has_any = {
            let read = self.begin_read()?;
            let mut found = false;
            for op in ops {
                let hit = match op {
                    UnverifiedClearOp::Exact { ck, path } => read.is_hash_unverified(ck, path)?,
                    UnverifiedClearOp::Prefix { ck, prefix } => {
                        !read.range_unverified_hashes(ck, prefix)?.is_empty()
                    }
                };
                if hit {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_any {
            return Ok(());
        }
        self.write_batch(|batch| {
            for op in ops {
                match op {
                    UnverifiedClearOp::Exact { ck, path } => batch.clear_hash_unverified(ck, path)?,
                    UnverifiedClearOp::Prefix { ck, prefix } => {
                        batch.clear_hash_unverified_prefix(ck, prefix)?;
                    }
                }
            }
            Ok(())
        })
    }

    pub fn clear_hash_unverified_checkout(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        if self.list_unverified_hashes(ck)?.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        delete_checkout_table(&txn, UNVERIFIED_HASHES, ck)?;
        txn.commit()?;
        Ok(())
    }

    pub fn get_dir_node(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, RedbStoreError> {
        self.begin_read()?.get_dir_node(ck, path)
    }

    pub fn get_last_synced(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileNode>, RedbStoreError> {
        Ok(self
            .begin_read()?
            .get_last_synced_row(ck, path)?
            .map(|row| row.node))
    }

    pub fn get_last_synced_content(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<ContentHash>, RedbStoreError> {
        Ok(self
            .begin_read()?
            .get_last_synced_row(ck, path)?
            .and_then(|row| row.content_hash))
    }

    pub fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        self.begin_read()?.range_meta(ck, prefix)
    }

    pub fn range_dir_nodes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError> {
        self.begin_read()?.range_dir_nodes(ck, prefix)
    }

    pub fn range_last_synced(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        self.begin_read()?.range_last_synced(ck, prefix)
    }

    pub fn enqueue_pending_delete(
        &self,
        ck: &CheckoutId,
        path: CanonicalPath,
        basis: DurableDeleteBasis,
    ) -> Result<PendingDelete, RedbStoreError> {
        self.write_batch(|batch| batch.enqueue_pending_delete(ck, path, basis))
    }

    pub fn enqueue_pending_rename(
        &self,
        ck: &CheckoutId,
        spec: PendingRenameSpec,
    ) -> Result<PendingRename, RedbStoreError> {
        self.write_batch(|batch| batch.enqueue_pending_rename(ck, spec))
    }

    pub fn get_pending_outbound(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DurableOutboundOp>, RedbStoreError> {
        self.begin_read()?.get_pending_outbound(ck, path)
    }

    pub fn list_pending_outbound(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        self.begin_read()?.list_pending_outbound(ck)
    }

    pub fn range_pending_outbound(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        self.begin_read()?.range_pending_outbound(ck, prefix)
    }

    /// True if `path` or any of its ancestors has a pending outbound entry in
    /// `PENDING_OUTBOUND`. Performs key-existence lookups only (zero value decodes).
    pub fn has_pending_outbound_covering(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        self.begin_read()?.has_pending_outbound_covering(ck, path)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) covers `path` (exact match
    /// or strict ancestor). Performs key-existence lookups only with zero
    /// `PENDING_OUTBOUND` value decodes and short-circuits in 1 seek when the
    /// checkout's outbound journal is empty.
    pub fn has_unsettled_journal_cover(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        self.begin_read()?.has_unsettled_journal_cover(ck, path)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) overlaps `prefix` (exact
    /// match, strict ancestor, or strict descendant). Performs key-existence
    /// lookups only with zero `PENDING_OUTBOUND` value decodes and
    /// short-circuits in 1 seek when the checkout's outbound journal is empty.
    pub fn has_unsettled_journal_overlap(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        self.begin_read()?.has_unsettled_journal_overlap(ck, prefix)
    }

    /// True if `ck` has any unsettled row in `PENDING_OUTBOUND`. Performs a
    /// single seek on `0x00 || ck || 0x00 ..` in `PENDING_OUTBOUND_SEQ` with
    /// zero `PENDING_OUTBOUND` value decodes.
    pub fn has_any_pending_outbound(&self, ck: &CheckoutId) -> Result<bool, RedbStoreError> {
        self.begin_read()?.has_any_pending_outbound(ck)
    }

    /// Collect every `PENDING_OUTBOUND` row for `ck` that overlaps any path in
    /// `paths` (exact, strict ancestor, or descendant match on `key_path`, OR
    /// exact, strict ancestor, or descendant match on `0x02` rename-destination
    /// entries resolved back to `from_path`). Deduplicates by `key_path` and
    /// decodes only the overlapping rows.
    pub fn collect_overlapping_pending_outbound(
        &self,
        ck: &CheckoutId,
        paths: &[&CanonicalPath],
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        self.begin_read()?
            .collect_overlapping_pending_outbound(ck, paths)
    }

    /// Settle a pending delete at `(ck, path)` if and only if the stored row is
    /// `DurableOutboundOp::Delete(d)` AND `d.op_id() == expected_op_id`.
    /// Short-circuits with 0 write transactions returning
    /// [`JournalSettlement::Superseded`] when absent, when a different op kind
    /// occupies `(ck, path)`, or when the stored operation has a different ID.
    pub fn settle_pending_delete_if_present(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        expected_op_id: OperationId,
    ) -> Result<JournalSettlement<PendingDelete>, RedbStoreError> {
        if !matches!(
            self.get_pending_outbound(ck, path)?,
            Some(DurableOutboundOp::Delete(ref del)) if del.op_id() == expected_op_id
        ) {
            return Ok(JournalSettlement::Superseded);
        }
        self.write_batch(|batch| batch.settle_pending_delete(ck, path, expected_op_id))
    }

    /// Settle a pending rename at `(ck, from)` if and only if the stored row is
    /// `DurableOutboundOp::Rename(r)` AND `r.op_id() == expected_op_id`.
    /// Short-circuits with 0 write transactions returning
    /// [`JournalSettlement::Superseded`] when absent, when a different op kind
    /// occupies `(ck, from)`, or when the stored operation has a different ID.
    pub fn settle_pending_rename_if_present(
        &self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        expected_op_id: OperationId,
    ) -> Result<JournalSettlement<PendingRename>, RedbStoreError> {
        if !matches!(
            self.get_pending_outbound(ck, from)?,
            Some(DurableOutboundOp::Rename(ref ren)) if ren.op_id() == expected_op_id
        ) {
            return Ok(JournalSettlement::Superseded);
        }
        self.write_batch(|batch| batch.settle_pending_rename(ck, from, expected_op_id))
    }

    /// Remove the exact `(ck, path)` row from `PENDING_OUTBOUND` if present,
    /// short-circuiting with 0 write transactions when absent.
    pub fn cancel_pending_exact_if_present(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        if self.get_pending_outbound(ck, path)?.is_none() {
            return Ok(());
        }
        self.write_batch(|batch| batch.cancel_pending_exact(ck, path))
    }

    /// Remove every `PENDING_OUTBOUND` row at or below `(ck, prefix)` if any
    /// exists, short-circuiting with 0 write transactions when the prefix is empty.
    pub fn cancel_pending_subtree_if_present(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        if !self.begin_read()?.has_pending_outbound_under(ck, prefix)? {
            return Ok(());
        }
        self.write_batch(|batch| batch.cancel_pending_subtree(ck, prefix))
    }

    pub fn begin_write(&self) -> Result<RedbWriteTxn, RedbStoreError> {
        Ok(RedbWriteTxn {
            txn: self.db.begin_write()?,
            saw_legacy_meta: Arc::clone(&self.saw_legacy_meta),
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count: Arc::clone(&self.pending_outbound_decode_count),
        })
    }

    /// Execute a write batch inside a single write transaction, reusing open table handles
    /// across all writes and closing them before committing.
    pub fn write_batch<T>(
        &self,
        f: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
    ) -> Result<T, RedbStoreError> {
        let (out, _) = self.write_batch_with_receipts(f)?;
        Ok(out)
    }

    /// Execute a write batch inside a single write transaction and mint
    /// [`VerificationReceipt`]s for every scope certified via
    /// [`RedbWriteBatch::certify_subtree`] ONLY AFTER `txn.commit()?` succeeds.
    pub fn write_batch_with_receipts<T>(
        &self,
        f: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
    ) -> Result<(T, Vec<VerificationReceipt>), RedbStoreError> {
        let mut txn = self.begin_write()?;
        #[cfg(any(test, feature = "test-support"))]
        self.write_txn_count.fetch_add(1, Ordering::Relaxed);
        let (out, pending) = {
            let mut batch = txn.batch();
            let out = f(&mut batch)?;
            let pending = std::mem::take(&mut batch.pending_certifications);
            (out, pending)
        };
        txn.commit()?;
        let receipts = pending
            .into_iter()
            .map(|entry| VerificationReceipt {
                ck: entry.ck,
                scopes: entry.scopes,
                policy: entry.policy,
                newly_marked: HashSet::new(),
            })
            .collect();
        Ok((out, receipts))
    }

    pub fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        for table in [
            META,
            DIR_NODES,
            CHILDREN,
            LAST_SYNCED,
            UNVERIFIED_HASHES,
            PENDING_OUTBOUND,
            APPLIED_RECOVERY,
        ] {
            delete_checkout_table(&txn, table, ck)?;
        }
        delete_checkout_pending_outbound_seq(&txn, ck)?;
        txn.open_table(SOURCE_RECOVERY)?
            .remove(ck.as_str().as_bytes())?;
        txn.open_table(SCHEMA_META)?
            .remove(outbound_op_seq_key(ck).as_slice())?;
        txn.commit()?;
        Ok(())
    }

    pub fn replacing_prefixes(&self) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        Ok(self
            .recovery_marks()?
            .into_iter()
            .filter_map(|(path, mark)| mark.is_replacing().then_some(path))
            .collect())
    }

    /// List all persisted master recovery marks (both active `Recovering` and `Sealed`).
    pub fn recovery_marks(&self) -> Result<Vec<(CanonicalPath, MasterRecoveryMark)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(RECOVERY_EPOCHS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            if key.value() == RECOVERY_SEQ_KEY {
                continue;
            }
            let raw = std::str::from_utf8(key.value())
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            let path = CanonicalPath::parse(raw)
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            out.push((path, decode_bincode(value.value())?));
        }
        out.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(out)
    }

    pub fn recovery_mark(
        &self,
        prefix: &CanonicalPath,
    ) -> Result<Option<MasterRecoveryMark>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(RECOVERY_EPOCHS)?;
        table
            .get(prefix.as_str().as_bytes())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn put_recovery_mark(
        &self,
        prefix: &CanonicalPath,
        mark: &MasterRecoveryMark,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let encoded = encode_bincode(mark)?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
            txn.open_table(RECOVERY_INTENTS)?
                .remove(prefix.as_str().as_bytes())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_recovery_mark(&self, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(RECOVERY_EPOCHS)?
            .remove(prefix.as_str().as_bytes())?;
        txn.open_table(RECOVERY_INTENTS)?
            .remove(prefix.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    pub fn put_recovery_intent(
        &self,
        prefix: &CanonicalPath,
        intent: &RecoveryWriteIntent,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(RECOVERY_INTENTS)?;
            let encoded = encode_bincode(intent)?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_recovery_intent(&self, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(RECOVERY_INTENTS)?
            .remove(prefix.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    pub fn recovery_intent(
        &self,
        prefix: &CanonicalPath,
    ) -> Result<Option<RecoveryWriteIntent>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(RECOVERY_INTENTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        table
            .get(prefix.as_str().as_bytes())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn list_recovery_intents(
        &self,
    ) -> Result<Vec<(CanonicalPath, RecoveryWriteIntent)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(RECOVERY_INTENTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            let raw = std::str::from_utf8(key.value())
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            let path = CanonicalPath::parse(raw)
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            out.push((path, decode_bincode(value.value())?));
        }
        out.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(out)
    }

    /// Atomically allocate the next globally monotonic recovery sequence number
    /// and store the mark built from it.
    pub fn allocate_recovery_mark(
        &self,
        prefix: &CanonicalPath,
        build: impl FnOnce(u64) -> MasterRecoveryMark,
    ) -> Result<MasterRecoveryMark, RedbStoreError> {
        let txn = self.db.begin_write()?;
        let mark = {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let mut next_seq = table
                .get(RECOVERY_SEQ_KEY)?
                .map(|v| decode_epoch(v.value()))
                .transpose()?
                .unwrap_or(1)
                .max(1);
            for row in table.iter()? {
                let (key, value) = row?;
                if key.value() == RECOVERY_SEQ_KEY {
                    continue;
                }
                let existing: MasterRecoveryMark = decode_bincode(value.value())?;
                next_seq = next_seq.max(existing.seq().saturating_add(1));
            }
            let mark = build(next_seq);
            let encoded = encode_bincode(&mark)?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
            let following = next_seq.saturating_add(1);
            table.insert(RECOVERY_SEQ_KEY, following.to_le_bytes().as_slice())?;
            txn.open_table(RECOVERY_INTENTS)?
                .remove(prefix.as_str().as_bytes())?;
            mark
        };
        txn.commit()?;
        Ok(mark)
    }

    /// Atomically seal `prefix`, subsume strictly-covered older sealed epochs,
    /// and (when given) record the source `(slave_id, checkout_id)` as cleared.
    pub fn seal_recovery_epoch(
        &self,
        prefix: &CanonicalPath,
        sealed: &SealedEpoch,
        source: Option<(&str, &str)>,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let mut subsumed: Vec<Vec<u8>> = Vec::new();
            for row in table.iter()? {
                let (key, value) = row?;
                if key.value() == RECOVERY_SEQ_KEY {
                    continue;
                }
                let raw = std::str::from_utf8(key.value())
                    .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
                let other_path = CanonicalPath::parse(raw)
                    .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
                if other_path == *prefix || !prefix.covers(&other_path) {
                    continue;
                }
                let other_mark: MasterRecoveryMark = decode_bincode(value.value())?;
                if matches!(other_mark, MasterRecoveryMark::Sealed(s) if s.seq < sealed.seq) {
                    subsumed.push(key.value().to_vec());
                }
            }
            for key in subsumed {
                table.remove(key.as_slice())?;
            }
            let encoded = encode_bincode(&MasterRecoveryMark::Sealed(sealed.clone()))?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
            let next_seq = sealed.seq.saturating_add(1);
            let current_next = table
                .get(RECOVERY_SEQ_KEY)?
                .map(|v| decode_epoch(v.value()))
                .transpose()?
                .unwrap_or(1);
            if next_seq > current_next {
                table.insert(RECOVERY_SEQ_KEY, next_seq.to_le_bytes().as_slice())?;
            }
            txn.open_table(RECOVERY_INTENTS)?
                .remove(prefix.as_str().as_bytes())?;
        }
        if let Some((slave_id, checkout_id)) = source {
            let mut slave_table = txn.open_table(SLAVE_EPOCHS)?;
            let key = slave_epoch_key(slave_id, checkout_id, prefix);
            let record = SlaveEpochRecord {
                epoch_id: sealed.epoch_id,
                seq: sealed.seq,
                converged_at_unix: sealed.sealed_at_unix,
            };
            let encoded = encode_bincode(&record)?;
            slave_table.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn slave_epoch(
        &self,
        slave_id: &str,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Result<Option<SlaveEpochRecord>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SLAVE_EPOCHS)?;
        let key = slave_epoch_key(slave_id, checkout_id, prefix);
        table
            .get(key.as_slice())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn put_slave_epoch(
        &self,
        slave_id: &str,
        checkout_id: &str,
        prefix: &CanonicalPath,
        record: SlaveEpochRecord,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SLAVE_EPOCHS)?;
            let key = slave_epoch_key(slave_id, checkout_id, prefix);
            let encoded = encode_bincode(&record)?;
            table.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn list_slave_epochs(
        &self,
    ) -> Result<Vec<(String, String, CanonicalPath, SlaveEpochRecord)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SLAVE_EPOCHS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            if let Some((slave_id, checkout_id, prefix)) = parse_slave_epoch_key(key.value()) {
                out.push((slave_id, checkout_id, prefix, decode_bincode(value.value())?));
            }
        }
        Ok(out)
    }

    pub fn applied_recovery(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Option<AppliedEpochRecord>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(APPLIED_RECOVERY)?;
        get_row_from_table(&table, ck, prefix, decode_bincode)
    }

    pub fn list_applied_recovery(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<(CanonicalPath, AppliedEpochRecord)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(APPLIED_RECOVERY)?;
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (key, value) = item?;
            let Some(path) = path_from_key(ck, key.value()) else {
                continue;
            };
            out.push((path, decode_bincode(value.value())?));
        }
        Ok(out)
    }

    pub fn put_applied_recovery(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        record: AppliedEpochRecord,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(APPLIED_RECOVERY)?;
            let encoded = encode_bincode(&record)?;
            put_row(&mut table, ck, prefix, encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn source_recovery(
        &self,
        ck: &CheckoutId,
    ) -> Result<Option<SourceRecovery>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SOURCE_RECOVERY)?;
        table
            .get(ck.as_str().as_bytes())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn list_source_recoveries(&self) -> Result<Vec<SourceRecovery>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SOURCE_RECOVERY)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, value) = row?;
            out.push(decode_bincode(value.value())?);
        }
        Ok(out)
    }

    pub fn put_source_recovery(
        &self,
        ck: &CheckoutId,
        source: &SourceRecovery,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SOURCE_RECOVERY)?;
            let encoded = encode_bincode(source)?;
            table.insert(ck.as_str().as_bytes(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_source_recovery(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(SOURCE_RECOVERY)?
            .remove(ck.as_str().as_bytes())?;
        txn.open_table(SCHEMA_META)?
            .remove(outbound_op_seq_key(ck).as_slice())?;
        txn.commit()?;
        Ok(())
    }

    pub fn has_committed_mutation(&self, id: MutationId) -> Result<bool, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(COMMITTED_MUTATIONS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        Ok(table.get(id.as_bytes().as_slice())?.is_some())
    }

    pub fn delete_committed_mutation(&self, id: MutationId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(COMMITTED_MUTATIONS)?
            .remove(id.as_bytes().as_slice())?;
        txn.commit()?;
        Ok(())
    }

    pub fn list_committed_mutations(&self) -> Result<Vec<MutationId>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(COMMITTED_MUTATIONS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, _) = row?;
            let raw: [u8; 16] = key.value().try_into().map_err(|_| {
                RedbStoreError::Bincode("committed mutation id is not 16 bytes".into())
            })?;
            out.push(MutationId::from_bytes(raw));
        }
        out.sort();
        Ok(out)
    }

    pub fn outbound_op_seq(
        &self,
        ck: &CheckoutId,
    ) -> Result<Option<(u64, u64)>, RedbStoreError> {
        self.begin_read()?.outbound_op_seq(ck)
    }

    pub fn checkout_op_watermark(
        &self,
        ck: &CheckoutId,
    ) -> Result<CheckoutWatermark, RedbStoreError> {
        self.begin_read()?.checkout_op_watermark(ck)
    }

    pub fn put_committed_operation(
        &self,
        slave_id: &str,
        checkout_id: &str,
        op_id: OperationId,
        outcome: &CommittedOpOutcome,
    ) -> Result<(), RedbStoreError> {
        self.write_batch(|batch| batch.put_committed_operation(slave_id, checkout_id, op_id, outcome))
    }

    pub fn get_committed_operation(
        &self,
        slave_id: &str,
        checkout_id: &str,
        op_id: OperationId,
    ) -> Result<Option<CommittedOpOutcome>, RedbStoreError> {
        self.begin_read()?
            .get_committed_operation(slave_id, checkout_id, op_id)
    }

    pub fn reclaim_committed_operations(
        &self,
        slave_id: &str,
        checkout_id: &str,
        generation: u64,
        settled_seq: u64,
    ) -> Result<usize, RedbStoreError> {
        if generation == 0 || settled_seq == 0 {
            return Ok(0);
        }
        if !self.begin_read()?.has_committed_operations_up_to(
            slave_id,
            checkout_id,
            generation,
            settled_seq,
        )? {
            return Ok(0);
        }
        self.write_batch(|batch| {
            batch.reclaim_committed_operations(slave_id, checkout_id, generation, settled_seq)
        })
    }

    pub fn reclaim_stale_operation_generations(
        &self,
        slave_id: &str,
        checkout_id: &str,
        active_generation: u64,
    ) -> Result<usize, RedbStoreError> {
        if active_generation == 0 {
            return Ok(0);
        }
        if !self.begin_read()?.has_stale_operation_generations(
            slave_id,
            checkout_id,
            active_generation,
        )? {
            return Ok(0);
        }
        self.write_batch(|batch| {
            batch.reclaim_stale_operation_generations(slave_id, checkout_id, active_generation)
        })
    }

    /// Reclaim all historical `OperationId::Legacy` (`0x03`) rows for
    /// `(slave_id, checkout_id)` — called ONLY once the slave reports
    /// `legacy_ops_settled == true`. Short-circuits with 0 write transactions
    /// when no legacy rows exist.
    pub fn reclaim_legacy_committed_operations(
        &self,
        slave_id: &str,
        checkout_id: &str,
    ) -> Result<usize, RedbStoreError> {
        if !self
            .begin_read()?
            .has_legacy_committed_operations(slave_id, checkout_id)?
        {
            return Ok(0);
        }
        self.write_batch(|batch| batch.reclaim_legacy_committed_operations(slave_id, checkout_id))
    }

    /// Reclaim acknowledged entries (`seq <= settled_seq`), any abandoned
    /// generations (`gen != active_generation`), and (only when
    /// `legacy_ops_settled == true`) historical `0x03` legacy entries for
    /// `(slave_id, checkout_id)` on subscribe, short-circuiting with zero write
    /// transactions when no matching rows exist in `COMMITTED_OPERATIONS`.
    pub fn reclaim_operations_for_subscribe(
        &self,
        slave_id: &str,
        checkout_id: &str,
        active_generation: u64,
        settled_seq: u64,
        legacy_ops_settled: bool,
    ) -> Result<usize, RedbStoreError> {
        if active_generation == 0 && !legacy_ops_settled {
            return Ok(0);
        }
        let read = self.begin_read()?;
        let has_ack = active_generation != 0
            && settled_seq != 0
            && read.has_committed_operations_up_to(
                slave_id,
                checkout_id,
                active_generation,
                settled_seq,
            )?;
        let has_stale = active_generation != 0
            && read.has_stale_operation_generations(slave_id, checkout_id, active_generation)?;
        let has_legacy = legacy_ops_settled
            && read.has_legacy_committed_operations(slave_id, checkout_id)?;
        drop(read);
        if !has_ack && !has_stale && !has_legacy {
            return Ok(0);
        }
        self.write_batch(|batch| {
            let mut removed = 0usize;
            if has_ack {
                removed += batch.reclaim_committed_operations(
                    slave_id,
                    checkout_id,
                    active_generation,
                    settled_seq,
                )?;
            }
            if has_stale {
                removed += batch.reclaim_stale_operation_generations(
                    slave_id,
                    checkout_id,
                    active_generation,
                )?;
            }
            if has_legacy {
                removed += batch.reclaim_legacy_committed_operations(slave_id, checkout_id)?;
            }
            Ok(removed)
        })
    }

    pub fn count_committed_operations(
        &self,
        slave_id: &str,
        checkout_id: &str,
    ) -> Result<usize, RedbStoreError> {
        self.begin_read()?
            .count_committed_operations(slave_id, checkout_id)
    }

    /// True if this checkout has ever synced or applied any epoch overlapping
    /// `prefix` (distinguishes an existing offline slave from a brand-new
    /// checkout with unverified local files under `prefix`).
    pub fn has_checkout_history_under(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);

        let last_synced = txn.open_table(LAST_SYNCED)?;
        for row in last_synced.range(start.as_slice()..end.as_slice())? {
            let (key, _) = row?;
            if let Some(path) = path_from_key(ck, key.value()) {
                if crate::recovery::prefixes_overlap(prefix, &path) {
                    return Ok(true);
                }
            }
        }
        let table = txn.open_table(APPLIED_RECOVERY)?;
        for row in table.range(start.as_slice()..end.as_slice())? {
            let (key, _) = row?;
            if let Some(path) = path_from_key(ck, key.value()) {
                if crate::recovery::prefixes_overlap(prefix, &path) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

type BytesReadTable = redb::ReadOnlyTable<&'static [u8], &'static [u8]>;

/// Consistent read snapshot backed by a single redb read transaction with cached table handles.
pub struct RedbReadTxn {
    txn: redb::ReadTransaction,
    saw_legacy_meta: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    range_meta_calls: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    pending_outbound_decode_count: Arc<AtomicUsize>,
    schema_meta: OnceCell<Option<BytesReadTable>>,
    meta: OnceCell<BytesReadTable>,
    dir_nodes: OnceCell<BytesReadTable>,
    children: OnceCell<BytesReadTable>,
    last_synced: OnceCell<BytesReadTable>,
    unverified_hashes: OnceCell<Option<BytesReadTable>>,
    pending_outbound: OnceCell<Option<BytesReadTable>>,
    pending_outbound_seq: OnceCell<Option<BytesReadTable>>,
    committed_operations: OnceCell<Option<BytesReadTable>>,
}

impl RedbReadTxn {
    fn new(
        txn: redb::ReadTransaction,
        saw_legacy_meta: Arc<AtomicBool>,
        #[cfg(any(test, feature = "test-support"))] range_meta_calls: Arc<AtomicUsize>,
        #[cfg(any(test, feature = "test-support"))]
        pending_outbound_decode_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            txn,
            saw_legacy_meta,
            #[cfg(any(test, feature = "test-support"))]
            range_meta_calls,
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count,
            schema_meta: OnceCell::new(),
            meta: OnceCell::new(),
            dir_nodes: OnceCell::new(),
            children: OnceCell::new(),
            last_synced: OnceCell::new(),
            unverified_hashes: OnceCell::new(),
            pending_outbound: OnceCell::new(),
            pending_outbound_seq: OnceCell::new(),
            committed_operations: OnceCell::new(),
        }
    }

    fn decode_pending_outbound_counted(
        &self,
        bytes: &[u8],
    ) -> Result<DurableOutboundOp, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        self.pending_outbound_decode_count
            .fetch_add(1, Ordering::Relaxed);
        decode_pending_outbound(bytes)
    }

    fn schema_meta_table(&self) -> Result<Option<&BytesReadTable>, RedbStoreError> {
        if let Some(slot) = self.schema_meta.get() {
            return Ok(slot.as_ref());
        }
        let opened = match self.txn.open_table(SCHEMA_META) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => return Err(err.into()),
        };
        Ok(self.schema_meta.get_or_init(|| opened).as_ref())
    }

    fn meta_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.meta, META)
    }

    fn dir_nodes_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.dir_nodes, DIR_NODES)
    }

    fn children_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.children, CHILDREN)
    }

    fn last_synced_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.last_synced, LAST_SYNCED)
    }

    fn unverified_hashes_table(&self) -> Result<Option<&BytesReadTable>, RedbStoreError> {
        if let Some(slot) = self.unverified_hashes.get() {
            return Ok(slot.as_ref());
        }
        let opened = match self.txn.open_table(UNVERIFIED_HASHES) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => return Err(err.into()),
        };
        Ok(self.unverified_hashes.get_or_init(|| opened).as_ref())
    }

    fn pending_outbound_table(&self) -> Result<Option<&BytesReadTable>, RedbStoreError> {
        if let Some(slot) = self.pending_outbound.get() {
            return Ok(slot.as_ref());
        }
        let opened = match self.txn.open_table(PENDING_OUTBOUND) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => return Err(err.into()),
        };
        Ok(self.pending_outbound.get_or_init(|| opened).as_ref())
    }

    fn pending_outbound_seq_table(&self) -> Result<Option<&BytesReadTable>, RedbStoreError> {
        if let Some(slot) = self.pending_outbound_seq.get() {
            return Ok(slot.as_ref());
        }
        let opened = match self.txn.open_table(PENDING_OUTBOUND_SEQ) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => return Err(err.into()),
        };
        Ok(self.pending_outbound_seq.get_or_init(|| opened).as_ref())
    }

    fn committed_operations_table(&self) -> Result<Option<&BytesReadTable>, RedbStoreError> {
        if let Some(slot) = self.committed_operations.get() {
            return Ok(slot.as_ref());
        }
        let opened = match self.txn.open_table(COMMITTED_OPERATIONS) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => return Err(err.into()),
        };
        Ok(self.committed_operations.get_or_init(|| opened).as_ref())
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        get_row_from_table(self.meta_table()?, ck, path, |bytes| {
            decode_meta_with_flag(bytes, Some(&self.saw_legacy_meta))
        })
    }

    pub fn is_hash_unverified(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let Some(table) = self.unverified_hashes_table()? else {
            return Ok(false);
        };
        let key = storage_key(ck, path);
        Ok(table.get(key.as_slice())?.is_some())
    }

    pub fn get_indexed_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<IndexedMeta, RedbStoreError> {
        let Some(meta) = self.get_meta(ck, path)? else {
            return Ok(IndexedMeta::Absent);
        };
        if self.is_hash_unverified(ck, path)? {
            Ok(IndexedMeta::NeedsVerification(meta))
        } else {
            Ok(IndexedMeta::Cached(meta))
        }
    }

    pub fn list_unverified_hashes(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        let Some(table) = self.unverified_hashes_table()? else {
            return Ok(Vec::new());
        };
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (key, _) = item?;
            if let Some(path) = path_from_key(ck, key.value()) {
                out.push(path);
            }
        }
        Ok(out)
    }

    pub fn range_unverified_hashes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        let Some(table) = self.unverified_hashes_table()? else {
            return Ok(Vec::new());
        };
        collect_prefix_paths(table, ck, prefix)
    }

    pub fn get_dir_node(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, RedbStoreError> {
        get_row_from_table(self.dir_nodes_table()?, ck, path, decode_dir_node)
    }

    pub fn get_last_synced_row(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, RedbStoreError> {
        get_row_from_table(self.last_synced_table()?, ck, path, LastSyncedRow::decode)
    }

    pub fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        self.range_meta_calls.fetch_add(1, Ordering::Relaxed);
        collect_prefix(self.meta_table()?, ck, prefix, |bytes| {
            decode_meta_with_flag(bytes, Some(&self.saw_legacy_meta))
        })
    }

    /// Visit direct Merkle children of `dir` directly from the parent-indexed `CHILDREN` table
    /// without decoding `META` rows or issuing point lookups against `DIR_NODES`.
    pub(crate) fn visit_dir_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        after: Option<&EntryName>,
        mut visit: impl FnMut(DirChild) -> Result<ControlFlow<()>, RedbStoreError>,
    ) -> Result<(), RedbStoreError> {
        let children = self.children_table()?;
        #[cfg(test)]
        DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.set(steps.get() + 1));
        let (start, end) = children_range(ck, dir, after);
        for item in children.range(start.as_slice()..end.as_slice())? {
            let (key, val) = item?;
            let Some(name_str) = child_name_from_key(ck, dir, key.value()) else {
                continue;
            };
            let Ok(name) = EntryName::parse(name_str) else {
                continue;
            };
            let (kind, node) = decode_child_value(val.value())?;
            if visit(DirChild::from_wire(kind, name, node))?.is_break() {
                return Ok(());
            }
        }
        Ok(())
    }

    pub(crate) fn dir_has_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        table_dir_has_children(self.children_table()?, ck, dir)
    }

    pub fn range_dir_nodes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError> {
        collect_prefix(self.dir_nodes_table()?, ck, prefix, decode_dir_node)
    }

    pub fn range_last_synced(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        collect_prefix(self.last_synced_table()?, ck, prefix, LastSyncedRow::decode)
    }

    pub fn get_pending_outbound(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DurableOutboundOp>, RedbStoreError> {
        let Some(table) = self.pending_outbound_table()? else {
            return Ok(None);
        };
        get_row_from_table(table, ck, path, |bytes| {
            self.decode_pending_outbound_counted(bytes)
        })
    }

    pub fn list_pending_outbound(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        let Some(table) = self.pending_outbound_table()? else {
            return Ok(Vec::new());
        };
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (key, value) = item?;
            let Some(path) = path_from_key(ck, key.value()) else {
                continue;
            };
            out.push((path, self.decode_pending_outbound_counted(value.value())?));
        }
        Ok(out)
    }

    pub fn range_pending_outbound(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        let Some(table) = self.pending_outbound_table()? else {
            return Ok(Vec::new());
        };
        collect_prefix(table, ck, prefix, |bytes| {
            self.decode_pending_outbound_counted(bytes)
        })
    }

    pub fn has_pending_outbound_under(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let Some(table) = self.pending_outbound_table()? else {
            return Ok(false);
        };
        has_any_in_prefix(table, ck, prefix)
    }

    /// True if `path` or any of its ancestors has a pending outbound entry in
    /// `PENDING_OUTBOUND`. Performs key-existence lookups only (zero value decodes).
    pub fn has_pending_outbound_covering(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let Some(table) = self.pending_outbound_table()? else {
            return Ok(false);
        };
        let key = storage_key(ck, path);
        if table.get(key.as_slice())?.is_some() {
            return Ok(true);
        }
        for ancestor in path.ancestors() {
            let anc_key = storage_key(ck, &ancestor);
            if table.get(anc_key.as_slice())?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) covers `path` (exact match
    /// or strict ancestor). Performs key-existence lookups only with zero
    /// `PENDING_OUTBOUND` value decodes and short-circuits in 1 seek when the
    /// checkout's outbound journal is empty.
    pub fn has_unsettled_journal_cover(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let Some(pending) = self.pending_outbound_table()? else {
            return Ok(false);
        };
        let Some(seq) = self.pending_outbound_seq_table()? else {
            return self.has_pending_outbound_covering(ck, path);
        };
        has_unsettled_journal_cover_in_tables(pending, seq, ck, path)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) overlaps `prefix` (exact
    /// match, strict ancestor, or strict descendant). Performs key-existence
    /// lookups only with zero `PENDING_OUTBOUND` value decodes and
    /// short-circuits in 1 seek when the checkout's outbound journal is empty.
    pub fn has_unsettled_journal_overlap(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let Some(pending) = self.pending_outbound_table()? else {
            return Ok(false);
        };
        let Some(seq) = self.pending_outbound_seq_table()? else {
            return Ok(self.has_pending_outbound_covering(ck, prefix)?
                || has_any_in_prefix(pending, ck, prefix)?);
        };
        has_unsettled_journal_overlap_in_tables(pending, seq, ck, prefix)
    }

    /// True if `ck` has any unsettled row in `PENDING_OUTBOUND`. Performs a
    /// single seek on `0x00 || ck || 0x00 ..` in `PENDING_OUTBOUND_SEQ` with
    /// zero `PENDING_OUTBOUND` value decodes.
    pub fn has_any_pending_outbound(&self, ck: &CheckoutId) -> Result<bool, RedbStoreError> {
        if let Some(seq) = self.pending_outbound_seq_table()? {
            return has_any_pending_outbound_in_seq(seq, ck);
        }
        let Some(pending) = self.pending_outbound_table()? else {
            return Ok(false);
        };
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        Ok(pending
            .range(start.as_slice()..end.as_slice())?
            .next()
            .transpose()?
            .is_some())
    }

    /// Collect every `PENDING_OUTBOUND` row for `ck` that overlaps any path in
    /// `paths` (exact, strict ancestor, or descendant match on `key_path`, OR
    /// exact, strict ancestor, or descendant match on `0x02` rename-destination
    /// entries resolved back to `from_path`). Deduplicates by `key_path` and
    /// decodes only the overlapping rows.
    pub fn collect_overlapping_pending_outbound(
        &self,
        ck: &CheckoutId,
        paths: &[&CanonicalPath],
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let Some(pending) = self.pending_outbound_table()? else {
            return Ok(Vec::new());
        };
        let seq = self.pending_outbound_seq_table()?;
        if let Some(seq_table) = seq {
            if !has_any_pending_outbound_in_seq(seq_table, ck)? {
                return Ok(Vec::new());
            }
        }

        let mut seen: BTreeSet<CanonicalPath> = BTreeSet::new();
        let mut out: Vec<(CanonicalPath, DurableOutboundOp)> = Vec::new();
        let decode = |bytes: &[u8]| -> Result<DurableOutboundOp, RedbStoreError> {
            #[cfg(any(test, feature = "test-support"))]
            self.pending_outbound_decode_count
                .fetch_add(1, Ordering::Relaxed);
            decode_pending_outbound(bytes)
        };

        for &path in paths {
            // 1. Strict ancestors in `PENDING_OUTBOUND`.
            for ancestor in path.ancestors() {
                if seen.contains(&ancestor) {
                    continue;
                }
                let anc_key = storage_key(ck, &ancestor);
                if let Some(val) = pending.get(anc_key.as_slice())? {
                    let op = decode(val.value())?;
                    seen.insert(ancestor.clone());
                    out.push((ancestor, op));
                }
            }
            // 2. Exact match and strict descendants in `PENDING_OUTBOUND`.
            for_each_in_prefix(pending, ck, path, |key_path, bytes| {
                if !seen.insert(key_path.clone()) {
                    return Ok(());
                }
                let op = decode(bytes)?;
                out.push((key_path, op));
                Ok(())
            })?;
        }

        // 3. Exact, strict ancestor, and descendant `0x02` rename-dest matches
        //    in `PENDING_OUTBOUND_SEQ` -> resolve each `from_path` in `PENDING_OUTBOUND`.
        if let Some(seq_table) = seq {
            let mut rename_froms: BTreeSet<CanonicalPath> = BTreeSet::new();
            for &path in paths {
                if path.as_str() != "/" {
                    let exact_start = pending_outbound_rename_dest_path_bound(ck, path, 0);
                    let exact_end = pending_outbound_rename_dest_path_bound(ck, path, 1);
                    collect_rename_dest_froms_in_range(
                        seq_table,
                        &exact_start,
                        &exact_end,
                        &mut rename_froms,
                    )?;
                    for ancestor in path.ancestors() {
                        let anc_start = pending_outbound_rename_dest_path_bound(ck, &ancestor, 0);
                        let anc_end = pending_outbound_rename_dest_path_bound(ck, &ancestor, 1);
                        collect_rename_dest_froms_in_range(
                            seq_table,
                            &anc_start,
                            &anc_end,
                            &mut rename_froms,
                        )?;
                    }
                }
                let (desc_start, desc_end) = pending_outbound_rename_dest_descendant_range(ck, path);
                collect_rename_dest_froms_in_range(
                    seq_table,
                    &desc_start,
                    &desc_end,
                    &mut rename_froms,
                )?;
            }
            for from_path in rename_froms {
                if seen.contains(&from_path) {
                    continue;
                }
                let fkey = storage_key(ck, &from_path);
                if let Some(val) = pending.get(fkey.as_slice())? {
                    let op = decode(val.value())?;
                    seen.insert(from_path.clone());
                    out.push((from_path, op));
                }
            }
        } else {
            // Defensive fallback if `PENDING_OUTBOUND_SEQ` is absent.
            let start = checkout_bound(ck, 0);
            let end = checkout_bound(ck, 1);
            for item in pending.range(start.as_slice()..end.as_slice())? {
                let (key, value) = item?;
                let Some(key_path) = path_from_key(ck, key.value()) else {
                    continue;
                };
                if seen.contains(&key_path) {
                    continue;
                }
                let op = decode(value.value())?;
                if let DurableOutboundOp::Rename(ref ren) = op {
                    if paths
                        .iter()
                        .any(|p| ren.to().covers(p) || p.covers(ren.to()))
                    {
                        seen.insert(key_path.clone());
                        out.push((key_path, op));
                    }
                }
            }
        }

        Ok(out)
    }

    pub fn outbound_op_seq(
        &self,
        ck: &CheckoutId,
    ) -> Result<Option<(u64, u64)>, RedbStoreError> {
        let Some(table) = self.schema_meta_table()? else {
            return Ok(None);
        };
        let key = outbound_op_seq_key(ck);
        table
            .get(key.as_slice())?
            .map(|guard| decode_outbound_op_seq(guard.value()))
            .transpose()
    }

    /// Compute [`CheckoutWatermark`] in strictly `O(log N)` using the
    /// `PENDING_OUTBOUND_SEQ` secondary index, performing zero
    /// `PENDING_OUTBOUND` row decodes.
    pub fn checkout_op_watermark(
        &self,
        ck: &CheckoutId,
    ) -> Result<CheckoutWatermark, RedbStoreError> {
        let has_legacy = match self.pending_outbound_seq_table()? {
            Some(seq_table) => {
                let l_start = pending_outbound_legacy_bound(ck, 0);
                let l_end = pending_outbound_legacy_bound(ck, 1);
                seq_table
                    .range(l_start.as_slice()..l_end.as_slice())?
                    .next()
                    .transpose()?
                    .is_some()
            }
            None => false,
        };
        let legacy_ops_settled = !has_legacy;
        let Some((generation, next_seq)) = self.outbound_op_seq(ck)? else {
            return Ok(CheckoutWatermark {
                generation: 0,
                settled_seq: 0,
                legacy_ops_settled,
            });
        };
        let first_seq = match self.pending_outbound_seq_table()? {
            Some(seq_table) => {
                let start = pending_outbound_seq_bound(ck, generation, 0);
                let end = pending_outbound_seq_bound(ck, generation, u64::MAX);
                match seq_table
                    .range(start.as_slice()..=end.as_slice())?
                    .next()
                    .transpose()?
                {
                    Some((key, _)) => {
                        let raw = key.value();
                        if raw.len() < 8 {
                            return Err(RedbStoreError::Bincode(
                                "malformed pending_outbound_seq key".into(),
                            ));
                        }
                        Some(u64::from_be_bytes(
                            raw[raw.len() - 8..].try_into().expect("8 bytes"),
                        ))
                    }
                    None => None,
                }
            }
            None => None,
        };
        let settled_seq = match first_seq {
            Some(min_seq) => min_seq.saturating_sub(1),
            None => next_seq.saturating_sub(1),
        };
        Ok(CheckoutWatermark {
            generation,
            settled_seq,
            legacy_ops_settled,
        })
    }

    pub fn get_committed_operation(
        &self,
        slave_id: &str,
        checkout_id: &str,
        op_id: OperationId,
    ) -> Result<Option<CommittedOpOutcome>, RedbStoreError> {
        let Some(table) = self.committed_operations_table()? else {
            return Ok(None);
        };
        let key = committed_op_key(slave_id, checkout_id, op_id);
        table
            .get(key.as_slice())?
            .map(|guard| decode_committed_op(guard.value()))
            .transpose()
    }

    pub fn has_committed_operations_up_to(
        &self,
        slave_id: &str,
        checkout_id: &str,
        generation: u64,
        settled_seq: u64,
    ) -> Result<bool, RedbStoreError> {
        if generation == 0 || settled_seq == 0 {
            return Ok(false);
        }
        let Some(table) = self.committed_operations_table()? else {
            return Ok(false);
        };
        let start = committed_op_bound(slave_id, checkout_id, generation, 0);
        let end = committed_op_bound(slave_id, checkout_id, generation, settled_seq);
        let mut range = table.range(start.as_slice()..=end.as_slice())?;
        Ok(range.next().transpose()?.is_some())
    }

    pub fn has_stale_operation_generations(
        &self,
        slave_id: &str,
        checkout_id: &str,
        active_generation: u64,
    ) -> Result<bool, RedbStoreError> {
        if active_generation == 0 {
            return Ok(false);
        }
        let Some(table) = self.committed_operations_table()? else {
            return Ok(false);
        };
        let lo_start = committed_op_bound(slave_id, checkout_id, 0, 0);
        let lo_end = committed_op_bound(slave_id, checkout_id, active_generation - 1, u64::MAX);
        if table
            .range(lo_start.as_slice()..=lo_end.as_slice())?
            .next()
            .transpose()?
            .is_some()
        {
            return Ok(true);
        }
        if active_generation < u64::MAX {
            let hi_start = committed_op_bound(slave_id, checkout_id, active_generation + 1, 0);
            let hi_end = committed_op_bound(slave_id, checkout_id, u64::MAX, u64::MAX);
            if table
                .range(hi_start.as_slice()..=hi_end.as_slice())?
                .next()
                .transpose()?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn has_legacy_committed_operations(
        &self,
        slave_id: &str,
        checkout_id: &str,
    ) -> Result<bool, RedbStoreError> {
        let Some(table) = self.committed_operations_table()? else {
            return Ok(false);
        };
        let start = committed_op_legacy_bound(slave_id, checkout_id, [0u8; 16]);
        let end = committed_op_legacy_bound(slave_id, checkout_id, [0xFFu8; 16]);
        Ok(table
            .range(start.as_slice()..=end.as_slice())?
            .next()
            .transpose()?
            .is_some())
    }

    pub fn count_committed_operations(
        &self,
        slave_id: &str,
        checkout_id: &str,
    ) -> Result<usize, RedbStoreError> {
        let Some(table) = self.committed_operations_table()? else {
            return Ok(0);
        };
        let start = committed_op_bound(slave_id, checkout_id, 0, 0);
        let end = committed_op_bound(slave_id, checkout_id, u64::MAX, u64::MAX);
        let mut count = 0usize;
        for row in table.range(start.as_slice()..=end.as_slice())? {
            let _ = row?;
            count += 1;
        }
        let l_start = committed_op_legacy_bound(slave_id, checkout_id, [0u8; 16]);
        let l_end = committed_op_legacy_bound(slave_id, checkout_id, [0xFFu8; 16]);
        for row in table.range(l_start.as_slice()..=l_end.as_slice())? {
            let _ = row?;
            count += 1;
        }
        Ok(count)
    }
}

fn open_cached_read_table<'a>(
    txn: &redb::ReadTransaction,
    slot: &'a OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    def: TableDefinition<&'static [u8], &'static [u8]>,
) -> Result<&'a redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
    if let Some(table) = slot.get() {
        return Ok(table);
    }
    let table = txn.open_table(def)?;
    Ok(slot.get_or_init(|| table))
}

pub struct RedbWriteTxn {
    txn: redb::WriteTransaction,
    saw_legacy_meta: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    pending_outbound_decode_count: Arc<AtomicUsize>,
}

impl RedbWriteTxn {
    pub fn batch(&mut self) -> RedbWriteBatch<'_> {
        RedbWriteBatch::new(
            &self.txn,
            &self.saw_legacy_meta,
            #[cfg(any(test, feature = "test-support"))]
            &self.pending_outbound_decode_count,
        )
    }

    pub fn commit(self) -> Result<(), RedbStoreError> {
        self.txn.commit()?;
        Ok(())
    }
}

pub struct RedbWriteBatch<'txn> {
    txn: &'txn redb::WriteTransaction,
    saw_legacy_meta: &'txn AtomicBool,
    #[cfg(any(test, feature = "test-support"))]
    pending_outbound_decode_count: &'txn AtomicUsize,
    schema_meta: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    meta: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    dir_nodes: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    children: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    last_synced: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    unverified_hashes: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    pending_outbound: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    pending_outbound_seq: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    recovery_epochs: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    recovery_intents: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    committed_mutations: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    committed_operations: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    pending_certifications: Vec<PendingCertification>,
}

impl<'txn> RedbWriteBatch<'txn> {
    fn new(
        txn: &'txn redb::WriteTransaction,
        saw_legacy_meta: &'txn AtomicBool,
        #[cfg(any(test, feature = "test-support"))]
        pending_outbound_decode_count: &'txn AtomicUsize,
    ) -> Self {
        Self {
            txn,
            saw_legacy_meta,
            #[cfg(any(test, feature = "test-support"))]
            pending_outbound_decode_count,
            schema_meta: None,
            meta: None,
            dir_nodes: None,
            children: None,
            last_synced: None,
            unverified_hashes: None,
            pending_outbound: None,
            pending_outbound_seq: None,
            recovery_epochs: None,
            recovery_intents: None,
            committed_mutations: None,
            committed_operations: None,
            pending_certifications: Vec::new(),
        }
    }

    fn decode_pending_outbound_counted(
        &self,
        bytes: &[u8],
    ) -> Result<DurableOutboundOp, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        self.pending_outbound_decode_count
            .fetch_add(1, Ordering::Relaxed);
        decode_pending_outbound(bytes)
    }

    fn schema_meta_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.schema_meta.is_none() {
            self.schema_meta = Some(self.txn.open_table(SCHEMA_META)?);
        }
        Ok(self.schema_meta.as_mut().expect("schema_meta table opened"))
    }

    fn meta_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.meta.is_none() {
            self.meta = Some(self.txn.open_table(META)?);
        }
        Ok(self.meta.as_mut().expect("meta table opened"))
    }

    fn dir_nodes_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.dir_nodes.is_none() {
            self.dir_nodes = Some(self.txn.open_table(DIR_NODES)?);
        }
        Ok(self.dir_nodes.as_mut().expect("dir_nodes table opened"))
    }

    fn children_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.children.is_none() {
            self.children = Some(self.txn.open_table(CHILDREN)?);
        }
        Ok(self.children.as_mut().expect("children table opened"))
    }

    fn last_synced_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.last_synced.is_none() {
            self.last_synced = Some(self.txn.open_table(LAST_SYNCED)?);
        }
        Ok(self.last_synced.as_mut().expect("last_synced table opened"))
    }

    fn unverified_hashes_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.unverified_hashes.is_none() {
            self.unverified_hashes = Some(self.txn.open_table(UNVERIFIED_HASHES)?);
        }
        Ok(self
            .unverified_hashes
            .as_mut()
            .expect("unverified_hashes table opened"))
    }

    fn pending_outbound_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.pending_outbound.is_none() {
            self.pending_outbound = Some(self.txn.open_table(PENDING_OUTBOUND)?);
        }
        Ok(self
            .pending_outbound
            .as_mut()
            .expect("pending_outbound table opened"))
    }

    fn pending_outbound_seq_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.pending_outbound_seq.is_none() {
            self.pending_outbound_seq = Some(self.txn.open_table(PENDING_OUTBOUND_SEQ)?);
        }
        Ok(self
            .pending_outbound_seq
            .as_mut()
            .expect("pending_outbound_seq table opened"))
    }

    fn recovery_epochs_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.recovery_epochs.is_none() {
            self.recovery_epochs = Some(self.txn.open_table(RECOVERY_EPOCHS)?);
        }
        Ok(self
            .recovery_epochs
            .as_mut()
            .expect("recovery_epochs table opened"))
    }

    fn recovery_intents_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.recovery_intents.is_none() {
            self.recovery_intents = Some(self.txn.open_table(RECOVERY_INTENTS)?);
        }
        Ok(self
            .recovery_intents
            .as_mut()
            .expect("recovery_intents table opened"))
    }

    fn committed_mutations_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.committed_mutations.is_none() {
            self.committed_mutations = Some(self.txn.open_table(COMMITTED_MUTATIONS)?);
        }
        Ok(self
            .committed_mutations
            .as_mut()
            .expect("committed_mutations table opened"))
    }

    fn committed_operations_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.committed_operations.is_none() {
            self.committed_operations = Some(self.txn.open_table(COMMITTED_OPERATIONS)?);
        }
        Ok(self
            .committed_operations
            .as_mut()
            .expect("committed_operations table opened"))
    }

    pub fn get_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        let saw_legacy = self.saw_legacy_meta;
        get_row_from_table(self.meta_table()?, ck, path, |bytes| {
            decode_meta_with_flag(bytes, Some(saw_legacy))
        })
    }

    pub fn get_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, RedbStoreError> {
        get_row_from_table(self.dir_nodes_table()?, ck, path, decode_dir_node)
    }

    pub fn get_last_synced_row(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, RedbStoreError> {
        get_row_from_table(self.last_synced_table()?, ck, path, LastSyncedRow::decode)
    }

    pub fn range_meta(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        let saw_legacy = self.saw_legacy_meta;
        collect_prefix(self.meta_table()?, ck, prefix, |bytes| {
            decode_meta_with_flag(bytes, Some(saw_legacy))
        })
    }

    pub fn range_last_synced(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        collect_prefix(self.last_synced_table()?, ck, prefix, LastSyncedRow::decode)
    }

    /// Return the indexed [`EntryKind`] of `path` inside the active write transaction.
    /// For non-root paths this reads the 33-byte `CHILDREN` index without bincode decoding `META`.
    pub(crate) fn entry_kind(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<EntryKind>, RedbStoreError> {
        if let Some(ckey) = child_key_for_path(ck, path) {
            let children = self.children_table()?;
            return match children.get(ckey.as_slice())? {
                Some(guard) => {
                    let (kind, _) = decode_child_value(guard.value())?;
                    Ok(Some(kind))
                }
                None => Ok(None),
            };
        }
        Ok(self.get_meta(ck, path)?.map(|m| m.kind()))
    }

    pub(crate) fn dir_has_children(
        &mut self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        table_dir_has_children(self.children_table()?, ck, dir)
    }

    /// Stream all direct children of `dir` from `CHILDREN` in UTF-8 byte order directly into
    /// BLAKE3 to compute its transactional [`DirNode`] with zero intermediate allocations.
    pub(crate) fn hash_dir_from_children(
        &mut self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<DirNode, RedbStoreError> {
        hash_dir_from_children_table(self.children_table()?, ck, dir)
    }

    pub fn put_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
    ) -> Result<(), RedbStoreError> {
        let encoded = encode_meta(meta)?;
        put_row(self.meta_table()?, ck, path, &encoded)?;
        if let Some(ckey) = child_key_for_path(ck, path) {
            let node = match meta.kind() {
                EntryKind::File | EntryKind::Symlink => *file_node(meta).as_bytes(),
                EntryKind::Dir => *get_row_from_table(self.dir_nodes_table()?, ck, path, decode_dir_node)?
                    .unwrap_or_else(empty_dir_node)
                    .as_bytes(),
            };
            let val = encode_child_value(meta.kind(), &node);
            self.children_table()?
                .insert(ckey.as_slice(), val.as_slice())?;
        }
        Ok(())
    }

    pub fn del_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError> {
        remove_key(self.meta_table()?, ck, path)?;
        if let Some(ckey) = child_key_for_path(ck, path) {
            self.children_table()?.remove(ckey.as_slice())?;
        }
        Ok(())
    }

    pub fn del_meta_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.meta_table()?, ck, prefix)?;
        delete_children_prefix(self.children_table()?, ck, prefix)
    }

    pub fn put_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        node: DirNode,
    ) -> Result<(), RedbStoreError> {
        put_row(self.dir_nodes_table()?, ck, path, node.as_bytes())?;
        if let Some(ckey) = child_key_for_path(ck, path) {
            let children = self.children_table()?;
            let is_dir_entry = children
                .get(ckey.as_slice())?
                .is_some_and(|v| v.value().first() == Some(&u8::from(EntryKind::Dir)));
            if is_dir_entry {
                let val = encode_child_value(EntryKind::Dir, node.as_bytes());
                children.insert(ckey.as_slice(), val.as_slice())?;
            }
        }
        Ok(())
    }

    pub fn del_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.dir_nodes_table()?, ck, path)?;
        if let Some(ckey) = child_key_for_path(ck, path) {
            let children = self.children_table()?;
            let is_dir_entry = children
                .get(ckey.as_slice())?
                .is_some_and(|v| v.value().first() == Some(&u8::from(EntryKind::Dir)));
            if is_dir_entry {
                let val = encode_child_value(EntryKind::Dir, empty_dir_node().as_bytes());
                children.insert(ckey.as_slice(), val.as_slice())?;
            }
        }
        Ok(())
    }

    pub fn del_dir_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.dir_nodes_table()?, ck, prefix)
    }

    pub fn put_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        file_node: FileNode,
        content_hash: Option<ContentHash>,
    ) -> Result<(), RedbStoreError> {
        let value = LastSyncedRow {
            node: file_node,
            content_hash,
        }
        .encode();
        put_row(self.last_synced_table()?, ck, path, value.as_slice())
    }

    pub fn del_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.last_synced_table()?, ck, path)
    }

    pub fn del_last_synced_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.last_synced_table()?, ck, prefix)
    }

    pub fn mark_hash_unverified(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        put_row(self.unverified_hashes_table()?, ck, path, b"")
    }

    pub fn clear_hash_unverified(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.unverified_hashes_table()?, ck, path)
    }

    pub fn clear_hash_unverified_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.unverified_hashes_table()?, ck, prefix)
    }

    pub fn is_hash_unverified(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let key = storage_key(ck, path);
        Ok(self.unverified_hashes_table()?.get(key.as_slice())?.is_some())
    }

    pub fn range_unverified_hashes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        if let Some(table) = self.unverified_hashes.as_ref() {
            collect_prefix_paths(table, ck, prefix)
        } else {
            let table = self.txn.open_table(UNVERIFIED_HASHES)?;
            collect_prefix_paths(&table, ck, prefix)
        }
    }

    /// Queue a subtree certification on this write batch so
    /// [`RedbStorage::write_batch_with_receipts`] mints a policy-bound
    /// [`VerificationReceipt`] ONLY AFTER the write transaction commits.
    pub(crate) fn certify_subtree(
        &mut self,
        ck: CheckoutId,
        prefix: CanonicalPath,
        policy: VerificationPolicy,
    ) {
        if let Some(existing) = self
            .pending_certifications
            .iter_mut()
            .find(|entry| entry.ck == ck && entry.policy == policy)
        {
            existing.scopes.add_subtree(prefix);
        } else {
            let mut scopes = VerificationScopes::default();
            scopes.add_subtree(prefix);
            self.pending_certifications.push(PendingCertification {
                ck,
                scopes,
                policy,
            });
        }
    }

    pub fn outbound_op_seq(
        &mut self,
        ck: &CheckoutId,
    ) -> Result<Option<(u64, u64)>, RedbStoreError> {
        let key = outbound_op_seq_key(ck);
        self.schema_meta_table()?
            .get(key.as_slice())?
            .map(|guard| decode_outbound_op_seq(guard.value()))
            .transpose()
    }

    /// Compute the next monotonic [`JournalPosition`] for `ck` without
    /// advancing `SCHEMA_META[outbound_op_seq]` yet; the counter is advanced
    /// atomically inside [`Self::put_pending_outbound`] only after all journal
    /// invariants pass.
    fn peek_next_journal_position(
        &mut self,
        ck: &CheckoutId,
    ) -> Result<JournalPosition, RedbStoreError> {
        let (generation, seq) = match self.outbound_op_seq(ck)? {
            Some((generation, next_seq)) => (generation, next_seq),
            None => (JournalPosition::random_generation().get(), 1),
        };
        if seq == u64::MAX {
            return Err(RedbStoreError::Bincode(
                "outbound operation sequence counter exhausted".into(),
            ));
        }
        JournalPosition::new(generation, seq).ok_or_else(|| {
            RedbStoreError::Bincode("outbound operation sequence counter has zero component".into())
        })
    }

    fn ensure_outbound_op_seq_past(
        &mut self,
        ck: &CheckoutId,
        pos: JournalPosition,
    ) -> Result<(), RedbStoreError> {
        ensure_outbound_op_seq_past_in_table(self.schema_meta_table()?, ck, pos)
    }

    /// Write `op` into `PENDING_OUTBOUND` and update `PENDING_OUTBOUND_SEQ`
    /// atomically (removing any replaced row's index entries first), deriving
    /// the storage key exclusively from `op.key_path()`, enforcing:
    /// - active checkout generation & positioned-ID consistency,
    /// - strict payload immutability under the same `(path, op_id)` or
    ///   `(path, position)` (byte-equivalent reinsertion is an idempotent no-op;
    ///   any payload mutation fails with [`RedbStoreError::JournalInvariant`]),
    /// - uniqueness of both [`JournalPosition`] (`0x00`) and
    ///   [`LegacyOperationId`] (`0x01`) across distinct paths, and
    /// - monotonic insertion (`op.position().seq_u64() >= stored_next_seq`
    ///   unless byte-equivalent idempotent reinsertion) BEFORE mutating any
    ///   table, advancing `SCHEMA_META[outbound_op_seq]` past
    ///   `op.position().seq_u64()` inside the same write transaction.
    fn put_pending_outbound(
        &mut self,
        ck: &CheckoutId,
        op: &DurableOutboundOp,
    ) -> Result<(), RedbStoreError> {
        // 1. Active generation check and positioned-ID consistency BEFORE
        //    mutating any table.
        if let OperationId::Positioned(id_pos) = op.op_id() {
            if id_pos != op.position() {
                return Err(RedbStoreError::JournalInvariant(format!(
                    "positioned operation id ({}, {}) does not match journal position ({}, {})",
                    id_pos.generation_u64(),
                    id_pos.seq_u64(),
                    op.position().generation_u64(),
                    op.position().seq_u64(),
                )));
            }
        }
        let stored_op_seq = self.outbound_op_seq(ck)?;
        if let Some((active_gen, _)) = stored_op_seq {
            if op.position().generation_u64() != active_gen {
                return Err(RedbStoreError::JournalInvariant(format!(
                    "operation generation {} does not match active checkout generation {}",
                    op.position().generation_u64(),
                    active_gen,
                )));
            }
        }
        let encoded = encode_pending_outbound(op)?;
        let key = storage_key(ck, op.key_path());
        let path_bytes = op.key_path().as_str().as_bytes();

        // 2. Read existing row at `(ck, op.key_path())` (if any) and decode
        //    `old_op` BEFORE mutating any table.
        let old_bytes = self
            .pending_outbound_table()?
            .get(key.as_slice())?
            .map(|guard| guard.value().to_vec());
        let old_op = old_bytes
            .as_deref()
            .map(|raw| self.decode_pending_outbound_counted(raw))
            .transpose()?;

        // 3. Strict payload immutability for existing `(ck, path)` rows.
        if let Some(prev) = old_op.as_ref() {
            if prev.op_id() == op.op_id() || prev.position() == op.position() {
                if old_bytes.as_deref() == Some(encoded.as_slice()) {
                    return Ok(());
                }
                return Err(RedbStoreError::JournalInvariant(format!(
                    "cannot mutate payload of existing journal operation at {} (op_id {:?}, position ({}, {}))",
                    op.key_path().as_str(),
                    op.op_id(),
                    op.position().generation_u64(),
                    op.position().seq_u64(),
                )));
            }
        }

        // 4. Unique journal position (`0x00`) and legacy identity (`0x01`)
        //    checks BEFORE mutating any table.
        {
            let seq_table = self.pending_outbound_seq_table()?;
            let skey = pending_outbound_seq_key(ck, op.position());
            if let Some(existing_path) = seq_table.get(skey.as_slice())? {
                if existing_path.value() != path_bytes {
                    let holder = String::from_utf8_lossy(existing_path.value());
                    return Err(RedbStoreError::JournalInvariant(format!(
                        "duplicate journal position ({}, {}) already owned by {holder}, cannot assign to {}",
                        op.position().generation_u64(),
                        op.position().seq_u64(),
                        op.key_path().as_str(),
                    )));
                }
            }
            if let OperationId::Legacy(leg) = op.op_id() {
                let lkey = pending_outbound_legacy_key(ck, leg.to_bytes());
                if let Some(existing_path) = seq_table.get(lkey.as_slice())? {
                    if existing_path.value() != path_bytes {
                        let holder = String::from_utf8_lossy(existing_path.value());
                        return Err(RedbStoreError::JournalInvariant(format!(
                            "duplicate legacy operation id already owned by {holder}, cannot assign to {}",
                            op.key_path().as_str(),
                        )));
                    }
                }
            }
        }

        // 5. Monotonic watermark guard: never insert a new operation below
        //    `SCHEMA_META[outbound_op_seq]` (which could fall at or below an
        //    already-observable reclamation watermark).
        if let Some((_, stored_next_seq)) = stored_op_seq {
            if op.position().seq_u64() < stored_next_seq {
                return Err(RedbStoreError::JournalInvariant(format!(
                    "cannot insert journal position ({}, {}) below active next_seq {}",
                    op.position().generation_u64(),
                    op.position().seq_u64(),
                    stored_next_seq,
                )));
            }
        }

        // 6. Perform the atomic update.
        self.pending_outbound_table()?
            .insert(key.as_slice(), encoded.as_slice())?;
        let seq_table = self.pending_outbound_seq_table()?;
        if let Some(prev) = old_op.as_ref() {
            remove_pending_outbound_seq_entries(seq_table, ck, prev)?;
        }
        insert_pending_outbound_seq_entries(seq_table, ck, op)?;
        self.ensure_outbound_op_seq_past(ck, op.position())
    }

    /// Atomically allocate the next monotonic [`JournalPosition`] and insert a
    /// [`PendingDelete`] for `(ck, path)` into `PENDING_OUTBOUND` and
    /// `PENDING_OUTBOUND_SEQ`.
    pub fn enqueue_pending_delete(
        &mut self,
        ck: &CheckoutId,
        path: CanonicalPath,
        basis: DurableDeleteBasis,
    ) -> Result<PendingDelete, RedbStoreError> {
        let pos = self.peek_next_journal_position(ck)?;
        let del = PendingDelete::new(pos, path, basis);
        self.put_pending_outbound(ck, &DurableOutboundOp::Delete(del.clone()))?;
        Ok(del)
    }

    /// Atomically allocate the next monotonic [`JournalPosition`], materialize
    /// `spec` into a [`PendingRename`], and insert it into `PENDING_OUTBOUND`
    /// and `PENDING_OUTBOUND_SEQ`.
    pub fn enqueue_pending_rename(
        &mut self,
        ck: &CheckoutId,
        spec: PendingRenameSpec,
    ) -> Result<PendingRename, RedbStoreError> {
        let pos = self.peek_next_journal_position(ck)?;
        let rename = spec.into_pending_rename(pos);
        self.put_pending_outbound(ck, &DurableOutboundOp::Rename(rename.clone()))?;
        Ok(rename)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) covers `path` (exact match
    /// or strict ancestor), performing key-existence lookups only (zero decodes).
    pub fn has_unsettled_journal_cover(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        if self.pending_outbound.is_none() {
            self.pending_outbound = Some(self.txn.open_table(PENDING_OUTBOUND)?);
        }
        if self.pending_outbound_seq.is_none() {
            self.pending_outbound_seq = Some(self.txn.open_table(PENDING_OUTBOUND_SEQ)?);
        }
        let pending = self
            .pending_outbound
            .as_ref()
            .expect("pending_outbound table opened");
        let seq = self
            .pending_outbound_seq
            .as_ref()
            .expect("pending_outbound_seq table opened");
        has_unsettled_journal_cover_in_tables(pending, seq, ck, path)
    }

    /// True if any unsettled journal entry (`PendingDelete.path`,
    /// `PendingRename.from`, or `PendingRename.to`) overlaps `prefix` (exact
    /// match, strict ancestor, or strict descendant), performing key-existence
    /// lookups only (zero decodes).
    pub fn has_unsettled_journal_overlap(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        if self.pending_outbound.is_none() {
            self.pending_outbound = Some(self.txn.open_table(PENDING_OUTBOUND)?);
        }
        if self.pending_outbound_seq.is_none() {
            self.pending_outbound_seq = Some(self.txn.open_table(PENDING_OUTBOUND_SEQ)?);
        }
        let pending = self
            .pending_outbound
            .as_ref()
            .expect("pending_outbound table opened");
        let seq = self
            .pending_outbound_seq
            .as_ref()
            .expect("pending_outbound_seq table opened");
        has_unsettled_journal_overlap_in_tables(pending, seq, ck, prefix)
    }

    pub fn get_pending_outbound(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DurableOutboundOp>, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        let counter = self.pending_outbound_decode_count;
        get_row_from_table(self.pending_outbound_table()?, ck, path, |bytes| {
            #[cfg(any(test, feature = "test-support"))]
            counter.fetch_add(1, Ordering::Relaxed);
            decode_pending_outbound(bytes)
        })
    }

    pub fn list_pending_outbound(
        &mut self,
        ck: &CheckoutId,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        let counter = self.pending_outbound_decode_count;
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        let mut out = Vec::new();
        for item in self
            .pending_outbound_table()?
            .range(start.as_slice()..end.as_slice())?
        {
            let (key, value) = item?;
            let Some(path) = path_from_key(ck, key.value()) else {
                continue;
            };
            #[cfg(any(test, feature = "test-support"))]
            counter.fetch_add(1, Ordering::Relaxed);
            out.push((path, decode_pending_outbound(value.value())?));
        }
        Ok(out)
    }

    pub fn range_pending_outbound(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DurableOutboundOp)>, RedbStoreError> {
        #[cfg(any(test, feature = "test-support"))]
        let counter = self.pending_outbound_decode_count;
        collect_prefix(self.pending_outbound_table()?, ck, prefix, |bytes| {
            #[cfg(any(test, feature = "test-support"))]
            counter.fetch_add(1, Ordering::Relaxed);
            decode_pending_outbound(bytes)
        })
    }

    /// Remove ONLY the single row at `(ck, path)` from `PENDING_OUTBOUND` and
    /// its corresponding secondary-index entry(ies) from `PENDING_OUTBOUND_SEQ`.
    pub fn cancel_pending_exact(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        let key = storage_key(ck, path);
        let removed = self
            .pending_outbound_table()?
            .remove(key.as_slice())?
            .map(|guard| guard.value().to_vec());
        if let Some(raw) = removed {
            let op = self.decode_pending_outbound_counted(&raw)?;
            remove_pending_outbound_seq_entries(self.pending_outbound_seq_table()?, ck, &op)?;
        }
        Ok(())
    }

    /// Remove every `PENDING_OUTBOUND` row at or below `(ck, prefix)` and its
    /// corresponding secondary-index entry(ies) from `PENDING_OUTBOUND_SEQ`.
    pub fn cancel_pending_subtree(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        let mut removed_raw = Vec::new();
        {
            let pending = self.pending_outbound_table()?;
            if prefix.as_str() != "/" {
                let exact = storage_key(ck, prefix);
                if let Some(guard) = pending.remove(exact.as_slice())? {
                    removed_raw.push(guard.value().to_vec());
                }
            }
            let (start, end) = descendant_range(ck, prefix);
            let mut has_desc = false;
            for item in pending.range(start.as_slice()..end.as_slice())? {
                let (_, val) = item?;
                removed_raw.push(val.value().to_vec());
                has_desc = true;
            }
            if has_desc {
                pending.retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
            }
        }
        if !removed_raw.is_empty() {
            let mut ops = Vec::with_capacity(removed_raw.len());
            for raw in &removed_raw {
                ops.push(self.decode_pending_outbound_counted(raw)?);
            }
            let seq_table = self.pending_outbound_seq_table()?;
            for op in &ops {
                remove_pending_outbound_seq_entries(seq_table, ck, op)?;
            }
        }
        Ok(())
    }

    /// Unified cancellation when `path` is replaced by a live entry:
    /// - A directory cancels ONLY exact `(ck, path)` so pending deletions of
    ///   former children under `path/**` survive directory recreation.
    /// - A non-directory cancels `(ck, path)` and the entire `path/**` subtree.
    pub fn cancel_pending_for_replacement(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        is_dir: bool,
    ) -> Result<(), RedbStoreError> {
        if is_dir {
            self.cancel_pending_exact(ck, path)
        } else {
            self.cancel_pending_subtree(ck, path)
        }
    }

    /// Remove `(ck, path)` ONLY if it currently holds `DurableOutboundOp::Delete(d)`
    /// AND `d.op_id() == expected_op_id`, returning [`JournalSettlement::Settled`]
    /// with the removed operation or [`JournalSettlement::Superseded`] when absent
    /// or mismatched.
    pub fn settle_pending_delete(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        expected_op_id: OperationId,
    ) -> Result<JournalSettlement<PendingDelete>, RedbStoreError> {
        let Some(op) = self.get_pending_outbound(ck, path)? else {
            return Ok(JournalSettlement::Superseded);
        };
        if !matches!(&op, DurableOutboundOp::Delete(del) if del.op_id() == expected_op_id) {
            return Ok(JournalSettlement::Superseded);
        }
        let key = storage_key(ck, path);
        self.pending_outbound_table()?.remove(key.as_slice())?;
        remove_pending_outbound_seq_entries(self.pending_outbound_seq_table()?, ck, &op)?;
        let DurableOutboundOp::Delete(del) = op else {
            unreachable!()
        };
        Ok(JournalSettlement::Settled(del))
    }

    /// Remove `(ck, from)` ONLY if it currently holds `DurableOutboundOp::Rename(r)`
    /// AND `r.op_id() == expected_op_id`, returning [`JournalSettlement::Settled`]
    /// with the removed operation or [`JournalSettlement::Superseded`] when absent
    /// or mismatched.
    pub fn settle_pending_rename(
        &mut self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        expected_op_id: OperationId,
    ) -> Result<JournalSettlement<PendingRename>, RedbStoreError> {
        let Some(op) = self.get_pending_outbound(ck, from)? else {
            return Ok(JournalSettlement::Superseded);
        };
        if !matches!(&op, DurableOutboundOp::Rename(ren) if ren.op_id() == expected_op_id) {
            return Ok(JournalSettlement::Superseded);
        }
        let key = storage_key(ck, from);
        self.pending_outbound_table()?.remove(key.as_slice())?;
        remove_pending_outbound_seq_entries(self.pending_outbound_seq_table()?, ck, &op)?;
        let DurableOutboundOp::Rename(ren) = op else {
            unreachable!()
        };
        Ok(JournalSettlement::Settled(ren))
    }

    /// Atomically retire a rejected un-retried directory [`PendingDelete`] at
    /// `(ck, path)` matching `expected_op_id` and replace it in storage with a
    /// freshly positioned one-shot retry using `new_basis`.
    ///
    /// Returns [`RetryOutcome::Superseded`] without mutating storage or
    /// allocating a position if the row is absent, mismatched, a leaf delete,
    /// or already retried.
    pub fn replace_rejected_delete(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        expected_op_id: OperationId,
        new_basis: FileNode,
    ) -> Result<RetryOutcome<PendingDelete>, RedbStoreError> {
        let Some(DurableOutboundOp::Delete(existing)) = self.get_pending_outbound(ck, path)?
        else {
            return Ok(RetryOutcome::Superseded);
        };
        if existing.op_id() != expected_op_id
            || !existing.basis().is_dir()
            || existing.basis().retried()
        {
            return Ok(RetryOutcome::Superseded);
        }
        let new_pos = self.peek_next_journal_position(ck)?;
        let Some(retry_op) = existing.retry_with_basis(new_pos, new_basis) else {
            return Ok(RetryOutcome::Superseded);
        };
        self.put_pending_outbound(ck, &DurableOutboundOp::Delete(retry_op.clone()))?;
        Ok(RetryOutcome::Persisted(retry_op))
    }

    /// Atomically retire a rejected un-retried directory [`PendingRename`] at
    /// `(ck, from)` matching `expected_op_id` and replace it in storage with a
    /// freshly positioned one-shot retry using `new_basis`.
    ///
    /// Returns [`RetryOutcome::Superseded`] without mutating storage or
    /// allocating a position if the row is absent, mismatched, a leaf rename,
    /// or already retried.
    pub fn replace_rejected_rename(
        &mut self,
        ck: &CheckoutId,
        from: &CanonicalPath,
        expected_op_id: OperationId,
        new_basis: FileNode,
    ) -> Result<RetryOutcome<PendingRename>, RedbStoreError> {
        let Some(DurableOutboundOp::Rename(existing)) = self.get_pending_outbound(ck, from)?
        else {
            return Ok(RetryOutcome::Superseded);
        };
        if existing.op_id() != expected_op_id
            || !matches!(existing, PendingRename::Subtree(_))
            || existing.retried()
        {
            return Ok(RetryOutcome::Superseded);
        }
        let new_pos = self.peek_next_journal_position(ck)?;
        let Some(retry_op) = existing.retry_with_basis(new_pos, new_basis) else {
            return Ok(RetryOutcome::Superseded);
        };
        self.put_pending_outbound(ck, &DurableOutboundOp::Rename(retry_op.clone()))?;
        Ok(RetryOutcome::Persisted(retry_op))
    }

    /// Drop everything at or below `prefix` from all per-path index tables.
    pub fn purge_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.del_meta_prefix(ck, prefix)?;
        self.del_dir_prefix(ck, prefix)?;
        self.del_last_synced_prefix(ck, prefix)?;
        self.clear_hash_unverified_prefix(ck, prefix)?;
        self.cancel_pending_subtree(ck, prefix)
    }

    /// Drop one path from all per-path index tables.
    pub fn del_entry(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.del_meta(ck, path)?;
        self.del_dir_node(ck, path)?;
        self.del_last_synced(ck, path)?;
        self.clear_hash_unverified(ck, path)?;
        self.cancel_pending_exact(ck, path)
    }

    pub fn put_committed_mutation(&mut self, id: MutationId) -> Result<(), RedbStoreError> {
        self.committed_mutations_table()?
            .insert(id.as_bytes().as_slice(), &[][..])?;
        Ok(())
    }

    pub fn delete_committed_mutation(&mut self, id: MutationId) -> Result<(), RedbStoreError> {
        self.committed_mutations_table()?
            .remove(id.as_bytes().as_slice())?;
        Ok(())
    }

    pub fn get_committed_operation(
        &mut self,
        slave_id: &str,
        checkout_id: &str,
        op_id: OperationId,
    ) -> Result<Option<CommittedOpOutcome>, RedbStoreError> {
        let key = committed_op_key(slave_id, checkout_id, op_id);
        self.committed_operations_table()?
            .get(key.as_slice())?
            .map(|guard| decode_committed_op(guard.value()))
            .transpose()
    }

    pub fn put_committed_operation(
        &mut self,
        slave_id: &str,
        checkout_id: &str,
        op_id: OperationId,
        outcome: &CommittedOpOutcome,
    ) -> Result<(), RedbStoreError> {
        let op_key = committed_op_key(slave_id, checkout_id, op_id);
        let encoded = encode_committed_op(outcome)?;
        self.committed_operations_table()?
            .insert(op_key.as_slice(), encoded.as_slice())?;
        Ok(())
    }

    /// Reclaim all committed ledger entries for `(slave_id, checkout_id)` in
    /// `generation` with `seq <= settled_seq` in `O(log N + K_reclaimed)`.
    pub fn reclaim_committed_operations(
        &mut self,
        slave_id: &str,
        checkout_id: &str,
        generation: u64,
        settled_seq: u64,
    ) -> Result<usize, RedbStoreError> {
        if generation == 0 || settled_seq == 0 {
            return Ok(0);
        }
        let start = committed_op_bound(slave_id, checkout_id, generation, 0);
        let end = committed_op_bound(slave_id, checkout_id, generation, settled_seq);
        let mut removed = 0usize;
        self.committed_operations_table()?.retain_in(
            start.as_slice()..=end.as_slice(),
            |_, _| {
                removed += 1;
                false
            },
        )?;
        Ok(removed)
    }

    /// Reclaim all positioned (`0x00`) committed ledger entries for
    /// `(slave_id, checkout_id)` from abandoned generations
    /// (`gen != active_generation`) in `O(log N + K_stale)`.
    /// Never touches `0x03` legacy entries.
    pub fn reclaim_stale_operation_generations(
        &mut self,
        slave_id: &str,
        checkout_id: &str,
        active_generation: u64,
    ) -> Result<usize, RedbStoreError> {
        if active_generation == 0 {
            return Ok(0);
        }
        let table = self.committed_operations_table()?;
        let mut removed = 0usize;
        let lo_start = committed_op_bound(slave_id, checkout_id, 0, 0);
        let lo_end = committed_op_bound(slave_id, checkout_id, active_generation - 1, u64::MAX);
        table.retain_in(lo_start.as_slice()..=lo_end.as_slice(), |_, _| {
            removed += 1;
            false
        })?;
        if active_generation < u64::MAX {
            let hi_start = committed_op_bound(slave_id, checkout_id, active_generation + 1, 0);
            let hi_end = committed_op_bound(slave_id, checkout_id, u64::MAX, u64::MAX);
            table.retain_in(hi_start.as_slice()..=hi_end.as_slice(), |_, _| {
                removed += 1;
                false
            })?;
        }
        Ok(removed)
    }

    /// Reclaim all historical `OperationId::Legacy` (`0x03`) rows for
    /// `(slave_id, checkout_id)` in `O(log N + K_legacy)`.
    pub fn reclaim_legacy_committed_operations(
        &mut self,
        slave_id: &str,
        checkout_id: &str,
    ) -> Result<usize, RedbStoreError> {
        let start = committed_op_legacy_bound(slave_id, checkout_id, [0u8; 16]);
        let end = committed_op_legacy_bound(slave_id, checkout_id, [0xFFu8; 16]);
        let mut removed = 0usize;
        self.committed_operations_table()?.retain_in(
            start.as_slice()..=end.as_slice(),
            |_, _| {
                removed += 1;
                false
            },
        )?;
        Ok(removed)
    }

    pub fn delete_recovery_intent(
        &mut self,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.recovery_intents_table()?
            .remove(prefix.as_str().as_bytes())?;
        Ok(())
    }

    /// Inside the active index write transaction, increment `writes_applied` on
    /// `RECOVERY_EPOCHS[prefix]` when it is `Recovering` for `expected_epoch_id`,
    /// delete `RECOVERY_INTENTS[prefix]`, and return the updated mark.
    pub fn bump_recovery_writes_and_clear_intent(
        &mut self,
        prefix: &CanonicalPath,
        expected_epoch_id: EpochId,
    ) -> Result<Option<MasterRecoveryMark>, RedbStoreError> {
        self.update_recovery_writes_and_clear_intent(prefix, expected_epoch_id, |w| {
            w.saturating_add(1)
        })
    }

    /// Inside the active index write transaction, ensure `writes_applied >= 1` on
    /// `RECOVERY_EPOCHS[prefix]` when it is `Recovering` for `expected_epoch_id`,
    /// delete `RECOVERY_INTENTS[prefix]`, and return the updated mark.
    pub fn ensure_recovery_dirty_and_clear_intent(
        &mut self,
        prefix: &CanonicalPath,
        expected_epoch_id: EpochId,
    ) -> Result<Option<MasterRecoveryMark>, RedbStoreError> {
        self.update_recovery_writes_and_clear_intent(prefix, expected_epoch_id, |w| w.max(1))
    }

    fn update_recovery_writes_and_clear_intent(
        &mut self,
        prefix: &CanonicalPath,
        expected_epoch_id: EpochId,
        next_writes: impl FnOnce(u64) -> u64,
    ) -> Result<Option<MasterRecoveryMark>, RedbStoreError> {
        let key = prefix.as_str().as_bytes();
        let existing: Option<MasterRecoveryMark> = self
            .recovery_epochs_table()?
            .get(key)?
            .map(|value| decode_bincode(value.value()))
            .transpose()?;
        let Some(mut mark) = existing else {
            return Ok(None);
        };
        let MasterRecoveryMark::Recovering {
            epoch_id,
            writes_applied,
            ..
        } = &mut mark
        else {
            return Ok(None);
        };
        if *epoch_id != expected_epoch_id {
            return Ok(None);
        }
        let updated = next_writes(*writes_applied);
        if updated != *writes_applied {
            *writes_applied = updated;
            let encoded = encode_bincode(&mark)?;
            self.recovery_epochs_table()?
                .insert(key, encoded.as_slice())?;
        }
        self.recovery_intents_table()?.remove(key)?;
        Ok(Some(mark))
    }
}

fn encode_bincode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, RedbStoreError> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))
}

fn decode_bincode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, RedbStoreError> {
    let (value, used) = bincode::serde::decode_from_slice(bytes, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    if used != bytes.len() {
        return Err(RedbStoreError::Bincode(format!(
            "trailing bytes in stored record: consumed {used} of {} bytes",
            bytes.len()
        )));
    }
    Ok(value)
}

fn outbound_op_seq_key(ck: &CheckoutId) -> Vec<u8> {
    let mut key = Vec::with_capacity(SCHEMA_OUTBOUND_OP_SEQ_PREFIX.len() + ck.0.len());
    key.extend_from_slice(SCHEMA_OUTBOUND_OP_SEQ_PREFIX);
    key.extend_from_slice(ck.0.as_bytes());
    key
}

fn encode_outbound_op_seq(generation: u64, next_seq: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&generation.to_le_bytes());
    out[8..16].copy_from_slice(&next_seq.to_le_bytes());
    out
}

fn decode_outbound_op_seq(bytes: &[u8]) -> Result<(u64, u64), RedbStoreError> {
    if bytes.len() != 16 {
        return Err(RedbStoreError::Bincode(
            "outbound_op_seq row is not 16 bytes".into(),
        ));
    }
    let generation = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
    let next_seq = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    if generation == 0 || next_seq == 0 {
        return Err(RedbStoreError::Bincode(
            "outbound_op_seq row has zero generation or next_seq".into(),
        ));
    }
    Ok((generation, next_seq))
}

fn alloc_journal_position_in_table(
    schema_meta: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
) -> Result<JournalPosition, RedbStoreError> {
    let key = outbound_op_seq_key(ck);
    let (generation, seq) = match schema_meta.get(key.as_slice())? {
        Some(guard) => decode_outbound_op_seq(guard.value())?,
        None => (JournalPosition::random_generation().get(), 1),
    };
    let pos = JournalPosition::new(generation, seq).ok_or_else(|| {
        RedbStoreError::Bincode("outbound operation sequence counter has zero component".into())
    })?;
    let next_seq = seq.checked_add(1).ok_or_else(|| {
        RedbStoreError::Bincode("outbound operation sequence counter exhausted".into())
    })?;
    let encoded = encode_outbound_op_seq(generation, next_seq);
    schema_meta.insert(key.as_slice(), encoded.as_slice())?;
    Ok(pos)
}

fn ensure_outbound_op_seq_past_in_table(
    schema_meta: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    pos: JournalPosition,
) -> Result<(), RedbStoreError> {
    let key = outbound_op_seq_key(ck);
    let generation = pos.generation_u64();
    let min_next = pos.seq_u64().saturating_add(1);
    let existing = schema_meta
        .get(key.as_slice())?
        .map(|guard| decode_outbound_op_seq(guard.value()))
        .transpose()?;
    match existing {
        None => {
            let encoded = encode_outbound_op_seq(generation, min_next);
            schema_meta.insert(key.as_slice(), encoded.as_slice())?;
        }
        Some((stored_gen, stored_next)) if stored_gen == generation => {
            if stored_next < min_next {
                let encoded = encode_outbound_op_seq(stored_gen, min_next);
                schema_meta.insert(key.as_slice(), encoded.as_slice())?;
            }
        }
        Some(_) => {}
    }
    Ok(())
}

fn pending_outbound_seq_bound(ck: &CheckoutId, generation: u64, seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1 + 16);
    key.push(0x00);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0x00);
    key.extend_from_slice(&generation.to_be_bytes());
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

fn pending_outbound_seq_key(ck: &CheckoutId, pos: JournalPosition) -> Vec<u8> {
    pending_outbound_seq_bound(ck, pos.generation_u64(), pos.seq_u64())
}

fn pending_outbound_seq_checkout_bound(ck: &CheckoutId, sep: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1);
    key.push(0x00);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(sep);
    key
}

fn pending_outbound_legacy_bound(ck: &CheckoutId, sep: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1);
    key.push(0x01);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(sep);
    key
}

fn pending_outbound_legacy_key(ck: &CheckoutId, raw: [u8; 16]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1 + 16);
    key.push(0x01);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0x00);
    key.extend_from_slice(&raw);
    key
}

fn pending_outbound_rename_dest_checkout_bound(ck: &CheckoutId, sep: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1);
    key.push(0x02);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(sep);
    key
}

fn pending_outbound_rename_dest_path_bound(
    ck: &CheckoutId,
    to: &CanonicalPath,
    sep: u8,
) -> Vec<u8> {
    let to_bytes = to.as_str().as_bytes();
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1 + to_bytes.len() + 1);
    key.push(0x02);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0x00);
    key.extend_from_slice(to_bytes);
    key.push(sep);
    key
}

fn pending_outbound_rename_dest_key(
    ck: &CheckoutId,
    to: &CanonicalPath,
    from: &CanonicalPath,
) -> Vec<u8> {
    let to_bytes = to.as_str().as_bytes();
    let from_bytes = from.as_str().as_bytes();
    let mut key = Vec::with_capacity(1 + ck.0.len() + 1 + to_bytes.len() + 1 + from_bytes.len());
    key.push(0x02);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0x00);
    key.extend_from_slice(to_bytes);
    key.push(0x00);
    key.extend_from_slice(from_bytes);
    key
}

fn has_any_pending_outbound_in_seq<S: ReadableTable<&'static [u8], &'static [u8]>>(
    seq: &S,
    ck: &CheckoutId,
) -> Result<bool, RedbStoreError> {
    let s_start = pending_outbound_seq_checkout_bound(ck, 0);
    let s_end = pending_outbound_seq_checkout_bound(ck, 1);
    Ok(seq
        .range(s_start.as_slice()..s_end.as_slice())?
        .next()
        .transpose()?
        .is_some())
}

fn pending_outbound_rename_dest_descendant_range(
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> (Vec<u8>, Vec<u8>) {
    if prefix.as_str() == "/" {
        return (
            pending_outbound_rename_dest_checkout_bound(ck, 0),
            pending_outbound_rename_dest_checkout_bound(ck, 1),
        );
    }
    let prefix_bytes = prefix.as_str().as_bytes();
    let mut start = Vec::with_capacity(1 + ck.0.len() + 1 + prefix_bytes.len() + 1);
    start.push(0x02);
    start.extend_from_slice(ck.0.as_bytes());
    start.push(0x00);
    start.extend_from_slice(prefix_bytes);
    start.push(b'/');
    let mut end = start.clone();
    increment_key(&mut end);
    (start, end)
}

fn has_pending_rename_dest_at<S: ReadableTable<&'static [u8], &'static [u8]>>(
    seq_table: &S,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    let start = pending_outbound_rename_dest_path_bound(ck, path, 0);
    let end = pending_outbound_rename_dest_path_bound(ck, path, 1);
    Ok(seq_table
        .range(start.as_slice()..end.as_slice())?
        .next()
        .transpose()?
        .is_some())
}

fn has_pending_rename_dest_descendant<S: ReadableTable<&'static [u8], &'static [u8]>>(
    seq_table: &S,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    let (start, end) = pending_outbound_rename_dest_descendant_range(ck, prefix);
    Ok(seq_table
        .range(start.as_slice()..end.as_slice())?
        .next()
        .transpose()?
        .is_some())
}

fn collect_rename_dest_froms_in_range<S: ReadableTable<&'static [u8], &'static [u8]>>(
    seq_table: &S,
    start: &[u8],
    end: &[u8],
    out: &mut BTreeSet<CanonicalPath>,
) -> Result<(), RedbStoreError> {
    for item in seq_table.range(start..end)? {
        let (_, val) = item?;
        if let Ok(raw) = std::str::from_utf8(val.value()) {
            out.insert(CanonicalPath::from_stored(raw));
        }
    }
    Ok(())
}

fn has_unsettled_journal_cover_in_tables_nonempty<P, S>(
    pending: &P,
    seq: &S,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    P: ReadableTable<&'static [u8], &'static [u8]>,
    S: ReadableTable<&'static [u8], &'static [u8]>,
{
    // 1. Check `PENDING_OUTBOUND` for exact `path` or any strict ancestor
    //    (key existence only, 0 decodes — covers `PendingDelete.path` and
    //    `PendingRename.from` + subtrees).
    let key = storage_key(ck, path);
    if pending.get(key.as_slice())?.is_some() {
        return Ok(true);
    }
    for ancestor in path.ancestors() {
        let anc_key = storage_key(ck, &ancestor);
        if pending.get(anc_key.as_slice())?.is_some() {
            return Ok(true);
        }
    }

    // 2. Check `PENDING_OUTBOUND_SEQ` tag `0x02` for exact `path` or any
    //    strict ancestor (key existence only, 0 decodes — covers
    //    `PendingRename.to` + subtrees).
    if has_pending_rename_dest_at(seq, ck, path)? {
        return Ok(true);
    }
    for ancestor in path.ancestors() {
        if has_pending_rename_dest_at(seq, ck, &ancestor)? {
            return Ok(true);
        }
    }

    Ok(false)
}

fn has_unsettled_journal_cover_in_tables<P, S>(
    pending: &P,
    seq: &S,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    P: ReadableTable<&'static [u8], &'static [u8]>,
    S: ReadableTable<&'static [u8], &'static [u8]>,
{
    // Fast-path: if `PENDING_OUTBOUND_SEQ` has no `0x00` entry for `ck`,
    // the checkout's outbound journal is empty (1 seek, 0 decodes).
    if !has_any_pending_outbound_in_seq(seq, ck)? {
        return Ok(false);
    }
    has_unsettled_journal_cover_in_tables_nonempty(pending, seq, ck, path)
}

fn has_unsettled_journal_overlap_in_tables<P, S>(
    pending: &P,
    seq: &S,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    P: ReadableTable<&'static [u8], &'static [u8]>,
    S: ReadableTable<&'static [u8], &'static [u8]>,
{
    // Fast-path: if `PENDING_OUTBOUND_SEQ` has no `0x00` entry for `ck`,
    // the checkout's outbound journal is empty (1 seek, 0 decodes).
    if !has_any_pending_outbound_in_seq(seq, ck)? {
        return Ok(false);
    }
    // 1. Exact or strict ancestor in `PENDING_OUTBOUND` or `0x02` rename-dest.
    if has_unsettled_journal_cover_in_tables_nonempty(pending, seq, ck, prefix)? {
        return Ok(true);
    }
    // 2. Any entry at or under `prefix` in `PENDING_OUTBOUND` (1 seek, 0 decodes).
    if has_any_in_prefix(pending, ck, prefix)? {
        return Ok(true);
    }
    // 3. Any `0x02` rename-dest entry under `prefix` in `PENDING_OUTBOUND_SEQ` (1 seek, 0 decodes).
    has_pending_rename_dest_descendant(seq, ck, prefix)
}

fn insert_pending_outbound_seq_entries(
    seq_table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    op: &DurableOutboundOp,
) -> Result<(), RedbStoreError> {
    let path_bytes = op.key_path().as_str().as_bytes();
    let skey = pending_outbound_seq_key(ck, op.position());
    seq_table.insert(skey.as_slice(), path_bytes)?;
    if let OperationId::Legacy(leg) = op.op_id() {
        let lkey = pending_outbound_legacy_key(ck, leg.to_bytes());
        seq_table.insert(lkey.as_slice(), path_bytes)?;
    }
    if let DurableOutboundOp::Rename(ren) = op {
        let dkey = pending_outbound_rename_dest_key(ck, ren.to(), ren.from());
        seq_table.insert(dkey.as_slice(), ren.from().as_str().as_bytes())?;
    }
    Ok(())
}

fn remove_pending_outbound_seq_entries(
    seq_table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    op: &DurableOutboundOp,
) -> Result<(), RedbStoreError> {
    let skey = pending_outbound_seq_key(ck, op.position());
    seq_table.remove(skey.as_slice())?;
    if let OperationId::Legacy(leg) = op.op_id() {
        let lkey = pending_outbound_legacy_key(ck, leg.to_bytes());
        seq_table.remove(lkey.as_slice())?;
    }
    if let DurableOutboundOp::Rename(ren) = op {
        let dkey = pending_outbound_rename_dest_key(ck, ren.to(), ren.from());
        seq_table.remove(dkey.as_slice())?;
    }
    Ok(())
}

fn delete_checkout_pending_outbound_seq(
    txn: &redb::WriteTransaction,
    ck: &CheckoutId,
) -> Result<(), RedbStoreError> {
    let mut seq_table = txn.open_table(PENDING_OUTBOUND_SEQ)?;
    let s_start = pending_outbound_seq_checkout_bound(ck, 0);
    let s_end = pending_outbound_seq_checkout_bound(ck, 1);
    seq_table.retain_in(s_start.as_slice()..s_end.as_slice(), |_, _| false)?;
    let l_start = pending_outbound_legacy_bound(ck, 0);
    let l_end = pending_outbound_legacy_bound(ck, 1);
    seq_table.retain_in(l_start.as_slice()..l_end.as_slice(), |_, _| false)?;
    let d_start = pending_outbound_rename_dest_checkout_bound(ck, 0);
    let d_end = pending_outbound_rename_dest_checkout_bound(ck, 1);
    seq_table.retain_in(d_start.as_slice()..d_end.as_slice(), |_, _| false)?;
    Ok(())
}

fn committed_op_bound(slave_id: &str, checkout_id: &str, generation: u64, seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + slave_id.len() + 1 + checkout_id.len() + 1 + 16);
    key.push(0x00);
    key.extend_from_slice(slave_id.as_bytes());
    key.push(0);
    key.extend_from_slice(checkout_id.as_bytes());
    key.push(0);
    key.extend_from_slice(&generation.to_be_bytes());
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

fn committed_op_legacy_bound(slave_id: &str, checkout_id: &str, raw: [u8; 16]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + slave_id.len() + 1 + checkout_id.len() + 1 + 16);
    key.push(0x03);
    key.extend_from_slice(slave_id.as_bytes());
    key.push(0);
    key.extend_from_slice(checkout_id.as_bytes());
    key.push(0);
    key.extend_from_slice(&raw);
    key
}

fn committed_op_key(slave_id: &str, checkout_id: &str, op_id: OperationId) -> Vec<u8> {
    match op_id {
        OperationId::Positioned(pos) => {
            committed_op_bound(slave_id, checkout_id, pos.generation_u64(), pos.seq_u64())
        }
        OperationId::Legacy(leg) => committed_op_legacy_bound(slave_id, checkout_id, leg.to_bytes()),
    }
}

fn slave_epoch_key(slave_id: &str, checkout_id: &str, prefix: &CanonicalPath) -> Vec<u8> {
    let p = prefix.as_str();
    let mut key = Vec::with_capacity(slave_id.len() + 1 + checkout_id.len() + 1 + p.len());
    key.extend_from_slice(slave_id.as_bytes());
    key.push(0);
    key.extend_from_slice(checkout_id.as_bytes());
    key.push(0);
    key.extend_from_slice(p.as_bytes());
    key
}

fn parse_slave_epoch_key(key: &[u8]) -> Option<(String, String, CanonicalPath)> {
    let mut parts = key.splitn(3, |&b| b == 0);
    let slave = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let checkout = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let path = std::str::from_utf8(parts.next()?).ok()?;
    Some((slave, checkout, CanonicalPath::parse(path).ok()?))
}

fn decode_epoch(bytes: &[u8]) -> Result<u64, RedbStoreError> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("epoch row is not 8 bytes".into()))?;
    Ok(u64::from_le_bytes(raw))
}

fn decode_dir_node(bytes: &[u8]) -> Result<DirNode, RedbStoreError> {
    Ok(DirNode::from_bytes(
        bytes.try_into().map_err(|_| RedbStoreError::BadHash)?,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastSyncedRow {
    pub node: FileNode,
    pub content_hash: Option<ContentHash>,
}

struct EncodedLastSynced {
    buf: [u8; 64],
    len: usize,
}

impl EncodedLastSynced {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl LastSyncedRow {
    fn encode(self) -> EncodedLastSynced {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(self.node.as_bytes());
        let len = match self.content_hash {
            Some(hash) => {
                buf[32..64].copy_from_slice(hash.as_bytes());
                64
            }
            None => 32,
        };
        EncodedLastSynced { buf, len }
    }

    fn decode(bytes: &[u8]) -> Result<Self, RedbStoreError> {
        let hash = |slice: &[u8]| -> Result<[u8; 32], RedbStoreError> {
            slice.try_into().map_err(|_| RedbStoreError::BadHash)
        };
        match bytes.len() {
            32 => Ok(Self {
                node: FileNode::from_bytes(hash(bytes)?),
                content_hash: None,
            }),
            64 => Ok(Self {
                node: FileNode::from_bytes(hash(&bytes[..32])?),
                content_hash: Some(ContentHash::from_bytes(hash(&bytes[32..])?)),
            }),
            _ => Err(RedbStoreError::BadHash),
        }
    }
}

fn storage_key(ck: &CheckoutId, path: &CanonicalPath) -> Vec<u8> {
    let path = path.as_str();
    let mut key = Vec::with_capacity(ck.0.len() + 1 + path.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

fn checkout_bound(ck: &CheckoutId, sep: u8) -> Vec<u8> {
    let mut key = ck.0.as_bytes().to_vec();
    key.push(sep);
    key
}

fn path_from_key(ck: &CheckoutId, key: &[u8]) -> Option<CanonicalPath> {
    let prefix_len = ck.0.len() + 1;
    if key.len() < prefix_len || !key.starts_with(ck.0.as_bytes()) || key[ck.0.len()] != 0 {
        return None;
    }
    let path = std::str::from_utf8(&key[prefix_len..]).ok()?;
    Some(CanonicalPath::from_stored(path))
}

fn descendant_range(ck: &CheckoutId, prefix: &CanonicalPath) -> (Vec<u8>, Vec<u8>) {
    if prefix.as_str() == "/" {
        return (storage_key(ck, prefix), checkout_bound(ck, 1));
    }
    let mut start = storage_key(ck, prefix);
    start.push(b'/');
    let mut end = start.clone();
    increment_key(&mut end);
    (start, end)
}

fn increment_key(key: &mut Vec<u8>) {
    for i in (0..key.len()).rev() {
        if key[i] != 0xFF {
            key[i] += 1;
            key.truncate(i + 1);
            return;
        }
    }
    key.push(0);
}

fn get_row_from_table<T, R>(
    table: &R,
    ck: &CheckoutId,
    path: &CanonicalPath,
    mut decode: impl FnMut(&[u8]) -> Result<T, RedbStoreError>,
) -> Result<Option<T>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let key = storage_key(ck, path);
    table
        .get(key.as_slice())?
        .map(|guard| decode(guard.value()))
        .transpose()
}

fn put_row(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    path: &CanonicalPath,
    value: &[u8],
) -> Result<(), RedbStoreError> {
    let key = storage_key(ck, path);
    table.insert(key.as_slice(), value)?;
    Ok(())
}

fn remove_key(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    let key = storage_key(ck, path);
    table.remove(key.as_slice())?;
    Ok(())
}

fn collect_prefix<T, R>(
    table: &R,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
    mut decode: impl FnMut(&[u8]) -> Result<T, RedbStoreError>,
) -> Result<Vec<(CanonicalPath, T)>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut out = Vec::new();
    let mut push = |path, value: &[u8]| {
        out.push((path, decode(value)?));
        Ok(())
    };
    for_each_in_prefix(table, ck, prefix, &mut push)?;
    Ok(out)
}

fn collect_prefix_paths<R>(
    table: &R,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<Vec<CanonicalPath>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut out = Vec::new();
    let mut push = |path, _: &[u8]| {
        out.push(path);
        Ok(())
    };
    for_each_in_prefix(table, ck, prefix, &mut push)?;
    Ok(out)
}

fn child_key(ck: &CheckoutId, parent: &CanonicalPath, name: &str) -> Vec<u8> {
    let p = parent.as_str();
    let mut key = Vec::with_capacity(ck.0.len() + 1 + p.len() + 1 + name.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(p.as_bytes());
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    key
}

fn child_key_for_path(ck: &CheckoutId, path: &CanonicalPath) -> Option<Vec<u8>> {
    let parent = path.parent()?;
    Some(child_key(ck, &parent, path.name()))
}

fn children_range(
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
) -> (Vec<u8>, Vec<u8>) {
    let p = dir.as_str();
    let mut start = Vec::with_capacity(
        ck.0.len() + 1 + p.len() + 1 + after.map_or(0, |a| a.as_str().len() + 1),
    );
    start.extend_from_slice(ck.0.as_bytes());
    start.push(0);
    start.extend_from_slice(p.as_bytes());
    start.push(0);
    if let Some(after) = after {
        start.extend_from_slice(after.as_str().as_bytes());
        start.push(0);
    }
    let mut end = Vec::with_capacity(ck.0.len() + 1 + p.len() + 1);
    end.extend_from_slice(ck.0.as_bytes());
    end.push(0);
    end.extend_from_slice(p.as_bytes());
    end.push(1);
    (start, end)
}

fn child_name_from_key<'a>(ck: &CheckoutId, dir: &CanonicalPath, key: &'a [u8]) -> Option<&'a str> {
    let prefix_len = ck.0.len() + 1 + dir.as_str().len() + 1;
    if key.len() <= prefix_len {
        return None;
    }
    std::str::from_utf8(&key[prefix_len..]).ok()
}

fn encode_child_value(kind: EntryKind, node: &[u8; 32]) -> [u8; 33] {
    let mut buf = [0u8; 33];
    buf[0] = u8::from(kind);
    buf[1..33].copy_from_slice(node);
    buf
}

fn decode_child_value(bytes: &[u8]) -> Result<(EntryKind, [u8; 32]), RedbStoreError> {
    if bytes.len() != 33 {
        return Err(RedbStoreError::BadHash);
    }
    let kind = EntryKind::try_from(bytes[0])
        .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
    let node: [u8; 32] = bytes[1..33]
        .try_into()
        .map_err(|_| RedbStoreError::BadHash)?;
    Ok((kind, node))
}

fn table_dir_has_children<R>(
    table: &R,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let (start, end) = children_range(ck, dir, None);
    let mut range = table.range(start.as_slice()..end.as_slice())?;
    Ok(range.next().transpose()?.is_some())
}

fn hash_dir_from_children_table<R>(
    children: &R,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<DirNode, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let (start, end) = children_range(ck, dir, None);
    let mut hasher = blake3::Hasher::new();
    for item in children.range(start.as_slice()..end.as_slice())? {
        let (key, val) = item?;
        let Some(name) = child_name_from_key(ck, dir, key.value()) else {
            continue;
        };
        let (kind, node) = decode_child_value(val.value())?;
        hash_dir_entry_bytes(&mut hasher, kind, name.as_bytes(), &node);
    }
    Ok(DirNode::from_bytes(*hasher.finalize().as_bytes()))
}

fn parse_storage_key(raw: &[u8]) -> Option<(CheckoutId, CanonicalPath)> {
    let sep = raw.iter().position(|&b| b == 0)?;
    let ck_str = std::str::from_utf8(&raw[..sep]).ok()?;
    if ck_str.bytes().any(|b| b == 0 || b == 1) {
        return None;
    }
    let path_str = std::str::from_utf8(&raw[sep + 1..]).ok()?;
    let path = CanonicalPath::parse(path_str).ok()?;
    Some((CheckoutId::new(ck_str), path))
}

fn backfill_children_from_meta(
    meta: &redb::Table<'_, &'static [u8], &'static [u8]>,
    dir_nodes: &redb::Table<'_, &'static [u8], &'static [u8]>,
    children: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
) -> Result<(), RedbStoreError> {
    for row in meta.iter()? {
        let (key, value) = row?;
        let Some((ck, path)) = parse_storage_key(key.value()) else {
            continue;
        };
        let Some(ckey) = child_key_for_path(&ck, &path) else {
            continue;
        };
        let m = decode_meta(value.value())?;
        let node = match m.kind() {
            EntryKind::File | EntryKind::Symlink => *file_node(&m).as_bytes(),
            EntryKind::Dir => *get_row_from_table(dir_nodes, &ck, &path, decode_dir_node)?
                .unwrap_or_else(empty_dir_node)
                .as_bytes(),
        };
        let encoded = encode_child_value(m.kind(), &node);
        children.insert(ckey.as_slice(), encoded.as_slice())?;
    }
    Ok(())
}

/// Exact immediate lexicographical successor of `key` in byte-slice order:
/// for any byte slice `s`, `s > key` iff `s >= lex_successor(key)`.
fn lex_successor(key: &[u8]) -> Vec<u8> {
    let mut next = Vec::with_capacity(key.len() + 1);
    next.extend_from_slice(key);
    next.push(0);
    next
}

fn encode_dirty_dir_key(ck: &CheckoutId, dir: &CanonicalPath) -> Vec<u8> {
    let depth = (dir.depth() as u64).to_be_bytes();
    let path = dir.as_str();
    let mut key = Vec::with_capacity(depth.len() + ck.0.len() + 1 + path.len());
    key.extend_from_slice(&depth);
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

fn decode_dirty_dir_key(raw: &[u8]) -> Option<(CheckoutId, CanonicalPath)> {
    if raw.len() <= 8 {
        return None;
    }
    parse_storage_key(&raw[8..])
}

fn queue_dirty_dir<'txn>(
    txn: &'txn redb::WriteTransaction,
    dirty_dirs: &mut Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    let dirty = match dirty_dirs.as_mut() {
        Some(table) => table,
        None => dirty_dirs.insert(txn.open_table(MIGRATION_DIRTY_DIRS)?),
    };
    let key = encode_dirty_dir_key(ck, dir);
    dirty.insert(key.as_slice(), b"".as_slice())?;
    Ok(())
}

/// Atomically migrate schema-v2 `META` rows (which could persist non-canonical
/// POSIX file-type bits) to schema v3 in bounded [`MIGRATION_BATCH_SIZE`]
/// batches, repairing derived `CHILDREN` and ancestor `DIR_NODES` Merkle hashes
/// bottom-up via the transaction-local [`MIGRATION_DIRTY_DIRS`] temporary table
/// (deleted before commit) and conservatively updating `LAST_SYNCED` only when
/// it matches the exact pre-upgrade legacy `FileNode`. Returns the total number
/// of `META` rows inspected.
fn migrate_meta_v2_to_v3(txn: &redb::WriteTransaction) -> Result<usize, RedbStoreError> {
    let (total_scanned, created_dirty_table) = {
        let mut meta = txn.open_table(META)?;
        let mut dir_nodes = txn.open_table(DIR_NODES)?;
        let mut children = txn.open_table(CHILDREN)?;
        let mut last_synced = txn.open_table(LAST_SYNCED)?;
        let mut dirty_dirs: Option<redb::Table<'_, &'static [u8], &'static [u8]>> = None;

        let mut next_start: Option<Vec<u8>> = None;
        let mut total_scanned: usize = 0;
        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        loop {
            batch.clear();
            let mut inspected: usize = 0;
            let mut last_seen_key: Option<Vec<u8>> = None;
            let mut hit_end = false;

            {
                let mut range = match next_start.as_deref() {
                    Some(start) => meta.range(start..)?,
                    None => meta.iter()?,
                };
                while inspected < MIGRATION_BATCH_SIZE {
                    let Some(row) = range.next() else {
                        hit_end = true;
                        break;
                    };
                    let (key, value) = row?;
                    inspected += 1;
                    total_scanned += 1;
                    let raw_key = key.value();
                    let raw_val = value.value();
                    let (version, _) = split_meta_version(raw_val)?;
                    match version {
                        META_SCHEMA_VERSION => {}
                        LEGACY_META_SCHEMA_VERSION => {
                            batch.push((raw_key.to_vec(), raw_val.to_vec()));
                        }
                        other => return Err(RedbStoreError::UnsupportedMetaSchema(other)),
                    }
                    if inspected == MIGRATION_BATCH_SIZE {
                        last_seen_key = Some(raw_key.to_vec());
                    }
                }
            }

            for (raw_key, raw_val) in batch.drain(..) {
                let Some((ck, path)) = parse_storage_key(&raw_key) else {
                    return Err(RedbStoreError::Bincode(
                        "malformed meta key during schema v2 -> v3 migration".into(),
                    ));
                };
                let (canonical_meta, raw_mode) =
                    decode_wire_with_raw_mode(&raw_val[2..]).map_err(RedbStoreError::Bincode)?;

                // Always upgrade the `META` row to schema v3 with canonical POSIX mode.
                let upgraded_meta = encode_meta(&canonical_meta)?;
                meta.insert(raw_key.as_slice(), upgraded_meta.as_slice())?;

                let mode_changed = raw_mode != canonical_meta.mode();

                if matches!(canonical_meta.kind(), EntryKind::File | EntryKind::Symlink) {
                    if let Some(ckey) = child_key_for_path(&ck, &path) {
                        let canonical_node = file_node(&canonical_meta);
                        let expected_child =
                            encode_child_value(canonical_meta.kind(), canonical_node.as_bytes());
                        let child_differs = children
                            .get(ckey.as_slice())?
                            .is_none_or(|v| v.value() != expected_child.as_slice());
                        if child_differs {
                            children.insert(ckey.as_slice(), expected_child.as_slice())?;
                        }
                        if child_differs || mode_changed {
                            if let Some(parent) = path.parent() {
                                queue_dirty_dir(txn, &mut dirty_dirs, &ck, &parent)?;
                            }
                        }
                    }
                } else if let Some(ckey) = child_key_for_path(&ck, &path) {
                    let dir_hash = get_row_from_table(&dir_nodes, &ck, &path, decode_dir_node)?
                        .unwrap_or_else(empty_dir_node);
                    let expected_child = encode_child_value(EntryKind::Dir, dir_hash.as_bytes());
                    let child_differs = children
                        .get(ckey.as_slice())?
                        .is_none_or(|v| v.value() != expected_child.as_slice());
                    if child_differs {
                        children.insert(ckey.as_slice(), expected_child.as_slice())?;
                        if let Some(parent) = path.parent() {
                            queue_dirty_dir(txn, &mut dirty_dirs, &ck, &parent)?;
                        }
                    }
                }

                if mode_changed {
                    let legacy_node = file_node_with_raw_mode(&canonical_meta, raw_mode);
                    let existing_last_synced = last_synced
                        .get(raw_key.as_slice())?
                        .map(|v| LastSyncedRow::decode(v.value()))
                        .transpose()?;
                    if let Some(stored_row) = existing_last_synced {
                        let content_matches = stored_row
                            .content_hash
                            .is_none_or(|hash| hash == canonical_meta.content_hash());
                        if stored_row.node == legacy_node && content_matches {
                            let updated = LastSyncedRow {
                                node: file_node(&canonical_meta),
                                content_hash: stored_row.content_hash,
                            }
                            .encode();
                            last_synced.insert(raw_key.as_slice(), updated.as_slice())?;
                        }
                    }
                }
            }

            if hit_end {
                break;
            }
            let Some(last_key) = last_seen_key else {
                break;
            };
            next_start = Some(lex_successor(&last_key));
        }

        let created_dirty_table = dirty_dirs.is_some();
        if let Some(mut dirty) = dirty_dirs {
            loop {
                let Some(raw_key) = dirty.pop_last()?.map(|(k, _)| k.value().to_vec()) else {
                    break;
                };
                let Some((ck, dir)) = decode_dirty_dir_key(&raw_key) else {
                    return Err(RedbStoreError::Bincode(
                        "malformed dirty dir key during schema v2 -> v3 migration".into(),
                    ));
                };
                let is_live_dir = if dir.is_root() {
                    true
                } else if let Some(ckey) = child_key_for_path(&ck, &dir) {
                    match children.get(ckey.as_slice())? {
                        Some(v) => v.value().first() == Some(&u8::from(EntryKind::Dir)),
                        None => table_dir_has_children(&children, &ck, &dir)?,
                    }
                } else {
                    true
                };
                if !is_live_dir {
                    continue;
                }
                let new_dn = hash_dir_from_children_table(&children, &ck, &dir)?;
                put_row(&mut dir_nodes, &ck, &dir, new_dn.as_bytes())?;
                if let Some(ckey) = child_key_for_path(&ck, &dir) {
                    let is_dir_entry = children
                        .get(ckey.as_slice())?
                        .is_some_and(|v| v.value().first() == Some(&u8::from(EntryKind::Dir)));
                    if is_dir_entry {
                        let val = encode_child_value(EntryKind::Dir, new_dn.as_bytes());
                        children.insert(ckey.as_slice(), val.as_slice())?;
                    }
                }
                if let Some(parent) = dir.parent() {
                    let pkey = encode_dirty_dir_key(&ck, &parent);
                    dirty.insert(pkey.as_slice(), b"".as_slice())?;
                }
            }
        }

        (total_scanned, created_dirty_table)
    };

    if created_dirty_table {
        txn.delete_table(MIGRATION_DIRTY_DIRS)?;
    }

    Ok(total_scanned)
}

/// Historical pre-v4 `DurableDeleteBasis` wire layout (without `retried: bool`).
#[derive(Deserialize)]
enum LegacyDurableDeleteBasis {
    Leaf(FileNode),
    Directory { basis: FileNode, mode: u32 },
}

impl From<LegacyDurableDeleteBasis> for DurableDeleteBasis {
    fn from(old: LegacyDurableDeleteBasis) -> Self {
        match old {
            LegacyDurableDeleteBasis::Leaf(node) => Self::Leaf(node),
            LegacyDurableDeleteBasis::Directory { basis, mode } => Self::Directory {
                basis,
                mode,
                retried: false,
            },
        }
    }
}

#[derive(Deserialize)]
struct LegacyDeleteEntry40e65e6 {
    path: CanonicalPath,
    basis: LegacyDurableDeleteBasis,
}

#[derive(Deserialize)]
enum LegacyPendingOutboundGrouped {
    Delete {
        root: CanonicalPath,
        entries: Vec<LegacyDeleteEntry40e65e6>,
    },
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: Option<u32>,
        to_new: FileMetadata,
    },
}

#[derive(Deserialize)]
struct LegacyPendingDeleteV1 {
    path: CanonicalPath,
    basis: LegacyDurableDeleteBasis,
}

#[derive(Deserialize)]
struct LegacyPendingRenameV1 {
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: Option<u32>,
    evidence: RenameEvidence,
}

#[derive(Deserialize)]
enum LegacyPendingOutboundIndividualV1 {
    Delete(LegacyPendingDeleteV1),
    Rename(LegacyPendingRenameV1),
}

#[derive(Deserialize)]
struct LegacyPendingDeleteV2 {
    op_id: [u8; 16],
    path: CanonicalPath,
    basis: LegacyDurableDeleteBasis,
}

#[derive(Deserialize)]
struct LegacyLeafRenameV2 {
    op_id: [u8; 16],
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    #[allow(dead_code)]
    expected_to_node: FileNode,
    evidence: RenameEvidence,
}

#[derive(Deserialize)]
struct LegacyDirectoryRenameV2 {
    op_id: [u8; 16],
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: u32,
    #[allow(dead_code)]
    expected_to_node: FileNode,
    evidence: RenameEvidence,
    source_deletes: Vec<LegacyPendingDeleteV2>,
}

#[derive(Deserialize)]
enum LegacyPendingOutboundV2 {
    Delete(LegacyPendingDeleteV2),
    LeafRename(LegacyLeafRenameV2),
    DirectoryRename(LegacyDirectoryRenameV2),
}

#[derive(Deserialize)]
struct LegacyPendingDeleteSpecV3 {
    path: CanonicalPath,
    basis: LegacyDurableDeleteBasis,
}

#[derive(Deserialize)]
struct LegacyPendingDeleteV3 {
    op_id: JournalPosition,
    path: CanonicalPath,
    basis: LegacyDurableDeleteBasis,
}

#[derive(Deserialize)]
struct LegacyLeafRenameV3 {
    op_id: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    to_payload: ImmutableRenamePayload,
}

#[derive(Deserialize)]
enum LegacySubtreeFallbackV3 {
    Complete(Vec<LegacyPendingDeleteSpecV3>),
    RequiresReconciliation,
}

#[derive(Deserialize)]
struct LegacyDirectoryRenameV3 {
    op_id: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    from_dir_mode: u32,
    to_payload: ImmutableRenamePayload,
    fallback: LegacySubtreeFallbackV3,
}

#[derive(Deserialize)]
enum LegacyPendingOutboundV3 {
    Delete(LegacyPendingDeleteV3),
    LeafRename(LegacyLeafRenameV3),
    DirectoryRename(LegacyDirectoryRenameV3),
}

#[allow(clippy::too_many_arguments)]
fn collect_legacy_dir_source_deletes(
    meta: &redb::Table<'_, &'static [u8], &'static [u8]>,
    last_synced: &redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    from: &CanonicalPath,
    to: &CanonicalPath,
    from_basis: FileNode,
    mode: u32,
    seed_specs: &[PendingDeleteSpec],
) -> Result<SubtreeFallback, RedbStoreError> {
    let mut by_path: BTreeMap<CanonicalPath, DurableDeleteBasis> = BTreeMap::new();
    for spec in seed_specs {
        if from.covers(spec.path()) {
            by_path.insert(spec.path().clone(), spec.basis());
        }
    }
    by_path.insert(
        from.clone(),
        DurableDeleteBasis::Directory {
            basis: from_basis,
            mode,
            retried: false,
        },
    );

    // Historical directory renames moved descendant `LAST_SYNCED` and `META` rows
    // into the destination namespace `to/**`. Recover each strict descendant by
    // remapping back to `from/**` and checking `META[desc_to]` for its true kind
    // and directory mode.
    for (desc_to, row) in collect_prefix(last_synced, ck, to, LastSyncedRow::decode)? {
        if &desc_to == to {
            continue;
        }
        let desc_from = crate::index::remap_prefix(to, from, &desc_to);
        match get_row_from_table(meta, ck, &desc_to, decode_meta)? {
            Some(m) if m.is_dir() => {
                by_path.insert(
                    desc_from,
                    DurableDeleteBasis::Directory {
                        basis: row.node,
                        mode: m.mode(),
                        retried: false,
                    },
                );
            }
            Some(_) => {
                by_path
                    .entry(desc_from)
                    .or_insert(DurableDeleteBasis::Leaf(row.node));
            }
            None => {
                if !by_path.contains_key(&desc_from) {
                    return Ok(SubtreeFallback::RequiresReconciliation);
                }
            }
        }
    }

    // Also inspect any unmoved strict descendants still in `LAST_SYNCED` under `from`.
    for (desc_from, row) in collect_prefix(last_synced, ck, from, LastSyncedRow::decode)? {
        if &desc_from == from || by_path.contains_key(&desc_from) {
            continue;
        }
        match get_row_from_table(meta, ck, &desc_from, decode_meta)? {
            Some(m) if m.is_dir() => {
                by_path.insert(
                    desc_from,
                    DurableDeleteBasis::Directory {
                        basis: row.node,
                        mode: m.mode(),
                        retried: false,
                    },
                );
            }
            Some(_) => {
                by_path.insert(desc_from, DurableDeleteBasis::Leaf(row.node));
            }
            None => {
                return Ok(SubtreeFallback::RequiresReconciliation);
            }
        }
    }

    let entries = by_path
        .into_iter()
        .map(|(path, basis)| PendingDeleteSpec::new(path, basis))
        .collect();
    Ok(SubtreeFallback::Complete(entries))
}

#[allow(clippy::too_many_arguments)]
fn build_migrated_dir_rename(
    identity: OperationId,
    position: JournalPosition,
    from: CanonicalPath,
    to: CanonicalPath,
    from_basis: FileNode,
    mode: u32,
    to_payload: ImmutableRenamePayload,
    fallback: SubtreeFallback,
) -> Option<PendingRename> {
    PendingRename::subtree_with_identity(
        identity, position, from, to, from_basis, mode, to_payload, fallback, false,
    )
}

/// Atomically migrate legacy `PENDING_OUTBOUND` rows (`40e65e6` grouped v1,
/// `f5a0a18`/`0b7ad2b` unversioned individual v1, `e885c19..4a4abad` `ASPO` v2
/// preserving original 128-bit `OperationId::Legacy` identities,
/// `c75a268..36ceab9` `ASPO` v3, and `c192994..3ad0535` `ASPO` v4 without the
/// `0x02` rename-destination index) into the versioned `ASPO` v5 envelope format
/// inside the caller's write transaction, and rebuild `PENDING_OUTBOUND_SEQ`
/// completely (`0x00`, `0x01`, and `0x02`) for all v5 rows.
fn migrate_pending_outbound_to_v5(txn: &redb::WriteTransaction) -> Result<(), RedbStoreError> {
    let mut pending = txn.open_table(PENDING_OUTBOUND)?;
    let mut pending_seq = txn.open_table(PENDING_OUTBOUND_SEQ)?;
    let meta = txn.open_table(META)?;
    let last_synced = txn.open_table(LAST_SYNCED)?;
    let mut schema_meta = txn.open_table(SCHEMA_META)?;

    let mut raw_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for row in pending.iter()? {
        let (key, value) = row?;
        raw_rows.push((key.value().to_vec(), value.value().to_vec()));
    }

    let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
    let mut rows_to_insert: Vec<(CheckoutId, DurableOutboundOp)> = Vec::new();

    for (raw_key, raw_val) in raw_rows {
        let Some((ck, _key_path)) = parse_storage_key(&raw_key) else {
            return Err(RedbStoreError::Bincode(
                "malformed pending_outbound key during schema migration".into(),
            ));
        };
        if raw_val.starts_with(&PENDING_OUTBOUND_MAGIC) {
            if raw_val.len() < 6 {
                return Err(RedbStoreError::Bincode(
                    "truncated ASPO pending_outbound header during migration".into(),
                ));
            }
            let version = u16::from_le_bytes([raw_val[4], raw_val[5]]);
            match version {
                PENDING_OUTBOUND_SCHEMA_VERSION => {
                    let op = decode_pending_outbound(&raw_val)?;
                    ensure_outbound_op_seq_past_in_table(&mut schema_meta, &ck, op.position())?;
                    continue;
                }
                4 => {
                    keys_to_remove.push(raw_key);
                    let dto: StoredPendingOutboundV4 = decode_bincode(&raw_val[6..])?;
                    let op = DurableOutboundOp::try_from(dto)?;
                    ensure_outbound_op_seq_past_in_table(&mut schema_meta, &ck, op.position())?;
                    rows_to_insert.push((ck, op));
                    continue;
                }
                3 => {
                    keys_to_remove.push(raw_key);
                    let v3: LegacyPendingOutboundV3 = decode_bincode(&raw_val[6..])?;
                    let migrated = match v3 {
                        LegacyPendingOutboundV3::Delete(del) => {
                            ensure_outbound_op_seq_past_in_table(&mut schema_meta, &ck, del.op_id)?;
                            DurableOutboundOp::Delete(PendingDelete::new(
                                del.op_id,
                                del.path,
                                del.basis.into(),
                            ))
                        }
                        LegacyPendingOutboundV3::LeafRename(leaf) => {
                            ensure_outbound_op_seq_past_in_table(
                                &mut schema_meta,
                                &ck,
                                leaf.op_id,
                            )?;
                            PendingRename::leaf(
                                leaf.op_id,
                                leaf.from,
                                leaf.to,
                                leaf.from_basis,
                                leaf.to_payload,
                            )
                            .map(DurableOutboundOp::Rename)
                            .ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid ASPO v3 LeafRename invariants".into(),
                                )
                            })?
                        }
                        LegacyPendingOutboundV3::DirectoryRename(dir) => {
                            ensure_outbound_op_seq_past_in_table(&mut schema_meta, &ck, dir.op_id)?;
                            let fallback = match dir.fallback {
                                LegacySubtreeFallbackV3::Complete(source_deletes) => {
                                    let mut specs = Vec::with_capacity(source_deletes.len());
                                    for item in source_deletes {
                                        if !dir.from.covers(&item.path) {
                                            return Err(RedbStoreError::Bincode(
                                                "invalid ASPO v3 DirectoryRename: source_delete outside source subtree"
                                                    .into(),
                                            ));
                                        }
                                        specs.push(PendingDeleteSpec::new(
                                            item.path,
                                            item.basis.into(),
                                        ));
                                    }
                                    SubtreeFallback::Complete(specs)
                                }
                                LegacySubtreeFallbackV3::RequiresReconciliation => {
                                    SubtreeFallback::RequiresReconciliation
                                }
                            };
                            build_migrated_dir_rename(
                                OperationId::Positioned(dir.op_id),
                                dir.op_id,
                                dir.from,
                                dir.to,
                                dir.from_basis,
                                dir.from_dir_mode,
                                dir.to_payload,
                                fallback,
                            )
                            .map(DurableOutboundOp::Rename)
                            .ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid ASPO v3 DirectoryRename invariants".into(),
                                )
                            })?
                        }
                    };
                    rows_to_insert.push((ck, migrated));
                    continue;
                }
                2 => {
                    keys_to_remove.push(raw_key);
                    let v2: LegacyPendingOutboundV2 = decode_bincode(&raw_val[6..])?;
                    match v2 {
                        LegacyPendingOutboundV2::Delete(del) => {
                            let legacy_id = OperationId::legacy(del.op_id).ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid ASPO v2 PendingDelete: zero op_id".into(),
                                )
                            })?;
                            let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                            let migrated = PendingDelete::with_identity(
                                legacy_id,
                                pos,
                                del.path,
                                del.basis.into(),
                            );
                            rows_to_insert.push((ck, DurableOutboundOp::Delete(migrated)));
                        }
                        LegacyPendingOutboundV2::LeafRename(leaf) => {
                            let legacy_id = OperationId::legacy(leaf.op_id).ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid ASPO v2 LeafRename: zero op_id".into(),
                                )
                            })?;
                            if leaf.evidence.kind() == EntryKind::Dir {
                                return Err(RedbStoreError::Bincode(
                                    "invalid ASPO v2 LeafRename invariants".into(),
                                ));
                            }
                            let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                            let meta_to = get_row_from_table(&meta, &ck, &leaf.to, decode_meta)?;
                            if let Some(m) = meta_to.filter(|m| leaf.evidence.matches_live(m)) {
                                let rename = PendingRename::leaf_with_identity(
                                    legacy_id,
                                    pos,
                                    leaf.from,
                                    leaf.to,
                                    leaf.from_basis,
                                    ImmutableRenamePayload::new(m),
                                )
                                .ok_or_else(|| {
                                    RedbStoreError::Bincode(
                                        "invalid migrated ASPO v2 LeafRename".into(),
                                    )
                                })?;
                                rows_to_insert.push((ck, DurableOutboundOp::Rename(rename)));
                            } else {
                                let degraded = PendingDelete::new(
                                    pos,
                                    leaf.from,
                                    DurableDeleteBasis::Leaf(leaf.from_basis),
                                );
                                rows_to_insert.push((ck, DurableOutboundOp::Delete(degraded)));
                            }
                        }
                        LegacyPendingOutboundV2::DirectoryRename(dir) => {
                            let legacy_id = OperationId::legacy(dir.op_id).ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid ASPO v2 DirectoryRename: zero op_id".into(),
                                )
                            })?;
                            if dir.evidence.kind() != EntryKind::Dir {
                                return Err(RedbStoreError::Bincode(
                                    "invalid ASPO v2 DirectoryRename invariants".into(),
                                ));
                            }
                            let mut seed_specs = Vec::with_capacity(dir.source_deletes.len());
                            for item in dir.source_deletes {
                                if OperationId::legacy(item.op_id).is_none()
                                    || !dir.from.covers(&item.path)
                                {
                                    return Err(RedbStoreError::Bincode(
                                        "invalid ASPO v2 DirectoryRename source_delete".into(),
                                    ));
                                }
                                seed_specs
                                    .push(PendingDeleteSpec::new(item.path, item.basis.into()));
                            }
                            let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                            let meta_to = get_row_from_table(&meta, &ck, &dir.to, decode_meta)?;
                            let (to_payload, fallback) = match meta_to.filter(FileMetadata::is_dir)
                            {
                                Some(m) => {
                                    let fb = collect_legacy_dir_source_deletes(
                                        &meta,
                                        &last_synced,
                                        &ck,
                                        &dir.from,
                                        &dir.to,
                                        dir.from_basis,
                                        dir.from_dir_mode,
                                        &seed_specs,
                                    )?;
                                    (ImmutableRenamePayload::new(m), fb)
                                }
                                None => (
                                    ImmutableRenamePayload::new(FileMetadata::directory(
                                        0,
                                        dir.from_dir_mode,
                                    )),
                                    SubtreeFallback::RequiresReconciliation,
                                ),
                            };
                            let rename = build_migrated_dir_rename(
                                legacy_id,
                                pos,
                                dir.from,
                                dir.to,
                                dir.from_basis,
                                dir.from_dir_mode,
                                to_payload,
                                fallback,
                            )
                            .ok_or_else(|| {
                                RedbStoreError::Bincode(
                                    "invalid migrated ASPO v2 DirectoryRename".into(),
                                )
                            })?;
                            rows_to_insert.push((ck, DurableOutboundOp::Rename(rename)));
                        }
                    }
                    continue;
                }
                other => return Err(RedbStoreError::UnsupportedJournalSchema(other)),
            }
        }
        if let Ok(grouped) = decode_bincode::<LegacyPendingOutboundGrouped>(&raw_val) {
            keys_to_remove.push(raw_key);
            match grouped {
                LegacyPendingOutboundGrouped::Delete { root, mut entries } => {
                    entries.retain(|entry| root.covers(&entry.path));
                    if entries.is_empty() {
                        return Err(RedbStoreError::Bincode(
                            "legacy grouped pending delete has no covered entries".into(),
                        ));
                    }
                    let mut seen = HashSet::with_capacity(entries.len());
                    for entry in entries {
                        if seen.insert(entry.path.clone()) {
                            let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                            let del = PendingDelete::new(pos, entry.path, entry.basis.into());
                            rows_to_insert.push((ck.clone(), DurableOutboundOp::Delete(del)));
                        }
                    }
                }
                LegacyPendingOutboundGrouped::Rename {
                    from,
                    to,
                    from_basis,
                    from_dir_mode,
                    to_new,
                } => {
                    let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                    let to_payload = ImmutableRenamePayload::new(to_new);
                    let rename = if to_payload.kind() == EntryKind::Dir {
                        let mode = from_dir_mode.unwrap_or_else(|| to_payload.mode());
                        let fallback = collect_legacy_dir_source_deletes(
                            &meta,
                            &last_synced,
                            &ck,
                            &from,
                            &to,
                            from_basis,
                            mode,
                            &[],
                        )?;
                        build_migrated_dir_rename(
                            OperationId::Positioned(pos),
                            pos,
                            from,
                            to,
                            from_basis,
                            mode,
                            to_payload,
                            fallback,
                        )
                    } else if from_dir_mode.is_some() {
                        None
                    } else {
                        PendingRename::leaf(pos, from, to, from_basis, to_payload)
                    }
                    .ok_or_else(|| {
                        RedbStoreError::Bincode(
                            "invalid legacy grouped pending rename during migration".into(),
                        )
                    })?;
                    rows_to_insert.push((ck, DurableOutboundOp::Rename(rename)));
                }
            }
            continue;
        }

        if let Ok(indiv) = decode_bincode::<LegacyPendingOutboundIndividualV1>(&raw_val) {
            keys_to_remove.push(raw_key);
            match indiv {
                LegacyPendingOutboundIndividualV1::Delete(del) => {
                    let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                    let migrated = PendingDelete::new(pos, del.path, del.basis.into());
                    rows_to_insert.push((ck, DurableOutboundOp::Delete(migrated)));
                }
                LegacyPendingOutboundIndividualV1::Rename(ren) => {
                    let pos = alloc_journal_position_in_table(&mut schema_meta, &ck)?;
                    let meta_to = get_row_from_table(&meta, &ck, &ren.to, decode_meta)?;
                    if ren.evidence.kind() == EntryKind::Dir {
                        let mode = ren
                            .from_dir_mode
                            .or_else(|| {
                                meta_to
                                    .as_ref()
                                    .filter(|m| m.is_dir())
                                    .map(FileMetadata::mode)
                            })
                            .unwrap_or(0o040755);
                        let (to_payload, fallback) = match meta_to.filter(FileMetadata::is_dir) {
                            Some(m) => {
                                let fb = collect_legacy_dir_source_deletes(
                                    &meta,
                                    &last_synced,
                                    &ck,
                                    &ren.from,
                                    &ren.to,
                                    ren.from_basis,
                                    mode,
                                    &[],
                                )?;
                                (ImmutableRenamePayload::new(m), fb)
                            }
                            None => (
                                ImmutableRenamePayload::new(FileMetadata::directory(0, mode)),
                                SubtreeFallback::RequiresReconciliation,
                            ),
                        };
                        let rename = build_migrated_dir_rename(
                            OperationId::Positioned(pos),
                            pos,
                            ren.from,
                            ren.to,
                            ren.from_basis,
                            mode,
                            to_payload,
                            fallback,
                        )
                        .ok_or_else(|| {
                            RedbStoreError::Bincode(
                                "invalid legacy individual pending dir rename during migration"
                                    .into(),
                            )
                        })?;
                        rows_to_insert.push((ck, DurableOutboundOp::Rename(rename)));
                    } else if ren.from_dir_mode.is_some() {
                        return Err(RedbStoreError::Bincode(
                            "invalid legacy individual pending rename: dir mode on non-dir".into(),
                        ));
                    } else if let Some(m) = meta_to.filter(|m| ren.evidence.matches_live(m)) {
                        let rename = PendingRename::leaf(
                            pos,
                            ren.from,
                            ren.to,
                            ren.from_basis,
                            ImmutableRenamePayload::new(m),
                        )
                        .ok_or_else(|| {
                            RedbStoreError::Bincode(
                                "invalid legacy individual pending leaf rename during migration"
                                    .into(),
                            )
                        })?;
                        rows_to_insert.push((ck, DurableOutboundOp::Rename(rename)));
                    } else {
                        let degraded = PendingDelete::new(
                            pos,
                            ren.from,
                            DurableDeleteBasis::Leaf(ren.from_basis),
                        );
                        rows_to_insert.push((ck, DurableOutboundOp::Delete(degraded)));
                    }
                }
            }
            continue;
        }

        return Err(RedbStoreError::Bincode(
            "corrupted or unrecognized pending_outbound row during schema migration".into(),
        ));
    }

    for key in keys_to_remove {
        pending.remove(key.as_slice())?;
    }
    for (ck, op) in rows_to_insert {
        let encoded = encode_pending_outbound(&op)?;
        put_row(&mut pending, &ck, op.key_path(), &encoded)?;
    }

    // Rebuild the `PENDING_OUTBOUND_SEQ` secondary index completely from the
    // authoritative v4 `PENDING_OUTBOUND` rows inside the same write transaction.
    pending_seq.retain_in::<&[u8], _>(.., |_, _| false)?;
    for row in pending.iter()? {
        let (key, value) = row?;
        let Some((ck, _)) = parse_storage_key(key.value()) else {
            return Err(RedbStoreError::Bincode(
                "malformed pending_outbound key while rebuilding secondary index".into(),
            ));
        };
        let op = decode_pending_outbound(value.value())?;
        ensure_outbound_op_seq_past_in_table(&mut schema_meta, &ck, op.position())?;
        insert_pending_outbound_seq_entries(&mut pending_seq, &ck, &op)?;
    }

    Ok(())
}

/// Atomically migrate historical `COMMITTED_OPERATIONS` rows (`ASCO` v1 random
/// 128-bit IDs + `0x01`/`0x02` FIFO metadata rows, and `ASCO` v2 positioned
/// rows) to `ASCO` v3:
/// - `0x00` `ASCO` v1 rows move to `0x03` (`OperationId::Legacy(raw_16)`) with
///   `ASCO` v3 payload so they survive generation-based reclamation until the
///   slave explicitly reports `legacy_ops_settled == true`.
/// - `0x00` `ASCO` v2 rows stay at `0x00` and are re-encoded as `ASCO` v3 after
///   validating non-zero [`JournalPosition`].
/// - `0x01` and `0x02` legacy FIFO metadata rows are removed.
fn migrate_committed_operations_to_v3(txn: &redb::WriteTransaction) -> Result<(), RedbStoreError> {
    let mut table = txn.open_table(COMMITTED_OPERATIONS)?;

    let mut raw_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for row in table.iter()? {
        let (key, value) = row?;
        raw_rows.push((key.value().to_vec(), value.value().to_vec()));
    }

    let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
    let mut rows_to_insert: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for (raw_key, raw_val) in raw_rows {
        let Some(&tag) = raw_key.first() else {
            return Err(RedbStoreError::Bincode(
                "empty committed_operations key during migration".into(),
            ));
        };
        match tag {
            0x01 | 0x02 => {
                keys_to_remove.push(raw_key);
            }
            0x00 => {
                if raw_key.len() < 19
                    || raw_key[raw_key.len() - 17] != 0x00
                    || !raw_key[1..raw_key.len() - 17].contains(&0x00)
                {
                    return Err(RedbStoreError::Bincode(
                        "malformed committed_operations 0x00 key during migration".into(),
                    ));
                }
                let raw_16: [u8; 16] = raw_key[raw_key.len() - 16..]
                    .try_into()
                    .expect("16 bytes");
                if raw_val.len() < 6 || &raw_val[..4] != COMMITTED_OP_MAGIC.as_slice() {
                    return Err(RedbStoreError::Bincode(
                        "committed_operations row is missing ASCO schema header during migration"
                            .into(),
                    ));
                }
                let version = u16::from_le_bytes([raw_val[4], raw_val[5]]);
                match version {
                    1 => {
                        if OperationId::legacy(raw_16).is_none() {
                            return Err(RedbStoreError::Bincode(
                                "invalid ASCO v1 committed_operations row: zero op_id".into(),
                            ));
                        }
                        let v1: StoredCommittedOpV1 = decode_bincode(&raw_val[6..])?;
                        let mut legacy_key = raw_key.clone();
                        legacy_key[0] = 0x03;
                        keys_to_remove.push(raw_key);
                        rows_to_insert.push((legacy_key, encode_committed_op(&v1.outcome)?));
                    }
                    2 => {
                        if JournalPosition::from_be_bytes(raw_16).is_none() {
                            return Err(RedbStoreError::Bincode(
                                "invalid ASCO v2 committed_operations row: zero generation or seq"
                                    .into(),
                            ));
                        }
                        let outcome: CommittedOpOutcome = decode_bincode(&raw_val[6..])?;
                        rows_to_insert.push((raw_key, encode_committed_op(&outcome)?));
                    }
                    COMMITTED_OPS_SCHEMA_VERSION => {
                        if JournalPosition::from_be_bytes(raw_16).is_none() {
                            return Err(RedbStoreError::Bincode(
                                "invalid ASCO v3 committed_operations row: zero generation or seq"
                                    .into(),
                            ));
                        }
                        let _: CommittedOpOutcome = decode_bincode(&raw_val[6..])?;
                    }
                    other => return Err(RedbStoreError::UnsupportedCommittedOpsSchema(other)),
                }
            }
            0x03 => {
                if raw_key.len() < 19
                    || raw_key[raw_key.len() - 17] != 0x00
                    || !raw_key[1..raw_key.len() - 17].contains(&0x00)
                {
                    return Err(RedbStoreError::Bincode(
                        "malformed committed_operations 0x03 key during migration".into(),
                    ));
                }
                let raw_16: [u8; 16] = raw_key[raw_key.len() - 16..]
                    .try_into()
                    .expect("16 bytes");
                if OperationId::legacy(raw_16).is_none() {
                    return Err(RedbStoreError::Bincode(
                        "invalid ASCO v3 legacy committed_operations row: zero op_id".into(),
                    ));
                }
                if raw_val.len() < 6 || &raw_val[..4] != COMMITTED_OP_MAGIC.as_slice() {
                    return Err(RedbStoreError::Bincode(
                        "committed_operations 0x03 row is missing ASCO schema header".into(),
                    ));
                }
                let version = u16::from_le_bytes([raw_val[4], raw_val[5]]);
                if version != COMMITTED_OPS_SCHEMA_VERSION {
                    return Err(RedbStoreError::UnsupportedCommittedOpsSchema(version));
                }
                let _: CommittedOpOutcome = decode_bincode(&raw_val[6..])?;
            }
            other => {
                return Err(RedbStoreError::Bincode(format!(
                    "unrecognized committed_operations key prefix 0x{other:02x} during migration"
                )));
            }
        }
    }

    for key in keys_to_remove {
        table.remove(key.as_slice())?;
    }
    for (key, value) in rows_to_insert {
        table.insert(key.as_slice(), value.as_slice())?;
    }

    Ok(())
}

fn delete_children_prefix(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    if prefix.as_str() == "/" {
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        table.retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
        return Ok(());
    }
    if let Some(ckey) = child_key_for_path(ck, prefix) {
        table.remove(ckey.as_slice())?;
    }
    let (direct_start, direct_end) = children_range(ck, prefix, None);
    table.retain_in(direct_start.as_slice()..direct_end.as_slice(), |_, _| false)?;
    let (desc_start, desc_end) = descendant_range(ck, prefix);
    table.retain_in(desc_start.as_slice()..desc_end.as_slice(), |_, _| false)?;
    Ok(())
}

fn has_any_in_prefix<T>(
    table: &T,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if prefix.as_str() != "/" && table.get(storage_key(ck, prefix).as_slice())?.is_some() {
        return Ok(true);
    }
    let (start, end) = descendant_range(ck, prefix);
    for item in table.range(start.as_slice()..end.as_slice())? {
        let (key, _) = item?;
        if path_from_key(ck, key.value()).is_some_and(|path| prefix.covers(&path)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn for_each_in_prefix<T>(
    table: &T,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
    mut visit: impl FnMut(CanonicalPath, &[u8]) -> Result<(), RedbStoreError>,
) -> Result<(), RedbStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if prefix.as_str() != "/" {
        let exact = storage_key(ck, prefix);
        if let Some(value) = table.get(exact.as_slice())? {
            visit(prefix.clone(), value.value())?;
        }
    }
    let (start, end) = descendant_range(ck, prefix);
    for item in table.range(start.as_slice()..end.as_slice())? {
        let (key, value) = item?;
        let Some(path) = path_from_key(ck, key.value()) else {
            continue;
        };
        if prefix.covers(&path) {
            visit(path, value.value())?;
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static DIRECT_CHILD_RANGE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn take_direct_child_range_steps() -> usize {
    DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.replace(0))
}

fn delete_interest_prefix(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    if prefix.as_str() != "/" {
        table.remove(storage_key(ck, prefix).as_slice())?;
    }
    let (start, end) = descendant_range(ck, prefix);
    table.retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
    Ok(())
}

fn delete_checkout_table(
    txn: &redb::WriteTransaction,
    table_def: TableDefinition<&[u8], &[u8]>,
    ck: &CheckoutId,
) -> Result<(), RedbStoreError> {
    let start = checkout_bound(ck, 0);
    let end = checkout_bound(ck, 1);
    txn.open_table(table_def)?
        .retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
    Ok(())
}

#[cfg(test)]
mod prefix_keys {
    use super::*;

    fn p(value: &str) -> CanonicalPath {
        CanonicalPath::parse(value).unwrap()
    }

    fn in_range(ck: &CheckoutId, prefix: &CanonicalPath, path: &CanonicalPath) -> bool {
        let (start, end) = descendant_range(ck, prefix);
        let key = storage_key(ck, path);
        start.as_slice() <= key.as_slice() && key.as_slice() < end.as_slice()
    }

    fn meta(content_byte: u8) -> FileMetadata {
        FileMetadata::file(1, 0, 0o100644, ContentHash::from_bytes([content_byte; 32]))
    }

    fn open_tmp() -> (tempfile::TempDir, RedbStorage) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = RedbStorage::open(&dir.path().join("index.redb")).expect("open");
        (dir, store)
    }

    #[test]
    fn descendant_key_range_stops_before_a_sorting_sibling() {
        let ck = CheckoutId::master();
        assert!(!in_range(&ck, &p("/src"), &p("/src")));
        assert!(in_range(&ck, &p("/src"), &p("/src/foo.rs")));
        assert!(!in_range(&ck, &p("/src"), &p("/src2")));
        assert!(!in_range(&ck, &p("/src"), &p("/src.foo")));
        assert!(!in_range(&ck, &p("/src"), &p("/zzz")));
    }

    #[test]
    fn root_prefix_covers_the_whole_checkout() {
        let ck = CheckoutId::master();
        assert!(in_range(&ck, &p("/"), &p("/")));
        assert!(in_range(&ck, &p("/"), &p("/zzz/f00000")));
    }

    fn collect_dir_child_names(
        txn: &RedbReadTxn,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        after: Option<&EntryName>,
    ) -> Vec<String> {
        let mut names = Vec::new();
        txn.visit_dir_children(ck, dir, after, |child| {
            names.push(child.name().as_str().to_string());
            Ok(ControlFlow::Continue(()))
        })
        .unwrap();
        names
    }

    #[test]
    fn visit_dir_children_returns_only_direct_children() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/src"), &FileMetadata::directory(0, 0o040755))?;
                batch.put_meta(&ck, &p("/src/a"), &FileMetadata::directory(0, 0o040755))?;
                batch.put_meta(&ck, &p("/src/a/nested.txt"), &meta(1))?;
                batch.put_meta(&ck, &p("/src/a/deeper/file.txt"), &meta(2))?;
                batch.put_meta(&ck, &p("/src/b.txt"), &meta(3))?;
                batch.put_meta(&ck, &p("/other"), &FileMetadata::directory(0, 0o040755))?;
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/src"), None),
            ["a", "b.txt"]
        );
    }

    #[test]
    fn visit_dir_children_seeks_past_grandchild_keys() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/wide"), &FileMetadata::directory(0, 0o040755))?;
                for i in 0..8 {
                    let child = p(&format!("/wide/c{i:02}"));
                    batch.put_meta(&ck, &child, &FileMetadata::directory(0, 0o040755))?;
                    for j in 0..200 {
                        batch.put_meta(&ck, &p(&format!("/wide/c{i:02}/f{j:03}")), &meta(1))?;
                    }
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let _ = take_direct_child_range_steps();
        let kids = collect_dir_child_names(&txn, &ck, &p("/wide"), None);
        let steps = take_direct_child_range_steps();
        assert_eq!(kids.len(), 8);
        assert!(
            steps <= 24,
            "direct-child load touched {steps} range steps; expected a couple of seeks per child, not all grandchildren"
        );
    }

    #[test]
    fn visit_dir_children_keeps_a_sibling_that_extends_a_shorter_name() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                for path in [
                    "/course",
                    "/course/pages",
                    "/course/pages/index.md",
                    "/course/pages-v2",
                    "/course/pages-v2/brief.md",
                    "/course/ice",
                    "/course/ice-car",
                    "/course/readme",
                    "/course/readme.md",
                ] {
                    let meta = if path.ends_with(".md") {
                        meta(1)
                    } else {
                        FileMetadata::directory(0, 0o040755)
                    };
                    batch.put_meta(&ck, &p(path), &meta)?;
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course"), None),
            ["ice", "ice-car", "pages", "pages-v2", "readme", "readme.md"]
        );
    }

    #[test]
    fn visit_dir_children_after_cursor_paginates_without_scanning_prior_rows() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                for path in [
                    "/course",
                    "/course/ice",
                    "/course/ice/deep.txt",
                    "/course/ice-car",
                    "/course/pages",
                    "/course/pages/index.md",
                    "/course/pages/nested/more.md",
                    "/course/pages-v2",
                    "/course/pages-v2/brief.md",
                    "/course/pages_extra.md",
                    "/course/readme",
                    "/course/readme.md",
                ] {
                    let m = if path.ends_with(".md") || path.ends_with(".txt") {
                        meta(1)
                    } else {
                        FileMetadata::directory(0, 0o040755)
                    };
                    batch.put_meta(&ck, &p(path), &m)?;
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let after_pages = EntryName::parse("pages").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_pages)),
            ["pages-v2", "pages_extra.md", "readme", "readme.md"]
        );

        let after_readme = EntryName::parse("readme").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_readme)),
            ["readme.md"]
        );

        let after_end = EntryName::parse("zzz").unwrap();
        assert!(collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_end)).is_empty());

        // Also test cursor pagination at root `/`.
        let root_after = EntryName::parse("course").unwrap();
        assert!(collect_dir_child_names(&txn, &ck, &p("/"), Some(&root_after)).is_empty());
        let root_before = EntryName::parse("aaa").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/"), Some(&root_before)),
            ["course"]
        );

        // Verify starting after a late cursor does not scan prior siblings or their subtrees.
        drop(txn);
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/big"), &FileMetadata::directory(0, 0o040755))?;
                for i in 0..50 {
                    batch.put_meta(
                        &ck,
                        &p(&format!("/big/d{i:03}")),
                        &FileMetadata::directory(0, 0o040755),
                    )?;
                    for j in 0..20 {
                        batch.put_meta(&ck, &p(&format!("/big/d{i:03}/f{j:02}")), &meta(1))?;
                    }
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let _ = take_direct_child_range_steps();
        let after_48 = EntryName::parse("d048").unwrap();
        let last = collect_dir_child_names(&txn, &ck, &p("/big"), Some(&after_48));
        let steps = take_direct_child_range_steps();
        assert_eq!(last, ["d049"]);
        assert!(
            steps <= 4,
            "cursor pagination after d048 touched {steps} range steps; expected direct seek"
        );
    }

    #[test]
    #[should_panic(expected = "NUL (0x00) or SOH (0x01)")]
    fn checkout_id_rejects_nul_byte() {
        let _ = CheckoutId::new("bad\0id");
    }

    #[test]
    #[should_panic(expected = "NUL (0x00) or SOH (0x01)")]
    fn checkout_id_rejects_soh_byte() {
        let _ = CheckoutId::new("bad\x01id");
    }

    #[test]
    fn a_second_open_of_the_same_index_is_locked() {
        let (dir, _store) = open_tmp();
        let err = match RedbStorage::open(&dir.path().join("index.redb")) {
            Err(err) => err,
            Ok(_) => panic!("second open should fail while the first handle is live"),
        };
        assert!(err.is_index_locked(), "{err}");
    }

    fn recovering_mark(seq: u64, epoch_id: EpochId, writes_applied: u64) -> MasterRecoveryMark {
        MasterRecoveryMark::Recovering {
            seq,
            epoch_id,
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: None,
            writes_applied,
            previous_sealed: None,
            started_at_unix: 1,
        }
    }

    #[test]
    fn recovery_intents_crud_and_mark_mutations_clear_stale_intents() {
        let (_dir, store) = open_tmp();
        let src = p("/src");
        let docs = p("/docs");
        let e1 = EpochId::random();
        let e2 = EpochId::random();
        let i1 = RecoveryWriteIntent {
            epoch_id: e1,
            path: p("/src/a.txt"),
        };
        let i2 = RecoveryWriteIntent {
            epoch_id: e2,
            path: p("/docs/b.txt"),
        };

        assert_eq!(store.recovery_intent(&src).unwrap(), None);
        assert!(store.list_recovery_intents().unwrap().is_empty());

        store.put_recovery_intent(&src, &i1).unwrap();
        store.put_recovery_intent(&docs, &i2).unwrap();
        assert_eq!(store.recovery_intent(&src).unwrap(), Some(i1.clone()));
        assert_eq!(
            store.list_recovery_intents().unwrap(),
            vec![(docs.clone(), i2.clone()), (src.clone(), i1.clone())]
        );

        store.delete_recovery_intent(&docs).unwrap();
        assert_eq!(store.recovery_intent(&docs).unwrap(), None);

        // put_recovery_mark clears stale intent for that prefix
        store
            .put_recovery_mark(&src, &recovering_mark(1, e1, 0))
            .unwrap();
        assert_eq!(store.recovery_intent(&src).unwrap(), None);

        // delete_recovery_mark clears stale intent
        store.put_recovery_intent(&src, &i1).unwrap();
        store.delete_recovery_mark(&src).unwrap();
        assert_eq!(store.recovery_intent(&src).unwrap(), None);

        // allocate_recovery_mark clears stale intent
        store.put_recovery_intent(&src, &i1).unwrap();
        let allocated = store
            .allocate_recovery_mark(&src, |seq| recovering_mark(seq, e2, 0))
            .unwrap();
        assert_eq!(store.recovery_intent(&src).unwrap(), None);

        // seal_recovery_epoch clears stale intent
        store
            .put_recovery_intent(
                &src,
                &RecoveryWriteIntent {
                    epoch_id: e2,
                    path: p("/src/c.txt"),
                },
            )
            .unwrap();
        store
            .seal_recovery_epoch(
                &src,
                &SealedEpoch {
                    seq: allocated.seq(),
                    epoch_id: e2,
                    sealed_root: None,
                    sealed_at_unix: 2,
                },
                None,
            )
            .unwrap();
        assert_eq!(store.recovery_intent(&src).unwrap(), None);
    }

    #[test]
    fn write_batch_recovery_accounting_is_atomic_with_index_writes() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        let src = p("/src");
        let file_path = p("/src/f.txt");
        let epoch_id = EpochId::random();
        let wrong_epoch = EpochId::random();
        let intent = RecoveryWriteIntent {
            epoch_id,
            path: file_path.clone(),
        };

        store
            .put_recovery_mark(&src, &recovering_mark(1, epoch_id, 0))
            .unwrap();
        store.put_recovery_intent(&src, &intent).unwrap();

        // Wrong epoch leaves mark and intent untouched.
        let untouched = store
            .write_batch(|batch| batch.bump_recovery_writes_and_clear_intent(&src, wrong_epoch))
            .unwrap();
        assert_eq!(untouched, None);
        assert_eq!(store.recovery_intent(&src).unwrap(), Some(intent.clone()));

        // Failed batch rolls back BOTH index write and recovery accounting.
        let res: Result<(), RedbStoreError> = store.write_batch(|batch| {
            batch.put_meta(&ck, &file_path, &meta(7))?;
            let bumped = batch.bump_recovery_writes_and_clear_intent(&src, epoch_id)?;
            assert!(matches!(
                bumped,
                Some(MasterRecoveryMark::Recovering {
                    writes_applied: 1,
                    ..
                })
            ));
            Err(RedbStoreError::BadHash)
        });
        assert!(res.is_err());
        assert_eq!(store.get_meta(&ck, &file_path).unwrap(), None);
        assert_eq!(store.recovery_intent(&src).unwrap(), Some(intent.clone()));
        assert!(matches!(
            store.recovery_mark(&src).unwrap(),
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 0,
                ..
            })
        ));

        // Successful batch commits index + writes_applied=1 + clears intent atomically.
        let updated = store
            .write_batch(|batch| {
                batch.put_meta(&ck, &file_path, &meta(7))?;
                batch.bump_recovery_writes_and_clear_intent(&src, epoch_id)
            })
            .unwrap();
        assert!(matches!(
            updated,
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 1,
                ..
            })
        ));
        assert_eq!(store.get_meta(&ck, &file_path).unwrap(), Some(meta(7)));
        assert_eq!(store.recovery_intent(&src).unwrap(), None);

        // ensure_recovery_dirty_and_clear_intent keeps writes_applied >= 1 without double-bumping.
        store.put_recovery_intent(&src, &intent).unwrap();
        let ensured = store
            .write_batch(|batch| batch.ensure_recovery_dirty_and_clear_intent(&src, epoch_id))
            .unwrap();
        assert!(matches!(
            ensured,
            Some(MasterRecoveryMark::Recovering {
                writes_applied: 1,
                ..
            })
        ));
        assert_eq!(store.recovery_intent(&src).unwrap(), None);
    }

    #[test]
    fn committed_mutations_crud_and_atomic_batch_rollback() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        let m1 = MutationId::random();
        let m2 = MutationId::random();
        assert_ne!(m1, m2);
        assert!(!store.has_committed_mutation(m1).unwrap());
        assert!(store.list_committed_mutations().unwrap().is_empty());

        // Failed batch rolls back committed mutation alongside meta write.
        let res: Result<(), RedbStoreError> = store.write_batch(|batch| {
            batch.put_meta(&ck, &p("/src/x"), &meta(1))?;
            batch.put_committed_mutation(m1)?;
            Err(RedbStoreError::BadHash)
        });
        assert!(res.is_err());
        assert_eq!(store.get_meta(&ck, &p("/src/x")).unwrap(), None);
        assert!(!store.has_committed_mutation(m1).unwrap());

        // Successful batch persists both atomically.
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/src/x"), &meta(1))?;
                batch.put_committed_mutation(m1)?;
                batch.put_committed_mutation(m2)
            })
            .unwrap();
        assert!(store.has_committed_mutation(m1).unwrap());
        assert!(store.has_committed_mutation(m2).unwrap());
        let mut expected = vec![m1, m2];
        expected.sort();
        assert_eq!(store.list_committed_mutations().unwrap(), expected);

        store.delete_committed_mutation(m1).unwrap();
        assert!(!store.has_committed_mutation(m1).unwrap());
        assert_eq!(store.list_committed_mutations().unwrap(), vec![m2]);

        store
            .write_batch(|batch| batch.delete_committed_mutation(m2))
            .unwrap();
        assert!(store.list_committed_mutations().unwrap().is_empty());
    }

    #[derive(Serialize)]
    #[serde(rename = "FileMetadata")]
    enum LegacyWireMeta {
        File {
            size: u64,
            mtime_ns: i64,
            mode: u32,
            content_hash: ContentHash,
        },
        Dir {
            mtime_ns: i64,
            mode: u32,
        },
        Symlink {
            size: u64,
            mtime_ns: i64,
            mode: u32,
            content_hash: ContentHash,
        },
    }

    fn encode_meta_with_version(version: u16, raw: &LegacyWireMeta) -> Vec<u8> {
        let mut out = version.to_le_bytes().to_vec();
        out.extend(bincode::serde::encode_to_vec(raw, bincode::config::standard()).unwrap());
        out
    }

    fn dir_child_file(name: &str, node: FileNode) -> DirChild {
        DirChild::File {
            name: EntryName::parse(name).unwrap(),
            node,
        }
    }

    fn dir_child_symlink(name: &str, node: FileNode) -> DirChild {
        DirChild::Symlink {
            name: EntryName::parse(name).unwrap(),
            node,
        }
    }

    fn dir_child_dir(name: &str, node: DirNode) -> DirChild {
        DirChild::Directory {
            name: EntryName::parse(name).unwrap(),
            node,
        }
    }

    fn read_raw_meta_versions(path: &Path) -> Vec<(Vec<u8>, u16)> {
        let db = Database::open(path).unwrap();
        let txn = db.begin_read().unwrap();
        let table = txn.open_table(META).unwrap();
        let mut out = Vec::new();
        for row in table.iter().unwrap() {
            let (k, v) = row.unwrap();
            let (ver, _) = split_meta_version(v.value()).unwrap();
            out.push((k.value().to_vec(), ver));
        }
        out
    }

    #[test]
    fn schema_v2_to_v3_migrates_deep_hierarchy_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        // Initialize all tables first.
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::master();
        let other_ck = CheckoutId::new("other");
        let file_hash = ContentHash::from_bytes([0x11; 32]);
        let link_hash = ContentHash::from_bytes([0x22; 32]);
        let sib_hash = ContentHash::from_bytes([0x33; 32]);
        let keep_hash = ContentHash::from_bytes([0x44; 32]);
        let other_hash = ContentHash::from_bytes([0x55; 32]);

        let file_canon = FileMetadata::file(10, 100, 0o100644, file_hash);
        let link_canon = FileMetadata::symlink(4, 200, 0o120777, link_hash);
        let dir_canon = FileMetadata::directory(300, 0o040755);
        let sib_canon = FileMetadata::file(8, 400, 0o100644, sib_hash);
        let keep_canon = FileMetadata::file(5, 500, 0o100644, keep_hash);
        let other_canon = FileMetadata::file(7, 600, 0o100644, other_hash);

        let file_legacy_node = file_node_with_raw_mode(&file_canon, 0o644);
        let link_legacy_node = file_node_with_raw_mode(&link_canon, 0o120755);
        let sib_node = file_node(&sib_canon);
        let keep_node = file_node(&keep_canon);
        let other_node = file_node(&other_canon);

        // Compute legacy (stale) DirNodes matching the pre-upgrade v2 database.
        let stale_abc = crate::merkle::dir_node(&[dir_child_file("file", file_legacy_node)]);
        let dir_dn = crate::merkle::dir_node(&[dir_child_file("keep", keep_node)]);
        let stale_ab = crate::merkle::dir_node(&[
            dir_child_dir("c", stale_abc),
            dir_child_dir("dir", dir_dn),
            dir_child_symlink("link", link_legacy_node),
            dir_child_file("sibling", sib_node),
        ]);
        let stale_a = crate::merkle::dir_node(&[dir_child_dir("b", stale_ab)]);
        let stale_root = crate::merkle::dir_node(&[dir_child_dir("a", stale_a)]);

        let other_root_dn = crate::merkle::dir_node(&[dir_child_file("only", other_node)]);

        // Populate raw v2 database directly via redb (without `schema_meta`,
        // matching a genuine pre-v3 database created before `schema_meta` existed).
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            let _ = txn.delete_table(SCHEMA_META).unwrap();
            {
                let mut meta_t = txn.open_table(META).unwrap();
                let mut dir_t = txn.open_table(DIR_NODES).unwrap();
                let mut child_t = txn.open_table(CHILDREN).unwrap();

                let put_raw_meta = |t: &mut redb::Table<'_, &[u8], &[u8]>,
                                    c: &CheckoutId,
                                    path: &str,
                                    raw: &LegacyWireMeta| {
                    let k = storage_key(c, &p(path));
                    let v = encode_meta_with_version(LEGACY_META_SCHEMA_VERSION, raw);
                    t.insert(k.as_slice(), v.as_slice()).unwrap();
                };

                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a",
                    &LegacyWireMeta::Dir {
                        mtime_ns: 1,
                        mode: 0o040755,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b",
                    &LegacyWireMeta::Dir {
                        mtime_ns: 2,
                        mode: 0o040755,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/c",
                    &LegacyWireMeta::Dir {
                        mtime_ns: 3,
                        mode: 0o040755,
                    },
                );
                // Legacy non-canonical modes for File, Symlink, and Dir:
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/c/file",
                    &LegacyWireMeta::File {
                        size: 10,
                        mtime_ns: 100,
                        mode: 0o644,
                        content_hash: file_hash,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/link",
                    &LegacyWireMeta::Symlink {
                        size: 4,
                        mtime_ns: 200,
                        mode: 0o120755,
                        content_hash: link_hash,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/dir",
                    &LegacyWireMeta::Dir {
                        mtime_ns: 300,
                        mode: 0o755,
                    },
                );
                // Canonical siblings and second checkout (still v2 prefix):
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/sibling",
                    &LegacyWireMeta::File {
                        size: 8,
                        mtime_ns: 400,
                        mode: 0o100644,
                        content_hash: sib_hash,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &ck,
                    "/a/b/dir/keep",
                    &LegacyWireMeta::File {
                        size: 5,
                        mtime_ns: 500,
                        mode: 0o100644,
                        content_hash: keep_hash,
                    },
                );
                put_raw_meta(
                    &mut meta_t,
                    &other_ck,
                    "/only",
                    &LegacyWireMeta::File {
                        size: 7,
                        mtime_ns: 600,
                        mode: 0o100644,
                        content_hash: other_hash,
                    },
                );

                // Seed stale DIR_NODES and CHILDREN matching pre-upgrade v2 state.
                put_row(&mut dir_t, &ck, &p("/a/b/c"), stale_abc.as_bytes()).unwrap();
                put_row(&mut dir_t, &ck, &p("/a/b/dir"), dir_dn.as_bytes()).unwrap();
                put_row(&mut dir_t, &ck, &p("/a/b"), stale_ab.as_bytes()).unwrap();
                put_row(&mut dir_t, &ck, &p("/a"), stale_a.as_bytes()).unwrap();
                put_row(&mut dir_t, &ck, &p("/"), stale_root.as_bytes()).unwrap();
                put_row(&mut dir_t, &other_ck, &p("/"), other_root_dn.as_bytes()).unwrap();

                let put_child = |t: &mut redb::Table<'_, &[u8], &[u8]>,
                                 c: &CheckoutId,
                                 path: &str,
                                 kind: EntryKind,
                                 node: &[u8; 32]| {
                    let k = child_key_for_path(c, &p(path)).unwrap();
                    let v = encode_child_value(kind, node);
                    t.insert(k.as_slice(), v.as_slice()).unwrap();
                };
                put_child(&mut child_t, &ck, "/a", EntryKind::Dir, stale_a.as_bytes());
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b",
                    EntryKind::Dir,
                    stale_ab.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/c",
                    EntryKind::Dir,
                    stale_abc.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/c/file",
                    EntryKind::File,
                    file_legacy_node.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/link",
                    EntryKind::Symlink,
                    link_legacy_node.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/dir",
                    EntryKind::Dir,
                    dir_dn.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/sibling",
                    EntryKind::File,
                    sib_node.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &ck,
                    "/a/b/dir/keep",
                    EntryKind::File,
                    keep_node.as_bytes(),
                );
                put_child(
                    &mut child_t,
                    &other_ck,
                    "/only",
                    EntryKind::File,
                    other_node.as_bytes(),
                );
            }
            txn.commit().unwrap();
        }

        // Read-only `open_existing` reads unmigrated v2 DB cleanly without mutating it.
        {
            let ro = RedbStorage::open_existing(&db_path).unwrap();
            assert_eq!(ro.get_meta(&ck, &p("/a/b/c/file")).unwrap(), Some(file_canon.clone()));
            assert_eq!(ro.get_meta(&ck, &p("/a/b/link")).unwrap(), Some(link_canon.clone()));
            assert_eq!(ro.get_meta(&ck, &p("/a/b/dir")).unwrap(), Some(dir_canon.clone()));
            assert_eq!(ro.get_dir_node(&ck, &p("/")).unwrap(), Some(stale_root));
        }
        assert!(
            read_raw_meta_versions(&db_path)
                .iter()
                .all(|(_, ver)| *ver == LEGACY_META_SCHEMA_VERSION)
        );

        // Expected canonical Merkle hierarchy after migration.
        let expected_abc = crate::merkle::dir_node(&[dir_child_file("file", file_node(&file_canon))]);
        let expected_ab = crate::merkle::dir_node(&[
            dir_child_dir("c", expected_abc),
            dir_child_dir("dir", dir_dn),
            dir_child_symlink("link", file_node(&link_canon)),
            dir_child_file("sibling", sib_node),
        ]);
        let expected_a = crate::merkle::dir_node(&[dir_child_dir("b", expected_ab)]);
        let expected_root = crate::merkle::dir_node(&[dir_child_dir("a", expected_a)]);
        assert_ne!(expected_root, stale_root);

        // Opening via `RedbStorage::open` atomically migrates v2 -> v3 and repairs Merkle rows.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(store.last_open_migration_rows_scanned(), 9);
            assert_eq!(store.get_meta(&ck, &p("/a/b/c/file")).unwrap(), Some(file_canon.clone()));
            assert_eq!(store.get_meta(&ck, &p("/a/b/link")).unwrap(), Some(link_canon.clone()));
            assert_eq!(store.get_meta(&ck, &p("/a/b/dir")).unwrap(), Some(dir_canon.clone()));
            assert_eq!(store.get_meta(&ck, &p("/a/b/sibling")).unwrap(), Some(sib_canon.clone()));
            assert_eq!(store.get_meta(&ck, &p("/a/b/dir/keep")).unwrap(), Some(keep_canon.clone()));
            assert_eq!(store.get_meta(&other_ck, &p("/only")).unwrap(), Some(other_canon.clone()));

            assert_eq!(store.get_dir_node(&ck, &p("/a/b/c")).unwrap(), Some(expected_abc));
            assert_eq!(store.get_dir_node(&ck, &p("/a/b/dir")).unwrap(), Some(dir_dn));
            assert_eq!(store.get_dir_node(&ck, &p("/a/b")).unwrap(), Some(expected_ab));
            assert_eq!(store.get_dir_node(&ck, &p("/a")).unwrap(), Some(expected_a));
            assert_eq!(store.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));
            assert_eq!(store.get_dir_node(&other_ck, &p("/")).unwrap(), Some(other_root_dn));
        }

        // Every raw `META` row now carries schema version 3.
        let versions = read_raw_meta_versions(&db_path);
        assert_eq!(versions.len(), 9);
        assert!(versions.iter().all(|(_, ver)| *ver == META_SCHEMA_VERSION));

        // Idempotency: reopening a second time skips scanning META in O(1) and leaves every row identical.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_migration_rows_scanned(), 0);
        assert_eq!(reopened.get_dir_node(&ck, &p("/a/b/c")).unwrap(), Some(expected_abc));
        assert_eq!(reopened.get_dir_node(&ck, &p("/a/b/dir")).unwrap(), Some(dir_dn));
        assert_eq!(reopened.get_dir_node(&ck, &p("/a/b")).unwrap(), Some(expected_ab));
        assert_eq!(reopened.get_dir_node(&ck, &p("/a")).unwrap(), Some(expected_a));
        assert_eq!(reopened.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));
        assert_eq!(reopened.get_dir_node(&other_ck, &p("/")).unwrap(), Some(other_root_dn));
    }

    #[test]
    fn schema_v2_to_v3_with_empty_children_backfills_and_repairs_dir_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::master();
        let file_hash = ContentHash::from_bytes([0x66; 32]);
        let file_canon = FileMetadata::file(12, 77, 0o100644, file_hash);
        let stale_src = crate::merkle::dir_node(&[dir_child_file(
            "x",
            file_node_with_raw_mode(&file_canon, 0o644),
        )]);
        let stale_root = crate::merkle::dir_node(&[dir_child_dir("src", stale_src)]);

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            let _ = txn.delete_table(SCHEMA_META).unwrap();
            {
                let mut meta_t = txn.open_table(META).unwrap();
                let mut dir_t = txn.open_table(DIR_NODES).unwrap();
                let src_v = encode_meta_with_version(
                    LEGACY_META_SCHEMA_VERSION,
                    &LegacyWireMeta::Dir {
                        mtime_ns: 1,
                        mode: 0o040755,
                    },
                );
                meta_t
                    .insert(storage_key(&ck, &p("/src")).as_slice(), src_v.as_slice())
                    .unwrap();
                let x_v = encode_meta_with_version(
                    LEGACY_META_SCHEMA_VERSION,
                    &LegacyWireMeta::File {
                        size: 12,
                        mtime_ns: 77,
                        mode: 0o644,
                        content_hash: file_hash,
                    },
                );
                meta_t
                    .insert(storage_key(&ck, &p("/src/x")).as_slice(), x_v.as_slice())
                    .unwrap();
                put_row(&mut dir_t, &ck, &p("/src"), stale_src.as_bytes()).unwrap();
                put_row(&mut dir_t, &ck, &p("/"), stale_root.as_bytes()).unwrap();
                // Deliberately leave `CHILDREN` empty!
            }
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_migration_rows_scanned(), 2);
        let expected_src = crate::merkle::dir_node(&[dir_child_file("x", file_node(&file_canon))]);
        let expected_root = crate::merkle::dir_node(&[dir_child_dir("src", expected_src)]);
        assert_eq!(store.get_dir_node(&ck, &p("/src")).unwrap(), Some(expected_src));
        assert_eq!(store.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));
    }

    #[test]
    fn schema_v2_to_v3_last_synced_audit_preserves_diverged_and_deleted_entries() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::new("src");
        let h_a = ContentHash::from_bytes([0xA1; 32]);
        let h_a2 = ContentHash::from_bytes([0xA2; 32]);
        let h_b = ContentHash::from_bytes([0xB1; 32]);
        let h_b_old = ContentHash::from_bytes([0xB0; 32]);
        let h_b2 = ContentHash::from_bytes([0xB2; 32]);
        let h_b2_wrong = ContentHash::from_bytes([0xBF; 32]);
        let h_c = ContentHash::from_bytes([0xC1; 32]);

        let file_a = FileMetadata::file(10, 10, 0o100644, h_a);
        let file_a2 = FileMetadata::file(20, 20, 0o100644, h_a2);
        let dir_a3 = FileMetadata::directory(30, 0o040755);
        let file_b = FileMetadata::file(40, 40, 0o100644, h_b);
        let file_b2 = FileMetadata::file(50, 50, 0o100644, h_b2);

        let legacy_a = file_node_with_raw_mode(&file_a, 0o644);
        let legacy_a2 = file_node_with_raw_mode(&file_a2, 0o644);
        let legacy_dir_a3 = file_node_with_raw_mode(&dir_a3, 0o755);
        let legacy_b2 = file_node_with_raw_mode(&file_b2, 0o644);
        let older_v0_node = FileNode::from_bytes([0x0B; 32]);
        let deleted_node = FileNode::from_bytes([0x0C; 32]);

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut sm_t = txn.open_table(SCHEMA_META).unwrap();
                sm_t.insert(
                    SCHEMA_META_VERSION_KEY,
                    LEGACY_META_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )
                .unwrap();
                let mut meta_t = txn.open_table(META).unwrap();
                let mut child_t = txn.open_table(CHILDREN).unwrap();
                let mut ls_t = txn.open_table(LAST_SYNCED).unwrap();

                let put_legacy_file = |meta_t: &mut redb::Table<'_, &[u8], &[u8]>,
                                       child_t: &mut redb::Table<'_, &[u8], &[u8]>,
                                       path: &str,
                                       meta: &FileMetadata,
                                       raw_mode: u32| {
                    let v = encode_meta_with_version(
                        LEGACY_META_SCHEMA_VERSION,
                        &LegacyWireMeta::File {
                            size: meta.size(),
                            mtime_ns: meta.mtime_ns(),
                            mode: raw_mode,
                            content_hash: meta.content_hash(),
                        },
                    );
                    meta_t
                        .insert(storage_key(&ck, &p(path)).as_slice(), v.as_slice())
                        .unwrap();
                    let ck_key = child_key_for_path(&ck, &p(path)).unwrap();
                    let legacy_node = file_node_with_raw_mode(meta, raw_mode);
                    let cv = encode_child_value(EntryKind::File, legacy_node.as_bytes());
                    child_t.insert(ck_key.as_slice(), cv.as_slice()).unwrap();
                };

                // File A: in-sync (64-byte last_synced matching legacy 0o644 node + content hash).
                put_legacy_file(&mut meta_t, &mut child_t, "/src/a", &file_a, 0o644);
                let ls_a = LastSyncedRow {
                    node: legacy_a,
                    content_hash: Some(h_a),
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/a"), ls_a.as_slice()).unwrap();

                // File A2: in-sync (legacy 32-byte last_synced with content_hash = None).
                put_legacy_file(&mut meta_t, &mut child_t, "/src/a2", &file_a2, 0o644);
                let ls_a2 = LastSyncedRow {
                    node: legacy_a2,
                    content_hash: None,
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/a2"), ls_a2.as_slice()).unwrap();

                // Dir A3: in-sync directory with legacy 0o755 mode.
                let dir_v = encode_meta_with_version(
                    LEGACY_META_SCHEMA_VERSION,
                    &LegacyWireMeta::Dir {
                        mtime_ns: 30,
                        mode: 0o755,
                    },
                );
                meta_t
                    .insert(storage_key(&ck, &p("/src/a3")).as_slice(), dir_v.as_slice())
                    .unwrap();
                let dir_ckey = child_key_for_path(&ck, &p("/src/a3")).unwrap();
                let dir_cv = encode_child_value(EntryKind::Dir, empty_dir_node().as_bytes());
                child_t.insert(dir_ckey.as_slice(), dir_cv.as_slice()).unwrap();
                let ls_a3 = LastSyncedRow {
                    node: legacy_dir_a3,
                    content_hash: Some(ContentHash::ZERO),
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/a3"), ls_a3.as_slice()).unwrap();

                // File B: locally diverged (last_synced != legacy_file_node(0o644)).
                put_legacy_file(&mut meta_t, &mut child_t, "/src/b", &file_b, 0o644);
                let ls_b = LastSyncedRow {
                    node: older_v0_node,
                    content_hash: Some(h_b_old),
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/b"), ls_b.as_slice()).unwrap();

                // File B2: stored content_hash disagrees with meta content_hash.
                put_legacy_file(&mut meta_t, &mut child_t, "/src/b2", &file_b2, 0o644);
                let ls_b2 = LastSyncedRow {
                    node: legacy_b2,
                    content_hash: Some(h_b2_wrong),
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/b2"), ls_b2.as_slice()).unwrap();

                // File C: deleted locally before upgrade (absent from META, present in LAST_SYNCED).
                let ls_c = LastSyncedRow {
                    node: deleted_node,
                    content_hash: Some(h_c),
                }
                .encode();
                put_row(&mut ls_t, &ck, &p("/src/c"), ls_c.as_slice()).unwrap();
            }
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_migration_rows_scanned(), 5);
        let snap = store.begin_read().unwrap();

        // File A upgraded to canonical file_node preserving Some(h_a).
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/a")).unwrap(),
            Some(LastSyncedRow {
                node: file_node(&file_a),
                content_hash: Some(h_a),
            })
        );
        // File A2 upgraded to canonical file_node preserving None.
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/a2")).unwrap(),
            Some(LastSyncedRow {
                node: file_node(&file_a2),
                content_hash: None,
            })
        );
        // Dir A3 upgraded to canonical dir file_node preserving Some(ContentHash::ZERO).
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/a3")).unwrap(),
            Some(LastSyncedRow {
                node: file_node(&dir_a3),
                content_hash: Some(ContentHash::ZERO),
            })
        );
        // File B preserved verbatim!
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/b")).unwrap(),
            Some(LastSyncedRow {
                node: older_v0_node,
                content_hash: Some(h_b_old),
            })
        );
        // File B2 preserved verbatim!
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/b2")).unwrap(),
            Some(LastSyncedRow {
                node: legacy_b2,
                content_hash: Some(h_b2_wrong),
            })
        );
        // File C preserved verbatim!
        assert_eq!(
            snap.get_last_synced_row(&ck, &p("/src/c")).unwrap(),
            Some(LastSyncedRow {
                node: deleted_node,
                content_hash: Some(h_c),
            })
        );
    }

    #[test]
    fn unsupported_meta_schema_versions_fail_open_and_roll_back_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::master();
        let h = ContentHash::from_bytes([0x77; 32]);

        for unsupported in [0u16, 1u16, 4u16, 99u16] {
            {
                let db = Database::open(&db_path).unwrap();
                let txn = db.begin_write().unwrap();
                let _ = txn.delete_table(SCHEMA_META).unwrap();
                {
                    let mut meta_t = txn.open_table(META).unwrap();
                    // Write a valid v2 row plus an unsupported-version row to verify atomic rollback.
                    let v2_val = encode_meta_with_version(
                        LEGACY_META_SCHEMA_VERSION,
                        &LegacyWireMeta::File {
                            size: 1,
                            mtime_ns: 1,
                            mode: 0o644,
                            content_hash: h,
                        },
                    );
                    meta_t
                        .insert(storage_key(&ck, &p("/a")).as_slice(), v2_val.as_slice())
                        .unwrap();

                    let bad_val = encode_meta_with_version(
                        unsupported,
                        &LegacyWireMeta::File {
                            size: 1,
                            mtime_ns: 1,
                            mode: 0o100644,
                            content_hash: h,
                        },
                    );
                    meta_t
                        .insert(storage_key(&ck, &p("/z")).as_slice(), bad_val.as_slice())
                        .unwrap();
                }
                txn.commit().unwrap();
            }

            let err = match RedbStorage::open(&db_path) {
                Err(err) => err,
                Ok(_) => panic!("expected UnsupportedMetaSchema({unsupported})"),
            };
            assert!(
                matches!(err, RedbStoreError::UnsupportedMetaSchema(v) if v == unsupported),
                "unexpected error for version {unsupported}: {err}"
            );

            // Confirm the v2 row was NOT partially migrated (atomic rollback).
            let versions = read_raw_meta_versions(&db_path);
            assert!(versions.contains(&(storage_key(&ck, &p("/a")), LEGACY_META_SCHEMA_VERSION)));
            assert!(versions.contains(&(storage_key(&ck, &p("/z")), unsupported)));
        }
    }

    #[test]
    fn reopening_migrated_v3_db_skips_meta_scan_in_o1() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::master();

        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(store.last_open_migration_rows_scanned(), 0);
            store
                .write_batch(|batch| {
                    for d in 0..30 {
                        let dpath = p(&format!("/d{d:02}"));
                        batch.put_meta(&ck, &dpath, &FileMetadata::directory(1, 0o040755))?;
                        for i in 0..99 {
                            let fpath = p(&format!("/d{d:02}/f{i:03}"));
                            let mut h = [0u8; 32];
                            h[0] = d as u8;
                            h[1] = i as u8;
                            batch.put_meta(
                                &ck,
                                &fpath,
                                &FileMetadata::file(
                                    (i + 1) as u64,
                                    1000 + i as i64,
                                    0o100644,
                                    ContentHash::from_bytes(h),
                                ),
                            )?;
                        }
                    }
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(read_raw_meta_versions(&db_path).len(), 3000);

        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(
            reopened.last_open_migration_rows_scanned(),
            0,
            "reopening an already-v3 database must scan 0 META rows"
        );
        assert!(
            reopened
                .get_meta(&ck, &p("/d29/f098"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn bounded_batch_migration_upgrades_multi_batch_legacy_v2_db_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::master();
        // 25 directories x (1 dir + 99 leaves) = 2,500 META rows (> 2 full 1024-row batches).
        const NUM_DIRS: usize = 25;
        const LEAVES_PER_DIR: usize = 99;
        const TOTAL_ROWS: usize = NUM_DIRS * (1 + LEAVES_PER_DIR);
        const {
            assert!(TOTAL_ROWS == 2500);
            assert!(TOTAL_ROWS > 2 * MIGRATION_BATCH_SIZE);
        }

        let leaf_name = |i: usize| -> String {
            match i {
                // Prefix-extending names to stress-test `lex_successor` across boundaries.
                0 => "k".to_string(),
                1 => "k0".to_string(),
                2 => "k00".to_string(),
                3 => "k_".to_string(),
                _ => format!("f{i:03}"),
            }
        };

        let mut expected_dir_nodes: Vec<(CanonicalPath, DirNode)> = Vec::with_capacity(NUM_DIRS);
        let mut expected_upgraded_last_synced: Vec<(CanonicalPath, FileNode, ContentHash)> =
            Vec::new();

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            // Genuine pre-v3 DB: NO `schema_meta` table on disk!
            let _ = txn.delete_table(SCHEMA_META).unwrap();
            {
                let mut meta_t = txn.open_table(META).unwrap();
                let mut dir_t = txn.open_table(DIR_NODES).unwrap();
                let mut child_t = txn.open_table(CHILDREN).unwrap();
                let mut ls_t = txn.open_table(LAST_SYNCED).unwrap();

                let mut stale_root_children: Vec<DirChild> = Vec::with_capacity(NUM_DIRS);

                for d in 0..NUM_DIRS {
                    let dname = format!("d{d:02}");
                    let dpath = p(&format!("/{dname}"));
                    let dir_ver = if d % 3 == 0 {
                        META_SCHEMA_VERSION
                    } else {
                        LEGACY_META_SCHEMA_VERSION
                    };
                    let dir_raw_mode = if d % 3 == 1 { 0o755 } else { 0o040755 };
                    let dir_val = encode_meta_with_version(
                        dir_ver,
                        &LegacyWireMeta::Dir {
                            mtime_ns: (d + 1) as i64,
                            mode: dir_raw_mode,
                        },
                    );
                    meta_t
                        .insert(storage_key(&ck, &dpath).as_slice(), dir_val.as_slice())
                        .unwrap();

                    let mut stale_children: Vec<DirChild> = Vec::with_capacity(LEAVES_PER_DIR);
                    let mut canon_children: Vec<DirChild> = Vec::with_capacity(LEAVES_PER_DIR);

                    for i in 0..LEAVES_PER_DIR {
                        let name = leaf_name(i);
                        let fpath = p(&format!("/{dname}/{name}"));
                        let mut hash_bytes = [0u8; 32];
                        hash_bytes[0] = d as u8;
                        hash_bytes[1] = i as u8;
                        hash_bytes[2] = 0xAB;
                        let content_hash = ContentHash::from_bytes(hash_bytes);
                        let size = (d * 100 + i + 1) as u64;
                        let mtime_ns = (d * 1000 + i + 10) as i64;

                        let (raw_ver, raw_wire, canon_meta, raw_mode) = match (d + i) % 4 {
                            0 => {
                                // Legacy v2 file with non-canonical 0o644 mode + matching LAST_SYNCED.
                                let canon = FileMetadata::file(size, mtime_ns, 0o100644, content_hash);
                                (
                                    LEGACY_META_SCHEMA_VERSION,
                                    LegacyWireMeta::File {
                                        size,
                                        mtime_ns,
                                        mode: 0o644,
                                        content_hash,
                                    },
                                    canon,
                                    0o644u32,
                                )
                            }
                            1 => {
                                // Legacy v2 symlink with non-canonical 0o120755 mode.
                                let canon =
                                    FileMetadata::symlink(size, mtime_ns, 0o120777, content_hash);
                                (
                                    LEGACY_META_SCHEMA_VERSION,
                                    LegacyWireMeta::Symlink {
                                        size,
                                        mtime_ns,
                                        mode: 0o120755,
                                        content_hash,
                                    },
                                    canon,
                                    0o120755u32,
                                )
                            }
                            2 => {
                                // Legacy v2 file with already-canonical 0o100644 mode.
                                let canon = FileMetadata::file(size, mtime_ns, 0o100644, content_hash);
                                (
                                    LEGACY_META_SCHEMA_VERSION,
                                    LegacyWireMeta::File {
                                        size,
                                        mtime_ns,
                                        mode: 0o100644,
                                        content_hash,
                                    },
                                    canon,
                                    0o100644u32,
                                )
                            }
                            _ => {
                                // Already-v3 canonical file mixed into the same DB.
                                let canon = FileMetadata::file(size, mtime_ns, 0o100644, content_hash);
                                (
                                    META_SCHEMA_VERSION,
                                    LegacyWireMeta::File {
                                        size,
                                        mtime_ns,
                                        mode: 0o100644,
                                        content_hash,
                                    },
                                    canon,
                                    0o100644u32,
                                )
                            }
                        };

                        let encoded_val = encode_meta_with_version(raw_ver, &raw_wire);
                        meta_t
                            .insert(storage_key(&ck, &fpath).as_slice(), encoded_val.as_slice())
                            .unwrap();

                        let legacy_node = file_node_with_raw_mode(&canon_meta, raw_mode);
                        let canon_node = file_node(&canon_meta);
                        let ckey = child_key_for_path(&ck, &fpath).unwrap();
                        let stale_cval =
                            encode_child_value(canon_meta.kind(), legacy_node.as_bytes());
                        child_t
                            .insert(ckey.as_slice(), stale_cval.as_slice())
                            .unwrap();

                        if (d + i) % 4 == 0 {
                            let ls = LastSyncedRow {
                                node: legacy_node,
                                content_hash: Some(content_hash),
                            }
                            .encode();
                            put_row(&mut ls_t, &ck, &fpath, ls.as_slice()).unwrap();
                            expected_upgraded_last_synced.push((fpath, canon_node, content_hash));
                        }

                        let (stale_child, canon_child) = match canon_meta.kind() {
                            EntryKind::File => (
                                dir_child_file(&name, legacy_node),
                                dir_child_file(&name, canon_node),
                            ),
                            EntryKind::Symlink => (
                                dir_child_symlink(&name, legacy_node),
                                dir_child_symlink(&name, canon_node),
                            ),
                            EntryKind::Dir => unreachable!(),
                        };
                        stale_children.push(stale_child);
                        canon_children.push(canon_child);
                    }

                    stale_children.sort_by(|a, b| a.name().as_str().cmp(b.name().as_str()));
                    canon_children.sort_by(|a, b| a.name().as_str().cmp(b.name().as_str()));
                    let stale_dn = crate::merkle::dir_node(&stale_children);
                    let expected_dn = crate::merkle::dir_node(&canon_children);
                    assert_ne!(stale_dn, expected_dn);

                    put_row(&mut dir_t, &ck, &dpath, stale_dn.as_bytes()).unwrap();
                    let d_ckey = child_key_for_path(&ck, &dpath).unwrap();
                    let d_cval = encode_child_value(EntryKind::Dir, stale_dn.as_bytes());
                    child_t.insert(d_ckey.as_slice(), d_cval.as_slice()).unwrap();

                    stale_root_children.push(dir_child_dir(&dname, stale_dn));
                    expected_dir_nodes.push((dpath, expected_dn));
                }

                stale_root_children.sort_by(|a, b| a.name().as_str().cmp(b.name().as_str()));
                let stale_root = crate::merkle::dir_node(&stale_root_children);
                put_row(&mut dir_t, &ck, &p("/"), stale_root.as_bytes()).unwrap();
            }
            txn.commit().unwrap();
        }

        let mut expected_root_children: Vec<DirChild> = expected_dir_nodes
            .iter()
            .map(|(path, dn)| dir_child_dir(path.name(), *dn))
            .collect();
        expected_root_children.sort_by(|a, b| a.name().as_str().cmp(b.name().as_str()));
        let expected_root = crate::merkle::dir_node(&expected_root_children);

        // First open migrates all 2,500 rows across 3 bounded batches atomically.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(store.last_open_migration_rows_scanned(), TOTAL_ROWS);

            let snap = store.begin_read().unwrap();
            for (dpath, expected_dn) in &expected_dir_nodes {
                let dmeta = snap.get_meta(&ck, dpath).unwrap().unwrap();
                assert_eq!(dmeta.mode(), 0o040755);
                assert_eq!(snap.get_dir_node(&ck, dpath).unwrap(), Some(*expected_dn));
                // Verify CHILDREN directly hashes to the exact expected DirNode.
                let mut visited = Vec::new();
                snap.visit_dir_children(&ck, dpath, None, |child| {
                    visited.push(child);
                    Ok(ControlFlow::Continue(()))
                })
                .unwrap();
                assert_eq!(visited.len(), LEAVES_PER_DIR);
                assert_eq!(crate::merkle::dir_node(&visited), *expected_dn);
            }
            assert_eq!(snap.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));

            for (fpath, canon_node, content_hash) in &expected_upgraded_last_synced {
                let fmeta = snap.get_meta(&ck, fpath).unwrap().unwrap();
                assert_eq!(fmeta.mode(), 0o100644);
                assert_eq!(
                    snap.get_last_synced_row(&ck, fpath).unwrap(),
                    Some(LastSyncedRow {
                        node: *canon_node,
                        content_hash: Some(*content_hash),
                    })
                );
            }
        }

        // Every raw META row now carries schema version 3.
        let versions = read_raw_meta_versions(&db_path);
        assert_eq!(versions.len(), TOTAL_ROWS);
        assert!(versions.iter().all(|(_, ver)| *ver == META_SCHEMA_VERSION));

        // Reopening a second time scans 0 rows in O(1) and preserves every root.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_migration_rows_scanned(), 0);
        assert_eq!(
            reopened.get_dir_node(&ck, &p("/")).unwrap(),
            Some(expected_root)
        );
    }

    #[test]
    fn bounded_batch_migration_rolls_back_earlier_batches_on_later_unsupported_row() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let ck = CheckoutId::master();
        let h = ContentHash::from_bytes([0x5A; 32]);
        let count = MIGRATION_BATCH_SIZE + 50;

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            let _ = txn.delete_table(SCHEMA_META).unwrap();
            {
                let mut meta_t = txn.open_table(META).unwrap();
                for i in 0..count {
                    let version = if i == count - 1 {
                        4u16
                    } else {
                        LEGACY_META_SCHEMA_VERSION
                    };
                    let val = encode_meta_with_version(
                        version,
                        &LegacyWireMeta::File {
                            size: 1,
                            mtime_ns: 1,
                            mode: 0o644,
                            content_hash: h,
                        },
                    );
                    meta_t
                        .insert(
                            storage_key(&ck, &p(&format!("/f{i:04}"))).as_slice(),
                            val.as_slice(),
                        )
                        .unwrap();
                }
            }
            txn.commit().unwrap();
        }

        let err = match RedbStorage::open(&db_path) {
            Err(err) => err,
            Ok(_) => panic!("expected UnsupportedMetaSchema(4) across batch boundary"),
        };
        assert!(matches!(err, RedbStoreError::UnsupportedMetaSchema(4)));

        // Earlier batch rows (0..1024) must have been rolled back atomically to v2!
        let versions = read_raw_meta_versions(&db_path);
        assert_eq!(versions.len(), count);
        assert!(versions.contains(&(storage_key(&ck, &p("/f0000")), LEGACY_META_SCHEMA_VERSION)));
        assert!(versions.contains(&(
            storage_key(&ck, &p(&format!("/f{:04}", MIGRATION_BATCH_SIZE - 1))),
            LEGACY_META_SCHEMA_VERSION,
        )));

        // The transaction-local temp table must also be rolled back completely.
        let tables = list_table_names(&db_path);
        assert!(
            !tables.iter().any(|name| name == "_migration_dirty_dirs_tmp"),
            "temp migration table leaked after rollback: {tables:?}"
        );
    }

    fn list_table_names(db_path: &Path) -> Vec<String> {
        use redb::TableHandle;
        let db = Database::open(db_path).unwrap();
        let txn = db.begin_read().unwrap();
        txn.list_tables()
            .unwrap()
            .map(|handle| handle.name().to_string())
            .collect()
    }

    #[test]
    fn dirty_dir_key_orders_by_depth_across_checkouts_and_round_trips() {
        let master = CheckoutId::master();
        let ck_a = CheckoutId::new("a");
        let ck_z = CheckoutId::new("zzz");

        let cases = [
            (&master, p("/")),
            (&ck_z, p("/")),
            (&master, p("/a")),
            (&ck_a, p("/z")),
            (&ck_z, p("/z")),
            (&master, p("/a/b")),
            (&ck_z, p("/a/b")),
            (&master, p("/a/b/c")),
            (&ck_a, p("/0/1/2/3")),
        ];

        let mut encoded = Vec::new();
        for (ck, dir) in &cases {
            let raw = encode_dirty_dir_key(ck, dir);
            let decoded = decode_dirty_dir_key(&raw).expect("round-trip decode");
            assert_eq!(decoded, ((*ck).clone(), dir.clone()));
            encoded.push((dir.depth(), (*ck).clone(), dir.clone(), raw));
        }

        // Deeper paths must sort strictly after shallower paths regardless of
        // checkout ID or path string.
        for (d1, _, _, k1) in &encoded {
            for (d2, _, _, k2) in &encoded {
                if d1 < d2 {
                    assert!(k1 < k2, "expected depth {d1} key to sort before depth {d2}");
                }
            }
        }

        // Malformed / too-short keys must decode as `None`.
        assert_eq!(decode_dirty_dir_key(&[]), None);
        assert_eq!(decode_dirty_dir_key(&[0u8; 8]), None);
        assert_eq!(decode_dirty_dir_key(&[0u8; 9]), None);
        assert_eq!(decode_dirty_dir_key(b"\0\0\0\0\0\0\0\x01no-nul-sep"), None);
        assert_eq!(decode_dirty_dir_key(b"\0\0\0\0\0\0\0\x01ck\0not/canonical"), None);
    }

    #[test]
    fn bounded_batch_migration_uses_temp_table_across_many_dirs_and_leaves_no_temp_table() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        let checkouts = [CheckoutId::master(), CheckoutId::new("ck1")];
        const BRANCHES_PER_CHECKOUT: usize = 1250;
        // Per branch: /dXXXX (dir), /dXXXX/sub (dir), /dXXXX/sub/f (file) = 3 META rows.
        // Across 2 checkouts: 2,500 files across 5,002 distinct dirs (2,500 /dXXXX/sub +
        // 2,500 /dXXXX + 2 roots), 7,500 total META rows (> 7 full batches).
        const TOTAL_ROWS: usize = 2 * BRANCHES_PER_CHECKOUT * 3;
        const {
            assert!(2 * BRANCHES_PER_CHECKOUT == 2500);
            assert!(TOTAL_ROWS > 7 * MIGRATION_BATCH_SIZE);
        }

        let mut expected_sub_nodes: Vec<Vec<DirNode>> = Vec::with_capacity(checkouts.len());
        let mut expected_top_nodes: Vec<Vec<DirNode>> = Vec::with_capacity(checkouts.len());
        let mut expected_roots: Vec<DirNode> = Vec::with_capacity(checkouts.len());

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            // Genuine pre-v3 DB: NO `schema_meta` table on disk!
            let _ = txn.delete_table(SCHEMA_META).unwrap();
            {
                let mut meta_t = txn.open_table(META).unwrap();
                let mut dir_t = txn.open_table(DIR_NODES).unwrap();
                let mut child_t = txn.open_table(CHILDREN).unwrap();

                for (ck_idx, ck) in checkouts.iter().enumerate() {
                    let mut stale_root_children = Vec::with_capacity(BRANCHES_PER_CHECKOUT);
                    let mut canon_root_children = Vec::with_capacity(BRANCHES_PER_CHECKOUT);
                    let mut ck_sub_nodes = Vec::with_capacity(BRANCHES_PER_CHECKOUT);
                    let mut ck_top_nodes = Vec::with_capacity(BRANCHES_PER_CHECKOUT);

                    for i in 0..BRANCHES_PER_CHECKOUT {
                        let dname = format!("d{i:04}");
                        let dpath = p(&format!("/{dname}"));
                        let sub_path = p(&format!("/{dname}/sub"));
                        let fpath = p(&format!("/{dname}/sub/f"));

                        let dir_v = encode_meta_with_version(
                            LEGACY_META_SCHEMA_VERSION,
                            &LegacyWireMeta::Dir {
                                mtime_ns: (i + 1) as i64,
                                mode: 0o755,
                            },
                        );
                        meta_t
                            .insert(storage_key(ck, &dpath).as_slice(), dir_v.as_slice())
                            .unwrap();
                        meta_t
                            .insert(storage_key(ck, &sub_path).as_slice(), dir_v.as_slice())
                            .unwrap();

                        let mut hash_bytes = [0u8; 32];
                        hash_bytes[0] = ck_idx as u8;
                        hash_bytes[1] = (i >> 8) as u8;
                        hash_bytes[2] = (i & 0xFF) as u8;
                        hash_bytes[3] = 0xCD;
                        let content_hash = ContentHash::from_bytes(hash_bytes);
                        let size = (i + 17) as u64;
                        let mtime_ns = (ck_idx * 100_000 + i + 1) as i64;
                        let canon_file = FileMetadata::file(size, mtime_ns, 0o100644, content_hash);

                        let file_v = encode_meta_with_version(
                            LEGACY_META_SCHEMA_VERSION,
                            &LegacyWireMeta::File {
                                size,
                                mtime_ns,
                                mode: 0o644,
                                content_hash,
                            },
                        );
                        meta_t
                            .insert(storage_key(ck, &fpath).as_slice(), file_v.as_slice())
                            .unwrap();

                        let legacy_fn = file_node_with_raw_mode(&canon_file, 0o644);
                        let canon_fn = file_node(&canon_file);

                        let stale_sub_dn = crate::merkle::dir_node(&[dir_child_file("f", legacy_fn)]);
                        let canon_sub_dn = crate::merkle::dir_node(&[dir_child_file("f", canon_fn)]);
                        let stale_top_dn =
                            crate::merkle::dir_node(&[dir_child_dir("sub", stale_sub_dn)]);
                        let canon_top_dn =
                            crate::merkle::dir_node(&[dir_child_dir("sub", canon_sub_dn)]);

                        put_row(&mut dir_t, ck, &sub_path, stale_sub_dn.as_bytes()).unwrap();
                        put_row(&mut dir_t, ck, &dpath, stale_top_dn.as_bytes()).unwrap();

                        let f_ckey = child_key_for_path(ck, &fpath).unwrap();
                        let f_cval = encode_child_value(EntryKind::File, legacy_fn.as_bytes());
                        child_t.insert(f_ckey.as_slice(), f_cval.as_slice()).unwrap();

                        let sub_ckey = child_key_for_path(ck, &sub_path).unwrap();
                        let sub_cval = encode_child_value(EntryKind::Dir, stale_sub_dn.as_bytes());
                        child_t
                            .insert(sub_ckey.as_slice(), sub_cval.as_slice())
                            .unwrap();

                        let d_ckey = child_key_for_path(ck, &dpath).unwrap();
                        let d_cval = encode_child_value(EntryKind::Dir, stale_top_dn.as_bytes());
                        child_t.insert(d_ckey.as_slice(), d_cval.as_slice()).unwrap();

                        stale_root_children.push(dir_child_dir(&dname, stale_top_dn));
                        canon_root_children.push(dir_child_dir(&dname, canon_top_dn));
                        ck_sub_nodes.push(canon_sub_dn);
                        ck_top_nodes.push(canon_top_dn);
                    }

                    let stale_root = crate::merkle::dir_node(&stale_root_children);
                    let canon_root = crate::merkle::dir_node(&canon_root_children);
                    assert_ne!(stale_root, canon_root);
                    put_row(&mut dir_t, ck, &p("/"), stale_root.as_bytes()).unwrap();

                    expected_sub_nodes.push(ck_sub_nodes);
                    expected_top_nodes.push(ck_top_nodes);
                    expected_roots.push(canon_root);
                }
            }
            txn.commit().unwrap();
        }

        // First open migrates all 7,500 rows across 5,002 dirty dirs via the temp table.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(store.last_open_migration_rows_scanned(), TOTAL_ROWS);

            let snap = store.begin_read().unwrap();
            for (ck_idx, ck) in checkouts.iter().enumerate() {
                for i in 0..BRANCHES_PER_CHECKOUT {
                    let fpath = p(&format!("/d{i:04}/sub/f"));
                    let fmeta = snap.get_meta(ck, &fpath).unwrap().unwrap();
                    assert_eq!(fmeta.mode(), 0o100644);
                }
                for sample in [0, 1, 511, 512, 1023, 1024, BRANCHES_PER_CHECKOUT - 1] {
                    let dpath = p(&format!("/d{sample:04}"));
                    let sub_path = p(&format!("/d{sample:04}/sub"));
                    assert_eq!(
                        snap.get_meta(ck, &dpath).unwrap().unwrap().mode(),
                        0o040755
                    );
                    assert_eq!(
                        snap.get_meta(ck, &sub_path).unwrap().unwrap().mode(),
                        0o040755
                    );
                    assert_eq!(
                        snap.get_dir_node(ck, &sub_path).unwrap(),
                        Some(expected_sub_nodes[ck_idx][sample])
                    );
                    assert_eq!(
                        snap.get_dir_node(ck, &dpath).unwrap(),
                        Some(expected_top_nodes[ck_idx][sample])
                    );
                }
                assert_eq!(
                    snap.get_dir_node(ck, &p("/")).unwrap(),
                    Some(expected_roots[ck_idx])
                );
            }
        }

        // Every raw META row now carries schema v3.
        let versions = read_raw_meta_versions(&db_path);
        assert_eq!(versions.len(), TOTAL_ROWS);
        assert!(versions.iter().all(|(_, ver)| *ver == META_SCHEMA_VERSION));

        // The temporary dirty-dirs table must NOT exist in the committed DB!
        let tables = list_table_names(&db_path);
        assert!(
            !tables.iter().any(|name| name == "_migration_dirty_dirs_tmp"),
            "temp migration table remained after commit: {tables:?}"
        );

        // Reopening a second time scans 0 rows in O(1) and preserves both roots.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_migration_rows_scanned(), 0);
        for (ck_idx, ck) in checkouts.iter().enumerate() {
            assert_eq!(
                reopened.get_dir_node(ck, &p("/")).unwrap(),
                Some(expected_roots[ck_idx])
            );
        }
    }

    #[test]
    fn future_schema_meta_version_is_refused_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut sm_t = txn.open_table(SCHEMA_META).unwrap();
                sm_t.insert(SCHEMA_META_VERSION_KEY, 4u16.to_le_bytes().as_slice())
                    .unwrap();
            }
            txn.commit().unwrap();
        }

        let err = match RedbStorage::open(&db_path) {
            Err(err) => err,
            Ok(_) => panic!("expected UnsupportedMetaSchema(4)"),
        };
        assert!(matches!(err, RedbStoreError::UnsupportedMetaSchema(4)));
    }

    #[test]
    fn unverified_hashes_persist_across_reopen_and_drive_indexed_meta() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck1 = CheckoutId::new("ck1");
        let ck2 = CheckoutId::new("ck2");
        let m1 = meta(1);
        let m2 = meta(2);
        let m3 = meta(3);
        let m_sib = meta(4);

        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(
                store.get_indexed_meta(&ck1, &p("/src/a.txt")).unwrap(),
                IndexedMeta::Absent
            );
            assert_eq!(IndexedMeta::Absent.meta(), None);
            assert_eq!(IndexedMeta::Absent.into_meta(), None);
            assert_eq!(IndexedMeta::Absent.cache_hint(), None);
            assert!(!IndexedMeta::Absent.needs_verification());

            store
                .write_batch(|batch| {
                    batch.put_meta(&ck1, &p("/src/a.txt"), &m1)?;
                    batch.put_meta(&ck1, &p("/src/sub/b.txt"), &m2)?;
                    batch.put_meta(&ck1, &p("/src2/c.txt"), &m_sib)?;
                    batch.put_meta(&ck2, &p("/docs/d.txt"), &m3)?;
                    Ok(())
                })
                .unwrap();

            assert_eq!(
                store.get_indexed_meta(&ck1, &p("/src/a.txt")).unwrap(),
                IndexedMeta::Cached(m1.clone())
            );
            store.mark_hash_unverified(&ck1, &p("/src/a.txt")).unwrap();
            store
                .mark_hashes_unverified(&ck1, [&p("/src/sub/b.txt"), &p("/src2/c.txt")])
                .unwrap();
            // Empty iterators are no-ops.
            store
                .mark_hashes_unverified(&ck1, std::iter::empty::<&CanonicalPath>())
                .unwrap();
            store
                .mark_hashes_unverified_multi(std::iter::empty::<(CheckoutId, CanonicalPath)>())
                .unwrap();
        }

        // Reopen and verify persistence and IndexedMeta semantics.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            let row = store.get_indexed_meta(&ck1, &p("/src/a.txt")).unwrap();
            assert_eq!(row, IndexedMeta::NeedsVerification(m1.clone()));
            assert_eq!(row.meta(), Some(&m1));
            assert_eq!(row.cache_hint(), None);
            assert!(row.needs_verification());
            assert_eq!(row.into_meta(), Some(m1.clone()));

            assert!(store.is_hash_unverified(&ck1, &p("/src/a.txt")).unwrap());
            assert!(!store.is_hash_unverified(&ck2, &p("/docs/d.txt")).unwrap());

            let listed = store.list_unverified_hashes(&ck1).unwrap();
            assert_eq!(
                listed,
                vec![p("/src/a.txt"), p("/src/sub/b.txt"), p("/src2/c.txt")]
            );
            let ranged = store.range_unverified_hashes(&ck1, &p("/src")).unwrap();
            assert_eq!(ranged, vec![p("/src/a.txt"), p("/src/sub/b.txt")]);

            // Same read txn snapshot methods agree.
            let snap = store.begin_read().unwrap();
            assert_eq!(
                snap.get_indexed_meta(&ck1, &p("/src/a.txt")).unwrap(),
                IndexedMeta::NeedsVerification(m1.clone())
            );
            assert_eq!(
                snap.list_unverified_hashes(&ck1).unwrap(),
                vec![p("/src/a.txt"), p("/src/sub/b.txt"), p("/src2/c.txt")]
            );
            assert_eq!(
                snap.range_unverified_hashes(&ck1, &p("/src")).unwrap(),
                vec![p("/src/a.txt"), p("/src/sub/b.txt")]
            );
            drop(snap);

            // Clear single path and verify across reopen.
            store.clear_hash_unverified(&ck1, &p("/src/a.txt")).unwrap();
            // Clearing an already-clean path short-circuits cleanly.
            store.clear_hash_unverified(&ck1, &p("/src/a.txt")).unwrap();
        }

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let row = store.get_indexed_meta(&ck1, &p("/src/a.txt")).unwrap();
            assert_eq!(row, IndexedMeta::Cached(m1.clone()));
            assert_eq!(row.cache_hint(), Some(&m1));
            assert!(!row.needs_verification());

            // clear_hash_unverified_prefix clears `/src` subtree without touching `/src2`.
            store.clear_hash_unverified_prefix(&ck1, &p("/src")).unwrap();
            assert_eq!(
                store.list_unverified_hashes(&ck1).unwrap(),
                vec![p("/src2/c.txt")]
            );
            // Prefix with nothing unverified short-circuits cleanly.
            store.clear_hash_unverified_prefix(&ck1, &p("/src")).unwrap();

            // mark_hashes_unverified_multi marks across multiple checkouts atomically.
            store
                .mark_hashes_unverified_multi([
                    (ck1.clone(), p("/src/a.txt")),
                    (ck2.clone(), p("/docs/d.txt")),
                ])
                .unwrap();
            assert_eq!(
                store.list_unverified_hashes(&ck1).unwrap(),
                vec![p("/src/a.txt"), p("/src2/c.txt")]
            );
            assert_eq!(
                store.list_unverified_hashes(&ck2).unwrap(),
                vec![p("/docs/d.txt")]
            );

            // clear_hash_unverified_checkout clears only that checkout.
            store.clear_hash_unverified_checkout(&ck1).unwrap();
            assert!(store.list_unverified_hashes(&ck1).unwrap().is_empty());
            assert_eq!(
                store.list_unverified_hashes(&ck2).unwrap(),
                vec![p("/docs/d.txt")]
            );
            // Clearing an already-clean checkout short-circuits cleanly.
            store.clear_hash_unverified_checkout(&ck1).unwrap();

            // delete_checkout also clears UNVERIFIED_HASHES for that checkout.
            store.delete_checkout(&ck2).unwrap();
            assert!(store.list_unverified_hashes(&ck2).unwrap().is_empty());
        }
    }

    #[test]
    fn open_existing_without_unverified_hashes_table_treats_it_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::master();
        let m1 = meta(7);

        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| batch.put_meta(&ck, &p("/src/a.txt"), &m1))
                .unwrap();
        }

        // Simulate an older DB created before `UNVERIFIED_HASHES` existed.
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            assert!(txn.delete_table(UNVERIFIED_HASHES).unwrap());
            txn.commit().unwrap();
        }

        let store = RedbStorage::open_existing(&db_path).unwrap();
        assert!(!store.is_hash_unverified(&ck, &p("/src/a.txt")).unwrap());
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/a.txt")).unwrap(),
            IndexedMeta::Cached(m1.clone())
        );
        assert_eq!(
            store.get_indexed_meta(&ck, &p("/src/missing.txt")).unwrap(),
            IndexedMeta::Absent
        );
        assert!(store.list_unverified_hashes(&ck).unwrap().is_empty());
        assert!(
            store
                .range_unverified_hashes(&ck, &p("/src"))
                .unwrap()
                .is_empty()
        );

        // Short-circuiting clears must not open a write transaction when nothing is marked.
        store.clear_hash_unverified(&ck, &p("/src/a.txt")).unwrap();
        store.clear_hash_unverified_prefix(&ck, &p("/src")).unwrap();
        store
            .clear_hashes_unverified_batch(
                &ck,
                &[
                    UnverifiedClear::Exact(&p("/src/a.txt")),
                    UnverifiedClear::Prefix(&p("/src")),
                ],
            )
            .unwrap();
        store
            .clear_hashes_unverified_ops(&[
                UnverifiedClearOp::Exact {
                    ck: ck.clone(),
                    path: p("/src/a.txt"),
                },
                UnverifiedClearOp::Prefix {
                    ck: ck.clone(),
                    prefix: p("/src"),
                },
            ])
            .unwrap();
        store.clear_hash_unverified_checkout(&ck).unwrap();
        assert_eq!(store.write_txn_count(), 0);
        drop(store);

        let tables = list_table_names(&db_path);
        assert!(
            !tables.iter().any(|name| name == "unverified_hashes"),
            "short-circuit clear unexpectedly created unverified_hashes table: {tables:?}"
        );
    }

    #[test]
    fn clear_hashes_unverified_batch_and_ops_short_circuit_and_batch_writes() {
        let store = RedbStorage::in_memory().unwrap();
        let ck1 = CheckoutId::new("ck1");
        let ck2 = CheckoutId::new("ck2");

        // Clean store: empty and non-empty batch/ops calls open ZERO write transactions.
        store.reset_write_txn_count();
        store.clear_hashes_unverified_batch(&ck1, &[]).unwrap();
        store
            .clear_hashes_unverified_batch(
                &ck1,
                &[
                    UnverifiedClear::Exact(&p("/src/a.txt")),
                    UnverifiedClear::Prefix(&p("/src/sub")),
                ],
            )
            .unwrap();
        store.clear_hashes_unverified_ops(&[]).unwrap();
        store
            .clear_hashes_unverified_ops(&[
                UnverifiedClearOp::Exact {
                    ck: ck1.clone(),
                    path: p("/src/a.txt"),
                },
                UnverifiedClearOp::Prefix {
                    ck: ck2.clone(),
                    prefix: p("/docs"),
                },
            ])
            .unwrap();
        assert_eq!(store.write_txn_count(), 0);

        // Mark multiple entries under ck1 and clear several in ONE write transaction.
        store
            .mark_hashes_unverified(
                &ck1,
                [
                    &p("/src/a.txt"),
                    &p("/src/sub/b.txt"),
                    &p("/src/sub/c.txt"),
                    &p("/src/keep.txt"),
                    &p("/src2/d.txt"),
                ],
            )
            .unwrap();
        store.reset_write_txn_count();
        store
            .clear_hashes_unverified_batch(
                &ck1,
                &[
                    UnverifiedClear::Exact(&p("/src/a.txt")),
                    UnverifiedClear::Exact(&p("/src/not-marked.txt")),
                    UnverifiedClear::Prefix(&p("/src/sub")),
                ],
            )
            .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert_eq!(
            store.list_unverified_hashes(&ck1).unwrap(),
            vec![p("/src/keep.txt"), p("/src2/d.txt")]
        );

        // Calling the same batch again when already clean opens ZERO write transactions.
        store.reset_write_txn_count();
        store
            .clear_hashes_unverified_batch(
                &ck1,
                &[
                    UnverifiedClear::Exact(&p("/src/a.txt")),
                    UnverifiedClear::Prefix(&p("/src/sub")),
                ],
            )
            .unwrap();
        assert_eq!(store.write_txn_count(), 0);

        // Mark entries across ck1 and ck2, then clear across both in ONE write transaction.
        store
            .mark_hashes_unverified_slice(&[
                (ck2.clone(), p("/docs/x.md")),
                (ck2.clone(), p("/docs/nested/y.md")),
                (ck2.clone(), p("/other/z.md")),
            ])
            .unwrap();
        store.reset_write_txn_count();
        let ops = [
            UnverifiedClearOp::Exact {
                ck: ck1.clone(),
                path: p("/src/keep.txt"),
            },
            UnverifiedClearOp::Prefix {
                ck: ck1.clone(),
                prefix: p("/src2"),
            },
            UnverifiedClearOp::Prefix {
                ck: ck2.clone(),
                prefix: p("/docs"),
            },
        ];
        store.clear_hashes_unverified_ops(&ops).unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(store.list_unverified_hashes(&ck1).unwrap().is_empty());
        assert_eq!(
            store.list_unverified_hashes(&ck2).unwrap(),
            vec![p("/other/z.md")]
        );

        // Repeating the same multi-checkout clear when already clean opens ZERO write transactions.
        store.reset_write_txn_count();
        store.clear_hashes_unverified_ops(&ops).unwrap();
        assert_eq!(store.write_txn_count(), 0);
        assert_eq!(
            store.list_unverified_hashes(&ck2).unwrap(),
            vec![p("/other/z.md")]
        );
    }

    #[test]
    fn verification_batch_preserves_uncommitted_ops_and_clears_only_on_success() {
        let store = RedbStorage::in_memory().unwrap();
        let ck1 = CheckoutId::new("ck1");
        let ck2 = CheckoutId::new("ck2");

        // Verify range_meta_calls counter tracks both RedbStorage::range_meta and RedbReadTxn::range_meta.
        store.reset_range_meta_calls();
        assert_eq!(store.range_meta_calls(), 0);
        let _ = store.range_meta(&ck1, &p("/src")).unwrap();
        assert_eq!(store.range_meta_calls(), 1);
        {
            let read_txn = store.begin_read().unwrap();
            let _ = read_txn.range_meta(&ck1, &p("/src")).unwrap();
        }
        assert_eq!(store.range_meta_calls(), 2);
        store.reset_range_meta_calls();
        assert_eq!(store.range_meta_calls(), 0);

        // 1. Clean store: zero-write short-circuit on empty and clean clears.
        let mut batch = VerificationBatch::default();
        assert!(!batch.has_marks());
        assert!(!batch.has_clears());
        assert_eq!(batch.marks_len(), 0);
        assert_eq!(batch.clears_len(), 0);

        store.reset_write_txn_count();
        batch.commit_marks(&store).unwrap();
        batch.commit_clears(&store).unwrap();
        assert_eq!(store.write_txn_count(), 0);

        batch.clear_exact(ck1.clone(), p("/src/clean.txt"));
        batch.clear_prefix(ck1.clone(), p("/src/clean_dir"));
        batch.clear_for_meta(ck2.clone(), p("/docs/dir"), true);
        batch.clear_for_meta(ck2.clone(), p("/docs/file"), false);
        assert!(batch.has_clears());
        assert_eq!(batch.clears_len(), 4);
        batch.commit_clears(&store).unwrap();
        assert_eq!(store.write_txn_count(), 0);
        assert!(!batch.has_clears());
        assert_eq!(batch.clears_len(), 0);

        // 2. Marking cancels conflicting pending exact and prefix clears in the same batch,
        //    and uncommitted entries stay buffered until commit returns Ok(()).
        batch.clear_exact(ck1.clone(), p("/src/a.txt"));
        batch.clear_prefix(ck1.clone(), p("/src/dir"));
        batch.clear_exact(ck1.clone(), p("/src/unrelated.txt"));
        batch.mark(ck1.clone(), p("/src/a.txt"));
        batch.mark(ck1.clone(), p("/src/dir/child.txt"));
        batch.extend_marks([
            (ck1.clone(), p("/src/keep.txt")),
            (ck2.clone(), p("/docs/sub/d.txt")),
            (ck2.clone(), p("/docs/other.txt")),
        ]);
        assert!(batch.has_marks());
        assert_eq!(batch.marks_len(), 5);
        // Only the unrelated clear survives after conflicting exact/prefix clears are cancelled.
        assert!(batch.has_clears());
        assert_eq!(batch.clears_len(), 1);
        // Nothing persisted before commit_marks runs.
        assert!(store.list_unverified_hashes(&ck1).unwrap().is_empty());
        assert!(store.list_unverified_hashes(&ck2).unwrap().is_empty());

        // Committing marks uses ONE write txn and clears only marks, leaving pending clears intact.
        store.reset_write_txn_count();
        batch.commit_marks(&store).unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(!batch.has_marks());
        assert_eq!(batch.marks_len(), 0);
        assert!(batch.has_clears());
        assert_eq!(batch.clears_len(), 1);
        assert_eq!(
            store.list_unverified_hashes(&ck1).unwrap(),
            vec![p("/src/a.txt"), p("/src/dir/child.txt"), p("/src/keep.txt")]
        );
        assert_eq!(
            store.list_unverified_hashes(&ck2).unwrap(),
            vec![p("/docs/other.txt"), p("/docs/sub/d.txt")]
        );

        // 3. Single-write batch clear with clear_for_meta(is_dir=true -> Exact, is_dir=false -> Prefix).
        //    First verify clear_for_meta(dir, true) does NOT clear descendants under /docs/sub.
        batch.clear_for_meta(ck2.clone(), p("/docs"), true);
        batch.clear_for_meta(ck1.clone(), p("/src/dir"), false);
        batch.clear_exact(ck1.clone(), p("/src/a.txt"));
        assert_eq!(batch.clears_len(), 4);

        store.reset_write_txn_count();
        batch.commit_clears(&store).unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(!batch.has_clears());
        assert_eq!(batch.clears_len(), 0);
        assert_eq!(
            store.list_unverified_hashes(&ck1).unwrap(),
            vec![p("/src/keep.txt")]
        );
        // Exact clear on `/docs` must leave `/docs/other.txt` and `/docs/sub/d.txt` marked.
        assert_eq!(
            store.list_unverified_hashes(&ck2).unwrap(),
            vec![p("/docs/other.txt"), p("/docs/sub/d.txt")]
        );

        // Prefix clear on `/docs` clears both `/docs/other.txt` and `/docs/sub/d.txt` in 1 txn.
        batch.clear_for_meta(ck2.clone(), p("/docs"), false);
        store.reset_write_txn_count();
        batch.commit_clears(&store).unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(store.list_unverified_hashes(&ck2).unwrap().is_empty());
    }

    #[test]
    fn verification_scopes_deduplicate_and_subsume_overlapping_prefixes() {
        let store = RedbStorage::in_memory().unwrap();
        let ck1 = CheckoutId::new("ck1");
        let ck2 = CheckoutId::new("ck2");

        // 1. Empty scopes short-circuit with 0 read scans and 0 write txns.
        let empty = VerificationScopes::default();
        assert!(empty.is_empty());
        store.reset_range_meta_calls();
        store.reset_write_txn_count();
        let empty_receipt = empty
            .persist_for_checkout(&store, &ck1, VerificationPolicy::for_root(CanonicalPath::root()))
            .unwrap();
        assert_eq!(store.range_meta_calls(), 0);
        assert_eq!(store.write_txn_count(), 0);
        assert!(!empty_receipt.covers_entry(&ck1, &p("/src/a")));
        assert!(!empty_receipt.covers_subtree(&ck1, &p("/src")));
        assert!(empty_receipt.newly_marked().is_empty());

        // 2. Normalization: duplicate exacts, duplicate subtrees, parent subsuming
        //    children/entries, child ignored under existing parent, and sibling
        //    isolation around '/' (0x2F) vs '-', '.', '0', '2'.
        let mut scopes = VerificationScopes::default();
        scopes.add_entry(p("/src/a/f1"));
        scopes.add_entry(p("/src/a/f1")); // duplicate exact
        scopes.add_entry(p("/src/a/sub/f2"));
        scopes.add_entry(p("/src/a"));
        scopes.add_entry(p("/src/other"));
        scopes.add_entry(p("/src-dash/f"));
        scopes.add_entry(p("/src.dot/f"));
        scopes.add_entry(p("/src2/f"));
        scopes.add_subtree(p("/src/a/sub"));
        scopes.add_subtree(p("/src/a/sub/deep")); // ignored under /src/a/sub
        scopes.add_subtree(p("/src/a/sub")); // duplicate subtree
        scopes.add_subtree(p("/src2/sub"));
        assert!(scopes.subtrees().contains(&p("/src/a/sub")));
        assert!(!scopes.subtrees().contains(&p("/src/a/sub/deep")));
        assert!(!scopes.entries().contains(&p("/src/a/sub/f2")));

        // Broad parent `/src/a` subsumes `/src/a/sub` and exact `/src/a`, `/src/a/f1`,
        // while leaving siblings `/src/other`, `/src-dash/f`, `/src.dot/f`, `/src2/f`, `/src2/sub`.
        scopes.add_subtree(p("/src/a"));
        assert_eq!(
            scopes.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src/a"), p("/src2/sub")]
        );
        assert_eq!(
            scopes.entries().iter().cloned().collect::<Vec<_>>(),
            vec![
                p("/src-dash/f"),
                p("/src.dot/f"),
                p("/src/other"),
                p("/src2/f"),
            ]
        );

        // Child subtree and entry under already-covered `/src/a` are ignored.
        scopes.add_subtree(p("/src/a/nested"));
        scopes.add_entry(p("/src/a/nested/leaf"));
        assert_eq!(scopes.subtrees().len(), 2);
        assert_eq!(scopes.entries().len(), 4);

        // Sibling `/src` covers `/src/a` and `/src/other`, NOT `/src-dash`, `/src.dot`, or `/src2`.
        let mut sibling_scopes = scopes.clone();
        sibling_scopes.add_subtree(p("/src"));
        assert_eq!(
            sibling_scopes.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src"), p("/src2/sub")]
        );
        assert_eq!(
            sibling_scopes.entries().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src-dash/f"), p("/src.dot/f"), p("/src2/f")]
        );
        assert!(sibling_scopes.covers_subtree(&p("/src")));
        assert!(sibling_scopes.covers_subtree(&p("/src/a")));
        assert!(sibling_scopes.covers_entry(&p("/src/other")));
        assert!(!sibling_scopes.covers_subtree(&p("/src2")));
        assert!(!sibling_scopes.covers_entry(&p("/src2/unlisted")));
        assert!(!sibling_scopes.covers_subtree(&p("/src-dash")));
        assert!(!sibling_scopes.covers_subtree(&p("/src.dot")));

        // Root `/` subsumes every subtree and exact entry.
        let mut root_scopes = sibling_scopes.clone();
        root_scopes.add_subtree(CanonicalPath::root());
        assert_eq!(
            root_scopes.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![CanonicalPath::root()]
        );
        assert!(root_scopes.entries().is_empty());
        assert!(root_scopes.covers_subtree(&p("/anything/deep")));
        assert!(root_scopes.covers_entry(&p("/anything/deep/file")));

        // 3. End-to-end `persist_for_checkout` + `VerificationReceipt` semantics.
        let dir_meta = FileMetadata::directory(0, 0o040755);
        let file_meta = |b: u8| FileMetadata::file(4, 1, 0o100644, ContentHash::from_bytes([b; 32]));
        let link_meta = FileMetadata::symlink(4, 1, 0o120777, ContentHash::from_bytes([9; 32]));
        store
            .write_batch(|batch| {
                batch.put_meta(&ck1, &p("/src/a"), &dir_meta)?;
                batch.put_meta(&ck1, &p("/src/a/f1"), &file_meta(1))?;
                batch.put_meta(&ck1, &p("/src/a/already"), &file_meta(2))?;
                batch.put_meta(&ck1, &p("/src/a/link"), &link_meta)?;
                batch.put_meta(&ck1, &p("/src/a/filtered"), &file_meta(3))?;
                batch.put_meta(&ck1, &p("/src/a/sub"), &dir_meta)?;
                batch.put_meta(&ck1, &p("/src/a/sub/f2"), &file_meta(4))?;
                batch.put_meta(&ck1, &p("/src/other"), &file_meta(5))?;
                batch.put_meta(&ck1, &p("/src/other_dir"), &dir_meta)?;
                batch.put_meta(&ck1, &p("/src2/sub"), &dir_meta)?;
                batch.put_meta(&ck1, &p("/src2/sub/f3"), &file_meta(6))?;
                // Another checkout must stay isolated.
                batch.put_meta(&ck2, &p("/src/a/f1"), &file_meta(7))?;
                // Pre-mark `/src/a/already` so it is NOT counted in `newly_marked`.
                batch.mark_hash_unverified(&ck1, &p("/src/a/already"))?;
                Ok(())
            })
            .unwrap();

        scopes.add_entry(p("/src/other_dir"));
        scopes.add_entry(p("/src/absent"));
        store.reset_range_meta_calls();
        store.reset_write_txn_count();
        let mut policy = VerificationPolicy::for_root(CanonicalPath::root());
        policy.exclude_prefix(p("/src/a/filtered"));
        let receipt = scopes
            .persist_for_checkout(&store, &ck1, policy.clone())
            .unwrap();

        // Exactly 2 minimal subtrees (`/src/a` and `/src2/sub`) => 2 range_meta calls, 1 write txn.
        assert_eq!(store.range_meta_calls(), 2);
        assert_eq!(store.write_txn_count(), 1);

        // Receipt coverage checks checkout identity, policy exclusions, and subtree/entry boundaries.
        // `/src/a` overlaps excluded `/src/a/filtered`, so `covers_subtree("/src/a")` is false,
        // while unaffected descendant subtrees like `/src/a/sub` and `/src2/sub` are covered.
        assert!(!receipt.covers_subtree(&ck1, &p("/src/a")));
        assert!(receipt.covers_subtree(&ck1, &p("/src/a/sub")));
        assert!(receipt.covers_subtree(&ck1, &p("/src2/sub")));
        assert!(receipt.covers_entry(&ck1, &p("/src/a/f1")));
        assert!(!receipt.covers_entry(&ck1, &p("/src/a/filtered")));
        assert!(receipt.covers_entry(&ck1, &p("/src/other")));
        assert!(!receipt.covers_subtree(&ck1, &p("/src/other")));
        assert!(!receipt.covers_subtree(&ck2, &p("/src/a/sub")));
        assert!(!receipt.covers_entry(&ck2, &p("/src/other")));
        assert!(!receipt.covers_subtree(&ck1, &p("/src")));
        assert!(!receipt.covers_subtree(&ck1, &p("/src2")));

        // Only newly marked regular files permitted by `policy` appear in `newly_marked`.
        let expected_newly: HashSet<CanonicalPath> = [
            p("/src/a/f1"),
            p("/src/a/sub/f2"),
            p("/src/other"),
            p("/src2/sub/f3"),
        ]
        .into_iter()
        .collect();
        assert_eq!(receipt.newly_marked(), &expected_newly);
        assert!(receipt.was_newly_marked(&p("/src/a/f1")));
        assert!(receipt.was_newly_marked(&p("/src/other")));
        assert!(!receipt.was_newly_marked(&p("/src/a/already")));
        assert!(!receipt.was_newly_marked(&p("/src/a/link")));
        assert!(!receipt.was_newly_marked(&p("/src/a/filtered")));
        assert!(!receipt.was_newly_marked(&p("/src/a")));
        assert!(!receipt.was_newly_marked(&p("/src/other_dir")));
        assert!(!receipt.was_newly_marked(&p("/src/absent")));

        assert_eq!(
            store.list_unverified_hashes(&ck1).unwrap(),
            vec![
                p("/src/a/already"),
                p("/src/a/f1"),
                p("/src/a/sub/f2"),
                p("/src/other"),
                p("/src2/sub/f3"),
            ]
        );
        assert!(store.list_unverified_hashes(&ck2).unwrap().is_empty());

        // Re-persisting the same scopes opens 0 write txns and reports empty `newly_marked`.
        store.reset_range_meta_calls();
        store.reset_write_txn_count();
        let second_receipt = scopes
            .persist_for_checkout(&store, &ck1, policy)
            .unwrap();
        assert_eq!(store.range_meta_calls(), 2);
        assert_eq!(store.write_txn_count(), 0);
        assert!(second_receipt.newly_marked().is_empty());
        assert!(!second_receipt.covers_subtree(&ck1, &p("/src/a")));
        assert!(second_receipt.covers_subtree(&ck1, &p("/src/a/sub")));
        assert!(second_receipt.covers_entry(&ck1, &p("/src/other")));

        // Transaction-minted receipts via `write_batch_with_receipts` + `certify_subtree`
        // respect checkout identity, policy bounds, and only mint on commit.
        let err = store.write_batch_with_receipts(|batch| {
            batch.certify_subtree(
                ck1.clone(),
                p("/src/aborted"),
                VerificationPolicy::for_root(p("/src")),
            );
            Err::<(), _>(RedbStoreError::BadHash)
        });
        assert!(err.is_err());

        let ((), receipts) = store
            .write_batch_with_receipts(|batch| {
                batch.certify_subtree(
                    ck1.clone(),
                    p("/src/moved"),
                    VerificationPolicy::for_root(p("/src")),
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(receipts.len(), 1);
        let atomic_sub = &receipts[0];
        assert!(atomic_sub.covers_subtree(&ck1, &p("/src/moved")));
        assert!(atomic_sub.covers_subtree(&ck1, &p("/src/moved/sub")));
        assert!(atomic_sub.covers_entry(&ck1, &p("/src/moved/f")));
        assert!(!atomic_sub.covers_subtree(&ck2, &p("/src/moved")));
    }

    #[test]
    fn verification_receipt_never_certifies_excluded_or_reserved_paths() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck");
        let dir_meta = FileMetadata::directory(0, 0o040755);
        let file_meta = |b: u8| FileMetadata::file(4, 1, 0o100644, ContentHash::from_bytes([b; 32]));

        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/src"), &dir_meta)?;
                batch.put_meta(&ck, &p("/src/rec"), &dir_meta)?;
                batch.put_meta(&ck, &p("/src/rec/x"), &file_meta(1))?;
                batch.put_meta(&ck, &p("/src/other"), &dir_meta)?;
                batch.put_meta(&ck, &p("/src/other/x"), &file_meta(2))?;
                batch.put_meta(&ck, &p("/.arborsync-tmp"), &dir_meta)?;
                batch.put_meta(&ck, &p("/.arborsync-tmp/staged"), &file_meta(3))?;
                batch.put_meta(&ck, &p("/.arborsync-conflicts/c"), &file_meta(4))?;
                Ok(())
            })
            .unwrap();

        let mut policy = VerificationPolicy::for_root(CanonicalPath::root());
        policy.exclude_prefix(p("/src/rec"));

        let mut scopes = VerificationScopes::default();
        scopes.add_subtree(CanonicalPath::root());

        let receipt = scopes.persist_for_checkout(&store, &ck, policy).unwrap();

        assert!(!receipt.covers_entry(&ck, &p("/src/rec/x")));
        assert!(!receipt.covers_subtree(&ck, &p("/src/rec")));
        assert!(!receipt.covers_subtree(&ck, &p("/src")));
        assert!(!receipt.covers_subtree(&ck, &CanonicalPath::root()));
        assert!(!receipt.covers_entry(&ck, &p("/.arborsync-tmp")));
        assert!(!receipt.covers_entry(&ck, &p("/.arborsync-tmp/staged")));
        assert!(!receipt.covers_subtree(&ck, &p("/.arborsync-tmp")));
        assert!(!receipt.covers_entry(&ck, &p("/.arborsync-conflicts/c")));
        assert!(receipt.covers_subtree(&ck, &p("/src/other")));
        assert!(receipt.covers_entry(&ck, &p("/src/other/x")));

        assert!(!store.is_hash_unverified(&ck, &p("/src/rec/x")).unwrap());
        assert!(
            !store
                .is_hash_unverified(&ck, &p("/.arborsync-tmp/staged"))
                .unwrap()
        );
        assert!(
            !store
                .is_hash_unverified(&ck, &p("/.arborsync-conflicts/c"))
                .unwrap()
        );
        assert!(store.is_hash_unverified(&ck, &p("/src/other/x")).unwrap());

        // Checkout-scoped root also rejects reserved entries directly under that root
        // and paths outside that root.
        let mut scoped_policy = VerificationPolicy::for_root(p("/src"));
        scoped_policy.exclude_prefix(p("/src/rec"));
        assert!(!scoped_policy.allows_entry(&p("/src/.arborsync-tmp/x")));
        assert!(!scoped_policy.allows_subtree(&p("/src/.arborsync-tmp")));
        assert!(!scoped_policy.allows_entry(&p("/outside/x")));
        assert!(!scoped_policy.allows_subtree(&p("/src")));
        assert!(scoped_policy.allows_subtree(&p("/src/other")));
        assert!(scoped_policy.allows_entry(&p("/src/other/x")));
        assert!(scoped_policy.allows_entry(&p("/src/other/.arborsync-tmp")));
    }

    #[test]
    fn decode_bincode_rejects_trailing_bytes() {
        let path = p("/src/hello.txt");
        let mut encoded = encode_bincode(&path).unwrap();
        assert_eq!(decode_bincode::<CanonicalPath>(&encoded).unwrap(), path);

        encoded.push(0xAA);
        let err = decode_bincode::<CanonicalPath>(&encoded).unwrap_err();
        assert!(
            matches!(err, RedbStoreError::Bincode(ref msg) if msg.contains("trailing bytes")),
            "expected trailing-bytes Bincode error, got {err:?}"
        );
    }

    #[test]
    fn pending_rename_leaf_and_subtree_enforce_invariants() {
        let f1 = meta(1);
        let f2 = meta(2);
        let d = FileMetadata::directory(10, 0o040755);
        let file_ev = RenameEvidence::from_metadata(&f1);
        let f1_payload = ImmutableRenamePayload::new(f1.clone());
        let f2_payload = ImmutableRenamePayload::new(f2.clone());
        let dir_payload = ImmutableRenamePayload::new(d.clone());
        let pos = JournalPosition::new(7, 1).unwrap();
        let op = OperationId::from_position(pos);

        assert_eq!(file_ev.kind(), EntryKind::File);
        assert_eq!(file_ev.content_hash(), f1.content_hash());
        assert!(file_ev.matches_live(&f1));
        assert!(!file_ev.matches_live(&f2));
        assert!(!file_ev.matches_live(&d));
        assert_eq!(f1_payload.to_wire_metadata(), f1);
        assert_eq!(f1_payload.expected_to_node(), file_node(&f1));
        assert_eq!(f1_payload.evidence(), file_ev);

        // Zero JournalPosition and all-zero OperationId::Legacy are unrepresentable.
        assert!(JournalPosition::new(0, 1).is_none());
        assert!(JournalPosition::new(1, 0).is_none());
        assert!(OperationId::legacy([0; 16]).is_none());

        let dir_root_spec = PendingDeleteSpec::new(
            p("/src/old_dir"),
            DurableDeleteBasis::Directory {
                basis: file_node(&d),
                mode: 0o040755,
                retried: false,
            },
        );

        // Overlapping / equal paths rejected for both Leaf and Subtree, and via stored DTO.
        for (from, to) in [
            (p("/src/a"), p("/src/a")),
            (p("/src/dir"), p("/src/dir/sub")),
            (p("/src/dir/sub"), p("/src/dir")),
        ] {
            assert!(
                PendingRename::leaf(
                    pos,
                    from.clone(),
                    to.clone(),
                    file_node(&f1),
                    f1_payload.clone(),
                )
                .is_none(),
                "expected None for invalid leaf rename {from:?} -> {to:?}"
            );
            let bad_root_spec = PendingDeleteSpec::new(
                from.clone(),
                DurableDeleteBasis::Directory {
                    basis: file_node(&d),
                    mode: 0o040755,
                    retried: false,
                },
            );
            assert!(
                PendingRename::subtree(
                    pos,
                    from.clone(),
                    to.clone(),
                    file_node(&d),
                    0o040755,
                    dir_payload.clone(),
                    vec![bad_root_spec],
                )
                .is_none(),
                "expected None for invalid dir rename {from:?} -> {to:?}"
            );

            // Corrupt ASPO v4 envelope with overlapping paths must fail decode.
            let bad_dto = StoredPendingOutboundV4::LeafRename(StoredLeafRenameV4 {
                identity: op,
                position: pos,
                from,
                to,
                from_basis: file_node(&f1),
                to_payload: f1_payload.clone(),
            });
            let mut raw = Vec::new();
            raw.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
            raw.extend_from_slice(&PENDING_OUTBOUND_SCHEMA_VERSION.to_le_bytes());
            raw.extend_from_slice(&encode_bincode(&bad_dto).unwrap());
            assert!(decode_pending_outbound(&raw).is_err());
        }

        // Dir payload rejected in LeafRename; non-Dir payload rejected in DirectoryRename.
        assert!(
            PendingRename::leaf(
                pos,
                p("/src/old"),
                p("/src/new"),
                file_node(&d),
                dir_payload.clone(),
            )
            .is_none()
        );
        assert!(
            PendingRename::subtree(
                pos,
                p("/src/old_dir"),
                p("/src/new_dir"),
                file_node(&f1),
                0o040755,
                f1_payload.clone(),
                vec![PendingDeleteSpec::new(
                    p("/src/old_dir"),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&f1),
                        mode: 0o040755,
                        retried: false,
                    }
                )],
            )
            .is_none()
        );
        assert!(
            PendingRename::subtree_incomplete(
                pos,
                p("/src/old_dir"),
                p("/src/new_dir"),
                file_node(&f1),
                0o040755,
                f1_payload.clone(),
            )
            .is_none()
        );

        // Missing or mismatched `from` entry in DirectoryRename.source_deletes rejected.
        let child_spec = PendingDeleteSpec::new(
            p("/src/old_dir/sub/f.txt"),
            DurableDeleteBasis::Leaf(file_node(&f1)),
        );
        let sub_dir_spec = PendingDeleteSpec::new(
            p("/src/old_dir/sub"),
            DurableDeleteBasis::Directory {
                basis: file_node(&d),
                mode: 0o040755,
                retried: false,
            },
        );
        assert!(
            PendingRename::subtree(
                pos,
                p("/src/old_dir"),
                p("/src/new_dir"),
                file_node(&d),
                0o040755,
                dir_payload.clone(),
                vec![child_spec.clone(), sub_dir_spec.clone()],
            )
            .is_none(),
            "missing root `from` entry must be rejected"
        );
        assert!(
            PendingRename::subtree(
                pos,
                p("/src/old_dir"),
                p("/src/new_dir"),
                file_node(&d),
                0o040755,
                dir_payload.clone(),
                vec![PendingDeleteSpec::new(
                    p("/src/old_dir"),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040700,
                        retried: false,
                    }
                )],
            )
            .is_none(),
            "mismatched root mode must be rejected"
        );
        assert!(
            PendingRename::subtree(
                pos,
                p("/src/old_dir"),
                p("/src/new_dir"),
                file_node(&d),
                0o040755,
                dir_payload.clone(),
                vec![PendingDeleteSpec::new(
                    p("/src/old_dir"),
                    DurableDeleteBasis::Leaf(file_node(&d))
                )],
            )
            .is_none(),
            "non-directory root basis must be rejected"
        );

        // Valid LeafRename round-trips through ASPO v4 and builds Complete leaf fallback.
        let file_rename = PendingRename::leaf(
            pos,
            p("/src/old"),
            p("/src/new"),
            file_node(&f1),
            f2_payload.clone(),
        )
        .unwrap();
        assert_eq!(file_rename.op_id(), op);
        assert_eq!(file_rename.position(), pos);
        assert_eq!(file_rename.from_dir_mode(), None);
        assert_eq!(file_rename.to_payload(), &f2_payload);
        assert_eq!(file_rename.expected_to_node(), file_node(&f2));
        assert_eq!(
            file_rename.fallback(),
            SubtreeFallback::Complete(vec![PendingDeleteSpec::new(
                p("/src/old"),
                DurableDeleteBasis::Leaf(file_node(&f1)),
            )])
        );
        let encoded_leaf =
            encode_pending_outbound(&DurableOutboundOp::Rename(file_rename.clone())).unwrap();
        assert_eq!(
            decode_pending_outbound(&encoded_leaf).unwrap(),
            DurableOutboundOp::Rename(file_rename)
        );

        // Valid DirectoryRename filters unrelated paths, deduplicates, sorts deepest-first,
        // round-trips through ASPO v4, and supports one-shot retry_with_basis.
        let unrelated_spec = PendingDeleteSpec::new(
            p("/src/other/file"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        );
        let dir_rename = PendingRename::subtree(
            pos,
            p("/src/old_dir"),
            p("/src/new_dir"),
            file_node(&d),
            0o040755,
            dir_payload.clone(),
            vec![
                dir_root_spec.clone(),
                unrelated_spec,
                sub_dir_spec.clone(),
                child_spec.clone(),
                child_spec.clone(),
            ],
        )
        .unwrap();
        assert_eq!(dir_rename.from_dir_mode(), Some(0o040755));
        assert_eq!(dir_rename.expected_to_node(), file_node(&d));
        assert!(!dir_rename.retried());
        let expected_fallback =
            SubtreeFallback::Complete(vec![child_spec, sub_dir_spec, dir_root_spec]);
        assert_eq!(dir_rename.fallback(), expected_fallback);
        let encoded_dir =
            encode_pending_outbound(&DurableOutboundOp::Rename(dir_rename.clone())).unwrap();
        assert_eq!(
            decode_pending_outbound(&encoded_dir).unwrap(),
            DurableOutboundOp::Rename(dir_rename.clone())
        );
        let retry_pos = JournalPosition::new(7, 2).unwrap();
        let new_basis = file_node(&FileMetadata::directory(99, 0o040755));
        let retried = dir_rename.retry_with_basis(retry_pos, new_basis).unwrap();
        assert!(retried.retried());
        assert_eq!(retried.position(), retry_pos);
        assert_eq!(retried.op_id(), OperationId::Positioned(retry_pos));
        assert_eq!(retried.from_basis(), new_basis);
        assert!(retried.retry_with_basis(JournalPosition::new(7, 3).unwrap(), new_basis).is_none());

        // Migrated incomplete DirectoryRename round-trips through ASPO v4 as RequiresReconciliation.
        let incomplete_dir = PendingRename::subtree_incomplete(
            pos,
            p("/src/old_dir"),
            p("/src/new_dir"),
            file_node(&d),
            0o040755,
            dir_payload,
        )
        .unwrap();
        assert_eq!(
            incomplete_dir.fallback(),
            SubtreeFallback::RequiresReconciliation
        );
        let encoded_incomplete =
            encode_pending_outbound(&DurableOutboundOp::Rename(incomplete_dir.clone())).unwrap();
        assert_eq!(
            decode_pending_outbound(&encoded_incomplete).unwrap(),
            DurableOutboundOp::Rename(incomplete_dir)
        );
    }

    #[test]
    fn migrate_legacy_grouped_pending_outbound_v1_expands_deletes_and_converts_renames() {
        #[derive(Serialize)]
        enum LegacyBasis {
            Leaf(FileNode),
            Directory { basis: FileNode, mode: u32 },
        }
        #[derive(Serialize)]
        struct LegacyEntry {
            path: CanonicalPath,
            basis: LegacyBasis,
        }
        #[derive(Serialize)]
        enum LegacyGrouped {
            Delete {
                root: CanonicalPath,
                entries: Vec<LegacyEntry>,
            },
            Rename {
                from: CanonicalPath,
                to: CanonicalPath,
                from_basis: FileNode,
                from_dir_mode: Option<u32>,
                to_new: FileMetadata,
            },
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);
        let f3 = meta(3);
        let d = FileMetadata::directory(10, 0o040755);

        // Initialize DB first, seed destination-side META & LAST_SYNCED for the moved dir,
        // then inject raw `40e65e6` grouped rows and clear `pending_outbound_schema_version`.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &p("/src/new_dir"), &d)?;
                    batch.put_meta(&ck, &p("/src/new_dir/nested.txt"), &f3)?;
                    batch.put_last_synced(
                        &ck,
                        &p("/src/new_dir/nested.txt"),
                        file_node(&f3),
                        Some(f3.content_hash()),
                    )
                })
                .unwrap();
        }
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut schema = txn.open_table(SCHEMA_META).unwrap();
                schema.remove(SCHEMA_PENDING_OUTBOUND_VERSION_KEY).unwrap();
            }
            {
                let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
                let grouped_del = LegacyGrouped::Delete {
                    root: p("/src/del_dir"),
                    entries: vec![
                        LegacyEntry {
                            path: p("/src/del_dir/a.txt"),
                            basis: LegacyBasis::Leaf(file_node(&f1)),
                        },
                        LegacyEntry {
                            path: p("/src/del_dir"),
                            basis: LegacyBasis::Directory {
                                basis: file_node(&d),
                                mode: 0o040755,
                            },
                        },
                    ],
                };
                let leaf_ren = LegacyGrouped::Rename {
                    from: p("/src/old_file"),
                    to: p("/src/new_file"),
                    from_basis: file_node(&f1),
                    from_dir_mode: None,
                    to_new: f2.clone(),
                };
                let dir_ren = LegacyGrouped::Rename {
                    from: p("/src/old_dir"),
                    to: p("/src/new_dir"),
                    from_basis: file_node(&d),
                    from_dir_mode: Some(0o040755),
                    to_new: d.clone(),
                };
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/del_dir"),
                    &encode_bincode(&grouped_del).unwrap(),
                )
                .unwrap();
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/old_file"),
                    &encode_bincode(&leaf_ren).unwrap(),
                )
                .unwrap();
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/old_dir"),
                    &encode_bincode(&dir_ren).unwrap(),
                )
                .unwrap();
            }
            txn.commit().unwrap();
        }

        // First reopen via `RedbStorage::open` migrates atomically in 1 write txn.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            assert_eq!(store.last_open_write_txns(), 1);

            let (generation, next_seq) = store.outbound_op_seq(&ck).unwrap().expect("op seq seeded");
            assert_ne!(generation, 0);
            assert_eq!(next_seq, 5);
            assert_eq!(
                store.checkout_op_watermark(&ck).unwrap(),
                CheckoutWatermark {
                    generation,
                    settled_seq: 0,
                    legacy_ops_settled: true,
                }
            );

            match store.get_pending_outbound(&ck, &p("/src/del_dir")).unwrap() {
                Some(DurableOutboundOp::Delete(del)) => {
                    assert_eq!(del.position().generation_u64(), generation);
                    assert_eq!(del.op_id(), OperationId::Positioned(del.position()));
                    assert_eq!(del.path(), &p("/src/del_dir"));
                    assert_eq!(
                        del.basis(),
                        DurableDeleteBasis::Directory {
                            basis: file_node(&d),
                            mode: 0o040755,
                            retried: false,
                        }
                    );
                }
                other => panic!("expected migrated dir delete, got {other:?}"),
            }
            match store
                .get_pending_outbound(&ck, &p("/src/del_dir/a.txt"))
                .unwrap()
            {
                Some(DurableOutboundOp::Delete(del)) => {
                    assert_eq!(del.position().generation_u64(), generation);
                    assert_eq!(del.path(), &p("/src/del_dir/a.txt"));
                    assert_eq!(del.basis(), DurableDeleteBasis::Leaf(file_node(&f1)));
                }
                other => panic!("expected expanded child delete, got {other:?}"),
            }
            match store
                .get_pending_outbound(&ck, &p("/src/old_file"))
                .unwrap()
            {
                Some(DurableOutboundOp::Rename(PendingRename::Leaf(leaf))) => {
                    assert_eq!(leaf.position().generation_u64(), generation);
                    assert_eq!(leaf.from(), &p("/src/old_file"));
                    assert_eq!(leaf.to(), &p("/src/new_file"));
                    assert_eq!(leaf.from_basis(), file_node(&f1));
                    assert_eq!(leaf.to_payload().to_wire_metadata(), f2);
                    assert_eq!(leaf.expected_to_node(), file_node(&f2));
                    assert_eq!(leaf.evidence(), RenameEvidence::from_metadata(&f2));
                }
                other => panic!("expected migrated LeafRename, got {other:?}"),
            }
            match store.get_pending_outbound(&ck, &p("/src/old_dir")).unwrap() {
                Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                    assert_eq!(sub.position().generation_u64(), generation);
                    assert_eq!(sub.from(), &p("/src/old_dir"));
                    assert_eq!(sub.to(), &p("/src/new_dir"));
                    assert_eq!(sub.from_basis(), file_node(&d));
                    assert_eq!(sub.from_dir_mode(), 0o040755);
                    assert_eq!(sub.to_payload().to_wire_metadata(), d);
                    assert_eq!(sub.expected_to_node(), file_node(&d));
                    assert_eq!(
                        sub.fallback(),
                        &SubtreeFallback::Complete(vec![
                            PendingDeleteSpec::new(
                                p("/src/old_dir/nested.txt"),
                                DurableDeleteBasis::Leaf(file_node(&f3)),
                            ),
                            PendingDeleteSpec::new(
                                p("/src/old_dir"),
                                DurableDeleteBasis::Directory {
                                    basis: file_node(&d),
                                    mode: 0o040755,
                                    retried: false,
                                },
                            ),
                        ])
                    );
                }
                other => panic!("expected migrated DirectoryRename, got {other:?}"),
            }
        }

        // Verify `SCHEMA_META` now records `pending_outbound_schema_version == 4`
        // and all `PENDING_OUTBOUND` rows start with `ASPO` + u16le(4).
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_read().unwrap();
            let schema = txn.open_table(SCHEMA_META).unwrap();
            let ver = decode_schema_version(
                schema
                    .get(SCHEMA_PENDING_OUTBOUND_VERSION_KEY)
                    .unwrap()
                    .unwrap()
                    .value(),
            )
            .unwrap();
            assert_eq!(ver, PENDING_OUTBOUND_SCHEMA_VERSION);
            let pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            for row in pending.iter().unwrap() {
                let (_, val) = row.unwrap();
                assert!(val.value().starts_with(&PENDING_OUTBOUND_MAGIC));
                assert_eq!(
                    u16::from_le_bytes([val.value()[4], val.value()[5]]),
                    PENDING_OUTBOUND_SCHEMA_VERSION
                );
            }
        }

        // Subsequent reopen executes ZERO write transactions.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_write_txns(), 0);
        assert_eq!(reopened.list_pending_outbound(&ck).unwrap().len(), 4);
    }

    #[test]
    fn migrate_legacy_unversioned_individual_pending_outbound_upgrades_to_v4() {
        #[derive(Serialize)]
        enum LegacyBasis {
            Leaf(FileNode),
            #[allow(dead_code)]
            Directory { basis: FileNode, mode: u32 },
        }
        #[derive(Serialize)]
        struct LegacyDel {
            path: CanonicalPath,
            basis: LegacyBasis,
        }
        #[derive(Serialize)]
        struct LegacyRen {
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: Option<u32>,
            evidence: RenameEvidence,
        }
        #[derive(Serialize)]
        enum LegacyIndividual {
            Delete(LegacyDel),
            Rename(LegacyRen),
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);
        let f3 = meta(3);
        let d = FileMetadata::directory(10, 0o040755);

        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &p("/src/new_leaf"), &f2)?;
                    batch.put_meta(&ck, &p("/src/dir_to"), &d)?;
                    batch.put_meta(&ck, &p("/src/dir_to/child.txt"), &f3)?;
                    batch.put_last_synced(
                        &ck,
                        &p("/src/dir_to/child.txt"),
                        file_node(&f3),
                        Some(f3.content_hash()),
                    )
                })
                .unwrap();
        }
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut schema = txn.open_table(SCHEMA_META).unwrap();
                schema
                    .insert(
                        SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                        1u16.to_le_bytes().as_slice(),
                    )
                    .unwrap();
            }
            {
                let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
                let del = LegacyIndividual::Delete(LegacyDel {
                    path: p("/src/gone"),
                    basis: LegacyBasis::Leaf(file_node(&f1)),
                });
                let leaf_ren = LegacyIndividual::Rename(LegacyRen {
                    from: p("/src/old_leaf"),
                    to: p("/src/new_leaf"),
                    from_basis: file_node(&f1),
                    from_dir_mode: None,
                    evidence: RenameEvidence::from_metadata(&f2),
                });
                let dir_ren = LegacyIndividual::Rename(LegacyRen {
                    from: p("/src/dir_from"),
                    to: p("/src/dir_to"),
                    from_basis: file_node(&d),
                    from_dir_mode: Some(0o040755),
                    evidence: RenameEvidence::from_metadata(&d),
                });
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/gone"),
                    &encode_bincode(&del).unwrap(),
                )
                .unwrap();
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/old_leaf"),
                    &encode_bincode(&leaf_ren).unwrap(),
                )
                .unwrap();
                put_row(
                    &mut pending,
                    &ck,
                    &p("/src/dir_from"),
                    &encode_bincode(&dir_ren).unwrap(),
                )
                .unwrap();
            }
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 1);
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/gone")).unwrap(),
            Some(DurableOutboundOp::Delete(ref del))
                if del.basis() == DurableDeleteBasis::Leaf(file_node(&f1))
        ));
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/old_leaf")).unwrap(),
            Some(DurableOutboundOp::Rename(PendingRename::Leaf(ref leaf)))
                if leaf.to_payload().to_wire_metadata() == f2
                    && leaf.expected_to_node() == file_node(&f2)
                    && leaf.from_basis() == file_node(&f1)
        ));
        match store.get_pending_outbound(&ck, &p("/src/dir_from")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                assert_eq!(sub.expected_to_node(), file_node(&d));
                assert_eq!(
                    sub.fallback(),
                    &SubtreeFallback::Complete(vec![
                        PendingDeleteSpec::new(
                            p("/src/dir_from/child.txt"),
                            DurableDeleteBasis::Leaf(file_node(&f3)),
                        ),
                        PendingDeleteSpec::new(
                            p("/src/dir_from"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d),
                                mode: 0o040755,
                                retried: false,
                            },
                        ),
                    ])
                );
            }
            other => panic!("expected migrated DirectoryRename, got {other:?}"),
        }
        drop(store);

        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_write_txns(), 0);
    }

    #[test]
    fn migrate_legacy_dir_rename_reads_destination_last_synced_and_preserves_nested_dir_modes() {
        #[derive(Serialize)]
        struct LegacyRen {
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: Option<u32>,
            evidence: RenameEvidence,
        }
        #[derive(Serialize)]
        enum LegacyIndividual {
            #[allow(dead_code)]
            Delete,
            Rename(LegacyRen),
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("ck1");
        let x_file = meta(11);
        let root_dir = FileMetadata::directory(10, 0o040755);
        let sub_dir = FileMetadata::directory(20, 0o040750);

        // Historical rename `/src/d -> /src/e` moved `LAST_SYNCED` and `META` into `/src/e/**`.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &p("/src/e"), &root_dir)?;
                    batch.put_meta(&ck, &p("/src/e/x"), &x_file)?;
                    batch.put_meta(&ck, &p("/src/e/sub"), &sub_dir)?;
                    batch.put_last_synced(
                        &ck,
                        &p("/src/e/x"),
                        file_node(&x_file),
                        Some(x_file.content_hash()),
                    )?;
                    batch.put_last_synced(&ck, &p("/src/e/sub"), file_node(&sub_dir), None)
                })
                .unwrap();
        }
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    1u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            let ren = LegacyIndividual::Rename(LegacyRen {
                from: p("/src/d"),
                to: p("/src/e"),
                from_basis: file_node(&root_dir),
                from_dir_mode: Some(0o040755),
                evidence: RenameEvidence::from_metadata(&root_dir),
            });
            put_row(
                &mut txn.open_table(PENDING_OUTBOUND).unwrap(),
                &ck,
                &p("/src/d"),
                &encode_bincode(&ren).unwrap(),
            )
            .unwrap();
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 1);
        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                assert_eq!(sub.from(), &p("/src/d"));
                assert_eq!(sub.to(), &p("/src/e"));
                assert_eq!(sub.to_payload().to_wire_metadata(), root_dir);
                assert_eq!(
                    sub.fallback(),
                    &SubtreeFallback::Complete(vec![
                        PendingDeleteSpec::new(
                            p("/src/d/sub"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&sub_dir),
                                mode: 0o040750,
                                retried: false,
                            },
                        ),
                        PendingDeleteSpec::new(
                            p("/src/d/x"),
                            DurableDeleteBasis::Leaf(file_node(&x_file)),
                        ),
                        PendingDeleteSpec::new(
                            p("/src/d"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&root_dir),
                                mode: 0o040755,
                                retried: false,
                            },
                        ),
                    ])
                );
            }
            other => panic!("expected migrated DirectoryRename with Complete fallback, got {other:?}"),
        }
    }

    #[test]
    fn migrate_legacy_dir_rename_with_missing_dest_meta_marks_requires_reconciliation() {
        #[derive(Serialize)]
        struct LegacyRen {
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: Option<u32>,
            evidence: RenameEvidence,
        }
        #[derive(Serialize)]
        enum LegacyIndividual {
            #[allow(dead_code)]
            Delete,
            Rename(LegacyRen),
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("ck1");
        let root_dir = FileMetadata::directory(10, 0o040755);
        let sub_dir = FileMetadata::directory(20, 0o040750);

        // `LAST_SYNCED[/src/e/sub]` exists, but `META[/src/e/sub]` is missing, so
        // migration cannot determine whether `/src/e/sub` was a directory or its mode.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &p("/src/e"), &root_dir)?;
                    batch.put_last_synced(&ck, &p("/src/e/sub"), file_node(&sub_dir), None)
                })
                .unwrap();
        }
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    1u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            let ren = LegacyIndividual::Rename(LegacyRen {
                from: p("/src/d"),
                to: p("/src/e"),
                from_basis: file_node(&root_dir),
                from_dir_mode: Some(0o040755),
                evidence: RenameEvidence::from_metadata(&root_dir),
            });
            put_row(
                &mut txn.open_table(PENDING_OUTBOUND).unwrap(),
                &ck,
                &p("/src/d"),
                &encode_bincode(&ren).unwrap(),
            )
            .unwrap();
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 1);
        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                assert_eq!(sub.fallback(), &SubtreeFallback::RequiresReconciliation);
            }
            other => {
                panic!("expected migrated DirectoryRename with RequiresReconciliation, got {other:?}")
            }
        }
    }

    #[test]
    fn migrate_aspo_v2_pending_outbound_upgrades_to_v4_preserving_legacy_identity() {
        #[derive(Serialize)]
        enum LegacyBasis {
            Leaf(FileNode),
            Directory { basis: FileNode, mode: u32 },
        }
        #[derive(Serialize)]
        struct V2Delete {
            op_id: [u8; 16],
            path: CanonicalPath,
            basis: LegacyBasis,
        }
        #[derive(Serialize)]
        struct V2LeafRename {
            op_id: [u8; 16],
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            expected_to_node: FileNode,
            evidence: RenameEvidence,
        }
        #[derive(Serialize)]
        struct V2DirectoryRename {
            op_id: [u8; 16],
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: u32,
            expected_to_node: FileNode,
            evidence: RenameEvidence,
            source_deletes: Vec<V2Delete>,
        }
        #[derive(Serialize)]
        enum V2Op {
            Delete(V2Delete),
            LeafRename(V2LeafRename),
            DirectoryRename(V2DirectoryRename),
        }

        let encode_v2 = |op: &V2Op| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(&encode_bincode(op).unwrap());
            out
        };

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);
        let f3 = meta(3);
        let d_root = FileMetadata::directory(10, 0o040755);
        let d_sub = FileMetadata::directory(20, 0o040750);

        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &p("/src/new_leaf"), &f2)?;
                    batch.put_meta(&ck, &p("/src/new_dir"), &d_root)?;
                    batch.put_meta(&ck, &p("/src/new_dir/sub"), &d_sub)?;
                    batch.put_meta(&ck, &p("/src/new_dir/f.txt"), &f3)?;
                    batch.put_last_synced(&ck, &p("/src/new_dir/sub"), file_node(&d_sub), None)?;
                    batch.put_last_synced(
                        &ck,
                        &p("/src/new_dir/f.txt"),
                        file_node(&f3),
                        Some(f3.content_hash()),
                    )
                })
                .unwrap();
        }
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    2u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            let v2_del = V2Op::Delete(V2Delete {
                op_id: [0x11; 16],
                path: p("/src/gone"),
                basis: LegacyBasis::Leaf(file_node(&f1)),
            });
            let v2_leaf = V2Op::LeafRename(V2LeafRename {
                op_id: [0x22; 16],
                from: p("/src/old_leaf"),
                to: p("/src/new_leaf"),
                from_basis: file_node(&f1),
                expected_to_node: file_node(&f2),
                evidence: RenameEvidence::from_metadata(&f2),
            });
            let v2_dir = V2Op::DirectoryRename(V2DirectoryRename {
                op_id: [0x33; 16],
                from: p("/src/old_dir"),
                to: p("/src/new_dir"),
                from_basis: file_node(&d_root),
                from_dir_mode: 0o040755,
                expected_to_node: file_node(&d_root),
                evidence: RenameEvidence::from_metadata(&d_root),
                source_deletes: vec![
                    V2Delete {
                        op_id: [0x34; 16],
                        path: p("/src/old_dir/f.txt"),
                        basis: LegacyBasis::Leaf(file_node(&f3)),
                    },
                    V2Delete {
                        op_id: [0x35; 16],
                        path: p("/src/old_dir"),
                        basis: LegacyBasis::Directory {
                            basis: file_node(&d_root),
                            mode: 0o040755,
                        },
                    },
                ],
            });
            put_row(&mut pending, &ck, &p("/src/gone"), &encode_v2(&v2_del)).unwrap();
            put_row(&mut pending, &ck, &p("/src/old_leaf"), &encode_v2(&v2_leaf)).unwrap();
            put_row(&mut pending, &ck, &p("/src/old_dir"), &encode_v2(&v2_dir)).unwrap();
            drop(pending);
            txn.commit().unwrap();
        }

        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 1);
        let (generation, next_seq) = store.outbound_op_seq(&ck).unwrap().expect("op seq seeded");
        assert_ne!(generation, 0);
        assert_eq!(next_seq, 4);
        // Unsettled legacy ops keep legacy_ops_settled == false!
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: false,
            }
        );

        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/gone")).unwrap(),
            Some(DurableOutboundOp::Delete(ref del))
                if del.op_id() == OperationId::legacy([0x11; 16]).unwrap()
                    && del.position().generation_u64() == generation
                    && del.basis() == DurableDeleteBasis::Leaf(file_node(&f1))
        ));
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/old_leaf")).unwrap(),
            Some(DurableOutboundOp::Rename(PendingRename::Leaf(ref leaf)))
                if leaf.op_id() == OperationId::legacy([0x22; 16]).unwrap()
                    && leaf.position().generation_u64() == generation
                    && leaf.to_payload().to_wire_metadata() == f2
        ));
        match store.get_pending_outbound(&ck, &p("/src/old_dir")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                assert_eq!(sub.op_id(), OperationId::legacy([0x33; 16]).unwrap());
                assert_eq!(sub.position().generation_u64(), generation);
                assert_eq!(sub.to_payload().to_wire_metadata(), d_root);
                // Also recovered `/src/old_dir/sub` from destination `LAST_SYNCED` + `META`!
                assert_eq!(
                    sub.fallback(),
                    &SubtreeFallback::Complete(vec![
                        PendingDeleteSpec::new(
                            p("/src/old_dir/f.txt"),
                            DurableDeleteBasis::Leaf(file_node(&f3)),
                        ),
                        PendingDeleteSpec::new(
                            p("/src/old_dir/sub"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d_sub),
                                mode: 0o040750,
                                retried: false,
                            },
                        ),
                        PendingDeleteSpec::new(
                            p("/src/old_dir"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d_root),
                                mode: 0o040755,
                                retried: false,
                            },
                        ),
                    ])
                );
            }
            other => panic!("expected upgraded DirectoryRename, got {other:?}"),
        }
        drop(store);

        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_write_txns(), 0);
    }

    #[test]
    fn unsupported_journal_schema_version_fails_open_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        drop(RedbStorage::open(&db_path).unwrap());

        for unsupported in [0u16, 6u16, 99u16] {
            {
                let db = Database::open(&db_path).unwrap();
                let txn = db.begin_write().unwrap();
                txn.open_table(SCHEMA_META)
                    .unwrap()
                    .insert(
                        SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                        unsupported.to_le_bytes().as_slice(),
                    )
                    .unwrap();
                txn.commit().unwrap();
            }
            let err = match RedbStorage::open(&db_path) {
                Err(err) => err,
                Ok(_) => panic!("expected UnsupportedJournalSchema({unsupported})"),
            };
            assert!(
                matches!(err, RedbStoreError::UnsupportedJournalSchema(v) if v == unsupported),
                "expected UnsupportedJournalSchema({unsupported}), got {err:?}"
            );
        }

        // Also test an individual row carrying an unsupported ASPO version when SCHEMA_META
        // triggers migration: write transaction rolls back and returns UnsupportedJournalSchema.
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .remove(SCHEMA_PENDING_OUTBOUND_VERSION_KEY)
                .unwrap();
            let mut bad_row = Vec::new();
            bad_row.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
            bad_row.extend_from_slice(&7u16.to_le_bytes());
            bad_row.extend_from_slice(&[0u8; 8]);
            put_row(
                &mut txn.open_table(PENDING_OUTBOUND).unwrap(),
                &CheckoutId::new("ck1"),
                &p("/src/x"),
                &bad_row,
            )
            .unwrap();
            txn.commit().unwrap();
        }
        let err = match RedbStorage::open(&db_path) {
            Err(err) => err,
            Ok(_) => panic!("expected UnsupportedJournalSchema(7)"),
        };
        assert!(matches!(err, RedbStoreError::UnsupportedJournalSchema(7)));
    }

    #[test]
    fn committed_operations_watermark_reclaims_settled_and_preserves_unsettled_past_4096() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let f1 = meta(1);
        let gen_old = 10u64;
        let gen_active = 42u64;
        let gen_future = 99u64;
        let total = 5000u64;

        let op_pos = |g: u64, s: u64| OperationId::from_position(JournalPosition::new(g, s).unwrap());
        let out_del = |i: u64| CommittedOpOutcome::DeleteAccepted {
            path: p(&format!("/src/f{i:05}")),
        };
        let out_ren = |from: &str, to: &str, m: &FileMetadata| CommittedOpOutcome::RenameAccepted {
            from: p(from),
            to: p(to),
            to_node: file_node(m),
        };

        {
            let store = RedbStorage::open(&db_path).unwrap();

            // Insert 5000 entries (> 4096!) in `gen_active` plus stale-generation rows
            // and isolated checkout/slave rows in a single batch — ZERO FIFO eviction.
            store
                .write_batch(|batch| {
                    for seq in 1..=total {
                        let op_id = op_pos(gen_active, seq);
                        if seq == 1 {
                            batch.put_committed_operation(
                                "slave-a",
                                "src",
                                op_id,
                                &out_ren("/src/a", "/src/b", &f1),
                            )?;
                        } else {
                            batch.put_committed_operation("slave-a", "src", op_id, &out_del(seq))?;
                        }
                    }
                    // Abandoned generations for same (slave, checkout).
                    batch.put_committed_operation(
                        "slave-a",
                        "src",
                        op_pos(gen_old, 1),
                        &out_del(99991),
                    )?;
                    batch.put_committed_operation(
                        "slave-a",
                        "src",
                        op_pos(gen_future, 7),
                        &out_del(99992),
                    )?;
                    // Isolated checkout and isolated slave.
                    batch.put_committed_operation(
                        "slave-a",
                        "docs",
                        op_pos(gen_active, 1),
                        &out_del(88881),
                    )?;
                    batch.put_committed_operation(
                        "slave-b",
                        "src",
                        op_pos(gen_active, 1),
                        &out_del(77771),
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        // Reopen from disk and verify ALL 5000 entries (including seq 1!) survived past 4096.
        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 0);
        assert_eq!(
            store.count_committed_operations("slave-a", "src").unwrap(),
            (total as usize) + 2
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, 1))
                .unwrap(),
            Some(out_ren("/src/a", "/src/b", &f1))
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, total))
                .unwrap(),
            Some(out_del(total))
        );

        // Zero generation or zero watermark is a no-op.
        assert_eq!(
            store
                .reclaim_committed_operations("slave-a", "src", 0, 100)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .reclaim_committed_operations("slave-a", "src", gen_active, 0)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .reclaim_stale_operation_generations("slave-a", "src", 0)
                .unwrap(),
            0
        );

        // Partial watermark reclaims seq 1..=4500 while preserving 4501..=5000 and other generations/checkouts.
        let reclaimed = store
            .reclaim_committed_operations("slave-a", "src", gen_active, 4500)
            .unwrap();
        assert_eq!(reclaimed, 4500);
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, 1))
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, 4500))
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, 4501))
                .unwrap(),
            Some(out_del(4501))
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, total))
                .unwrap(),
            Some(out_del(total))
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "docs", op_pos(gen_active, 1))
                .unwrap(),
            Some(out_del(88881))
        );
        assert_eq!(
            store
                .get_committed_operation("slave-b", "src", op_pos(gen_active, 1))
                .unwrap(),
            Some(out_del(77771))
        );

        // Stale generation reclamation removes gen_old and gen_future while keeping gen_active 4501..=5000.
        let stale_removed = store
            .reclaim_stale_operation_generations("slave-a", "src", gen_active)
            .unwrap();
        assert_eq!(stale_removed, 2);
        assert_eq!(
            store.count_committed_operations("slave-a", "src").unwrap(),
            500
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_old, 1))
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_future, 7))
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_committed_operation("slave-a", "src", op_pos(gen_active, 4501))
                .unwrap(),
            Some(out_del(4501))
        );

        // Reclaim the remainder up to `total`.
        let final_reclaimed = store
            .reclaim_committed_operations("slave-a", "src", gen_active, total)
            .unwrap();
        assert_eq!(final_reclaimed, 500);
        assert_eq!(
            store.count_committed_operations("slave-a", "src").unwrap(),
            0
        );
        // Other checkouts and slaves remain untouched.
        assert_eq!(
            store.count_committed_operations("slave-a", "docs").unwrap(),
            1
        );
        assert_eq!(
            store.count_committed_operations("slave-b", "src").unwrap(),
            1
        );
    }

    #[test]
    fn outbound_op_seq_and_checkout_watermark_track_contiguous_settlement() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);

        // Uninitialized checkout returns (0, 0, true) with 0 write txns.
        store.reset_write_txn_count();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation: 0,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );
        assert_eq!(store.outbound_op_seq(&ck).unwrap(), None);
        assert_eq!(store.write_txn_count(), 0);

        // Enqueue 3 deletes monotonically and store them in PENDING_OUTBOUND.
        let (pos1, pos2, pos3) = store
            .write_batch(|batch| {
                let d1 = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/a"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let d2 = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/b"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let d3 = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/c"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                Ok((d1.position(), d2.position(), d3.position()))
            })
            .unwrap();
        let generation = pos1.generation_u64();
        assert_ne!(generation, 0);
        assert_eq!(pos1, JournalPosition::new(generation, 1).unwrap());
        assert_eq!(pos2, JournalPosition::new(generation, 2).unwrap());
        assert_eq!(pos3, JournalPosition::new(generation, 3).unwrap());

        // All 3 pending -> watermark is 0.
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );

        // Settling op3 out of order does NOT advance watermark past unsettled op1.
        store
            .settle_pending_delete_if_present(&ck, &p("/src/c"), OperationId::from_position(pos3))
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );

        // Settling op1 advances watermark to 1 (op2 still pending).
        store
            .settle_pending_delete_if_present(&ck, &p("/src/a"), OperationId::from_position(pos1))
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 1,
                legacy_ops_settled: true,
            }
        );

        // Settling op2 advances watermark to 3 (all allocated ops settled).
        store
            .settle_pending_delete_if_present(&ck, &p("/src/b"), OperationId::from_position(pos2))
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 3,
                legacy_ops_settled: true,
            }
        );

        // delete_checkout cleans up outbound_op_seq cleanly.
        store.delete_checkout(&ck).unwrap();
        assert_eq!(store.outbound_op_seq(&ck).unwrap(), None);
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation: 0,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );
    }

    #[test]
    fn pending_outbound_normalized_keying_replacement_and_settlement() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);
        let d = FileMetadata::directory(10, 0o040755);

        let dir_basis = DurableDeleteBasis::Directory {
            basis: file_node(&d),
            mode: 0o040755,
            retried: false,
        };
        let (dir_del, child_a_del, child_b_del, rename_op) = store
            .write_batch(|batch| {
                let dir_del = DurableOutboundOp::Delete(batch.enqueue_pending_delete(
                    &ck,
                    p("/src/d"),
                    dir_basis,
                )?);
                let child_a_del = DurableOutboundOp::Delete(batch.enqueue_pending_delete(
                    &ck,
                    p("/src/d/a"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?);
                let child_b_del = DurableOutboundOp::Delete(batch.enqueue_pending_delete(
                    &ck,
                    p("/src/d/b"),
                    DurableDeleteBasis::Leaf(file_node(&f2)),
                )?);
                let rename_op = DurableOutboundOp::Rename(
                    batch.enqueue_pending_rename(
                        &ck,
                        PendingRenameSpec::leaf(
                            p("/src/old"),
                            p("/src/new"),
                            file_node(&f1),
                            ImmutableRenamePayload::new(f1.clone()),
                        )
                        .unwrap(),
                    )?,
                );
                Ok((dir_del, child_a_del, child_b_del, rename_op))
            })
            .unwrap();
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            Some(dir_del.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/a")).unwrap(),
            Some(child_a_del.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/b")).unwrap(),
            Some(child_b_del.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/old")).unwrap(),
            Some(rename_op.clone())
        );

        // Short-circuit checks: wrong op kind or absent path takes 0 write txns.
        store.reset_write_txn_count();
        store
            .settle_pending_delete_if_present(&ck, &p("/src/missing"), dir_del.op_id())
            .unwrap();
        store
            .settle_pending_delete_if_present(&ck, &p("/src/old"), rename_op.op_id())
            .unwrap();
        store
            .settle_pending_rename_if_present(&ck, &p("/src/d/a"), child_a_del.op_id())
            .unwrap();
        store
            .cancel_pending_exact_if_present(&ck, &p("/src/missing"))
            .unwrap();
        store
            .cancel_pending_subtree_if_present(&ck, &p("/src/missing"))
            .unwrap();
        assert_eq!(store.write_txn_count(), 0);
        // Existing rows untouched.
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/old")).unwrap(),
            Some(rename_op.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/a")).unwrap(),
            Some(child_a_del.clone())
        );

        // Settling `/src/d/a` removes ONLY `/src/d/a` without touching `/src/d` or `/src/d/b`.
        store
            .settle_pending_delete_if_present(&ck, &p("/src/d/a"), child_a_del.op_id())
            .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/a")).unwrap(),
            None
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            Some(dir_del.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/b")).unwrap(),
            Some(child_b_del.clone())
        );

        // Replacing `/src/d` with a directory cancels ONLY `/src/d`, preserving `/src/d/b`.
        store
            .write_batch(|batch| batch.cancel_pending_for_replacement(&ck, &p("/src/d"), true))
            .unwrap();
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap(), None);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/b")).unwrap(),
            Some(child_b_del.clone())
        );

        // Replacing `/src/d` with a file cancels `/src/d` AND the entire `/src/d/**` subtree.
        let _ = store
            .enqueue_pending_delete(&ck, p("/src/d"), dir_basis)
            .unwrap();
        store
            .write_batch(|batch| batch.cancel_pending_for_replacement(&ck, &p("/src/d"), false))
            .unwrap();
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap(), None);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/b")).unwrap(),
            None
        );
        // Unrelated rename still intact; settling rename clears it in 1 write txn.
        store.reset_write_txn_count();
        store
            .settle_pending_rename_if_present(&ck, &p("/src/old"), rename_op.op_id())
            .unwrap();
        assert_eq!(store.write_txn_count(), 1);
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }

    #[test]
    fn migrate_aspo_v2_and_asco_v1_preserve_legacy_identity_and_reclaim_only_when_settled() {
        #[derive(Serialize)]
        enum LegacyBasis {
            Leaf(FileNode),
            #[allow(dead_code)]
            Directory { basis: FileNode, mode: u32 },
        }
        #[derive(Serialize)]
        struct V2Delete {
            op_id: [u8; 16],
            path: CanonicalPath,
            basis: LegacyBasis,
        }
        #[derive(Serialize)]
        enum V2Op {
            Delete(V2Delete),
        }
        #[derive(Serialize)]
        struct AscoV1 {
            seq: u64,
            outcome: CommittedOpOutcome,
        }

        let dir = tempfile::tempdir().unwrap();
        let slave_db = dir.path().join("slave.redb");
        let master_db = dir.path().join("master.redb");
        let ck = CheckoutId::new("src");
        let f1 = meta(1);
        let legacy_raw_a = [0xA1u8; 16];
        let legacy_raw_b = [0xB2u8; 16];
        let legacy_id_a = OperationId::legacy(legacy_raw_a).unwrap();
        let legacy_id_b = OperationId::legacy(legacy_raw_b).unwrap();

        // 1. Seed Slave DB with ASPO v2 rows.
        drop(RedbStorage::open(&slave_db).unwrap());
        {
            let db = Database::open(&slave_db).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    2u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            for (raw_id, path_str) in [(legacy_raw_a, "/src/a"), (legacy_raw_b, "/src/b")] {
                let mut val = Vec::new();
                val.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
                val.extend_from_slice(&2u16.to_le_bytes());
                val.extend_from_slice(
                    &encode_bincode(&V2Op::Delete(V2Delete {
                        op_id: raw_id,
                        path: p(path_str),
                        basis: LegacyBasis::Leaf(file_node(&f1)),
                    }))
                    .unwrap(),
                );
                put_row(&mut pending, &ck, &p(path_str), &val).unwrap();
            }
            drop(pending);
            txn.commit().unwrap();
        }

        // 2. Seed Master DB with ASCO v1 0x00 rows + 0x01/0x02 legacy FIFO metadata rows.
        drop(RedbStorage::open(&master_db).unwrap());
        let outcome_a = CommittedOpOutcome::DeleteAccepted { path: p("/src/a") };
        let outcome_b = CommittedOpOutcome::DeleteAccepted { path: p("/src/b") };
        {
            let db = Database::open(&master_db).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .remove(SCHEMA_COMMITTED_OPS_VERSION_KEY)
                .unwrap();
            let mut committed = txn.open_table(COMMITTED_OPERATIONS).unwrap();
            for (seq, raw_id, outcome) in [
                (1u64, legacy_raw_a, &outcome_a),
                (2u64, legacy_raw_b, &outcome_b),
            ] {
                let mut key = vec![0x00];
                key.extend_from_slice(b"dev-alice\0src\0");
                key.extend_from_slice(&raw_id);
                let mut val = Vec::new();
                val.extend_from_slice(&COMMITTED_OP_MAGIC);
                val.extend_from_slice(&1u16.to_le_bytes());
                val.extend_from_slice(
                    &encode_bincode(&AscoV1 {
                        seq,
                        outcome: outcome.clone(),
                    })
                    .unwrap(),
                );
                committed.insert(key.as_slice(), val.as_slice()).unwrap();
            }
            // Legacy FIFO index (0x01) and seq counter (0x02) rows must be removed.
            committed
                .insert(b"\x01dev-alice\0src\0\0\0\0\0\0\0\0\x01".as_slice(), legacy_raw_a.as_slice())
                .unwrap();
            committed
                .insert(b"\x02dev-alice\0src".as_slice(), 3u64.to_le_bytes().as_slice())
                .unwrap();
            drop(committed);
            txn.commit().unwrap();
        }

        // 3. Reopen Slave DB: migrates ASPO v2 -> v4 preserving Legacy identities,
        //    allocates fresh monotonic positions, and reports legacy_ops_settled == false.
        let slave = RedbStorage::open(&slave_db).unwrap();
        assert_eq!(slave.last_open_write_txns(), 1);
        let wm0 = slave.checkout_op_watermark(&ck).unwrap();
        let gen_id = wm0.generation;
        assert_ne!(gen_id, 0);
        assert_eq!(wm0.settled_seq, 0);
        assert!(!wm0.legacy_ops_settled);
        assert_eq!(
            slave
                .get_pending_outbound(&ck, &p("/src/a"))
                .unwrap()
                .unwrap()
                .op_id(),
            legacy_id_a
        );
        assert_eq!(
            slave
                .get_pending_outbound(&ck, &p("/src/b"))
                .unwrap()
                .unwrap()
                .op_id(),
            legacy_id_b
        );

        // 4. Reopen Master DB: migrates ASCO v1 0x00 -> 0x03 ASCO v3 and drops 0x01/0x02 rows.
        let master = RedbStorage::open(&master_db).unwrap();
        assert_eq!(master.last_open_write_txns(), 1);
        assert_eq!(
            master
                .get_committed_operation("dev-alice", "src", legacy_id_a)
                .unwrap(),
            Some(outcome_a.clone())
        );
        assert_eq!(
            master
                .get_committed_operation("dev-alice", "src", legacy_id_b)
                .unwrap(),
            Some(outcome_b.clone())
        );
        assert_eq!(
            master.count_committed_operations("dev-alice", "src").unwrap(),
            2
        );

        // Verify stale-generation reclamation and watermark reclamation NEVER touch 0x03 legacy rows!
        let stale_pos = OperationId::from_position(JournalPosition::new(gen_id + 1, 1).unwrap());
        master
            .put_committed_operation("dev-alice", "src", stale_pos, &outcome_a)
            .unwrap();
        assert_eq!(
            master
                .reclaim_stale_operation_generations("dev-alice", "src", gen_id)
                .unwrap(),
            1
        );
        assert_eq!(
            master
                .reclaim_committed_operations("dev-alice", "src", gen_id, u64::MAX)
                .unwrap(),
            0
        );
        assert_eq!(
            master
                .reclaim_operations_for_subscribe("dev-alice", "src", gen_id, 100, false)
                .unwrap(),
            0
        );
        assert_eq!(
            master
                .get_committed_operation("dev-alice", "src", legacy_id_a)
                .unwrap(),
            Some(outcome_a)
        );
        assert_eq!(
            master
                .get_committed_operation("dev-alice", "src", legacy_id_b)
                .unwrap(),
            Some(outcome_b)
        );

        // 5. Settle first legacy op on Slave -> legacy_ops_settled MUST still be false.
        slave
            .settle_pending_delete_if_present(&ck, &p("/src/a"), legacy_id_a)
            .unwrap();
        let wm_mid = slave.checkout_op_watermark(&ck).unwrap();
        assert!(!wm_mid.legacy_ops_settled);

        // 6. Settle second legacy op on Slave -> legacy_ops_settled flips to true!
        slave
            .settle_pending_delete_if_present(&ck, &p("/src/b"), legacy_id_b)
            .unwrap();
        let wm_end = slave.checkout_op_watermark(&ck).unwrap();
        let (gen_end, settled_end) = (wm_end.generation, wm_end.settled_seq);
        assert_eq!(gen_end, gen_id);
        assert_eq!(settled_end, 2);
        assert!(wm_end.legacy_ops_settled);

        // 7. Master reclaims 0x03 legacy rows ONLY once legacy_ops_settled == true,
        //    and subsequent subscribe with nothing to reclaim takes 0 write txns!
        assert_eq!(
            master
                .reclaim_operations_for_subscribe("dev-alice", "src", gen_end, settled_end, true)
                .unwrap(),
            2
        );
        assert_eq!(
            master.count_committed_operations("dev-alice", "src").unwrap(),
            0
        );
        master.reset_write_txn_count();
        assert_eq!(
            master
                .reclaim_operations_for_subscribe("dev-alice", "src", gen_end, settled_end, true)
                .unwrap(),
            0
        );
        assert_eq!(master.write_txn_count(), 0);
        drop(master);

        // Reopen Master DB -> 0 write txns (already ASCO v3), and 0x01/0x02 rows are gone.
        let master_reopened = RedbStorage::open(&master_db).unwrap();
        assert_eq!(master_reopened.last_open_write_txns(), 0);
    }

    #[test]
    fn pending_outbound_seq_watermark_does_zero_pending_outbound_decodes() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        const COUNT: usize = 1_000;

        let ops: Vec<(CanonicalPath, OperationId)> = store
            .write_batch(|batch| {
                let mut out = Vec::with_capacity(COUNT);
                for i in 0..COUNT {
                    let path = p(&format!("/src/f{i:04}"));
                    let del = batch.enqueue_pending_delete(
                        &ck,
                        path.clone(),
                        DurableDeleteBasis::Leaf(file_node(&f1)),
                    )?;
                    out.push((path, del.op_id()));
                }
                Ok(out)
            })
            .unwrap();
        let generation = ops[0].1.position().unwrap().generation_u64();

        // Watermark over 1,000 pending rows must perform ZERO PENDING_OUTBOUND decodes.
        let before = store.pending_outbound_decode_count();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );
        assert_eq!(
            store.pending_outbound_decode_count() - before,
            0,
            "checkout_op_watermark must do 0 PENDING_OUTBOUND decodes"
        );

        // Settle the lowest op (seq=1); watermark advances to 1 with ZERO decodes during watermark read.
        store
            .settle_pending_delete_if_present(&ck, &ops[0].0, ops[0].1)
            .unwrap();
        let before2 = store.pending_outbound_decode_count();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 1,
                legacy_ops_settled: true,
            }
        );
        assert_eq!(
            store.pending_outbound_decode_count() - before2,
            0,
            "checkout_op_watermark after settlement must do 0 PENDING_OUTBOUND decodes"
        );

        // Settle seq=2..=500 in one batch; watermark advances to 500 with ZERO decodes during watermark read.
        store
            .write_batch(|batch| {
                for (path, op_id) in &ops[1..500] {
                    batch.settle_pending_delete(&ck, path, *op_id)?;
                }
                Ok(())
            })
            .unwrap();
        let before3 = store.pending_outbound_decode_count();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 500,
                legacy_ops_settled: true,
            }
        );
        assert_eq!(store.pending_outbound_decode_count() - before3, 0);

        // Sanity-check that reading a PENDING_OUTBOUND row DOES increment the counter.
        let before_get = store.pending_outbound_decode_count();
        assert!(store.get_pending_outbound(&ck, &ops[500].0).unwrap().is_some());
        assert_eq!(store.pending_outbound_decode_count() - before_get, 1);
    }

    #[test]
    fn exact_id_journal_settlement_rejects_mismatched_operation_id() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);

        let legacy_id = OperationId::legacy([0x55; 16]).unwrap();
        let (del_op, ren_op, legacy_del, pos3, generation) = store
            .write_batch(|batch| {
                let del = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let ren = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/old"),
                        p("/src/new"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f2),
                    )
                    .unwrap(),
                )?;
                let pos3 = batch.peek_next_journal_position(&ck)?;
                let legacy_del = DurableOutboundOp::Delete(PendingDelete::with_identity(
                    legacy_id,
                    pos3,
                    p("/src/legacy"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                ));
                batch.put_pending_outbound(&ck, &legacy_del)?;
                let generation = del.position().generation_u64();
                Ok((
                    DurableOutboundOp::Delete(del),
                    DurableOutboundOp::Rename(ren),
                    legacy_del,
                    pos3,
                    generation,
                ))
            })
            .unwrap();

        let wrong_pos_id =
            OperationId::from_position(JournalPosition::new(generation, 999).unwrap());
        let wrong_legacy_id = OperationId::legacy([0x99; 16]).unwrap();

        // Mismatched IDs on *_if_present take 0 write txns and leave rows intact.
        store.reset_write_txn_count();
        store
            .settle_pending_delete_if_present(&ck, &p("/src/del"), wrong_pos_id)
            .unwrap();
        store
            .settle_pending_delete_if_present(&ck, &p("/src/del"), ren_op.op_id())
            .unwrap();
        store
            .settle_pending_rename_if_present(&ck, &p("/src/old"), wrong_pos_id)
            .unwrap();
        store
            .settle_pending_rename_if_present(&ck, &p("/src/old"), del_op.op_id())
            .unwrap();
        store
            .settle_pending_delete_if_present(&ck, &p("/src/legacy"), wrong_legacy_id)
            .unwrap();
        store
            .settle_pending_delete_if_present(
                &ck,
                &p("/src/legacy"),
                OperationId::from_position(pos3),
            )
            .unwrap();
        assert_eq!(store.write_txn_count(), 0);

        // Mismatched IDs inside a write_batch also leave all rows intact.
        store
            .write_batch(|batch| {
                batch.settle_pending_delete(&ck, &p("/src/del"), wrong_pos_id)?;
                batch.settle_pending_rename(&ck, &p("/src/old"), wrong_pos_id)?;
                batch.settle_pending_delete(&ck, &p("/src/legacy"), wrong_legacy_id)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/del")).unwrap(),
            Some(del_op.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/old")).unwrap(),
            Some(ren_op.clone())
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/legacy")).unwrap(),
            Some(legacy_del.clone())
        );
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: false,
            }
        );

        // Exact matching IDs settle cleanly and advance watermark + legacy_ops_settled.
        store
            .settle_pending_delete_if_present(&ck, &p("/src/del"), del_op.op_id())
            .unwrap();
        store
            .settle_pending_rename_if_present(&ck, &p("/src/old"), ren_op.op_id())
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 2,
                legacy_ops_settled: false,
            }
        );
        store
            .settle_pending_delete_if_present(&ck, &p("/src/legacy"), legacy_id)
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 3,
                legacy_ops_settled: true,
            }
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }

    #[test]
    fn migrate_aspo_v3_and_asco_v2_upgrade_cleanly_to_v4_and_v3() {
        #[derive(Serialize)]
        #[allow(dead_code)]
        enum V3Basis {
            Leaf(FileNode),
            Directory { basis: FileNode, mode: u32 },
        }
        #[derive(Serialize)]
        struct V3Spec {
            path: CanonicalPath,
            basis: V3Basis,
        }
        #[derive(Serialize)]
        struct V3Delete {
            op_id: (u64, u64),
            path: CanonicalPath,
            basis: V3Basis,
        }
        #[derive(Serialize)]
        struct V3LeafRename {
            op_id: (u64, u64),
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            to_payload: ImmutableRenamePayload,
        }
        #[derive(Serialize)]
        enum V3Fallback {
            Complete(Vec<V3Spec>),
            #[allow(dead_code)]
            RequiresReconciliation,
        }
        #[derive(Serialize)]
        struct V3DirRename {
            op_id: (u64, u64),
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: u32,
            to_payload: ImmutableRenamePayload,
            fallback: V3Fallback,
        }
        #[derive(Serialize)]
        enum V3Op {
            Delete(V3Delete),
            LeafRename(V3LeafRename),
            DirectoryRename(V3DirRename),
        }

        let encode_v3 = |op: &V3Op| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&PENDING_OUTBOUND_MAGIC);
            out.extend_from_slice(&3u16.to_le_bytes());
            out.extend_from_slice(&encode_bincode(op).unwrap());
            out
        };

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("upgrade.redb");
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);
        let d = FileMetadata::directory(10, 0o040755);
        let gen_id = 77u64;
        let pos1 = JournalPosition::new(gen_id, 1).unwrap();
        let pos2 = JournalPosition::new(gen_id, 2).unwrap();
        let pos3 = JournalPosition::new(gen_id, 3).unwrap();
        let pos4 = JournalPosition::new(gen_id, 4).unwrap();
        let committed_outcome = CommittedOpOutcome::DeleteAccepted {
            path: p("/src/already_done"),
        };

        // Seed a DB downgraded to ASPO v3 + ASCO v2 (with empty PENDING_OUTBOUND_SEQ).
        drop(RedbStorage::open(&db_path).unwrap());
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut schema = txn.open_table(SCHEMA_META).unwrap();
                schema
                    .insert(
                        SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                        3u16.to_le_bytes().as_slice(),
                    )
                    .unwrap();
                schema
                    .insert(
                        SCHEMA_COMMITTED_OPS_VERSION_KEY,
                        2u16.to_le_bytes().as_slice(),
                    )
                    .unwrap();
            }
            {
                let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
                let v3_del = V3Op::Delete(V3Delete {
                    op_id: (gen_id, 2),
                    path: p("/src/del_dir"),
                    basis: V3Basis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                    },
                });
                let v3_leaf = V3Op::LeafRename(V3LeafRename {
                    op_id: (gen_id, 3),
                    from: p("/src/old_f"),
                    to: p("/src/new_f"),
                    from_basis: file_node(&f1),
                    to_payload: ImmutableRenamePayload::new(f2.clone()),
                });
                let v3_dir = V3Op::DirectoryRename(V3DirRename {
                    op_id: (gen_id, 4),
                    from: p("/src/old_d"),
                    to: p("/src/new_d"),
                    from_basis: file_node(&d),
                    from_dir_mode: 0o040755,
                    to_payload: ImmutableRenamePayload::new(d.clone()),
                    fallback: V3Fallback::Complete(vec![V3Spec {
                        path: p("/src/old_d"),
                        basis: V3Basis::Directory {
                            basis: file_node(&d),
                            mode: 0o040755,
                        },
                    }]),
                });
                put_row(&mut pending, &ck, &p("/src/del_dir"), &encode_v3(&v3_del)).unwrap();
                put_row(&mut pending, &ck, &p("/src/old_f"), &encode_v3(&v3_leaf)).unwrap();
                put_row(&mut pending, &ck, &p("/src/old_d"), &encode_v3(&v3_dir)).unwrap();
            }
            {
                let mut committed = txn.open_table(COMMITTED_OPERATIONS).unwrap();
                let key = committed_op_bound("slave-a", "ck1", gen_id, 1);
                let mut val = Vec::new();
                val.extend_from_slice(&COMMITTED_OP_MAGIC);
                val.extend_from_slice(&2u16.to_le_bytes());
                val.extend_from_slice(&encode_bincode(&committed_outcome).unwrap());
                committed.insert(key.as_slice(), val.as_slice()).unwrap();
            }
            txn.commit().unwrap();
        }

        // Open upgrades ASPO v3 -> v4, rebuilds PENDING_OUTBOUND_SEQ, and upgrades ASCO v2 -> v3.
        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_write_txns(), 1);

        // Watermark uses rebuilt PENDING_OUTBOUND_SEQ with 0 decodes: lowest pending is seq=2 -> settled=1.
        let before = store.pending_outbound_decode_count();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation: gen_id,
                settled_seq: 1,
                legacy_ops_settled: true,
            }
        );
        assert_eq!(store.pending_outbound_decode_count() - before, 0);

        match store.get_pending_outbound(&ck, &p("/src/del_dir")).unwrap() {
            Some(DurableOutboundOp::Delete(del)) => {
                assert_eq!(del.position(), pos2);
                assert_eq!(del.op_id(), OperationId::Positioned(pos2));
                assert_eq!(
                    del.basis(),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                        retried: false,
                    }
                );
            }
            other => panic!("expected upgraded v4 PendingDelete, got {other:?}"),
        }
        match store.get_pending_outbound(&ck, &p("/src/old_f")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Leaf(leaf))) => {
                assert_eq!(leaf.position(), pos3);
                assert_eq!(leaf.op_id(), OperationId::Positioned(pos3));
            }
            other => panic!("expected upgraded v4 LeafRename, got {other:?}"),
        }
        match store.get_pending_outbound(&ck, &p("/src/old_d")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(sub))) => {
                assert_eq!(sub.position(), pos4);
                assert_eq!(sub.op_id(), OperationId::Positioned(pos4));
                assert!(!sub.retried());
            }
            other => panic!("expected upgraded v4 DirectoryRename, got {other:?}"),
        }
        assert_eq!(
            store
                .get_committed_operation("slave-a", "ck1", OperationId::Positioned(pos1))
                .unwrap(),
            Some(committed_outcome)
        );
        drop(store);

        // Reopen executes 0 write txns, and on-disk ASCO row is version 3.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.last_open_write_txns(), 0);
        drop(reopened);

        // Future committed_ops_schema_version (> 3) fails cleanly with UnsupportedCommittedOpsSchema.
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_COMMITTED_OPS_VERSION_KEY,
                    4u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            txn.commit().unwrap();
        }
        let err = match RedbStorage::open(&db_path) {
            Err(err) => err,
            Ok(_) => panic!("expected UnsupportedCommittedOpsSchema(4)"),
        };
        assert!(matches!(
            err,
            RedbStoreError::UnsupportedCommittedOpsSchema(4)
        ));
    }

    #[test]
    fn put_pending_outbound_rejects_duplicate_position_legacy_id_and_wrong_generation() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);

        // Insert initial row at `/src/a` with `pos1`.
        let del_a_inner = store
            .enqueue_pending_delete(&ck, p("/src/a"), DurableDeleteBasis::Leaf(file_node(&f1)))
            .unwrap();
        let pos1 = del_a_inner.position();
        let generation = pos1.generation_u64();
        let del_a = DurableOutboundOp::Delete(del_a_inner);
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );

        // 1. Duplicate JournalPosition across distinct paths MUST fail with
        //    `JournalInvariant` without mutating `PENDING_OUTBOUND` or
        //    `PENDING_OUTBOUND_SEQ`, keeping the watermark intact.
        let dup_pos_b = DurableOutboundOp::Delete(PendingDelete::new(
            pos1,
            p("/src/b"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &dup_pos_b))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for duplicate position, got {err:?}"
        );
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/b")).unwrap(), None);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/a")).unwrap(),
            Some(del_a.clone())
        );
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 0,
                legacy_ops_settled: true,
            }
        );

        // 2. Duplicate LegacyOperationId across distinct paths MUST fail with
        //    `JournalInvariant` without mutating any table.
        let legacy_id = OperationId::legacy([0xAB; 16]).unwrap();
        let pos2 = JournalPosition::new(generation, 2).unwrap();
        let legacy_c = DurableOutboundOp::Delete(PendingDelete::with_identity(
            legacy_id,
            pos2,
            p("/src/c"),
            DurableDeleteBasis::Leaf(file_node(&f1)),
        ));
        store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &legacy_c))
            .unwrap();
        let pos3 = JournalPosition::new(generation, 3).unwrap();
        let dup_legacy_d = DurableOutboundOp::Delete(PendingDelete::with_identity(
            legacy_id,
            pos3,
            p("/src/d"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &dup_legacy_d))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for duplicate legacy op id, got {err:?}"
        );
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap(), None);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/c")).unwrap(),
            Some(legacy_c.clone())
        );

        // 3. Wrong generation (not matching active checkout generation) MUST
        //    fail with `JournalInvariant` without mutating any table.
        let wrong_gen = if generation == u64::MAX {
            generation - 1
        } else {
            generation + 1
        };
        let wrong_gen_pos = JournalPosition::new(wrong_gen, 1).unwrap();
        let wrong_gen_op = DurableOutboundOp::Delete(PendingDelete::new(
            wrong_gen_pos,
            p("/src/e"),
            DurableDeleteBasis::Leaf(file_node(&f1)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &wrong_gen_op))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for wrong generation, got {err:?}"
        );
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/e")).unwrap(), None);

        // 4. Positioned op_id mismatching position MUST fail with `JournalInvariant`.
        let mismatched_pos_op = DurableOutboundOp::Delete(PendingDelete::with_identity(
            OperationId::Positioned(pos2),
            pos3,
            p("/src/f"),
            DurableDeleteBasis::Leaf(file_node(&f1)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &mismatched_pos_op))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for mismatched positioned identity, got {err:?}"
        );
        assert_eq!(store.get_pending_outbound(&ck, &p("/src/f")).unwrap(), None);

        // 5. Overwriting the SAME path with a fresh monotonic position in the
        //    active generation remains valid and retires the old position.
        let updated_a = DurableOutboundOp::Delete(
            store
                .enqueue_pending_delete(&ck, p("/src/a"), DurableDeleteBasis::Leaf(file_node(&f2)))
                .unwrap(),
        );
        assert_eq!(updated_a.position(), pos3);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/a")).unwrap(),
            Some(updated_a)
        );
        // Old pos1 was retired when `/src/a` moved to pos3, so watermark is now 1 (pos2 is lowest).
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 1,
                legacy_ops_settled: false,
            }
        );
    }

    #[test]
    fn put_pending_outbound_rejects_payload_mutation_and_below_watermark_insert() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);

        let del_a = store
            .enqueue_pending_delete(&ck, p("/src/a"), DurableDeleteBasis::Leaf(file_node(&f1)))
            .unwrap();
        let del_b = store
            .enqueue_pending_delete(&ck, p("/src/b"), DurableDeleteBasis::Leaf(file_node(&f1)))
            .unwrap();
        let generation = del_a.position().generation_u64();

        // 1. Byte-equivalent idempotent reinsertion succeeds even though
        //    `del_a.position().seq_u64() < next_seq`.
        store
            .write_batch(|batch| {
                batch.put_pending_outbound(&ck, &DurableOutboundOp::Delete(del_a.clone()))
            })
            .unwrap();

        // 2. Mutating CAS basis under the same `(path, op_id)` or `(path, position)`
        //    MUST fail with `JournalInvariant` without modifying the stored row.
        let mutated_same_pos = DurableOutboundOp::Delete(PendingDelete::new(
            del_a.position(),
            p("/src/a"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &mutated_same_pos))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for payload mutation under same position/op_id, got {err:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/a")).unwrap(),
            Some(DurableOutboundOp::Delete(del_a.clone()))
        );

        // Also test same legacy op_id with a newer position at the same path.
        let legacy_id = OperationId::legacy([0xCD; 16]).unwrap();
        let pos3 = JournalPosition::new(generation, 3).unwrap();
        let legacy_c = DurableOutboundOp::Delete(PendingDelete::with_identity(
            legacy_id,
            pos3,
            p("/src/c"),
            DurableDeleteBasis::Leaf(file_node(&f1)),
        ));
        store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &legacy_c))
            .unwrap();
        let pos4 = JournalPosition::new(generation, 4).unwrap();
        let mutated_same_legacy_id = DurableOutboundOp::Delete(PendingDelete::with_identity(
            legacy_id,
            pos4,
            p("/src/c"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &mutated_same_legacy_id))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for payload mutation under same legacy op_id, got {err:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/c")).unwrap(),
            Some(legacy_c)
        );

        // 3. Settle `del_a` (seq=1) so watermark advances to 1 and `next_seq` is 4;
        //    attempting to insert a new op at `seq = 1 < next_seq` MUST fail with
        //    `JournalInvariant` so an op can never land below an observable watermark.
        assert!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/a"), del_a.op_id())
                .unwrap()
                .is_settled()
        );
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            CheckoutWatermark {
                generation,
                settled_seq: 1,
                legacy_ops_settled: false,
            }
        );
        let below_watermark = DurableOutboundOp::Delete(PendingDelete::new(
            del_a.position(),
            p("/src/stale"),
            DurableDeleteBasis::Leaf(file_node(&f2)),
        ));
        let err = store
            .write_batch(|batch| batch.put_pending_outbound(&ck, &below_watermark))
            .unwrap_err();
        assert!(
            matches!(err, RedbStoreError::JournalInvariant(_)),
            "expected JournalInvariant for below-watermark insert, got {err:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/stale")).unwrap(),
            None
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/b")).unwrap(),
            Some(DurableOutboundOp::Delete(del_b))
        );
    }

    #[test]
    fn replace_rejected_delete_and_rename_return_superseded_when_missing_mismatched_or_retried() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let d_old = FileMetadata::directory(10, 0o040755);
        let d_new = FileMetadata::directory(20, 0o040755);
        let new_basis = file_node(&d_new);

        // Enqueue a directory delete, a leaf delete, a directory rename, and a leaf rename.
        let (dir_del, leaf_del, dir_ren, leaf_ren) = store
            .write_batch(|batch| {
                let dir_del = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del_dir"),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&d_old),
                        mode: 0o040755,
                        retried: false,
                    },
                )?;
                let leaf_del = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del_leaf"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let dir_ren = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::subtree(
                        p("/src/ren_dir_from"),
                        p("/src/ren_dir_to"),
                        file_node(&d_old),
                        0o040755,
                        ImmutableRenamePayload::new(d_old.clone()),
                        vec![PendingDeleteSpec::new(
                            p("/src/ren_dir_from"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d_old),
                                mode: 0o040755,
                                retried: false,
                            },
                        )],
                    )
                    .unwrap(),
                )?;
                let leaf_ren = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/ren_leaf_from"),
                        p("/src/ren_leaf_to"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f1.clone()),
                    )
                    .unwrap(),
                )?;
                Ok((dir_del, leaf_del, dir_ren, leaf_ren))
            })
            .unwrap();

        let wrong_id = OperationId::from_position(
            JournalPosition::new(dir_del.position().generation_u64(), 999).unwrap(),
        );
        let seq_before = store.outbound_op_seq(&ck).unwrap();

        // Missing path, mismatched ID, wrong variant, or leaf ops all return Superseded
        // WITHOUT bumping outbound_op_seq.
        store
            .write_batch(|batch| {
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/missing"), dir_del.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/del_dir"), wrong_id, new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/del_leaf"), leaf_del.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/ren_dir_from"), dir_ren.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/missing"), dir_ren.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/ren_dir_from"), wrong_id, new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/ren_leaf_from"), leaf_ren.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/del_dir"), dir_del.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(store.outbound_op_seq(&ck).unwrap(), seq_before);

        // First retry on directory delete succeeds and persists a fresh monotonic position.
        let retried_del = store
            .write_batch(|batch| {
                batch.replace_rejected_delete(&ck, &p("/src/del_dir"), dir_del.op_id(), new_basis)
            })
            .unwrap();
        let RetryOutcome::Persisted(retried_del) = retried_del else {
            panic!("expected Persisted retry for directory delete");
        };
        assert_ne!(retried_del.op_id(), dir_del.op_id());
        assert!(retried_del.position() > dir_del.position());
        assert!(retried_del.basis().retried());
        assert_eq!(retried_del.basis().basis_node(), new_basis);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/del_dir")).unwrap(),
            Some(DurableOutboundOp::Delete(retried_del.clone()))
        );

        // Second retry (either with old op_id or new op_id) returns Superseded!
        store
            .write_batch(|batch| {
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/del_dir"), dir_del.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_delete(&ck, &p("/src/del_dir"), retried_del.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                Ok(())
            })
            .unwrap();

        // First retry on directory rename succeeds and persists a fresh monotonic position.
        let retried_ren = store
            .write_batch(|batch| {
                batch.replace_rejected_rename(&ck, &p("/src/ren_dir_from"), dir_ren.op_id(), new_basis)
            })
            .unwrap();
        let RetryOutcome::Persisted(retried_ren) = retried_ren else {
            panic!("expected Persisted retry for directory rename");
        };
        assert_ne!(retried_ren.op_id(), dir_ren.op_id());
        assert!(retried_ren.position() > dir_ren.position());
        assert!(retried_ren.retried());
        assert_eq!(retried_ren.from_basis(), new_basis);
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/ren_dir_from")).unwrap(),
            Some(DurableOutboundOp::Rename(retried_ren.clone()))
        );
        // 0x02 destination index still covers `/src/ren_dir_to`.
        assert!(
            store
                .has_unsettled_journal_cover(&ck, &p("/src/ren_dir_to/child"))
                .unwrap()
        );

        // Second retry on directory rename returns Superseded!
        store
            .write_batch(|batch| {
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/ren_dir_from"), dir_ren.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                assert_eq!(
                    batch.replace_rejected_rename(&ck, &p("/src/ren_dir_from"), retried_ren.op_id(), new_basis)?,
                    RetryOutcome::Superseded
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn settle_pending_delete_and_rename_return_settled_or_superseded() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let f1 = meta(1);
        let f2 = meta(2);

        let (del, ren) = store
            .write_batch(|batch| {
                let del = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let ren = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/old"),
                        p("/src/new"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f2.clone()),
                    )
                    .unwrap(),
                )?;
                Ok((del, ren))
            })
            .unwrap();

        let wrong_id = OperationId::from_position(
            JournalPosition::new(del.position().generation_u64(), 777).unwrap(),
        );

        // Mismatched / missing / wrong-kind calls return Superseded with 0 write txns on *_if_present.
        store.reset_write_txn_count();
        let s1 = store
            .settle_pending_delete_if_present(&ck, &p("/src/missing"), del.op_id())
            .unwrap();
        assert!(!s1.is_settled());
        assert_eq!(s1, JournalSettlement::Superseded);
        assert_eq!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/del"), wrong_id)
                .unwrap(),
            JournalSettlement::Superseded
        );
        assert_eq!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/old"), ren.op_id())
                .unwrap(),
            JournalSettlement::Superseded
        );
        assert_eq!(
            store
                .settle_pending_rename_if_present(&ck, &p("/src/old"), wrong_id)
                .unwrap(),
            JournalSettlement::Superseded
        );
        assert_eq!(
            store
                .settle_pending_rename_if_present(&ck, &p("/src/del"), del.op_id())
                .unwrap(),
            JournalSettlement::Superseded
        );
        assert_eq!(store.write_txn_count(), 0);

        // Matching delete settles and returns Settled(del); second call returns Superseded.
        let settled_del = store
            .settle_pending_delete_if_present(&ck, &p("/src/del"), del.op_id())
            .unwrap();
        assert!(settled_del.is_settled());
        assert_eq!(settled_del, JournalSettlement::Settled(del.clone()));
        assert_eq!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/del"), del.op_id())
                .unwrap(),
            JournalSettlement::Superseded
        );

        // Matching rename settles inside write_batch and returns Settled(ren); second returns Superseded.
        let (settled_ren, again_ren) = store
            .write_batch(|batch| {
                let first = batch.settle_pending_rename(&ck, &p("/src/old"), ren.op_id())?;
                let second = batch.settle_pending_rename(&ck, &p("/src/old"), ren.op_id())?;
                Ok((first, second))
            })
            .unwrap();
        assert!(settled_ren.is_settled());
        assert_eq!(settled_ren, JournalSettlement::Settled(ren));
        assert_eq!(again_ren, JournalSettlement::Superseded);
    }

    #[test]
    fn has_unsettled_journal_cover_tracks_delete_rename_from_and_rename_to_with_zero_decodes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cover.redb");
        let store = RedbStorage::open(&db_path).unwrap();
        let ck = CheckoutId::new("ck1");
        let other_ck = CheckoutId::new("ck2");
        let f1 = meta(1);
        let d = FileMetadata::directory(10, 0o040755);

        // Empty journal: fast-path returns false with 0 decodes.
        let before = store.pending_outbound_decode_count();
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/a")).unwrap());
        assert_eq!(store.pending_outbound_decode_count() - before, 0);

        // Enqueue a delete on `/src/del_dir`, a dir rename `/src/old_dir -> /src/new_dir`,
        // and TWO leaf renames sharing the same destination `/src/coll_a -> /src/shared`
        // and `/src/coll_b -> /src/shared`.
        let (del, dir_ren, coll_a, coll_b) = store
            .write_batch(|batch| {
                let del = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del_dir"),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                        retried: false,
                    },
                )?;
                let dir_ren = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::subtree(
                        p("/src/old_dir"),
                        p("/src/new_dir"),
                        file_node(&d),
                        0o040755,
                        ImmutableRenamePayload::new(d.clone()),
                        vec![PendingDeleteSpec::new(
                            p("/src/old_dir"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d),
                                mode: 0o040755,
                                retried: false,
                            },
                        )],
                    )
                    .unwrap(),
                )?;
                let coll_a = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/coll_a"),
                        p("/src/shared"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f1.clone()),
                    )
                    .unwrap(),
                )?;
                let coll_b = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/coll_b"),
                        p("/src/shared"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f1.clone()),
                    )
                    .unwrap(),
                )?;
                Ok((del, dir_ren, coll_a, coll_b))
            })
            .unwrap();

        // Check coverage for delete, rename-from, rename-to, descendants, siblings, and other ck
        // — all MUST perform ZERO `PENDING_OUTBOUND` value decodes!
        let before = store.pending_outbound_decode_count();
        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/del_dir")).unwrap());
        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/del_dir/sub/f")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/del_dir2")).unwrap());

        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/old_dir")).unwrap());
        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/old_dir/sub/f")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/old_dir2")).unwrap());

        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/new_dir")).unwrap());
        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/new_dir/sub/f")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/new_dir2")).unwrap());

        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/shared")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/shared2")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&other_ck, &p("/src/new_dir")).unwrap());
        assert_eq!(
            store.pending_outbound_decode_count() - before,
            0,
            "has_unsettled_journal_cover must perform 0 PENDING_OUTBOUND decodes"
        );

        // Settling coll_a leaves coll_b covering `/src/shared`!
        assert!(
            store
                .settle_pending_rename_if_present(&ck, &p("/src/coll_a"), coll_a.op_id())
                .unwrap()
                .is_settled()
        );
        let before_coll = store.pending_outbound_decode_count();
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/coll_a")).unwrap());
        assert!(store.has_unsettled_journal_cover(&ck, &p("/src/shared")).unwrap());
        assert_eq!(store.pending_outbound_decode_count() - before_coll, 0);

        // Settling coll_b removes `/src/shared` cover cleanly.
        assert!(
            store
                .settle_pending_rename_if_present(&ck, &p("/src/coll_b"), coll_b.op_id())
                .unwrap()
                .is_settled()
        );
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/shared")).unwrap());

        // Downgrade DB to ASPO v4 (no `0x02` entries in `PENDING_OUTBOUND_SEQ`) and reopen:
        // migration v4 -> v5 MUST rebuild `0x02` so rename-destination cover still works!
        drop(store);
        {
            let db = Database::open(&db_path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(SCHEMA_META)
                .unwrap()
                .insert(
                    SCHEMA_PENDING_OUTBOUND_VERSION_KEY,
                    4u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            // Rewrite existing rows' header byte from v5 -> v4 and strip 0x02 index rows.
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            let rows: Vec<(Vec<u8>, Vec<u8>)> = pending
                .iter()
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    let mut val = v.value().to_vec();
                    val[4..6].copy_from_slice(&4u16.to_le_bytes());
                    (k.value().to_vec(), val)
                })
                .collect();
            for (k, v) in rows {
                pending.insert(k.as_slice(), v.as_slice()).unwrap();
            }
            drop(pending);
            let mut seq = txn.open_table(PENDING_OUTBOUND_SEQ).unwrap();
            seq.retain_in::<&[u8], _>(.., |k, _| k.first() != Some(&0x02))
                .unwrap();
            drop(seq);
            txn.commit().unwrap();
        }
        let upgraded = RedbStorage::open(&db_path).unwrap();
        assert_eq!(upgraded.last_open_write_txns(), 1);
        let before_upg = upgraded.pending_outbound_decode_count();
        assert!(upgraded.has_unsettled_journal_cover(&ck, &p("/src/new_dir/deep")).unwrap());
        assert!(upgraded.has_unsettled_journal_cover(&ck, &p("/src/del_dir/x")).unwrap());
        assert_eq!(upgraded.pending_outbound_decode_count() - before_upg, 0);

        // Settling remaining ops clears cover completely, and delete_checkout cleans 0x02.
        assert!(
            upgraded
                .settle_pending_delete_if_present(&ck, &p("/src/del_dir"), del.op_id())
                .unwrap()
                .is_settled()
        );
        assert!(
            upgraded
                .settle_pending_rename_if_present(&ck, &p("/src/old_dir"), dir_ren.op_id())
                .unwrap()
                .is_settled()
        );
        assert!(!upgraded.has_unsettled_journal_cover(&ck, &p("/src/new_dir")).unwrap());
        assert!(!upgraded.has_unsettled_journal_cover(&ck, &p("/src/del_dir")).unwrap());

        // Also check delete_checkout removes 0x02 entries cleanly.
        let _ = upgraded
            .enqueue_pending_rename(
                &ck,
                PendingRenameSpec::leaf(
                    p("/src/x"),
                    p("/src/y"),
                    file_node(&f1),
                    ImmutableRenamePayload::new(f1.clone()),
                )
                .unwrap(),
            )
            .unwrap();
        assert!(upgraded.has_unsettled_journal_cover(&ck, &p("/src/y")).unwrap());
        upgraded.delete_checkout(&ck).unwrap();
        assert!(!upgraded.has_unsettled_journal_cover(&ck, &p("/src/y")).unwrap());
    }

    #[test]
    fn unsettled_journal_overlap_and_targeted_collection_cover_ancestors_descendants_and_rename_dests()
    {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("ck1");
        let other_ck = CheckoutId::new("ck2");
        let f1 = meta(1);
        let d = FileMetadata::directory(10, 0o040755);

        // 1. Empty journal fast-paths perform 0 decodes.
        let before = store.pending_outbound_decode_count();
        assert!(!store.has_any_pending_outbound(&ck).unwrap());
        assert!(!store.has_unsettled_journal_overlap(&ck, &p("/src/a")).unwrap());
        assert!(
            store
                .collect_overlapping_pending_outbound(&ck, &[&p("/src/a")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.pending_outbound_decode_count() - before, 0);

        // 2. Populate diverse unsettled ops in `ck` and an unrelated op in `other_ck`:
        //    - Delete `/src/del_dir/sub/leaf` (descendant delete under `/src/del_dir`)
        //    - Delete `/src/anc_del` (ancestor delete covering `/src/anc_del/child`)
        //    - Rename `/src/old_a/deep` -> `/src/new_a/deep` (descendant from & descendant to)
        //    - Rename `/src/old_dir` -> `/src/new_dir` (ancestor from & ancestor to)
        //    - Unrelated Delete `/src/unrelated_1`, `/src/unrelated_2`, `/src/del_dir-dash/x`,
        //      and Rename `/src/u_from` -> `/src/new_a-dash/x` (tests `-` < `/` boundary!)
        store
            .write_batch(|batch| {
                let _ = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del_dir/sub/leaf"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let _ = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/anc_del"),
                    DurableDeleteBasis::Directory {
                        basis: file_node(&d),
                        mode: 0o040755,
                        retried: false,
                    },
                )?;
                let _ = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/old_a/deep"),
                        p("/src/new_a/deep"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f1.clone()),
                    )
                    .unwrap(),
                )?;
                let _ = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::subtree(
                        p("/src/old_dir"),
                        p("/src/new_dir"),
                        file_node(&d),
                        0o040755,
                        ImmutableRenamePayload::new(d.clone()),
                        vec![PendingDeleteSpec::new(
                            p("/src/old_dir"),
                            DurableDeleteBasis::Directory {
                                basis: file_node(&d),
                                mode: 0o040755,
                                retried: false,
                            },
                        )],
                    )
                    .unwrap(),
                )?;
                let _ = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/unrelated_1"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let _ = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/unrelated_2"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let _ = batch.enqueue_pending_delete(
                    &ck,
                    p("/src/del_dir-dash/x"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let _ = batch.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/u_from"),
                        p("/src/new_a-dash/x"),
                        file_node(&f1),
                        ImmutableRenamePayload::new(f1.clone()),
                    )
                    .unwrap(),
                )?;
                let _ = batch.enqueue_pending_delete(
                    &other_ck,
                    p("/src/other_only"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;

                // Verify `RedbWriteBatch::has_unsettled_journal_overlap` in-txn.
                assert!(batch.has_unsettled_journal_overlap(&ck, &p("/src/del_dir"))?);
                assert!(batch.has_unsettled_journal_overlap(&ck, &p("/src/new_a"))?);
                assert!(!batch.has_unsettled_journal_overlap(&ck, &p("/src/none"))?);
                Ok(())
            })
            .unwrap();

        // 3. Zero-decode assertions for `has_any_pending_outbound` and `has_unsettled_journal_overlap`.
        let before = store.pending_outbound_decode_count();
        assert!(store.has_any_pending_outbound(&ck).unwrap());
        assert!(store.has_any_pending_outbound(&other_ck).unwrap());
        assert!(!store.has_any_pending_outbound(&CheckoutId::new("ck3")).unwrap());

        // Descendant delete under prefix `/src/del_dir` overlaps `/src/del_dir` (even though cover is false!).
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/del_dir")).unwrap());
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/del_dir")).unwrap());
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/del_dir/sub")).unwrap());
        assert!(!store.has_unsettled_journal_overlap(&ck, &p("/src/del_dir2")).unwrap());

        // Ancestor delete `/src/anc_del` overlaps `/src/anc_del/child/grandchild`.
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/anc_del/child/grandchild")).unwrap());
        assert!(!store.has_unsettled_journal_overlap(&ck, &p("/src/anc_del2")).unwrap());

        // Descendant rename-from `/src/old_a/deep` and descendant rename-to `/src/new_a/deep`.
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/old_a")).unwrap());
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/old_a")).unwrap());
        assert!(!store.has_unsettled_journal_cover(&ck, &p("/src/new_a")).unwrap());
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/new_a")).unwrap());
        assert!(!store.has_unsettled_journal_overlap(&ck, &p("/src/new_a2")).unwrap());

        // Ancestor rename-from `/src/old_dir` and ancestor rename-to `/src/new_dir`.
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/old_dir/x/y")).unwrap());
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/src/new_dir/x/y")).unwrap());

        // Root `/` overlaps everything in `ck`, and `other_ck` is isolated.
        assert!(store.has_unsettled_journal_overlap(&ck, &p("/")).unwrap());
        assert!(!store.has_unsettled_journal_overlap(&other_ck, &p("/src/del_dir")).unwrap());
        assert_eq!(
            store.pending_outbound_decode_count() - before,
            0,
            "has_any_pending_outbound and has_unsettled_journal_overlap must perform 0 decodes"
        );

        // 4. Targeted collection decodes ONLY the overlapping rows and deduplicates by key_path.
        //    (a) Descendant delete under `/src/del_dir` (must NOT match `/src/del_dir-dash/x`).
        let before = store.pending_outbound_decode_count();
        let rows = store
            .collect_overlapping_pending_outbound(&ck, &[&p("/src/del_dir")])
            .unwrap();
        let keys: Vec<_> = rows.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, vec![p("/src/del_dir/sub/leaf")]);
        assert_eq!(store.pending_outbound_decode_count() - before, 1);

        //    (b) Descendant rename-dest under `/src/new_a` (must resolve `from_path = /src/old_a/deep`
        //        and must NOT match `/src/new_a-dash/x`).
        let before = store.pending_outbound_decode_count();
        let rows = store
            .collect_overlapping_pending_outbound(&ck, &[&p("/src/new_a")])
            .unwrap();
        let keys: Vec<_> = rows.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, vec![p("/src/old_a/deep")]);
        assert_eq!(store.pending_outbound_decode_count() - before, 1);

        //    (c) Ancestor rename-dest `/src/new_dir/sub/file` + ancestor delete `/src/anc_del/sub`
        //        + duplicate overlapping path `/src/old_dir/child` (deduplicates `/src/old_dir`!).
        let before = store.pending_outbound_decode_count();
        let rows = store
            .collect_overlapping_pending_outbound(
                &ck,
                &[
                    &p("/src/new_dir/sub/file"),
                    &p("/src/anc_del/sub"),
                    &p("/src/old_dir/child"),
                ],
            )
            .unwrap();
        let mut keys: Vec<_> = rows.iter().map(|(k, _)| k.clone()).collect();
        keys.sort();
        assert_eq!(keys, vec![p("/src/anc_del"), p("/src/old_dir")]);
        assert_eq!(
            store.pending_outbound_decode_count() - before,
            2,
            "targeted collection must decode each overlapping row at most once and skip unrelated rows"
        );

        //    (d) Non-overlapping path decodes 0 rows.
        let before = store.pending_outbound_decode_count();
        assert!(
            store
                .collect_overlapping_pending_outbound(&ck, &[&p("/src/clean")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.pending_outbound_decode_count() - before, 0);
    }
}
