//! Normative source: `doc/spec.md`. Topic documents under `doc/` expand
//! procedures and must not contradict that file.

mod apply;
mod bulk_tracker;
mod crawl;
mod index;

pub mod config;
pub mod control;
pub mod hash;
pub mod hashing;
pub mod keys;
pub mod master;
pub mod merkle;
pub mod meta;
pub mod path;
pub mod protocol;
pub mod recovery;
pub mod restore;
pub mod rules;
pub mod slave;
pub mod status;
pub mod storage;
pub mod transfer;
pub mod transport;
pub mod tune;
pub mod watch;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use config::{
    ConfigError, LoadedAcl, LoadedCheckout, LoadedMaster, LoadedSlave, MasterReload,
    MasterTransport, ReloadError, SlaveReload, TransportKind, log_level_filter,
};
pub use hash::{ContentHash, DirNode, FileNode, SubtreeRoot};
pub use hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
pub use keys::{
    KeyError, format_hex_key, parse_hex_key, public_from_secret, read_static_key, write_static_key,
};
pub use meta::{
    CachedMetadata, DirMetadata, EntryKind, FileMetadata, Observation, RegularFileMetadata,
    RootHandle, RootedTarget, SymlinkMetadata, VerifiedMetadata,
};
pub use path::{
    CanonicalPath, EntryName, PathError, PathScopes, RESERVED_CONFLICTS, RESERVED_TMP,
    canonical_to_host, is_reserved_root_entry, local_to_canonical, strip_central,
};
pub use protocol::{JournalPosition, LegacyOperationId, OperationId};
pub use storage::{
    CheckoutId, CheckoutWatermark, CommittedOpOutcome, DirectoryRename, DurableDeleteBasis,
    DurableOutboundOp, ImmutableRenamePayload, IndexedMeta, JournalSettlement, LastSyncedRow,
    LeafRename, MutationId, PendingDelete, PendingDeleteSpec, PendingRename, PendingRenameSpec,
    RedbReadTxn, RedbStorage, RedbWriteBatch, RedbWriteTxn, RenameEvidence, RetryOutcome,
    SubtreeFallback, UnverifiedClear, UnverifiedClearOp, VerificationBatch, VerificationPolicy,
    VerificationReceipt, VerificationScopes,
};
pub use tune::{FulfillAdmission, FulfillCap, Tune, WorkerCount, WorkerCountSpec};
pub use watch::LocalEvent;
