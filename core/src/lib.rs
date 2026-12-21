//! Normative source: `doc/spec.md`. Topic documents under `doc/` expand
//! procedures and must not contradict that file.

mod apply;
mod index;
mod unicode;

pub mod cdc;
pub mod config;
pub mod control;
pub mod disk;
pub mod hash;
pub mod hashing;
pub mod ignore;
pub mod keys;
pub mod master;
pub mod merkle;
pub mod meta;
pub mod observe;
pub mod path;
pub mod plan;
pub mod protocol;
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
pub use ignore::{CombinedIgnores, DEFAULT_IGNORES, IgnoreRules};
pub use keys::{
    KeyError, format_hex_key, parse_hex_key, public_from_secret, read_static_key, write_static_key,
};
pub use meta::{
    DirMetadata, EntryKind, FileMetadata, Observation, RegularFileMetadata, StatFingerprint,
    SymlinkMetadata, VerifiedMetadata,
};
pub use path::{
    CanonicalPath, EntryName, EscapesRoot, HostPath, PathError, RESERVED_CONFLICTS, RESERVED_TMP,
    find_on_disk_case_collision, fold_case_nfc, is_case_insensitive_path, is_reserved_root_entry,
    local_to_canonical, normalize_nfc, strip_central,
};
pub use storage::{
    CheckoutId, LastSyncedRow, MetaRow, RedbReadTxn, RedbStorage, RedbWriteBatch, RedbWriteTxn,
};
pub use tune::{FulfillAdmission, FulfillCap, Tune, WorkerCount, WorkerCountSpec};
pub use watch::LocalEvent;
