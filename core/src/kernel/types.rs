use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::merkle::DirChild;
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::recovery::EpochId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryPhase {
    Recovering,
    Sealed,
}

/// Opaque, deterministic peer identifier in the pure Sans-I/O kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

/// Checkout identifier on a slave.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckoutKey(pub String);

impl CheckoutKey {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

/// A preserved conflict sidecar captured when a remote mutation overwrites or
/// deletes divergent unsynced local content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sidecar {
    pub original_path: CanonicalPath,
    pub meta: FileMetadata,
    pub bytes: Vec<u8>,
}

/// Recovery epoch metadata advertised to slaves in `SubscribeAck` and
/// `RecoveryState` notifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryFence {
    pub prefix: CanonicalPath,
    pub seq: u64,
    pub epoch_id: EpochId,
    pub phase: RecoveryPhase,
    pub authoritative_source: Option<(PeerId, CheckoutKey)>,
}

/// Pure wire-protocol messages exchanged between [`crate::kernel::MasterKernel`]
/// and [`crate::kernel::SlaveKernel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireMsg {
    Subscribe {
        checkouts: Vec<(CheckoutKey, CanonicalPath)>,
    },
    SubscribeAck {
        accepted: Vec<(CheckoutKey, CanonicalPath, Option<SubtreeRoot>)>,
        denied: Vec<CheckoutKey>,
        fences: Vec<RecoveryFence>,
    },
    RecoveryState {
        fences: Vec<RecoveryFence>,
    },
    FileAnnounce {
        checkout: CheckoutKey,
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,
    },
    Delete {
        checkout: CheckoutKey,
        path: CanonicalPath,
        basis: FileNode,
    },
    Rename {
        checkout: CheckoutKey,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    },
    CasAccept {
        checkout: CheckoutKey,
        path: CanonicalPath,
        file_node: Option<FileNode>,
    },
    CasReject {
        checkout: CheckoutKey,
        path: CanonicalPath,
        current: Option<FileMetadata>,
    },
    RequestBytes {
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
    BulkBytes {
        checkout: CheckoutKey,
        path: CanonicalPath,
        want_hash: ContentHash,
        bytes: Vec<u8>,
    },
    DirListRequest {
        checkout: CheckoutKey,
        path: CanonicalPath,
    },
    DirListResponse {
        checkout: CheckoutKey,
        path: CanonicalPath,
        entries: Vec<DirChild>,
    },
    FileRequest {
        checkout: CheckoutKey,
        path: CanonicalPath,
    },
    RootReport {
        checkout: CheckoutKey,
        path: CanonicalPath,
        root: Option<SubtreeRoot>,
    },
    RootAck {
        checkout: CheckoutKey,
        path: CanonicalPath,
        matched: bool,
    },
    RecoveryPush {
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
    },
    RecoveryDelete {
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    },
    RecoveryRootReport {
        checkout: CheckoutKey,
        epoch_id: EpochId,
        path: CanonicalPath,
        root: Option<SubtreeRoot>,
    },
    ProtocolError {
        checkout: Option<CheckoutKey>,
        path: Option<CanonicalPath>,
        code: &'static str,
    },
}

/// Every external event that can drive [`crate::kernel::MasterKernel::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MasterEvent {
    Recv {
        peer: PeerId,
        msg: WireMsg,
    },
    PeerDisconnected {
        peer: PeerId,
    },
    /// Local edit/create directly on master's central storage.
    LocalPut {
        path: CanonicalPath,
        meta: FileMetadata,
        blob: Option<Vec<u8>>,
    },
    /// Local delete directly on master's central storage.
    LocalDelete {
        path: CanonicalPath,
    },
    /// Start an authoritative recovery epoch on `prefix` sourced from `(source_peer, source_checkout)`.
    StartRecovery {
        prefix: CanonicalPath,
        source_peer: PeerId,
        source_checkout: CheckoutKey,
        epoch_id: EpochId,
    },
    /// Logical clock tick for protocol-level idle re-ask (replaces wall-clock `Instant`).
    Tick {
        now: u64,
    },
    /// Crash and restart: drops all volatile session/pending state, preserves durable state.
    CrashRestart,
}

/// Every external effect emitted by [`crate::kernel::MasterKernel::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MasterEffect {
    Send { peer: PeerId, msg: WireMsg },
}

/// Every external event that can drive [`crate::kernel::SlaveKernel::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlaveEvent {
    Connected,
    Disconnected,
    Recv {
        msg: WireMsg,
    },
    /// Local user writes a file, symlink, or directory on disk inside `checkout`.
    LocalPut {
        checkout: CheckoutKey,
        path: CanonicalPath,
        meta: FileMetadata,
        blob: Option<Vec<u8>>,
    },
    /// Local user deletes `path` (and descendants if dir) on disk inside `checkout`.
    LocalDelete {
        checkout: CheckoutKey,
        path: CanonicalPath,
    },
    /// Local user renames `from` -> `to` on disk inside `checkout`.
    LocalRename {
        checkout: CheckoutKey,
        from: CanonicalPath,
        to: CanonicalPath,
        to_new: FileMetadata,
    },
    /// Arm this slave's checkout as the authoritative recovery source for `epoch_id`.
    ArmRecoverySource {
        checkout: CheckoutKey,
        prefix: CanonicalPath,
        epoch_id: EpochId,
    },
    /// Logical clock tick to retry any stalled local announcements or pulls.
    Tick {
        now: u64,
    },
    /// Crash and restart: drops volatile network/in-flight state, retains durable disk,
    /// index, `last_synced`, sidecars, and applied recovery epochs.
    CrashRestart,
}

/// Every external effect emitted by [`crate::kernel::SlaveKernel::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlaveEffect {
    Send { msg: WireMsg },
}
