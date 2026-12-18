**Full Specification: ArborSync – Selective Subtree File Synchronization Daemon**

**Version:** 2.0 (September 2026)

**Normative.** This file is the source of truth. Start with [`overview.md`](overview.md) for the mental model. Topic documents under `doc/` expand procedures. They must not add requirements that contradict this file.

**Purpose:** A lightweight, bidirectional, central-master file sync daemon:

- one central hierarchy on the master;
- arbitrary subtree checkouts to arbitrary local paths on slaves;
- path-Merkle indexing (mode, mtime, size, content hash);
- rsync-style block deltas via `copia`;
- filesystem watching plus periodic full metadata rescans;
- mutually authenticated QUIC/UDP or TCP (TLS 1.3 mTLS, per-slave Ed25519 static keys);
- prefix ACLs per slave;
- Unix permissions preserved (no UID/GID);
- compare-and-swap on content hash; the loser is kept, never overwritten.

**Name:** ArborSync (crate / binary: `arborsync`)

```
arborsync master [--config /etc/arborsync/master.toml]
arborsync slave  [--config ~/.config/arborsync/slave.toml]
arborsync keygen --out PATH
arborsync restore [--config /etc/arborsync/master.toml] --source DIR [--prefix /] [--pretend]
arborsync recover <push|cancel|adopt-central|start|abort|status|wait|epochs>
arborsync recompute [--config /etc/arborsync/master.toml]
arborsync path [--config /etc/arborsync/master.toml] PATH
```

Config is TOML only.

---

### 0. Non-goals (v1)

- Multi-master, master-of-masters, sharded registries, or a networked SQL backend.
- A second embedded database (`sled`) or `--db-backend` switch.
- Shared cluster PSK as the authenticator; TLS session tickets/resumption; QUIC 0-RTT (mutating RPCs never use 0-RTT).
- Automatic QUIC-to-TCP fallback, UID/GID, xattrs, ACLs, BSD flags, hardlink preservation.
- Metrics HTTP port, config templating / include files, file-type push priority.
- Rejecting updates by wall-clock age.

---

### 1. Core requirements

- Master holds one filesystem hierarchy bound at `central_root` (example host path: `/central`) and one global index.
- **Canonical paths** are absolute paths in the *logical* hierarchy, never including `central_root`. The hierarchy root is `/`. A file the OS sees as `/central/src/foo.rs` has canonical path `/src/foo.rs`. This string is the only path that appears in the index, the Merkle tree, and the wire protocol.
- A **checkout** is `{ id, central, local }`:
  - `id`: stable UTF-8 string, unique among that slave’s checkouts. Not a recycled integer.
  - `central`: canonical prefix (e.g. `/src`, or `/` for a full replica).
  - `local`: absolute host path on the slave.
- **Local paths on one slave must not overlap** (neither `/a` and `/a/b` nor identical paths). **Central prefixes on one slave may overlap** (e.g. `/src` → `/opt/src` and `/` → `/backup/central` on the same host).
- Each checkout has its own index (metadata, directory hashes, last-synced hashes), updated by that checkout’s watcher and rescan.
- Bidirectional: a change in any checkout CAS-applies on the master, then fans out to every other interested checkout (including another checkout on the originating slave).
- Transport: QUIC/UDP and/or TCP, both authenticated with mutual TLS 1.3 (`rustls` + `ring`) using deterministic self-signed X.509v3 Ed25519 certificates and strict leaf SPKI pinning (no session tickets/resumption, ALPN `arborsync-quic-v4` vs `arborsync-tcp-v4`). By default (`transport = "both"`), the master listens on both UDP and TCP on `listen_addr` and serves mixed QUIC/UDP (`quinn`) and TCP (`tokio-rustls` + `yamux`) slaves concurrently; each slave selects `transport = "quic"` (default) or `transport = "tcp"`. Master authorizes the peer key against a slave ACL and restricts that slave to configured central prefixes.
- Metadata: Unix mode (type + perms + setuid/setgid/sticky), mtime, size. Ignore UID/GID.
- Conflicts: CAS on content hash. Live path always converges to the CAS winner. The loser’s bytes are written under a reserved, unsynced sidecar. mtime is preserved metadata, never an arbiter.
- Daemonized, Rust-only, no extra processes.

---

### 2. Architecture

**Master** (`arborsync master`)

- Watches `central_root`.
- Maintains the global path-Merkle index (no checkout prefix).
- Listens on UDP and/or TCP (`transport = "both"` default, or `"quic"` / `"tcp"`).
- Authenticates slaves by static public key; enforces prefix ACL.
- Accepts `Subscribe` (checkout id + central prefix only; local paths stay on the slave).
- On local change or accepted slave CAS: write the tree, recompute affected directory hashes, push to interested checkouts. Do not queue payloads for disconnected slaves.

**Slave** (`arborsync slave`)

- Reads TOML. Validates no local-path overlap before connecting.
- One QUIC or TCP connection to the master. Identifies as `slave_id`, bound to its static key.
- Per-checkout watchers and indexes (keys prefixed by checkout id).
- Translates canonical ↔ local using that checkout’s mapping.
- Drives reconcile after subscribe, every rescan interval, and on reconnect.

**Shared library** (`arborsync-core`): types, pure zero-I/O protocol rules (`rules.rs`), framing, path-Merkle, concrete `RedbStorage`, delta helpers, TLS 1.3 QUIC/TCP transport, and `Master` / `Slave` state machines (run by the binary inside single-owner `Actor<Master>` / `Actor<Slave>` threads with unified `MasterStep` / `SlaveStep` off-actor I/O effects).

**Interest rule** (single definition): a checkout is interested in a canonical path `P` iff `checkout.central` is a prefix of `P`. Prefix means `P == central` or `P` starts with `central` + `/`. `/` matches everything. Sibling `/src` does not match `/src2`.

**Data-flow example**

1. Slave `dev-alice` (ACL `/src`, `/docs`) has checkout `src` (`/src` → `/opt/projects/src`).
2. Slave `backup-1` (ACL `/`) has checkout `src` (`/src` → `/opt/src`) and checkout `bak` (`/` → `/backup/central`) — same-slave central overlap.
3. `/opt/projects/src/foo.rs` changes on alice/`src`. Alice updates that checkout’s index and sends `FileAnnounce { checkout_id = "src", ... }`.
4. Master CAS-applies onto `central_root` + global index, replies `TransferResult` (`Accepted`) to alice/`src`, then announces to every other interested checkout. `backup-1`/`src` and `backup-1`/`bak` both apply. alice/`src` does not.

---

### 3. Checkout identity and overlap

Restricted slave (`dev-alice`, ACL `/src` + `/docs`):

```toml
checkouts = [
    { id = "src",  central = "/src",  local = "/opt/projects/src" },
    { id = "docs", central = "/docs", local = "/opt/projects/docs" },
]
```

Same-slave central overlap requires `allowed_prefixes = ["/"]` (e.g. `backup-1`):

```toml
checkouts = [
    { id = "src", central = "/src", local = "/opt/src" },
    { id = "bak", central = "/",    local = "/backup/central" },
]
```

- Changing `id` or `central` is a remove + add: drop that id’s index rows; leave files on disk.
- Removing a checkout unsubscribes it and drops its index; files on disk are untouched.
- Adding a checkout subscribes and runs initial reconcile (slave root empty or leftover files vs master).
- Config file is watched; those add/remove rules apply at runtime.

**Overlap test (local):** two absolute paths overlap iff they are equal or one is a parent of the other after canonicalization (symlink-resolved at config load only). Reject the config.

**Overlap (central):** allowed. Master emits one announce per interested `(slave_id, checkout_id)`.

---

### 4. Identity and prefix ACL

Every node has a persisted Ed25519 static keypair (`arborsync keygen`).
`master` and `slave` log the public pin at startup after they read the secret file.
The pin is `hex:` plus 64 hex digits, the same form `keygen` prints to stdout.

- Slave config: `slave_id`, `slave_key_path`, `master_public_keys` (one or more pins, for master-key rotation).
- Master config: `master_key_path` and a list of slaves:

```toml
[[slaves]]
id = "dev-alice"
public_keys = ["hex:…"]          # current, plus previous during rotation
allowed_prefixes = ["/src", "/docs"]
```

Handshake: mutual TLS 1.3 (`rustls` + `ring`) using deterministic self-signed X.509v3 Ed25519 leaf certificates (`CN=arborsync`), strict leaf SPKI pinning (no intermediates, no TLS 1.2, Ed25519 signatures only, no session tickets/resumption), and ALPN domain separation (`arborsync-quic-v4` on QUIC, `arborsync-tcp-v4` on TCP). After the handshake, each side has the peer’s verified 32-byte Ed25519 public key.

- Slave disconnects if the master’s SPKI key is not in `master_public_keys`.
- Master checks the client’s SPKI key against its live-reloadable `PeerAllowlist` during TLS verification and maps it to `[[slaves]]`. Unknown key: rejected during handshake (`TransportError::UnauthorizedPeer`). `slave_id` in `Subscribe` must match that ACL row.
- Every `Subscribe` checkout `central` must be under at least one `allowed_prefixes` entry (same prefix rule as interest). Otherwise `SubscribeReject`.
- Announces, deletes, and mkdirs from a slave for a path outside its ACL are rejected.
- `allowed_prefixes = ["/"]` is a full-replica grant.
- One live connection per `slave_id`. A new session with a valid key for that id replaces the old connection.

**Rotation**

- Slave key: add the new public key to `public_keys`, reload master, switch the slave key, then drop the old key.
- Master key: add the new public key to every slave’s `master_public_keys` first, rotate the master key, then remove the old pin.

**Reloadable** without restart: log level, rate limits, `max_connections` (new accepts only), `max_checkouts_per_slave` (enforced on the next `Subscribe`; live interest is not pruned), ACL rows (add/remove slaves, prefixes, extra public keys — updates the live TLS `PeerAllowlist`), slave `master_public_keys`, slave `checkouts` (add/remove per §3), watcher debounce, rescan interval, status interval, and `[tune]` knobs (`hashing.workers` on both roles; slave `fulfill_parked.inflight`).  
**Not reloadable:** `listen_addr`, `transport`, `db_path`, `central_root`, key *paths*, `control_socket`, `control_socket_mode`, `master_addr`, slave `slave_id`.

---

### 5. Path Merkle

One tree per index (master global; one per slave checkout). This is a **directory hash tree**, not a flat `rs_merkle` leaf list. Do not use `rs_merkle`.

**Kinds:** `File = 1`, `Dir = 2`, `Symlink = 3`.

**File / symlink node** (the CAS object for a non-dir):

```
FileNode = BLAKE3(
    u8 kind
    || content_hash          # 32 bytes
    || u64be size
    || i64be mtime_ns        # Unix nanoseconds; negative allowed
    || u32be mode            # st_mode including type bits
)
```

- File `content_hash` = BLAKE3 of raw file bytes.
- Symlink `content_hash` = BLAKE3 of the target bytes as returned by the OS (no extra NUL). `size` is the target length.

**Directory node:**

```
# each child, names sorted as raw UTF-8 bytes:
entry = u8 kind || u32be name_len || name || 32-byte child_FileNode_or_DirNode
DirNode = BLAKE3(concat(entries))
```

The empty directory hash is `BLAKE3("")` (no entries). Directories are first-class: an empty dir is a node.

**Path is location, not payload.** `/src/foo.rs` is the walk `/` → `src` → `foo.rs`. Do not hash the path into the node.

**Subtree root** of a checkout is `DirNode(central)` if `central` is a directory, or the `FileNode` if someone maps a single file (allowed). Master caches every directory’s `DirNode` in the DB.

**Reconcile is a tree walk, not an inclusion proof.** If two roots differ, exchange that directory’s child list `(name, kind, node_hash)`, recurse where hashes differ, then transfer or delete only those files. Complexity follows the size of the symmetric difference, not a binary-tree proof.

Insert and delete change only ancestor `DirNode`s. No global leaf-index shift.

---

### 6. Metadata

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileMetadata {
    File(RegularFileMetadata), // size: u64, mtime_ns: i64, mode: u32 (S_IFREG | perms), content_hash
    Dir(DirMetadata),          // mtime_ns: i64, mode: u32 (S_IFDIR | perms)
    Symlink(SymlinkMetadata),  // size: u64, mtime_ns: i64, mode: u32 (SYMLINK_MODE), content_hash
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind { File = 1, Dir = 2, Symlink = 3 }
```

`FileMetadata` wraps `RegularFileMetadata`, `DirMetadata`, and `SymlinkMetadata` directly as canonical payloads whose private fields normalize POSIX file-type bits (`S_IFREG`, `S_IFDIR`, `SYMLINK_MODE = 0o120777`) across all constructors, mutators, and wire/storage deserialization boundaries (preserving wire compatibility and persisting `redb` schema v3 with atomic v2 -> v3 migration). Directories carry no `size` or `content_hash` at the type level (making invalid directory rows unrepresentable at compile time); `size()` returns `0` and `content_hash()` returns `ContentHash::ZERO` for `Dir` when computing `FileNode`. `DirNode` is computed from the parent-indexed child list in `children` (`§5`).

**Collection:** `std::fs::symlink_metadata` + streaming BLAKE3 (regular files opened with `O_NOFOLLOW | O_NONBLOCK` and checked via `fstat`). `mtime_ns` is `st_mtime * 1e9 + st_mtime_nsec`, including negative stamps. Periodic rescans and `LocalEvent::Metadata` events reuse cached `content_hash` when kind, size, and mtime match the index row; `LocalEvent::Changed` (Create/Write watcher events) always forces a regular-file rehash on both master and slave (catching same-size, same-mtime rewrites). Symlinks always re-read and hash their target bytes.

**Mode:** preserve type bits, `rwx` for ugo, setuid/setgid/sticky. Never read or write UID/GID. Symlinks record canonical `SYMLINK_MODE = 0o120777` across platforms. Apply file/dir perms with `std::fs::set_permissions` using `mode & 0o7777`; widening read-only directories during apply/delete uses symlink-safe `AT_SYMLINK_NOFOLLOW` (and Linux `O_PATH | O_NOFOLLOW | O_DIRECTORY` + `/proc/self/fd`). Set mtime with the `filetime` crate.

**Symlinks:** resolve *only* the checkout `local` and master’s `central_root` at config load. In-tree symlinks are first-class: store the target, do not follow. Following would escape the checkout and duplicate leaves.

**Skipped:** device files, sockets, FIFOs. Log and continue. Hardlinks are two independent paths (same bytes, two index rows).

**Reserved names** at a checkout root (and at `central_root`): `.arborsync-tmp`, `.arborsync-conflicts`. Not indexed, not watched, not synced.

---

### 7. Change detection

- File watches and config reload both use `notify` 8 + `notify-debouncer-full` 0.5 (recursive for synced trees, non-recursive on the config parent directory ignoring `Access` events). Debounce default 200 ms (configurable 200–500).
- Master: one watch on `central_root`.
- Slave: one watch per checkout `local`.
- Events: Create, Write, Remove, Rename, chmod/mtime (`Modify(Metadata)`). `LocalEvent::Changed` (Create/Write) forces a regular-file rehash on both master and slave; `LocalEvent::Metadata` reuses the cached hash when kind, size, and mtime match.
- **Rename:** if both `from` and `to` land in the same debounce window *and* both are inside the same checkout, announce `Rename`. Otherwise treat as Delete + Create. All rename rediscovery and fallback paths on both slave (`schedule_rename_rediscovery` → `DirtyMode::FORCED_SUBTREE`) and master (`rediscover_rename_paths` → `note_forced_subtree` / `force_subtree`) propagate forced uncached rehashing and vanished indexed-descendant detection down replaced directory subtrees. Successful indexed directory and regular-file renames preserve the atomic `ProtocolMessage::Rename` fast path (carrying `op_id: Option<OperationId>`, shared with recovered renames through `Slave::emit_pending_rename_into` + `PendingRename::to_wire_message`) while atomically marking regular-file rename destinations and all regular-file descendants of renamed directories in `UNVERIFIED_HASHES` inside `index::apply_rename_in_batch` / `index::rename_subtree_verified` (`RenameVerification::MarkDestinationFiles`, certifying the destination subtree with `VerificationPolicy` via `RedbWriteBatch::certify_subtree` so `RedbStorage::write_batch_with_receipts` mints a policy-bound `VerificationReceipt` strictly after `txn.commit()?` succeeds, and persisting `DurableOutboundOp::Rename(#[must_use] PendingRename)` — typed as `PendingRename::Leaf(LeafRename)` for files/symlinks or `PendingRename::Subtree(DirectoryRename)` carrying persisted `retried: bool` and `SubtreeFallback::{Complete(Vec<PendingDeleteSpec>), RequiresReconciliation}`, each separating its cross-session `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}` (where `LegacyOperationId(NonZeroU128)` forbids all-zero legacy IDs at the type level while preserving Protocol v4 16-byte wire encoding) from its private `NonZeroU64` monotonic `JournalPosition` and carrying an `ImmutableRenamePayload` capturing the exact original wire `to_new` `FileMetadata` — into `pending_outbound` using versioned `ASPO` v5 envelopes inseparably via `enqueue_pending_rename(PendingRenameSpec)` (backed by private `peek_next_journal_position` and private `put_pending_outbound` enforcing `JournalInvariant` uniqueness, active-generation, strict payload immutability, and below-watermark sequence checks, with no in-memory sequence cache on `Slave` and provisional `Staged` subtree claims promoted to committed `Rename` claims and emitted in Phase 3 of `publish_planned_batch`) alongside `pending_outbound_seq` (`0x00`/`0x01`/`0x02`) and `SCHEMA_META[outbound_op_seq]` on slave) and independently scheduling forced destination reconciliation (`DirtyMode::FORCED_SUBTREE.with_persisted(PersistedCoverage::from_receipt(&receipt, &ck, &to))` on slave — `(ck, path)`-bound and deferred behind the `Rename` `Subtree` claim until settlement without repeated `range_meta` scans across intervening pumps, and also reconciling restored `from` subtrees when `CasReject` undoes a rename back to `from` — and `note_forced_subtree` on master), emitting zero extra traffic when unchanged while catching same-stat edits and vanished descendants. Recovered renames across reconnect (`SubscribeAck`), reconciliation (`WalkAction::ReplayPending`), and explicit `LocalEvent::Renamed` share `Slave::replay_pending_rename_into`, which replays the exact immutable `ImmutableRenamePayload` (`to_payload`) and original `OperationId` **remote-first** via `emit_pending_rename_into` + `to_wire_message` + transactional `DeferredIndexOp::CertifySubtree` (probing `from` via `Slave::checkout_fs` → descriptor-relative `meta::RootedFs<'_>`, walking descendant components via `open_parent_confined` with `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` and stating via `fstatat(..., AT_SYMLINK_NOFOLLOW)` so symlink loops or non-directory replacements never produce `ELOOP`/`ENOTDIR`) across arbitrarily many reconnects even if `to` was subsequently edited or deleted offline (so Master resolves the rename authoritatively via live CAS or `COMMITTED_OPERATIONS` idempotent replay, after which post-settlement `DirtyMode::FORCED_SUBTREE` syncs any subsequent local edit/removal cleanly without spurious conflicts), completes all fallible `meta::RootedFs` observations before journal settlement in `settle_outbound_reject`, executes one-shot directory mtime-drift CAS retries atomically via `replace_rejected_rename` returning `RetryOutcome::{Persisted, Superseded}` published through `ClaimHandle` + `Slave::publish_retry_batch` (eliminating unjournaled retries with rollback-safe claim handling and infallible post-publish watermark reporting via `finalize_planned_batch` / `append_op_watermark_best_effort`), guards acceptance and rejection transitions via `JournalSettlement::{Settled, Superseded}`, and degrades to `SubtreeFallback::{Complete, RequiresReconciliation}` source-delete fallback (feeding newly persisted `InvalidRenameRetirement` fallback deletes directly into `schedule_committed_deletes_into`) or full reconciliation **only** upon settled authoritative Master rejection.
- **Rescan every 60 s** (configurable): full `stat` walk of the checkout (or `central_root`). Not “changed subtrees only” — the rescan exists because events were missed. Rescans reuse cached regular-file hashes when kind, size, and mtime match, hashing only on mismatch or missing row. Directory hashes stay atomically consistent via the parent-indexed `children` table on every write batch; offline `arborsync recompute` (`index::recompute_all`) exists for manual index repair. Then reconcile with master. On the master, the watch thread surveys `central_root` off-actor (reading a consistent `redb` read snapshot into `CentralWalk::ready` as `SurveyEntry { found, previous }`) and submits confirmed rows to `Actor<Master>`. A path is deleted only when a later stat says it is gone. A surveyed row is written only when `current == entry.previous.as_ref()` (matching the slave's `current != previous` stale-stat guard) and a later stat still matches.
- **Echo handling & hash generations:** there is no time-based `inflight` suppression table. Applied writes update the local index atomically with disk, so subsequent watcher events matching the indexed `FileMetadata` (kind, size, mtime, mode, content hash) are idempotent no-ops while immediate real edits (such as a `chmod` or write right after apply) are never swallowed. Asynchronous off-actor hashes carry both a per-path monotonic generation (`active_hash_gen`, bumped on every apply, delete, rename, or newer local event), a root-confined `HashNeed.target: RootedTarget` executing `RootedTarget::collect_for_hash` via descriptor-relative `open_parent_confined` + `openat(..., O_NOFOLLOW | O_NONBLOCK)` / `readlinkat` + `fstatat(..., AT_SYMLINK_NOFOLLOW)` (`EntryStat`, eliminating host-path TOCTOU across async worker boundaries), and a worker-captured `HashSnapshot` (`dev`, `ino`, `kind`, `size`, `mtime_ns`, `mode`, `ctime`, `nlink`, plus pre-read observation-time `ctime_racy` via `is_ctime_racy` captured before file/symlink reads so slow reads that outlive the coarse tick stay classified racy). Before committing any worker result, both slave and master `commit_hashed_batch` infallibly classify all four worker outcomes (`File`, `Absent`, `Skipped`, `Io`) against live disk via `HashDone::verify_at` (through descriptor-relative `meta::RootedFs::verify_snapshot`) into `VerifiedHash` (`Present`, `Absent`, `Rediscover`, `Unresolved`) — avoiding `ELOOP`/`ENOTDIR` on symlink loops via confined traversal while turning genuine per-entry filesystem verification errors such as `ENAMETOOLONG` into `VerifiedHash::Unresolved` without aborting sibling completions in the batch, and on any genuinely fatal batch error (`redb` or `PathError`) explicitly retiring both the failing entry and all remaining unprocessed `HashDone` items from `active_hash_gen`, `hashing`, outbound/crawl claims, and marking them unverified in `redb` before returning `Err`. Separating worker-claim release from resolved content observation, both `Slave` and `Master` follow a unified 4-stage verification obligation lifecycle backed by `redb`'s `UNVERIFIED_HASHES` table (`RedbStorage::get_indexed_meta` -> `IndexedMeta::{Absent, Cached, NeedsVerification}`) and shared storage-level `VerificationBatch` + `UnverifiedClearOp` + `VerificationScopes` + unforgeable `VerificationReceipt` tokens (whose `commit_marks` persists marks up front and `commit_clears` executes only on `Ok`, never clearing markers on error paths): (1) **durable invalidation & 3-stage local ingestion** — both `Master::plan_local_batch` and `Slave::plan_local_batch` (`plan_local_batch_owned`) normalize all incoming events first (Stage 1), deduplicate all `Changed`/`Removed` exact entries and overlapping/duplicate `Renamed` subtrees via `VerificationScopes` (`persist_for_checkout` eliminates O(R × N) duplicate rename-hint scans by scanning each minimal non-overlapping subtree at most once in ONE read txn + ONE `VerificationBatch::commit_marks` write txn BEFORE touching disk and minting a `VerificationReceipt` carrying `newly_marked` so clean unblocked renames still take the fast path without synchronous large-file hashing) (Stage 2), and only then execute fallible filesystem inspection (Stage 3, with `Slave::drain_rename_hints` pushing all remaining unprocessed hints back into `rename_hints` on mid-queue error instead of dropping them); `DirtyMode` carries an unforgeable, `(ck, path)`-bound `PersistedCoverage` (constructed only from `PersistedCoverage::NONE` or `PersistedCoverage::from_receipt` against a policy-bound `VerificationReceipt` whose `VerificationPolicy` enforces root confinement, reserved-name exclusion, and `PathScopes`-backed `excluded_prefixes`, minted strictly inside `core/src/storage.rs` after `txn.commit()?` succeeds) and `RenameHint` carries `persisted: bool` (upgraded only via `apply_receipt`, preserved across blocked requeues and reset whenever a fresh unpersisted forced mutation merges in) so repeated intervening outbound pumps skip blocked-subtree `range_meta` scans in O(1) rather than O(K × N), while direct `Skipped` walks, same-stat forced inspection (`meta::RootedFs::inspect_for_hash(..., true)`), `Slave::on_commit_diverged`, atomic local rename commits (`index::apply_rename_in_batch` / `index::rename_subtree_verified` with `RenameVerification::MarkDestinationFiles`), and `Slave::persist_in_flight_obligations` (before session reset/disconnect/`SubscribeAck`/`abort_rescan`/recovery preemption) likewise persist obligations atomically; (2) **worker claim & generation allocation** (`active_hash_gen`, `hashing`, and slave `OperationRegistry` provisional claims); (3) **transactional publication or explicit rollback** — on `Slave`, `PlannedBatch { plan: HashPlan, claims: Vec<ClaimHandle>, deferred_index: DeferredIndexQueue, finished_rescans: Vec<RescanWalk>, check_convergence: bool }` owns every provisional `ClaimHandle` (`Full(ClaimId)` / `DeleteRetryTransfer { claim_id, transfer_id }`, covering `Hashing`, `Staged`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull`), holds provisional `Staged` subtree claims during planning while queueing local `Delete`, `Rename`, and `CertifySubtree` `redb` mutations inside `DeferredIndexQueue` (maintaining a per-checkout `PathScopes` index for O(depth) `has_delete_cover`), and buffers completed `RescanWalk`s in `finished_rescans` until `Slave::publish_planned_batch` (finalized alongside optional best-effort `OpWatermark` via infallible `Slave::finalize_planned_batch` / `Slave::append_op_watermark_best_effort`, so post-publish watermark read failures log and skip without discarding published outbound messages or stranding registered claims) commits ALL deferred index mutations (coalescing consecutive deletes per checkout), ALL finished rescans, normalized individually-keyed `PENDING_OUTBOUND` rows (`ASPO` v5 `DurableOutboundOp::Delete(#[must_use] PendingDelete)` with separated `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}`, private `NonZeroU64` monotonic `JournalPosition`, and `DurableDeleteBasis::Leaf` or `DurableDeleteBasis::Directory { basis, mode, retried }` for full persisted `DirCasBasis` preservation, plus validated `DurableOutboundOp::Rename(#[must_use] PendingRename)` carrying persisted `retried: bool`, `ImmutableRenamePayload`, and `SubtreeFallback::{Complete, RequiresReconciliation}`, enqueued inseparably inside the transaction via `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)` — backed by private `peek_next_journal_position` and private `put_pending_outbound` enforcing transactional `JournalInvariant` uniqueness, active-generation, strict payload immutability, and below-watermark sequence checks, with no in-memory sequence cache on `Slave`), their `PENDING_OUTBOUND_SEQ` secondary-index entries (`0x00` position, `0x01` legacy, `0x02` rename-destination), and post-rename `VerificationPolicy` certifications inside ONE single ACID `RedbStorage::write_batch_with_receipts` transaction (computing post-commit root and convergence hashes inside the same transaction so Phase 3 post-commit bookkeeping is strictly infallible, enforcing `is_blocked(..., LockKind::Subtree)` in Phase 1/2b for missing paths and `absent_unverified` plus `Point`/`Subtree` for `walk.found` and deferring blocked rescan paths to `DirtyMode::CHANGED` in Phase 3 so active `Announce` claims settle and update `LAST_SYNCED` before any delete basis is derived, promoting provisional `Staged` claims to committed `Delete`/`Rename` claims, and immediately dispatching both committed mutations and unblocked rescan-enqueued `PendingDelete`s in Phase 2b/3 when `subscribed`—independent of whether `RootAck` subsequently matches or mismatches—before root/convergence reports); `PENDING_OUTBOUND` is authoritative across reconnect (`Slave::restore_pending_outbound_into` inside `on_subscribe_ack`, where `clear_session()` resets `JournalScheduler` blocked states and `ready_queue` back to `Ready` while keeping `reconcile_round` monotonic and preserving queued local `rename_hints`, before `step_crawl_into`), `on_root_ack` (calling `advance_reconcile_round` after recovery-mismatch check to release `Deferred { attempted_in }` ops with `attempted_in < new_round` into `ready_queue` and draining `ready_queue` — pruning stale ops absent from `PENDING_OUTBOUND` — in one controlled attempt on both `matched == true` alongside 1-seek `has_any_pending_outbound` and `matched == false`, so recovery-unblocked ops never lose their scheduling obligation on mismatching `RootAck`), steady-state Merkle reconciliation (`LocalReconcileState::{PendingDelete, PendingRename}` → `WalkAction::ReplayPending` in `apply_dir_child`, consulting `is_journal_op_ready` without overriding `Deferred { attempted_in }` so delayed/concurrent `DirListResponse`s cannot authorize a second retry in the same round), explicit `reconcile_delete_into` when `META` is absent, explicit `dispatch_rename_into`, AND every steady-state local observation boundary (`drain_dirty_paths`, `dispatch_path`, `dispatch_rename_into`, `commit_hashed_batch_into`, and rescan walking/commit) via the single journal-backed admission gate (`OutboundIntent::{AnnounceDir, AnnounceEntry, ReconcileAnnounce { path, kind, node }, Delete, Rename { from, to }}` + `admit_outbound_intent_into` — encapsulating private durable-journal checks over zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + targeted `collect_overlapping_pending_outbound` and allowing `ReconcileAnnounce` to supersede ONLY an exact-path matching `ClaimOp::Announce(kind, node)` via `is_blocked_except_matching_announce` / `CheckoutLockTrie::conflicts_with_excluding_one_at` — returning `Admission::{Allowed, Blocked}`, `admit_inspected_into` (`AdmissionPolicy::{Exclusive, Reconcile}` → `AdmitInspected::Admitted(AdmittedInspected)` → `apply_admitted_dirty` with `StageTarget::{BatchLocked, SingleReconcile}`), and path-bound unforgeable `DeletePermit<'a>` carrying private `(checkout_id, path)` constructed exclusively by `admit_delete_into` and consumed directly by `note_removed_into(permit, batch)`, covering ALL local steady outbound mutations including `Inspected::Absent` and `Inspected::Obstructed(CanonicalPath)` deletions—where `OutboundIntent::Delete` distinguishes pure replay of existing `Ready` `PendingDelete`s when `META` is absent from conflicts with `PendingRename` or strict-ancestor deletes—expanding ancestor directory deletes deepest-first and immediately dispatching ready blocking unclaimed durable ops when subscribed, deferring local edits/recreations and blocked rescan observations in `absorb_walked_into` as `DirtyMode::FORCED_SUBTREE` and marking `UNVERIFIED_HASHES` until settlement), scheduled across all durable journal dispatch sites by `JournalScheduler` inside `OperationRegistry` (owning checkout- and operation-scoped `JournalKey { checkout_id, op_id }` blocked states `JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { dep: RecoveryDependency }, Deferred { attempted_in }}`, per-checkout `ready_queue`, and monotonic `reconcile_round`, gated via `is_journal_op_ready(checkout_id, op_id)`, driven by executable `classify_failure_disposition` → `FailureDisposition::{AwaitSubscription, AwaitRecovery, RetireAndReconcile, DeferForReconciliation}` in `settle_outbound_failure`: `NoSession`/`UnknownCheckout` → `defer_journal_until_subscription` (`AwaitingSubscription`); `RecoveryInProgress`/`EpochUnapplied` → `defer_journal_until_recovery` (`AwaitingRecovery { dep: RecoveryDependency }`, `Entry(CanonicalPath)` or `Rename { from, to }`, preserved across `clear_outbound_checkout` and re-evaluated across `cancel_source_recovery`, `adopt_central`, `on_recovery_state`, and `on_epoch_cleared` via `Slave::reevaluate_recovery_blocks` / `OperationRegistry::on_journal_recovery_cleared`, unblocking only when `dep.overlaps_prefix(changed_prefix) && dep.all_endpoints_clear(...)`, inserting released `OperationId`s into `ready_queue`, and emitting a deduplicated `RootReport` when subscribed); permanent refusals `InvalidRename`/`InvalidRoot`/`OutsideCentral`/`ReservedName` and `DirNotEmpty` → `RetireAndReconcile`, atomically settling the refused journal row and executing its reconciliation plan—on `InvalidRename`, `InvalidRenameRetirement` feeds newly persisted fallback deletes directly into `schedule_committed_deletes_into` inside the same rollback-protected `PlannedBatch` before `pump_outbound_batch_into`, emitting immediately when unblocked or marking `DirtyMode::RECONCILE` + `needs_pump` when blocked/unsubscribed, emitting `DirListRequest` on `DirNotEmpty`, scheduling `DirtyMode::FORCED_SUBTREE` on valid endpoints, and finalizing via `finalize_planned_batch` / `append_op_watermark_best_effort`; and transient failures `KeepLive`/`SizeMismatch`/`MissingHash`/`UnknownTransfer`/`Wiping`/`Other` → `defer_journal_for_reconciliation` recording `Deferred { attempted_in }` with a strict single-retry-per-round bound until `on_root_ack` calls `advance_reconcile_round` or reconnect calls `clear_session()`, while `on_journal_dispatched`, `on_journal_settled`, and `defer_journal_*` remove from `ready_queue` and `rollback_planned_batch` re-enqueues rolled-back `Delete`/`Rename` claims via `enqueue_journal_ready`), sharing `Slave::emit_pending_deletes_into` (minimal maximal root grouping, deepest-first emission via `to_wire_message`, separated from post-replay minimal-root local presence probing via `Slave::checkout_fs` → descriptor-relative `meta::RootedFs<'_>` so symlink loops or non-directory replacements never produce `ELOOP`/`ENOTDIR`, queuing `DirtyMode::FORCED_SUBTREE` on `Here` behind the active `Delete` claim or `mark_unresolved` on `Unreadable`) and `Slave::replay_pending_rename_into` + `Slave::emit_pending_rename_into` across all replay sites, while `index::apply_leaf` calls `cancel_pending_for_replacement(ck, path, meta.is_dir())` so recreating a directory cancels only the directory row and preserves pending child deletions, and exact-ID settlement (`settle_pending_delete(ck, path, expected_op_id)` / `settle_pending_rename(ck, from, expected_op_id)` returning `JournalSettlement::{Settled, Superseded}`) guards all four acceptance and rejection transitions (`LAST_SYNCED` updates, watermark advancement, `undo_rename_disk`, fallback deletes, and stale rejection application) while removing individual rows in O(log N) only on matching `OperationId` and variant without rewriting sibling rows; `PlannedBatch` ownership is hoisted to the outermost fallible boundary across both `Slave::drain_crawl_until` (`rescan`/`finish_crawl`, via `step_crawl_into` and `drain_hash_jobs_into`) and `Slave::drain_planned_batch` (`note_local`/`note_local_batch`, via `plan_local_batch_owned` and `commit_hashed_batch_into`), as well as `pump_outbound`, `dispatch_path`, `commit_hashed_batch`, `crawl_step`, `apply_rescan_stats`, `on_subscribe_ack`, `on_root_ack`, and `on_dir_list`, so any error across steps or checkouts calls `Slave::rollback_planned_batch` (via `OperationRegistry::rollback_claim_handle`) to release every provisional claim handle (preserving sibling transfers on covering `ClaimOp::Delete` claims for `DeleteRetryTransfer`), re-enqueue rolled-back `Delete`/`Rename` claims into `ready_queue` via `enqueue_journal_ready`, clean `active_hash_gen`/`hashing`/`pending_hash`/rescan `awaiting_hash` state, drop uncommitted `deferred_index` mutations without touching `redb`, re-queue rolled-back `finished_rescans`, persist forced obligations in one atomic batch, re-queue affected paths for forced rediscovery, and invalidate affected recovery convergence caches (and `Master::retire_unpublished_plan` unwinds unpublished master `HashPlan`s on `plan_local_batch`, `commit_hashed_batch`, `adopt_survey`, `plan_existing_children`, and `rediscover_rename_paths`); and (4) **atomic clearing** upon verified completion (`index::apply_leaf` / `index::commit_leaves`, remapped inside `index::rename_subtree_verified`, or short-circuiting batched clears via `VerificationBatch::commit_clears` / `clear_hashes_unverified_ops`, with `Slave::commit_staged_tracking` keeping all fallible marker clears inside its staged-claim rollback guard) so forced watcher batches, forced subtree rediscovery, and unchanged rehash batches stay O(1) write transactions per batch and persistently unreadable/special/failing paths terminate without retry loops while future `Metadata` events, `rescan` / `adopt_survey` (including commit-time `is_unresolved` and `current != entry.previous.as_ref()` re-checks in `Slave::absorb_walked_into`/`commit_rescan` and `Master::apply_survey` that block stale off-actor stats/surveys from committing a cached hash), reconciliations, renames, reconnects, and process restarts bypass cached content hashes until resolved. `Rediscover` discards stale, torn, or replaced completions without mutating the index and re-queues `DirtyMode::FORCED_SUBTREE` / `note_forced_subtree`, and every verified directory outcome (`VerifiedHash::Present(Dir)`) unconditionally schedules forced descendant reconciliation (`mark_existing_children_dirty(..., DirtyMode::FORCED_SUBTREE)` / `plan_existing_children(..., true)`) even when directory metadata matches the index. Under racy-`ctime` semantics (`is_ctime_racy` / `coarse_tick_passed`, shared by `HashSnapshot` and apply `TargetIdentity`), pre-read `ctime_racy` forces small regular files (`<= 64 KiB`) and symlinks to re-verify live content/target regardless of delivery or sidecar delay, delayed racy large files (`> 64 KiB`) trigger one off-actor rehash (or verified apply check) once the 20 ms coarse tick passes (`coarse_tick_passed`), and non-racy files verify in O(1) `lstat` (*bounded caveat:* an in-place overwrite preserving size, mtime, and coarse kernel `ctime` on a regular file `> 64 KiB` when observation/installation, edit, and commit all complete within the same `< 20 ms` coarse tick on a coarse-`ctime` filesystem).
- Never push a path whose local `FileNode` equals `last_synced` (`StagedAnnounce` decouples local `redb` index repair via `update_index` from master notification via `notify_master`, so local reverts back to `last_synced` still repair stale local index rows without redundant protocol announcements and re-pump descendants blocked by transient `Staged` claims).

---

### 8. CAS, apply, and conflicts

Master is the replica of record. The **winner** is whatever CAS commits on the master. Every live path converges to that. The **loser** is preserved.

**Version identity:** `FileNode` (content + meta).  
**Conflict** (sidecar) only when **content_hash** differs. Meta-only CAS failure: adopt the winner’s metadata, no sidecar.

**Slave → master announce**

```
FileAnnounce { transfer_id, checkout_id, path, new: FileMetadata, basis: Option<FileNode> }
```

`checkout_id` is the announcing checkout (slave → master) or the target checkout (master → slave). Every slave-initiated transfer (`FileAnnounce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`) carries a unique `TransferId` echoed on any `SignatureRequest`, `BulkHeader`, and terminal `TransferResult`. Master skips fan-out to the pair that just committed; it does not put origin fields on the wire.

- Create: `basis = None`; master accepts if the path is absent.
- Update: master accepts if current `FileNode == basis`.
- Success: master writes the file under `central_root` (conditional atomic apply), updates index, recomputes ancestor `DirNode`s, replies `TransferResult { id, checkout_id, path, outcome: Accepted(Some(FileNode)) }`, fans out one `FileAnnounce` per other interested checkout. The origin slave sets `last_synced` from `Accepted`.
- Conflict / rejection: `TransferResult { id, checkout_id, path, outcome: Rejected(current) }`. Slave writes its local bytes to the sidecar (if content differs), then pulls `current` onto the live path and sets `last_synced`.
- Non-CAS terminal failure: `TransferResult { id, checkout_id, path, outcome: Failed(TransferFailure) }` (e.g. `MissingHash`, `KeepLive`, `DirNotEmpty`, `InvalidRename`, `InvalidRoot`, `OutsideCentral`, `ReservedName`, `RecoveryInProgress`, `EpochUnapplied`, `NoSession`, `UnknownCheckout`), allowing the sender to settle the exact `TransferId` cleanly without guesswork or stale lock leaks; on the slave, `settle_outbound_failure` classifies failures through `classify_failure_disposition` → executable `FailureDisposition::{AwaitSubscription, AwaitRecovery, RetireAndReconcile, DeferForReconciliation}` into `OperationRegistry`'s `JournalScheduler` (owning `JournalKey { checkout_id, op_id }` blocked states, per-checkout `ready_queue`, and monotonic `reconcile_round`): `AwaitSubscription` calls `defer_journal_until_subscription` (`AwaitingSubscription`); `AwaitRecovery` calls `defer_journal_until_recovery` (`AwaitingRecovery { dep: RecoveryDependency }`, `Entry(CanonicalPath)` or `Rename { from, to }`, preserved across `clear_outbound_checkout` and re-evaluated across `cancel_source_recovery`, `adopt_central`, `on_recovery_state`, and `on_epoch_cleared` via `Slave::reevaluate_recovery_blocks` / `OperationRegistry::on_journal_recovery_cleared`, unblocking only when `dep.overlaps_prefix(changed_prefix) && dep.all_endpoints_clear(...)`, inserting released `OperationId`s into `ready_queue`, and emitting a deduplicated `RootReport` when subscribed); `RetireAndReconcile` (`InvalidRename`, `InvalidRoot`, `OutsideCentral`, `ReservedName`, `DirNotEmpty`) atomically settles the refused durable journal row and runs its reconciliation plan (on `InvalidRename`, `InvalidRenameRetirement` enqueues valid fallback deletes when `from` is `Gone` and feeds them directly into `schedule_committed_deletes_into` inside the same rollback-protected `PlannedBatch` before `pump_outbound_batch_into`, emitting immediately when unblocked or marking `DirtyMode::RECONCILE` + `needs_pump` when blocked/unsubscribed; emitting `DirListRequest` on `DirNotEmpty`; scheduling `DirtyMode::FORCED_SUBTREE` on valid endpoints; and finalizing via infallible `finalize_planned_batch` / `append_op_watermark_best_effort`); and `DeferForReconciliation` (`KeepLive`, `SizeMismatch`, `MissingHash`, `UnknownTransfer`, `Wiping`, `Other`) calls `defer_journal_for_reconciliation` to record `Deferred { attempted_in }` (strict single-retry-per-round bound: `WalkAction::ReplayPending` consults `is_journal_op_ready` without overriding `Deferred { attempted_in }`) until `advance_reconcile_round` in `on_root_ack` releases ops with `attempted_in < new_round` into `ready_queue` and drains `ready_queue` on both `matched == true` and `matched == false`, or `clear_session()` resets on reconnect.
- `kind = Dir`: announce only, no bulk stream. `kind = Symlink`: bulk body is the target bytes (`Whole`).

**Delete**

```
Delete { transfer_id, op_id: Option<OperationId>, checkout_id, path, basis: FileNode }
```

Master accepts iff current `FileNode == basis` (or replays the cached `Accepted(None)` outcome from watermark-controlled `COMMITTED_OPERATIONS` (`ASCO` v3 — storing `OperationId::Positioned(JournalPosition)` under tag `0x00` and migrated `OperationId::Legacy(LegacyOperationId)` under tag `0x03`, never blindly FIFO-evicted while unsettled) when `op_id` is `Some(id)` and was already committed for `(slave_id, checkout_id)` with matching `(path, basis)` across a disconnect/restart, without mutating central disk or triggering spurious conflicts), then removes the path (kernel-atomic `rmdir` for steady-state empty dirs so unindexed children are never lost; atomic rename into `.arborsync-tmp/trash-*` for files/symlinks), atomically records `op_id` in `COMMITTED_OPERATIONS` alongside the index commit, replies `TransferResult` (`Accepted(None)`), and fans out `Delete` with that basis (`op_id: None` on master fan-out). Similarly, `Rename` carries `op_id: Option<OperationId>` recorded atomically in `COMMITTED_OPERATIONS` on commit so replayed renames return the original committed `Accepted(Some(to_node))` idempotently even if another peer subsequently modified or removed `to`. Positioned `0x00` entries in `COMMITTED_OPERATIONS` are reclaimed only when the slave advances its contiguous settled `CheckoutWatermark` via `Subscribe` (`CheckoutRef { op_generation, settled_op_seq, legacy_ops_settled }`, falling back conservatively to `CheckoutWatermark::UNVERIFIED = (0, 0, false)` on storage read error) or `OpWatermark { checkout_id, generation, settled_seq, legacy_ops_settled }` (with abandoned generations reclaimed on `Subscribe` without touching `0x03` rows), while migrated `0x03` legacy entries are reclaimed exclusively when `legacy_ops_settled == true`. For directory `Delete` and `Rename` rejections reflecting only directory `mtime` drift, `settle_outbound_reject` completes all fallible confined filesystem observations via `Slave::checkout_fs` (`meta::RootedFs<'_>`) before any journal settlement or retry, and `should_retry_dir_mtime_cas` allows at most one immutable retry executed atomically via `replace_rejected_delete` / `replace_rejected_rename` → `RetryOutcome::{Persisted, Superseded}`, settling the prior `op_id`, allocating a fresh `JournalPosition` / `OperationId::Positioned(new_pos)` with persisted `retried: true` in `PENDING_OUTBOUND`, recording `ClaimHandle::{Full, DeleteRetryTransfer}`, and publishing the retry via shared `Slave::publish_retry_batch` ONLY when `Persisted` (eliminating unjournaled retries, rolling back cleanly via `OperationRegistry::rollback_claim_handle` without disturbing sibling transfers on a covering `ClaimOp::Delete`, and finalizing post-publish watermarks via infallible `finalize_planned_batch` / `append_op_watermark_best_effort`). All four delete/rename acceptance and rejection settlement transitions check `JournalSettlement::{Settled, Superseded}` before mutating `LAST_SYNCED`, advancing `OpWatermark`, running `undo_rename_disk`, emitting fallback deletes, or applying rejection sidecars/pulls.

Replica delete on a slave: delete the live path only if local `FileNode == last_synced` (or `==` announced basis). If local content differs, sidecar the local bytes, then delete the live path (master won). Both `Slave::on_delete` and `Slave::remove_path_with_policy` handle `ApplyError::EscapesRoot` cleanly when `meta::RootedFs::probe_presence` (via `Slave::checkout_fs`) confirms `PathPresence::Gone` beneath an intermediate symlink (including symlink loops) or non-directory ancestor, clearing stale index/`last_synced`/`unverified_hashes`/pending-subtree rows without session error.

**Master → slave announce** (watcher or fan-out)

Same `FileAnnounce` / `Delete` with `origin` = master (no checkout) and `basis` = the pre-change `FileNode` (or `None` for create). Slave:

| Local state | Action |
|---|---|
| absent, create | apply |
| `FileNode == basis` | apply |
| `FileNode == new` | no-op, refresh `last_synced` |
| content_hash differs | sidecar local, apply incoming |
| content_hash same, meta differs | apply incoming meta (off-actor `ApplyMetaJob` with RAII `MetaJobGuard` O(dropped) retirement queue + persistent `needs_pump`, strictly observational `take_status()`, and semaphore-bound `CompletedMetaJob` FD lifetime) |

Before touching live disk during inbound `File`/`Dir`/`Symlink` winner application (`on_unbased_file_announce`, `apply_winner_or_meta`, `apply_file_meta_or_new`, and `apply_new`), the slave classifies the target path via `Slave::checkout_fs` (`meta::RootedFs::inspect_target` → `meta::TargetState::{Present(EntryStat), Missing, Obstructed(CanonicalPath), Unreadable}`, walking descendant components via descriptor-relative `open_parent_confined` with `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` and stating the leaf via `fstatat(..., AT_SYMLINK_NOFOLLOW)`): whenever a strict ancestor is obstructed by a non-directory or symlink (including symlink loops), `Slave::on_obstructed_target` drops the inbound entry at `path`, clears the checkout convergence cache, schedules `DirtyMode::FORCED_SUBTREE` on the obstructing canonical ancestor, and pumps outbound work instead of failing with `ELOOP`, `ENOTDIR`, or `ApplyError::EscapesRoot`. Symmetrically, unified descriptor-relative confined inspection through `meta::RootedFs<'_>` (`Slave::checkout_fs`, `Master::central_fs`, `RootedFs::read_dir_names` in `crawl.rs`, and `HashNeed.target: RootedTarget` → `RootedTarget::collect_for_hash` in `hashing.rs`, with raw unconfined host-path inspection helpers private to `core/src/meta.rs`) surfaces first-class `meta::Inspected::Obstructed(CanonicalPath)` across Master (`note_changed_inner`, `adopt_survey`, `note_renamed`) and Slave (`drain_dirty_paths`, `admit_inspected_into` / `apply_admitted_dirty`, `dispatch_path`, `dispatch_rename_into`, `dir_index_matches_disk`, and `reconcile.rs`), removing stale indexed descendants (via `admit_delete_into` → path-bound `DeletePermit<'a>` carrying private `(checkout_id, path)` → `note_removed_into(permit, batch)` on Slave, `note_removed` on Master) and re-observing the obstructing ancestor (`DirtyMode::FORCED_SUBTREE` on Slave, `note_changed_inner` on Master) without host-path TOCTOU or `ELOOP`/`ENOTDIR`.

**Atomic apply:** stage into `{checkout_local}/.arborsync-tmp/<unique>` (same filesystem) with incremental `BLAKE3` (`BulkStage` → `VerifiedContent`), `fsync`, and publish through typed 4-stage conditional filesystem transactions (`PreparedMutation` → `AppliedMutation` → `ValidatedMutation` → `CommittedMutation`) in `core/src/apply/` (`mod`, `transaction`, `displacement`, `recovery`, `rollback`, `staging`, `filesystem`, `sidecar`). Mutation inputs use kind-typed `PreparedEntry` variants pairing `DirMetadata`, `RegularFileMetadata`, and `SymlinkMetadata` with kind-specific `FileSource` and `SymlinkSource` so mismatched entry kinds or content sources are unrepresentable at compile time. Staged directories are created with `(mode & 0o7777) | 0o700` so every owner-writable directory already carries its exact intended permission bits before swap/rename, while read-only directories (`0o555`, `0o000`) retain owner `rwx` for cross-parent rename/exchange until `finish_applied` sets their final mode and mtime. Temporary and recovery state is partitioned into **three disjoint buckets**:

- **Bucket A** (`.arborsync-tmp/*` excluding `displaced/` and `retained/`): disposable staging files and post-commit trash, unconditionally wiped on startup.
- **Bucket B** (`.arborsync-tmp/displaced/`): active pending displacements and rollback target isolation (`DisplacedDisposition::RollbackCheck`) paired with durably `fsync`ed v2 `.record` manifests (`mutation_id`, `staged_ino`, `staged_meta`, `expected_previous`, and `disposition`: `PreserveAsConflict`, `RestoreIfMissing`, `DisposableTrash`, or `RollbackCheck`). Bucket B entries are **never** discarded on `(dev, ino)` alone — only when `mutation_id` is in `COMMITTED_MUTATIONS` or verified content+metadata (`observe_path_once_stable`, or empty directory with exact `eff_mode == (staged_meta.mode() & 0o7777)` and no `0o700` wildcard) matches `staged_meta`.
- **Bucket C** (`.arborsync-tmp/retained/` on Master, `.arborsync-conflicts/` on Slave): durably quarantined conflicts that startup wipe never deletes and startup recovery never auto-restores into the live tree, ensuring retained conflicts cannot resurrect subsequently deleted live files.

Post-apply validation verifies live metadata expectations, and `ValidatedMutation::commit_with` encodes the `redb` commit boundary in the type system: callers pre-collect ancestor observations and delete-fanout snapshots before invoking `commit_with`, which executes the `redb` `write_batch` (`META`, `CHILDREN`, `DIR_NODES`, `LAST_SYNCED`, and `COMMITTED_MUTATIONS` recording `MutationId`) and returns `CommittedMutation` on success (making post-commit rollback unrepresentable and keeping post-commit bookkeeping strictly infallible) or automatically triggers rollback on `redb` error. If validation, conflict sidecaring, or the `redb` commit fails, rollback uses **isolate-first, validate-second** verification: `TargetIdentity` captures expected installed `ExpectedEntry` alongside `(dev, ino, kind)`, isolates the live target out of the live namespace into Bucket B (`DisplacedDisposition::RollbackCheck`) or via atomic exchange first, and verifies inode, metadata, and `BLAKE3` content hash (plus emptiness for directories) before discarding it — detecting in-place writes to the same inode, classifying obstructed non-directory or symlink ancestors via top-down `lstat` (`TargetSlotState`) as conflicts without ever following symlink ancestors, and preserving both versions (`RollbackError::TargetChanged`) if an external writer intervened (quarantining displaced entries into Bucket C rather than leaving them in Bucket B). Only `CommittedMutation` authorizes reclaiming (`reclaim_with_store`) or detaching (`into_trash_path_with_store` → `MasterStep::ReclaimTrash`) the displaced entry and best-effort pruning `MutationId` from `COMMITTED_MUTATIONS`.

On startup (`recover_and_wipe_tmp_with_store` / `prepare_root_with_store`), every recovery step is idempotent and crash-restartable, resolving Bucket B (`.arborsync-tmp/displaced/*.record`) before wiping Bucket A (and never touching Bucket C):

| Startup condition | Action |
|---|---|
| Partial quarantine restart | `.entry` is already in Bucket C (`retained/`) with leftover `.record` in `displaced/`: finish writing `.info` metadata if absent and delete `.record` without touching the live tree |
| Committed in `redb` | `mutation_id` is present in `COMMITTED_MUTATIONS`: reclaim `.entry` + `.record` and prune `mutation_id` (never resurrecting committed deletes or writing spurious sidecars) |
| Verified uncommitted staged / rollback-isolated entry | `(dev, ino)` matches `staged_ino` **and** verified content+metadata (`observe_path_once_stable`, or empty dir with strict exact mode `eff_mode == (staged_meta.mode() & 0o7777)`, with no `0o700` wildcard) matches `staged_meta`: discard `.entry` + `.record` safely (never on `(dev, ino)` alone) |
| Uncommitted `RollbackCheck` (modified target) | Isolated live entry did not match `staged_meta` (concurrent user edit): classify the live slot top-down via `lstat` (`TargetSlotState`) without following symlink ancestors; restore via `rename_noreplace` if unobstructed and absent, else quarantine into Bucket C (preserving any obstructing non-directory or symlink ancestor) |
| Uncommitted `PreserveAsConflict` / `RestoreIfMissing` | Slave rescues into `.arborsync-conflicts/` (Bucket C, preserving non-UTF-8 child names via raw-byte-escaped paths) and deletes `.record`; Master classifies the live slot top-down via `lstat` (`TargetSlotState`) — quarantining into Bucket C if an ancestor is obstructed by a non-directory or symlink (never following symlink ancestors), restoring via `rename_noreplace` if absent, or atomically swapping back **only** when v2 `mutation_id` + `staged_ino` + verified `staged_meta` (including exact directory permission mode `eff_mode == (staged_meta.mode() & 0o7777)` with no `0o700` wildcard) prove `target` still holds the unmodified uncommitted staged entry (re-verifying the swapped-out entry and conservatively quarantining to Bucket C on any mode mismatch, race, or legacy v1 ambiguity) |
| Corrupt / orphaned / missing `.entry` | Leave untouched in Bucket B (`displaced/`), skip removing `displaced/`, and log a warning |

Never patch in place. Directories apply through `PreparedMutation` (never symlink-following `create_dir_all` during reconciliation: `ensure_local_dir` preserves existing real local directories and routes non-directory occupants such as symlinks or regular files through `.arborsync-conflicts/`); every single-path, delete, and rename mutation verifies an explicit `CommitPostcondition` decoupled from `RollbackPlan` (`LeafInstalled` with `ctime`/`nlink` change detection plus pre-read `ctime_racy` captured in `TargetIdentity::of_path_verified` and verified content/target fallback via `TargetIdentity::verify_live_for_commit` for `<= 64 KiB` regular files, symlinks, and delayed `> 64 KiB` regular files once `coarse_tick_passed` (`racy_delayed_large_file`), keeping the exact §7 bounded caveat: an in-place overwrite preserving size, mtime, and coarse kernel `ctime` on a regular file `> 64 KiB` when observation/installation, edit, and commit all complete within the same `< 20 ms` coarse tick on a coarse-`ctime` filesystem; `DirInstalled` with exact permission bits; `Absent`; `RootEmpty`; and two-endpoint `Renamed`) via `ValidatedMutation::verify_postcondition` centrally inside `ValidatedMutation::commit_with` before invoking the `redb` transaction — rolling back safely and returning `CommitOutcome::Diverged` (preserving concurrent local replacements untouched, quarantining displaced entries, and routing all 6 slave commit paths through unified `Slave::on_commit_diverged` to invalidate in-flight hash prefixes, force `DirtyMode::FORCED_SUBTREE` — also used by all `schedule_rename_rediscovery` paths on slave and mirrored by `force_subtree` rename rediscovery on master — to propagate forced uncached re-hashing and vanished indexed-descendant discovery down replaced or diverging directory subtrees, and clear the checkout convergence cache, while clearing stale index/`last_synced` rows on delete divergence and omitting `DirListRequest` on reconcile dir divergence); steady-state empty directory deletes use kernel-atomic `rmdir` (returning `Rejected` if non-empty), while regular file/symlink deletes and force-removes displace atomically before index commit and `TransferResult` (`Accepted`), then reclaim off-actor. Corrupt delta → request `Whole` once; still fail → leave last good live file, log, wait for next reconcile.

**Sidecar path:** `{checkout_local}/.arborsync-conflicts/{canonical-relative}--{content_hash_hex[0..16]}` (with raw-byte-escaped segments when rescuing displaced subtrees containing non-UTF-8 child names). Create parent dirs as needed. Never place conflict files beside the original under a syncable name.

**Type change** (file ↔ dir ↔ symlink): one `FileAnnounce`. CAS on the old `FileNode`. Accept deletes then creates, one `commit_leaves` batch, one `TransferResult` (`Accepted`). Fan-out uses the previous `FileNode` as basis. Master steady-state CAS and online recovery writes share one unified `WriteAuthority` (`SteadyCas` | `Recovery`) pipeline, and all core branching decisions live in pure zero-I/O functions in `core/src/rules.rs`.

**Same-slave central overlap:** apply per checkout independently. Origin checkout is skipped on fan-out; the other local copy is updated via announce, not by copying locally out-of-band.

There is no `latest-wins` / `local-wins` / `manual` policy knob and no `max_update_age_seconds`.

---

### 9. Content transfer (`copia`)

Recipient-driven. Never compute a forward delta against a cached snapshot of the other side.

1. After a successful CAS decision (or a pull the slave already knows it wants), the **recipient** of bytes sends `SignatureRequest { transfer_id, checkout_id, path, want_hash, signature }` where `signature` is `copia`’s signature of the local basis, or empty if there is no basis / size < 4 KiB / first create / symlink / `encode_control` of that request would exceed 1 MiB. An empty signature means the sender must use `encoding = Whole`.
2. Sender replies on a **bulk stream**: raw file bytes (`Whole`), symlink target bytes (`Whole`), or a `copia` delta (`Delta`). Directories have no bulk transfer. The body is sent as chunks of at most 16 MiB. A whole-file apply writes each chunk to `.arborsync-tmp` and hashes that file. A chunk larger than 16 MiB is refused before that chunk is allocated. The logical body may be larger than 1 GiB.
3. Recipient verifies BLAKE3 == `want_hash` before rename (`want_hash` is `content_hash`, not `FileNode`).

`copia` is the delta engine only. Do not use its hub/bisync CLI protocol.

---

### 10. Reconcile (slave-driven)

After `SubscribeAck`, every rescan interval, and on reconnect:

1. On `SubscribeAck`, the slave resets session-scoped claims and `JournalScheduler` blocked states and `ready_queue` via `OperationRegistry::clear_session()` (keeping `reconcile_round` monotonic and preserving queued local `rename_hints` across session reset) and first replays BOTH `Ready` durable `PendingDelete` and `PendingRename` rows remote-first (`Slave::restore_pending_outbound_into`) before stepping rescans so active `Delete`/`Rename` claims are registered immediately (separating remote delete replay via `emit_pending_deletes_into` from post-replay minimal-root local presence probing via `Slave::checkout_fs` (`meta::RootedFs<'_>`) — preventing `ELOOP`/`ENOTDIR` on symlink loops or non-directory replacements — and queuing `DirtyMode::FORCED_SUBTREE` behind the active `Delete`/`Rename` claim and single-gate `OutboundIntent` (`AnnounceDir`, `AnnounceEntry`, `ReconcileAnnounce`, `Delete`, `Rename { from, to }`) admission via `admit_outbound_intent_into` over zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + targeted `collect_overlapping_pending_outbound` so Master authoritatively resolves `op_id` before any local recreation or edit is announced); it then sends `RootReport { checkout_id, path: central, root }` for each checkout. The `SubscribeAck` report uses the current index and does not wait for a still-running rescan walk. Names the walk indexes in that session are announced as they are found.
2. Master replies `RootAck { matched, master_root }`. After checking recovery mismatch, `Slave::on_root_ack` calls `advance_reconcile_round(checkout_id)` (enqueuing released `Deferred { attempted_in }` ops with `attempted_in < new_round` into `JournalScheduler::ready_queue`) and drains `ready_queue` (pruning stale ops absent from `PENDING_OUTBOUND`) in one controlled attempt on both `matched == true` (alongside 1-seek `has_any_pending_outbound` for remaining unclaimed durable `PENDING_OUTBOUND` ops, pumping newly unblocked outbound work in the same `PlannedBatch`) and `matched == false` (dispatching both round-released and recovery-unblocked ops alongside `DirListRequest` independent of Merkle-tree membership).
3. On mismatch (or empty slave), slave walks:
   - `DirListRequest` / `DirListResponse` for the directory (`name`, `kind`, `node_hash`, read directly from `CHILDREN`). A listing that would exceed `MAX_DIR_LIST_PAYLOAD` (`MAX_CONTROL_FRAME / 4`) is split. `DirListResponse.more` means later names remain. The slave must not treat those unsent names as absent. It continues with `DirListRequest.after` set to the last name on the page.
   - Name only on master → under `TreeAuthority::Steady`, `rules::decide_under` / `rules::decide_child` inspects typed `LocalReconcileState::{Absent, Present(FileNode), PendingDelete, PendingRename}` combining the live index with `pending_outbound`: if an unsettled `PendingDelete` or `PendingRename` exists for the child, `WalkAction::ReplayPending` consults `is_journal_op_ready` without overriding `Deferred { attempted_in }` (enforcing a strict single-retry-per-round bound so delayed or concurrent `DirListResponse`s cannot trigger a second retry in the same round) and replays ready pending deletes/renames remote-first (queuing `DirtyMode::FORCED_SUBTREE` behind the active `Delete`/`Rename` claim if recreated/modified locally so Master resolves `op_id` first) instead of pulling/resurrecting; under `TreeAuthority::Restore`, central always pulls cleanly. Otherwise pull create (or `ensure_local_dir` for directories, which never calls symlink-following `create_dir_all`: it preserves existing real local directories, routes non-directory occupants such as symlinks or regular files through `.arborsync-conflicts/`, and relies on `ValidatedMutation::commit_with`'s mandatory `verify_postcondition` (`CommitPostcondition::DirInstalled`, checking exact permission bits) before index commit, rolling back safely and calling `Slave::on_commit_diverged` without emitting `DirListRequest` on concurrent replacement or chmod).
   - Name only on slave → `FileAnnounce` create when `last_synced` is absent or local still equals it. The slave clears `last_synced` before that announce so the bytes are offered again with `basis = None`. If local differs, announce CAS. After a create or CAS announce of a directory, the slave also sends `DirListRequest` for that path. The master lists the directory after it applies the announce. That walk covers nested leftover files in the same session.
   - Both present, hashes differ → recurse if dir; if file, 3-way on `last_synced` (`rules::decide_child`):
     - local == last_synced, master != last_synced → pull;
     - local != last_synced, master == last_synced → announce CAS;
     - both differ and local != master → announce CAS; expect `TransferResult` (`Rejected`) or win; §8 handles the loser.

Active and sealed recovery epochs govern authority for overlapping prefixes (`rules::decide_under`): `Subscribe` is answered with `RecoveryState` before `SubscribeAck` whenever active or sealed epochs in `recovery_epochs` overlap the slave's checkouts, and slaves pipeline `EpochReport` immediately after `Subscribe`. Under an unapplied sealed epoch (`TreeAuthority::Restore`), slave-only paths are dropped locally (`DropLocal`, sidecaring only when live `content_hash` differs from stored last-synced content hash) and divergent files/symlinks pull central; brand-new non-empty checkouts with no history under the prefix quarantine until `arborsync recover adopt-central` or `recover push`. Under an active authorized source push (`TreeAuthority::PushSource`), the armed slave refuses central mutations and pushes creates/replaces (`RecoveryPush`) and deletes (`RecoveryDelete`). On the master, recovery no-op and metadata-only fast paths verify live central disk state (`observe_path`) rather than trusting cached index rows alone, and periodic rescans maintain normalized per-prefix `last_observed` delta tracking in an ordered `ObservedTree` (`BTreeMap` ASCII prefix-range giving `O(log N)` leaf updates and `O(log N + K)` subtree pruning, compared via `recovery_meta_equivalent` ignoring POSIX directory mtime drift while comparing directory mode bits and exact file/symlink metadata and content hash) so stable periodic rescans never stall sealing while genuine new, modified, or deleted central entries advance per-prefix `change_gen` and invalidate in-flight seals. Before auto-sealing on `RecoveryRootReport`, master requires zero overlapping outstanding work (pending bulks, active bulk streams, or in-flight central hashes) and emits `MasterStep::VerifyRecoverySeal(SealVerifyJob)` to run two-phase uncached central disk verification off-actor (`tokio::task::spawn_blocking`, bounded by a single-permit semaphore in `src/master.rs`) — Pass 1 hashes every file/symlink with `observe_path_once_stable_with_stat` while recording `DirSnapshot`s and `LeafSnapshot`s, and Pass 2 re-stats and re-enumerates every visited directory and re-stats every visited leaf via `recheck_seal_snapshots`. `Master::finish_verify_recovery_seal` settles the result on the actor, refuses to seal (and avoids reconciling a torn manifest) whenever Pass 2 observed concurrent disk changes, per-prefix `change_gen` advanced, or new overlapping work started, and runs a fast on-actor pre-seal `recheck_seal_snapshots` barrier immediately before reconciling and committing `Sealed` to `redb` (closing the off-actor return, watcher-debounce, and actor-queue window). *Operational caveat:* POSIX userspace verification cannot atomically lock an entire directory tree against external writers racing concurrently with or after the final pre-seal metadata barrier; strict recovery isolation requires quiescing external writers to the central prefix during the final seal or using filesystem snapshot isolation. Convergence is confirmed by `EpochCleared` (persisted in `slave_epochs` and `applied_recovery`). The operator runbook is in [`restoring.md`](restoring.md).

Initial populate is this walk with `last_synced` empty.

Master does **not** buffer updates for offline slaves. Reconnect + reconcile is the only catch-up.

---

### 11. Wire protocol

**Framing.** Both QUIC and TCP (`yamux`) expose byte streams (`core/src/transport/framing.rs`). Every control message is:

```
u32be length || bincode(Envelope)
Envelope { version: u16 = 4, msg: ProtocolMessage }
```

One long-lived bidirectional **control stream** (opened by the slave after handshake). **Bulk streams** are one unidirectional transfer each: a framed `BulkHeader`, then chunks of at most 16 MiB (`u32be len || bytes`) whose concatenation is `size` bytes followed by clean EOF. Do not put file bodies inside bincode.

Transport version & protocol domain separation (`PROTOCOL_VERSION = 4`, `PROTOCOL_PREAMBLE = b"arborsync-v4"`) is enforced via TLS 1.3 ALPN: `arborsync-quic-v4` on QUIC/UDP and `arborsync-tcp-v4` on TCP. Mismatch → disconnect.

```rust
pub struct CheckoutRef {
    pub id: String,
    pub central: CanonicalPath,
    pub op_generation: u64,
    pub settled_op_seq: u64,
    pub legacy_ops_settled: bool,
}
pub struct CheckoutAck { pub id: String, pub central: CanonicalPath, pub master_root: SubtreeRoot }
pub struct TransferId(pub u64); // 0 = TransferId::NONE (master-originated fan-out / pulls)
pub struct JournalPosition { generation: NonZeroU64, seq: NonZeroU64 } // private non-zero monotonic journal reclamation position
pub struct LegacyOperationId(NonZeroU128); // validated non-zero historical 128-bit identity (wire-encoded as [u8; 16] big-endian; Protocol v4 bytes unchanged)
pub enum OperationId {
    Positioned(JournalPosition),  // fresh identity matching monotonic JournalPosition
    Legacy(LegacyOperationId),    // non-zero historical 128-bit identity preserved across ASPO v2 / ASCO v1 migration
}

pub enum TransferFailure {
    MissingHash, KeepLive, SizeMismatch { got: u64, want: u64 }, UnknownTransfer,
    Wiping, DirNotEmpty, RecoveryInProgress, EpochUnapplied, InvalidRename,
    InvalidRoot, OutsideCentral, ReservedName, NoSession, UnknownCheckout,
    Other { code: String, message: String },
}

pub enum TransferOutcome {
    Accepted(Option<FileNode>),      // None = delete
    Rejected(Option<FileMetadata>),
    Failed(TransferFailure),
}

pub struct TransferResult {
    pub id: TransferId,
    pub checkout_id: String,
    pub path: CanonicalPath,
    pub outcome: TransferOutcome,
}

pub enum ProtocolMessage {
    Subscribe { slave_id: String, checkouts: Vec<CheckoutRef> },
    SubscribeAck { checkouts: Vec<CheckoutAck> }, // id, central, master_root
    SubscribeReject { reason: String, denied_centrals: Vec<CanonicalPath> },

    RootReport { checkout_id: String, path: CanonicalPath, root: SubtreeRoot },
    RootAck { checkout_id: String, path: CanonicalPath, matched: bool, master_root: SubtreeRoot },
    DirListRequest { checkout_id: String, path: CanonicalPath, after: Option<EntryName> },
    DirListResponse {
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        entries: Vec<DirEntry>,
        more: bool,
    },

    FileAnnounce {
        transfer_id: TransferId,
        checkout_id: String,           // origin (slave→master) or target (master→slave)
        path: CanonicalPath,
        new: FileMetadata,
        basis: Option<FileNode>,       // None = create
    },
    Delete {
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        path: CanonicalPath,
        basis: FileNode,
    },
    Rename {
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    },
    TransferResult(TransferResult),

    SignatureRequest {
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        signature: Vec<u8>,
    },
    Error { code: String, message: String },
    Disconnect { reason: String },

    // Online recovery & server-enforced epoch fencing:
    RecoveryState { entries: Vec<RecoveryEntry> },
    EpochReport { checkouts: Vec<CheckoutEpochReport>, claims: Vec<RecoveryClaim> },
    RecoveryPush { transfer_id: TransferId, checkout_id: String, epoch_id: EpochId, path: CanonicalPath, new: FileMetadata },
    RecoveryDelete { transfer_id: TransferId, checkout_id: String, epoch_id: EpochId, path: CanonicalPath, recursive: bool },
    RecoveryRootReport { checkout_id: String, epoch_id: EpochId, path: CanonicalPath, root: Option<SubtreeRoot>, rescan_complete: bool },
    EpochCleared { checkout_id: String, epochs: Vec<ClearedEpoch> },

    // Contiguous durable operation watermark reclamation:
    OpWatermark { checkout_id: String, generation: u64, settled_seq: u64, legacy_ops_settled: bool },
}

pub type DirEntry = DirChild; // wire form: { name, kind, node_hash }

pub struct BulkHeader {
    pub transfer_id: TransferId,
    pub path: CanonicalPath,
    pub checkout_id: String,
    pub want_hash: ContentHash,
    pub encoding: BulkEncoding, // Whole = 1, Delta = 2
    pub size: u64,
}
```

When the master has active or sealed recovery epochs overlapping a slave's checkouts, it sends `RecoveryState` before `SubscribeAck`. Slaves pipeline `EpochReport` immediately after `Subscribe`. Priority recovery control frames (`RecoveryState`, `EpochCleared`) bypass normal fan-out backpressure (`set_writable(false)`). Any slave that has not cleared an overlapping sealed epoch is fenced server-side (`epoch_unapplied`) and cannot push stale files.

Paths in every message are canonical. `checkout_id` is required on slave-scoped messages so a slave with central overlap can route to the right local tree. Keep-alive is provided by the transport layer (10 s keep-alive, 30 s idle timeout); no application `Heartbeat`.

---

### 12. Transport

- Transports (`core/src/transport/{mod,tls,tcp,framing}.rs`): master defaults to `transport = "both"` (binding both UDP and TCP on `listen_addr` so QUIC/UDP and TCP slaves connect concurrently on the same port), and can also be restricted to `"quic"` or `"tcp"`. Slaves select `transport = "quic"` (default, UDP via `quinn` 0.11 with `rustls-ring`) or `transport = "tcp"` (`tokio-rustls` 0.26 + `yamux` 0.13 with 1-byte stream kind tags `BI`/`UNI`/`PING`).
- Security: mutual TLS 1.3 (`rustls` 0.23 + `ring`) with deterministic self-signed X.509v3 Ed25519 certificates, strict leaf SPKI pinning, ALPN domain separation (`arborsync-quic-v4` vs `arborsync-tcp-v4`), no TLS 1.2, no session tickets/resumption, no shared PSK, and no 0-RTT.
- Listen: UDP and TCP (`both`, default), UDP only (`quic`), or TCP only (`tcp`), default `0.0.0.0:8443`.
- Slave verifies master leaf SPKI against `master_public_keys`; master verifies client leaf SPKI against its live-reloadable `PeerAllowlist` and maps the key → ACL.
- Unknown keys, failed handshakes, and `slave_id` mismatches are disconnects, rate-limited per source IP (`AttemptLimiter`). A checkout `central` outside `allowed_prefixes` is `SubscribeReject` (not a disconnect and not a rate-limit hit).
- Reconnect: exponential backoff (1 s doubling to 60 s), then full TLS 1.3 handshake + `Subscribe` + `EpochReport` + reconcile. No session resumption, no 0-RTT, no replay of announces.
- Both transports share concrete wrapper types in `arborsync_core::transport` (`Listener`, `Incoming`, `ClientEndpoint`, `Connection`, `SendStream`, `RecvStream`): verified peer Ed25519 public key, one bidirectional control stream, concurrent unidirectional bulk streams, 10 s keep-alive / 30 s idle timeout, and `close`.

---

### 13. Storage

**redb only.** Concrete `RedbStorage` (`core/src/storage.rs`), plus `RedbStorage::in_memory()` for tests. No backend switch.

```rust
pub struct CheckoutId(String); // master: CheckoutId::master() ("")

impl RedbStorage {
    pub fn open(path: &Path) -> Result<Self, RedbStoreError>;
    pub fn open_existing(path: &Path) -> Result<Self, RedbStoreError>;
    pub fn in_memory() -> Result<Self, RedbStoreError>;

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError>;
    pub fn get_meta(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileMetadata>, RedbStoreError>;
    pub fn get_dir_node(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<DirNode>, RedbStoreError>;
    pub fn get_last_synced(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileNode>, RedbStoreError>;
    pub fn get_last_synced_content(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<ContentHash>, RedbStoreError>;
    pub fn range_meta(&self, ck: &CheckoutId, prefix: &CanonicalPath)
        -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError>;
    pub fn range_dir_nodes(&self, ck: &CheckoutId, prefix: &CanonicalPath)
        -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError>;
    pub fn range_last_synced(&self, ck: &CheckoutId, prefix: &CanonicalPath)
        -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError>;

    pub fn write_batch<T>(&self, f: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>) -> Result<T, RedbStoreError>;
    pub fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), RedbStoreError>;
}

impl RedbWriteBatch<'_> {
    pub fn put_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath, meta: &FileMetadata) -> Result<(), RedbStoreError>;
    pub fn del_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn del_meta_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn put_dir_node(&mut self, ck: &CheckoutId, path: &CanonicalPath, node: DirNode) -> Result<(), RedbStoreError>;
    pub fn del_dir_node(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn del_dir_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn put_last_synced(&mut self, ck: &CheckoutId, path: &CanonicalPath, file_node: FileNode, content_hash: Option<ContentHash>) -> Result<(), RedbStoreError>;
    pub fn del_last_synced(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn del_last_synced_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn purge_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError>;
    pub fn del_entry(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError>;
}
```

A metadata change, its parent-indexed `children` updates, its ancestor `dir_nodes` updates, `last_synced`, and (when displacing an entry) `committed_mutations` commit atomically inside **one** `write_batch` transaction (`commit_leaves`, `commit_leaves_with_dirs`, `rename_subtree`).

**Tables (15):**
- `schema_meta` (`b"meta_schema_version"` → `u16le META_SCHEMA_VERSION` = 3, `b"pending_outbound_schema_version"` → `u16le PENDING_OUTBOUND_SCHEMA_VERSION` = 5, `b"committed_ops_schema_version"` → `u16le COMMITTED_OPS_SCHEMA_VERSION` = 3, and per-checkout `b"outbound_op_seq\0" || ck` → `(u64le generation, u64le next_seq)` monotonic journal-position counter; O(1) startup completion markers: skips `meta`, `pending_outbound`, and `committed_operations` migration scans completely when already at current versions, refuses unknown/future schema versions immediately with `UnsupportedMetaSchema` / `UnsupportedJournalSchema` / `UnsupportedCommittedOpsSchema`, and stamps versions atomically after migrating fresh or pre-current databases);
- `meta` (`(ck, path)` → `u16le META_SCHEMA_VERSION || bincode(FileMetadata)`, `META_SCHEMA_VERSION = 3`, with bounded-batch `1024`-row streaming atomic v2 -> v3 migration on `RedbStorage::open` for pre-v3 databases using a lazily opened, depth-ordered transaction-local temporary table `_migration_dirty_dirs_tmp` deleted before commit so peak auxiliary memory stays strictly O(`MIGRATION_BATCH_SIZE`) with zero persistent trace, plus a self-healing `repair_legacy_meta_if_seen` rescan fallback if an unexpected legacy v2 row is ever decoded on read);
- `dir_nodes` (`(ck, path)` → 32-byte `DirNode`);
- `children` (`(ck, parent_path, child_name)` → `u8 EntryKind || 32-byte FileNode/DirNode`, updated atomically with `meta` and `dir_nodes`; backfilled once on open if empty while `meta` is non-empty);
- `last_synced` (`(ck, path)` → 32-byte `FileNode`, or 64 bytes `FileNode || content_hash`);
- `unverified_hashes` (master & slave: `(ck, path)` → empty marker recording paths whose cached regular-file content hash is suspect/unresolved and MUST NOT be reused by stat-cache lookups via `IndexedMeta`; cleared atomically inside `index::commit_leaves`, remapped atomically inside `index::rename_subtree_with_hook`, and deleted on `delete_checkout`);
- `pending_outbound` (slave: normalized individually-keyed `(ck, op.key_path())` → `b"ASPO" || u16le(5) || bincode(StoredPendingOutboundV4)` where `DurableOutboundOp` is `Delete(#[must_use] PendingDelete { identity: OperationId, position: JournalPosition, path, basis: DurableDeleteBasis::Leaf(FileNode) | Directory { basis, mode, retried } })` or validated non-overlapping `Rename(#[must_use] PendingRename::Leaf(LeafRename) | PendingRename::Subtree(DirectoryRename))` separating cross-session `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}` from private `NonZeroU64` monotonic `JournalPosition` and carrying persisted `retried: bool`, `ImmutableRenamePayload` capturing the exact original wire `to_new` `FileMetadata`, and `SubtreeFallback::{Complete(Vec<PendingDeleteSpec>), RequiresReconciliation}` for authoritative rejection fallback (with `InvalidRenameRetirement` feeding persisted fallback deletes directly into `schedule_committed_deletes_into`); `enqueue_pending_delete` and `enqueue_pending_rename(PendingRenameSpec)` inseparably allocate the next monotonic `JournalPosition` via private `peek_next_journal_position` and insert via private `put_pending_outbound` — with raw allocation and raw insertion kept non-public so callers can never allocate sequence numbers without persisting a row — and before mutating any table, private `put_pending_outbound` enforces strict transactional invariants (`RedbStoreError::JournalInvariant`: active checkout generation match, positioned-ID/position match, strict payload immutability permitting idempotent no-op ONLY on byte-equivalent reinsertion and rejecting any payload mutation for the same `op_id` or `position`, unique `JournalPosition` in `0x00`, unique `LegacyOperationId` in `0x01` across distinct paths, and a monotonic watermark guard rejecting any new insertion with `seq < SCHEMA_META[outbound_op_seq].next_seq`); `RedbStorage::open` atomically migrates legacy grouped v1 rows, unversioned individual v1 rows, `ASPO` v2 rows — preserving historical non-zero 16-byte random identities verbatim as `OperationId::Legacy(LegacyOperationId)` alongside a newly allocated `JournalPosition` — `ASPO` v3 rows, and `ASPO` v4 rows into `ASPO` v5 envelopes (`migrate_pending_outbound_to_v5`), preserving destination-namespace descendants (`LAST_SYNCED` + `META` directory modes) for legacy directory renames or falling back to `SubtreeFallback::RequiresReconciliation` when absent, seeding `outbound_op_seq`, and rebuilding `pending_outbound_seq` completely (including the `0x02` rename-destination index) before stamping `pending_outbound_schema_version = 5`, while `decode_bincode` enforces exact byte consumption across all bincode-decoded tables; written atomically alongside `pending_outbound_seq`, `META` mutations, and `SCHEMA_META[outbound_op_seq]` during `Slave::publish_planned_batch` and rescan pruning (enforcing `is_blocked` admission checks in Phase 1/2b, deferring blocked rescan paths to `DirtyMode::CHANGED` in Phase 3, and immediately dispatching unblocked rescan-enqueued `PendingDelete`s in Phase 2b/3 when subscribed), scheduled across all dispatch sites by `JournalScheduler` (`JournalKey { checkout_id, op_id }` → `JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { dep: RecoveryDependency }, Deferred { attempted_in }}`, per-checkout `ready_queue`, and monotonic `reconcile_round`) + executable `FailureDisposition` in `OperationRegistry` / `settle_outbound_failure`, authoritative on reconnect `SubscribeAck`, `on_root_ack` (round-tracked `advance_reconcile_round` draining `ready_queue` on both `matched == true` and `matched == false`, plus 1-seek `has_any_pending_outbound` on `matched == true`), steady-state Merkle reconcile `WalkAction::ReplayPending` (consulting `is_journal_op_ready` without bypassing `Deferred { attempted_in }`), explicit local delete/rename retries (`replace_rejected_delete` / `replace_rejected_rename` returning `RetryOutcome::{Persisted, Superseded}`), and steady-state local observation boundaries (single-gate `OutboundIntent` + `admit_outbound_intent_into` over `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + `collect_overlapping_pending_outbound`, `admit_inspected_into` → `AdmittedInspected`, and `admit_delete_into` → path-bound `DeletePermit<'a>` → `note_removed_into(permit, batch)`), settled individually in O(log N) via exact-ID `settle_pending_delete` / `settle_pending_rename` returning `JournalSettlement::{Settled, Superseded}` and advancing `CheckoutWatermark`, cancelled via `cancel_pending_for_replacement`, and deleted on remote delete and `delete_checkout`);
- `pending_outbound_seq` (slave: secondary index over `pending_outbound` maintained atomically on every insert, exact-ID settlement, cancellation, migration, and `delete_checkout`, keyed by `0x00 || ck || 0x00 || generation_be || seq_be` → `key_path` for monotonic `JournalPosition` ordering, `0x01 || ck || 0x00 || legacy_16` → `key_path` for unsettled `OperationId::Legacy(LegacyOperationId)` rows, and `0x02 || ck || 0x00 || to || 0x00 || from` → `from` for unsettled `PendingRename` destination subtrees, enabling strictly O(log N) zero-decode `checkout_op_watermark(ck)` → `CheckoutWatermark { generation, settled_seq, legacy_ops_settled }` with conservative `CheckoutWatermark::UNVERIFIED = (0, 0, false)` on storage read error, 1-seek `has_any_pending_outbound(ck)`, zero-decode O(depth) `has_unsettled_journal_cover(ck, path)`, zero-decode `has_unsettled_journal_overlap(ck, prefix)` covering ancestors, exact matches, and strict descendants across delete/source and rename-destination subtrees, and targeted `collect_overlapping_pending_outbound(ck, paths)` for immediate blocking dispatch without full-checkout scans);
- `recovery_epochs` (master: canonical prefix → `MasterRecoveryMark`: `Replacing`, `Recovering`, or `Sealed` with 128-bit `EpochId` and monotonic `seq`, plus `\0next_seq`);
- `recovery_intents` (master: canonical prefix → durable pre-mutation recovery write/delete intent, cleared atomically inside the index `write_batch` alongside `recovery_epochs.has_writes` or resolved safely on reopen after crash so partial writes can never be silently treated as clean aborts);
- `slave_epochs` (master: `(slave_id, checkout_id, prefix)` → `SlaveEpochRecord` for server-side clearance verification);
- `applied_recovery` (slave: `(ck, prefix)` → `AppliedEpochRecord`);
- `source_recovery` (slave: `ck` → `SourceRecovery` push-only shield persisted across disconnects and restarts);
- `committed_mutations` (master & slave: 16-byte random `MutationId` → empty marker written atomically inside the index `write_batch` whenever a mutation creates a durable v2 `.arborsync-tmp/displaced/*.record`, letting startup recovery distinguish committed outcomes from uncommitted crashes without resurrecting committed deletes; pruned best-effort after reclaiming/detaching the displaced entry or on startup recovery);
- `committed_operations` (master: `(0x00 || slave_id || 0x00 || checkout_id || 0x00 || generation_be || seq_be)` for `OperationId::Positioned(JournalPosition)` and `(0x03 || slave_id || 0x00 || checkout_id || 0x00 || legacy_16)` for migrated `OperationId::Legacy(LegacyOperationId)` → `b"ASCO" || u16le(3) || bincode(CommittedOpOutcome)` recording committed `Delete` and `Rename` outcomes atomically inside the master's index `write_batch` with **watermark-controlled reclamation** — no blind FIFO cap that could evict an unsettled entry — atomically migrating `ASCO` v1 rows from tag `0x00` to tag `0x03`, validating and re-encoding `ASCO` v2 rows at tag `0x00`, and removing legacy `0x01`/`0x02` FIFO rows before stamping `committed_ops_schema_version = 3`; positioned `0x00` rows remain durable until the slave reports a contiguous settled `settled_seq` via `Subscribe` (`CheckoutRef { op_generation, settled_op_seq, legacy_ops_settled }`) or `OpWatermark` and abandoned generations are reclaimed on `Subscribe` without touching `0x03` rows, while migrated `0x03` legacy rows are reclaimed exclusively when `legacy_ops_settled == true`, so cross-session replays carrying the same `OperationId` always receive the original `Accepted` outcome idempotently without double-deleting or spurious `CasReject`).

Master `ck` is the empty string (`CheckoutId::master()`).

---

### 14. Configuration (summary)

**Master** `/etc/arborsync/master.toml`

```toml
central_root = "/central"
listen_addr = "0.0.0.0:8443"
transport = "both"              # both (default) | quic | tcp
master_key_path = "/etc/arborsync/master.key"
db_path = "/var/lib/arborsync/index.redb"
log_level = "info"
watcher_debounce_ms = 200
rescan_interval_seconds = 60
status_interval_seconds = 5
max_checkouts_per_slave = 100
max_connections = 100
max_connection_attempts_per_minute = 60
# control_socket = "/var/lib/arborsync/control.sock"
# control_socket_mode = "600"

# [tune.hashing]
# workers = "nproc"

[[slaves]]
id = "dev-alice"
public_keys = ["hex:32-byte-ed25519-public"]
allowed_prefixes = ["/src", "/docs"]

[[slaves]]
id = "backup-1"
public_keys = ["hex:32-byte-ed25519-public"]
allowed_prefixes = ["/"]
```

**Slave** `~/.config/arborsync/slave.toml`

```toml
slave_id = "dev-alice"
master_addr = "master.example.com:8443"
transport = "quic"              # quic (default) | tcp
slave_key_path = "~/.config/arborsync/slave.key"
master_public_keys = ["hex:32-byte-master-public"]
db_path = "/var/cache/arborsync/cache.redb"
log_level = "info"
max_checkouts_per_slave = 100
watcher_debounce_ms = 200
rescan_interval_seconds = 60
status_interval_seconds = 5
# control_socket = "/var/cache/arborsync/control.sock"
# control_socket_mode = "600"

# [tune.hashing]
# workers = "nproc"
# [tune.fulfill_parked]
# inflight = 4

checkouts = [
    { id = "src",  central = "/src",  local = "/opt/projects/src" },
    { id = "docs", central = "/docs", local = "/opt/projects/docs" },
]
```

A `/` checkout on `dev-alice` is `SubscribeReject`ed. Full-replica / overlap checkouts belong on a slave whose ACL includes `/` (see `backup-1` in §3).

Both sides enforce the same `max_checkouts_per_slave`. Config files are `0600` (they hold key *paths*, and slaves hold master pins). Private key files are `0600`.

`rescan_interval_seconds` of `0` is a parse error. A zero timeout would walk on every watch pass.

`[tune.hashing].workers` is `"nproc"` or 1 through 256 on both roles. `[tune.fulfill_parked].inflight` is 1 through 64 on the slave. Omit both tables for those defaults. `0` is a parse error. A `[tune]` hop other than `hashing` or `fulfill_parked` is a parse error. Master `[tune.fulfill_parked]` is `TuneNotOnRole`. Both knobs apply on SIGHUP. There is no NixOS option for either key.

CLI overrides: `--config PATH`. Env: `ARBORSYNC_CONFIG`, `ARBORSYNC_LOG_LEVEL`. Do not put key material in the environment.

---

### 15. Workspace and dependencies

```
arborsync/
├── Cargo.toml          # workspace, binary `arborsync`
├── flake.nix           # package + NixOS module
├── flake.lock
├── nix/                # module.nix, eval fixture
├── core/               # arborsync-core
├── fuzz/               # arborsync-fuzz live schedule fuzzer
├── tests/              # end-to-end CLI, sync, and recovery tests
└── src/                # master / slave / keygen / restore / recover / recompute / path
```

```toml
[workspace.dependencies]
arborsync-core = { path = "core" }
anyhow = "1"
bincode = { version = "2", features = ["serde"] }
blake3 = "1"
clap = { version = "4", features = ["derive"] }
copia = "0.3"
env_logger = "0.11"
filetime = "0.2"
futures-util = { version = "0.3", default-features = false, features = ["io", "std"] }
libc = "0.2"
log = "0.4"
notify = "8"
notify-debouncer-full = "0.5"
quinn = { version = "0.11", default-features = false, features = ["runtime-tokio", "rustls-ring"] }
redb = "2"
ring = "0.17"
rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }
rustls-pki-types = "1"
serde = { version = "1", features = ["derive"] }
tempfile = "3"
thiserror = "2"
tokio = { version = "1", features = ["fs", "io-util", "macros", "net", "rt-multi-thread", "signal", "sync", "time"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring"] }
tokio-util = { version = "0.7", features = ["compat"] }
toml = "0.8"
yamux = "0.13"
```

Both QUIC (`quinn` with `rustls-ring`) and TCP (`tokio-rustls` + `yamux`) share the `rustls` + `ring` TLS 1.3 mTLS configuration in `core/src/transport/tls.rs`. See [`quic-transport.md`](quic-transport.md).

---

### 16. Implementation status

Status icons: ✅ built · ⚠️ partial · ❌ open · ➖ struck.

Items 1–8 below are in `arborsync-core` and the `arborsync` binary.

1. ✅ `core`: `FileMetadata` enum (`File(RegularFileMetadata) | Dir(DirMetadata) | Symlink(SymlinkMetadata)`, storage schema v3) wrapping normalized canonical payloads that enforce POSIX file-type bits across all constructors, mutators, and wire/storage deserialization boundaries, path-Merkle encode/hash, pure zero-I/O decision rules (`rules.rs`), `RedbStorage` (with `SCHEMA_META` O(1) startup marker, bounded-batch `1024`-row v2 -> v3 migration backed by a transaction-local depth-ordered `_migration_dirty_dirs_tmp` temporary table deleted before commit for strictly O(`MIGRATION_BATCH_SIZE`) auxiliary RAM, self-healing rescan fallback, and parent-indexed `CHILDREN` table), frame codec, canonical-path helpers, local-overlap check. Reserved names are dropped on local watch and rescan, and rejected on the wire.
2. ✅ `keygen` + config parse/validate (Ed25519 pins, ACL, checkouts).
3. ✅ Master: `Actor<Master>` + `MasterStep`, watch `central_root`, index, TLS 1.3 mTLS accept over QUIC/UDP and TCP (`yamux`), ACL, Subscribe, unified `WriteAuthority` CAS/recovery apply with conditional filesystem mutations (`apply::mutate`), atomic delete-before-reclaim, transactional `recovery_intents`, fan-out, log public pin at startup.
4. ✅ Slave: `Actor<Slave>` + `SlaveStep`, TLS 1.3 connect with SPKI pin check, Subscribe, per-checkout watch, outbound scheduler, announce, apply, sidecar, log public pin at startup.
5. ✅ Bulk `copia` streams; whole-file streaming fallback. Senders stream open regular files directly via `FulfillJob` → `PreparedFulfill` (`BulkSource::File`, 256 KiB chunks); receivers stream whole-file chunks (`<= 16 MiB`) directly into `.arborsync-tmp` with incremental `BLAKE3` (`BulkStage` → `VerifiedContent`), inline-verify small symlinks (`<= 8 KiB`), or stage deltas (`<= 16 MiB`) against a basis snapshot. Bodies larger than 1 GiB still sync with bounded RAM.
6. ✅ Reconcile walk + rescan + reconnect.
7. ✅ Config watch (`notify-debouncer-full`) for checkout add/remove; SIGHUP ACL/allowlist/log/status-interval/tune reload.
8. ✅ Tests: `core/tests/scenarios.rs` covers reserved dirs, same-slave central overlap (`/src` and `/`), CAS conflict, echo suppression, ACL deny, and rescan-as-missed-watcher on `RedbStorage::in_memory()`. `core/tests/chaos_proof.rs` verifies all 5 formal properties across 30 deterministic adversarial schedules driving real production `Master`/`Slave` engines on real filesystems and `redb` (including crash-restart and recovery). `core/tests/transport.rs` and `tests/sync.rs` test live QUIC and TCP sync. `tests/cli.rs` and `tests/recovery.rs` test SIGHUP reload, config watch, `path`, `recompute`, `restore`, and online `recover`. `fuzz/` provides the live multi-process schedule fuzzer (`arborsync-fuzz`).

**✅ Framing and storage.** `decode_control` reads `Envelope.version`, then `ProtocolMessage` with exact payload consumption (`FrameError::TrailingBytes` on extra bytes). An unknown version is `FrameError::UnsupportedVersion`. On-disk `meta` rows carry `u16le META_SCHEMA_VERSION || bincode(FileMetadata)` (`META_SCHEMA_VERSION = 3` for canonical POSIX file-type bits + consistent derived Merkle rows), paired with a `schema_meta` (`b"meta_schema_version"`) O(1) completion marker so reopening an already-v3 database scans 0 `meta` rows and future schema versions fail fast, while pre-v3 databases run bounded-batch (`1024`-row) streaming atomic v2 -> v3 migration on `RedbStorage::open` using a lazily opened transaction-local depth-ordered `_migration_dirty_dirs_tmp` temporary table deleted before commit (keeping peak auxiliary memory strictly O(`MIGRATION_BATCH_SIZE`) with zero persistent trace), `open_existing` decodes v2 read-only, and `repair_legacy_meta_if_seen` self-heals any unexpected legacy v2 row encountered during rescan — decoupling stored schema from wire framing.

**Against this spec**

| | Requirement | As built |
|---|---|---|
| ✅ | §3 overlap after symlink-resolved canonicalize | Parse expands `~`, resolves existing ancestors (`resolve_existing_ancestor`), and checks `local_paths_overlap`. `Slave::open` and checkout-add reload `canonicalize` again after creating roots and reject `LocalOverlap` on resolved paths. |
| ✅ | §4 startup public pin | After `read_static_key`, `master` and `slave` log `hex:` plus 64 hex digits (Ed25519 public key). Same form as `keygen` stdout. |
| ✅ | §14 / transport key file `0600` on read | `write_static_key` creates the file mode `0600` (`O_NOFOLLOW`). `read_static_key` opens with `O_NOFOLLOW \| O_NONBLOCK` and rejects any mode other than `0600` (`KeyError::InsecureMode`). |
| ✅ | §4 / §14 config files `0600` | `LoadedMaster::load` / `LoadedSlave::load` reject a file whose mode is not `0600` (`ConfigError::InsecureMode`). `parse` does not check mode. The NixOS unit copies `services.arborsync.master.configFile` to `/run/arborsync/master.toml` with mode `0600` and passes that path to `--config`. |
| ✅ | §4 / §12 unknown-key rate limit | `AttemptLimiter::limited` drops the accept before the TLS handshake. During TLS 1.3 verification, an unknown client key returns `TransportError::UnauthorizedPeer`, records `AttemptLimiter::allow`, and closes. Failed/timed-out handshakes and `slave_id` mismatches (`Reply::Hangup`) also call `allow`. Prefix deny stays `SubscribeReject` and does not call `allow`. |
| ✅ | §6 reserved names on the wire | Local watch, rescan, and `note_local` skip `.arborsync-tmp` and `.arborsync-conflicts`. Master `on_announce`, `on_delete`, `on_rename`, `on_signature_request`, and `on_dir_list` reply `reserved_name` when the path is reserved at `central_root` or at the subscribed checkout root. Slave inbound announce, delete, and rename drop the same paths and do not apply them. |
| ✅ | §6 skip device, socket, FIFO | `collect_from_path` / `collect_for_rescan` skip devices, sockets, FIFOs, and `PermissionDenied` (`Collected::Skipped` / `Ok(None)`) and log a warn. Descriptor-relative `open_regular_at_nofollow` (`openat(..., O_NOFOLLOW \| O_NONBLOCK)`) and `open_regular_nofollow` open with `O_NOFOLLOW \| O_NONBLOCK` and verify `fstat` is a regular file. |
| ✅ | §6 / §7 regular-file rehash vs cached hash reuse | `LocalEvent::Changed` (Create/Write) forces a regular-file rehash on both master and slave (`force_rehash`, catching same-size/same-mtime rewrites). `LocalEvent::Metadata` and periodic rescans (`collect_for_rescan` / `meta::RootedFs::inspect_for_hash`) reuse `content_hash` for a regular file when kind, size, and mtime match (mode is not a miss; fresh mode is kept). Symlinks always re-read target (recording `SYMLINK_MODE = 0o120777`); directories always re-collect. |
| ✅ | §7 event kinds and same-window `Rename` | `notify-debouncer-full` 0.5 keeps Create, Write, Remove, Rename, and `Modify(Metadata)` (also used for config reload). Same-window same-checkout rename is one `ProtocolMessage::Rename`, applied via `fs::rename` + atomic `index::rename_subtree`. Unpaired or cross-checkout rename stays Delete plus Create. All rename rediscovery/fallback paths on both slave (`schedule_rename_rediscovery` → `DirtyMode::FORCED_SUBTREE`) and master (`rediscover_rename_paths` → `note_forced_subtree` / `force_subtree`) propagate forced uncached rehashing and vanished indexed-descendant detection down replaced directory subtrees (covering reserved/overlapping endpoints, non-steady mode, unindexed sources, absent destinations, content/directory mismatches, and recreated sources). Successful indexed directory and regular-file renames keep the atomic `ProtocolMessage::Rename` fast path while independently scheduling forced destination reconciliation (`DirtyMode::FORCED_SUBTREE.with_persisted(PersistedCoverage::from_receipt(...))` held behind the `Rename` `Subtree` claim until settlement on slave, plus reconciling restored `from` subtrees on `CasReject` rename undo and upgrading recreated-path preservation to `FORCED_SUBTREE`, and `note_forced_subtree` on master; synchronous `Slave::drain_planned_batch` drains pre-existing `pending_hash` jobs alongside `outer.plan.hash` under one owned `PlannedBatch`), emitting zero extra messages when unchanged while catching same-stat edits and vanished descendants. |
| ✅ | §7 a `Remove` stats before delete | Master and slave treat a `Remove` whose path still exists (`still_present`) as a write, avoiding spurious deletes when tools like `git checkout` unlink and recreate inside one debounce window. |
| ✅ | §7 / §8 slave consolidated `OperationRegistry`, `JournalScheduler`, RAII `MetaJobGuard` + FD-bounded `CompletedMetaJob`, & strict 6×3 settlement matrix | `Slave` ingests debounced watcher batches atomically (`plan_local_batch`) into `core/src/slave/outbound.rs` backed by a single authoritative `OperationRegistry` (`core/src/slave/operations.rs`) owning all 10 `ClaimOp` kinds (`Hashing`, `Staged`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundTransfer`, `InboundMeta`, `InboundPull`) alongside `dirty` (top-down set), `rename_hints` (preserved across session resets by `clear_session()`), and `JournalScheduler` owning checkout- and operation-scoped `JournalKey { checkout_id, op_id }` blocked states (`JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { dep: RecoveryDependency }, Deferred { attempted_in }}`), per-checkout `ready_queue`, and monotonic `reconcile_round`, gating all durable journal dispatch sites via `is_journal_op_ready(checkout_id, op_id)` alongside executable `classify_failure_disposition` → `FailureDisposition::{AwaitSubscription, AwaitRecovery, RetireAndReconcile, DeferForReconciliation}` in `Slave::settle_outbound_failure` (`AwaitSubscription` for `NoSession`/`UnknownCheckout` via `defer_journal_until_subscription`; `AwaitRecovery` via `defer_journal_until_recovery` recording `AwaitingRecovery { dep: RecoveryDependency }` (`Entry(CanonicalPath)` or `Rename { from, to }`, preserved across `clear_outbound_checkout` and re-evaluated across `cancel_source_recovery`, `adopt_central`, `on_recovery_state`, and `on_epoch_cleared` via `Slave::reevaluate_recovery_blocks` / `OperationRegistry::on_journal_recovery_cleared`, unblocking only when `dep.overlaps_prefix(changed_prefix) && dep.all_endpoints_clear(...)`, inserting released `OperationId`s into `ready_queue`, and emitting a deduplicated `RootReport` when subscribed); `RetireAndReconcile` for `InvalidRename`/`InvalidRoot`/`OutsideCentral`/`ReservedName`/`DirNotEmpty` atomically settling the refused journal row and running its reconciliation plan — on `InvalidRename`, `InvalidRenameRetirement` feeds newly persisted fallback deletes directly into `schedule_committed_deletes_into` inside the same rollback-protected `PlannedBatch` before `pump_outbound_batch_into`, emitting immediately when unblocked or marking `DirtyMode::RECONCILE` + `needs_pump` when blocked/unsubscribed; emitting `DirListRequest` on `DirNotEmpty`; scheduling `DirtyMode::FORCED_SUBTREE` on valid endpoints; and finalizing via infallible `finalize_planned_batch` / `append_op_watermark_best_effort`; and `DeferForReconciliation` for transient failures `KeepLive`/`SizeMismatch`/`MissingHash`/`UnknownTransfer`/`Wiping`/`Other` calling `defer_journal_for_reconciliation` to record `Deferred { attempted_in }` with a strict single-retry-per-round bound — `WalkAction::ReplayPending` consults `is_journal_op_ready` without overriding `Deferred { attempted_in }` — until `advance_reconcile_round` in `on_root_ack` releases ops with `attempted_in < new_round` into `ready_queue` and drains `ready_queue` on both `matched == true` and `matched == false`, or `clear_session()` resets blocked states and `ready_queue` on `SubscribeAck`, while `on_journal_dispatched`, `on_journal_settled`, and `defer_journal_*` remove from `ready_queue` and `rollback_planned_batch` re-enqueues rolled-back `Delete`/`Rename` claims via `enqueue_journal_ready`). Every secondary index (`checkouts` / `CheckoutLockTrie` with `Point` locks for directory announces, `Subtree` locks for files, symlinks, hashes, inbound applies/metas/pulls, deletes, and renames, and `conflicts_with_excluding_one_at` powering `is_blocked_except_matching_announce` for `OutboundIntent::ReconcileAnnounce`; `transfer_to_claim`; `meta_job_to_claim`; `recovery_by_checkout`; and `pending_bulk`'s `ClaimId` payload) stores IDs only in strict bijection with `claims`, `ClaimHandle::{Full(ClaimId), DeleteRetryTransfer { claim_id, transfer_id }}` + `rollback_claim_handle` enable rollback of individual directory-delete retry transfers without disturbing sibling transfers on a covering `ClaimOp::Delete`, and `SourceState` carries no duplicated pending set. Off-actor `ApplyMetaJob` (`ClaimOp::InboundMeta`) carries an RAII `MetaJobGuard` (`job_id`, `live: Arc<AtomicBool>`, `dropped_jobs: Arc<Mutex<Vec<u64>>>`, `has_dropped: Arc<AtomicBool>`, `disarmed: bool`) transferred intact into `ApplyMetaOutcome`: normal completion in `Slave::finish_apply_meta` disarms the guard before drop for zero mutex locks, while dropping either abnormally flips `live = false` and enqueues `job_id` onto an O(dropped) retirement queue so `OperationRegistry::reap_dead_inbound_meta` (O(1) lock-free when no job dropped) releases orphaned `CheckoutLockTrie` locks in O(dropped) time and latches a persistent `needs_pump = true` flag (also latched by `reuse_matching_inbound_meta` on dead claims) cleared only when `pump_outbound_batch_into` drains unblocked dirty paths; `Slave::take_status()` is strictly observational (never mutating `OperationRegistry` or swallowing unblocked pumps), so `Slave::reap_dead_inbound_meta()` always pumps newly unblocked local edits; in `src/slave.rs`, `CompletedMetaJob` binds `OwnedSemaphorePermit` to `ApplyMetaOutcome` through `Slave::finish_apply_meta` settlement so `meta_workers` strictly bounds both running verify workers and queued open `VerifiedMetaFile` descriptors. `OperationRegistry::settle_transfer` enforces the full 6×3 `(id, checkout_id, path, outcome, expected_node)` validation matrix across `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, and `InboundTransfer` × (`Accepted`, `Rejected`, `Failed`) before consuming any claim (requiring `Accepted(Some(expected_node))` for `Announce`/`RecoveryPush`, `Accepted(Some(expected_to_node))` for `Rename` matching its immutable `to_payload` node, `Accepted(None)` for `Delete`/`RecoveryDelete`, `Failed(_)` only for `InboundTransfer`, and rejecting `Rejected(_)` on recovery ops), so inconsistent acknowledgements never mutate `last_synced` or consume live operations. |
| ✅ | §7 idempotent echo handling, hash generations, `VerifiedHash`, `VerificationPolicy`/`VerificationReceipt`, `PlannedBatch` + `DeferredIndexQueue`, & authoritative `PENDING_OUTBOUND` | No time-based `inflight` suppression table. Applied writes commit disk + index atomically so matching watcher echoes are idempotent no-ops while immediate real edits (`chmod` / writes) are never swallowed; per-path monotonic hash generations (`active_hash_gen`) discard superseded off-actor hashes, and `HashNeed` carries `target: RootedTarget` executing `RootedTarget::collect_for_hash` via descriptor-relative `open_parent_confined` + `openat(..., O_NOFOLLOW \| O_NONBLOCK)` / `readlinkat` + `fstatat(..., AT_SYMLINK_NOFOLLOW)` (`EntryStat`) and capturing a pre-read-`ctime_racy` `HashSnapshot` classified infallibly at commit time via `HashDone::verify_at` (through `meta::RootedFs::verify_snapshot`) -> `VerifiedHash` (`Present`, `Absent`, `Rediscover`, `Unresolved`) across all four worker outcomes (`File`, `Absent`, `Skipped`, `Io`) on both slave and master (`commit_hashed_batch`, avoiding host-path TOCTOU and `ELOOP`/`ENOTDIR` on symlink loops via confined traversal while classifying genuine per-entry verification errors like `ENAMETOOLONG` as `Unresolved` without aborting sibling batch items, and cleanly retiring + persisting the failing and remaining unprocessed `HashDone` items on genuinely fatal batch errors). Both `Slave` and `Master` enforce a unified 4-stage verification obligation lifecycle over `redb`'s `UNVERIFIED_HASHES` table paired with `IndexedMeta` single-lookup cache gating and shared storage-level `VerificationBatch` + `UnverifiedClearOp` + `VerificationScopes` (`PathScopes`) + policy-bound `VerificationReceipt` tokens (`VerificationPolicy` enforcing root confinement, reserved-name exclusion, and `excluded_prefixes`, minted strictly inside `core/src/storage.rs` via `persist_for_checkout` or `write_batch_with_receipts` + `certify_subtree` only after `txn.commit()?` succeeds; `commit_clears` runs only on `Ok`, never clearing markers on error paths): (1) **3-stage local event ingestion & durable invalidation** — both `Master::plan_local_batch` and `Slave::plan_local_batch` (`plan_local_batch_owned`) normalize all events (Stage 1), deduplicate exact entries and overlapping/duplicate `Renamed` subtrees via `VerificationScopes::persist_for_checkout` (eliminating O(R × N) duplicate rename-hint scans by scanning each minimal non-overlapping subtree once in ONE read txn + ONE `VerificationBatch::commit_marks` write txn BEFORE touching disk and minting a `VerificationReceipt` whose `newly_marked` set lets clean unblocked renames keep the fast path without synchronous large-file hashing) (Stage 2), and then run fallible inspection (Stage 3, with `Slave::drain_rename_hints` preserving unprocessed hints on mid-queue error); `DirtyMode` carries `(ck, path)`-bound `PersistedCoverage` (`from_receipt` / `NONE`) and `RenameHint` carries `persisted: bool` (`apply_receipt`, preserved across blocked requeues and reset when fresh unpersisted forced mutations merge in) eliminating O(K × N) repeated blocked-subtree `range_meta` scans across intervening outbound pumps, alongside `VerifiedHash::Unresolved`, direct `Skipped` walks, same-stat forced inspection (`meta::RootedFs::inspect_for_hash(..., true)`), `Slave::on_commit_diverged`, fatal batch retirement, atomic local renames (`index::apply_rename_in_batch` / `index::rename_subtree_verified` with `RenameVerification::MarkDestinationFiles`), and `Slave::persist_in_flight_obligations` before session reset/disconnect/`SubscribeAck`/`abort_rescan`/recovery preemption; (2) worker claim / generation allocation (`active_hash_gen`, `hashing`, `OperationRegistry`); (3) **outer-boundary single-txn publication or rollback & normalized `PENDING_OUTBOUND`** — `Slave` owns every provisional `ClaimHandle` (`Full(ClaimId)` / `DeleteRetryTransfer { claim_id, transfer_id }`, covering `Hashing`, `Staged`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull`), holds provisional `Staged` subtree claims during planning while queueing local `Delete`, `Rename`, and `CertifySubtree` `redb` mutations inside `DeferredIndexQueue` (O(depth) `has_delete_cover` via `PathScopes`), and buffers completed `RescanWalk`s in `finished_rescans` inside `PlannedBatch` until `Slave::publish_planned_batch` (finalized alongside optional best-effort `OpWatermark` via infallible `Slave::finalize_planned_batch` / `Slave::append_op_watermark_best_effort`, so post-publish watermark read failures log and skip without discarding published outbound messages or stranding registered claims) commits ALL deferred index mutations (coalescing consecutive deletes per checkout), ALL finished rescans, normalized individually-keyed `PENDING_OUTBOUND` rows (`ASPO` v5 `DurableOutboundOp::Delete(#[must_use] PendingDelete)` separating `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}` from private `NonZeroU64` monotonic `JournalPosition` with `DurableDeleteBasis::Leaf` or `Directory { basis, mode, retried }`, plus validated non-overlapping `DurableOutboundOp::Rename(#[must_use] PendingRename)` with persisted `retried: bool`, `ImmutableRenamePayload`, and `SubtreeFallback::{Complete, RequiresReconciliation}`, enqueued inseparably via `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)` — backed by private `peek_next_journal_position` and private `put_pending_outbound` enforcing transactional `JournalInvariant` uniqueness, active-generation, strict payload immutability, and below-watermark sequence checks, with no in-memory sequence cache on `Slave`), `PENDING_OUTBOUND_SEQ` secondary-index entries (`0x00` position, `0x01` legacy, `0x02` rename-dest for O(log N) zero-decode `CheckoutWatermark`—falling back conservatively to `CheckoutWatermark::UNVERIFIED` on read error—1-seek `has_any_pending_outbound`, zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap`, and targeted `collect_overlapping_pending_outbound`), and post-rename `VerificationPolicy` certifications inside ONE single ACID `write_batch_with_receipts` transaction (computing root/convergence hashes inside the same transaction so Phase 3 post-commit bookkeeping is infallible, enforcing `is_blocked(..., LockKind::Subtree)` in Phase 1/2b for missing paths and `absent_unverified` plus `Point`/`Subtree` for `walk.found` and deferring blocked rescan paths to `DirtyMode::CHANGED` in Phase 3 so active `Announce` claims settle and update `LAST_SYNCED` before any delete basis is derived, promoting provisional `Staged` claims to committed `Delete`/`Rename` claims, and immediately dispatching both committed mutations and unblocked rescan-enqueued `PendingDelete`s in Phase 2b/3 when subscribed—independent of `RootAck`—before root/convergence reports). `PENDING_OUTBOUND` is authoritative across reconnect (`Slave::restore_pending_outbound_into` on `SubscribeAck`, where `clear_session()` resets `JournalScheduler` blocked states and `ready_queue` to `Ready` while keeping `reconcile_round` monotonic and preserving queued local `rename_hints`, before `step_crawl_into`), `on_root_ack` (calling `advance_reconcile_round` after checking recovery mismatch to release `Deferred { attempted_in }` ops with `attempted_in < new_round` into `ready_queue` and draining `ready_queue` — pruning stale ops absent from `PENDING_OUTBOUND` — on both `matched == true` alongside 1-seek `has_any_pending_outbound` and `matched == false`, so recovery-unblocked ops never lose their scheduling obligation), steady-state reconcile (`LocalReconcileState::{PendingDelete, PendingRename}` → `WalkAction::ReplayPending`, consulting `is_journal_op_ready` without bypassing `Deferred { attempted_in }` to enforce a strict single-retry-per-round bound), explicit delete/rename retries, and steady-state local observation boundaries (`drain_dirty_paths`, `dispatch_path`, `dispatch_rename_into`, `commit_hashed_batch_into`, and rescan walking/commit via the single admission gate: `OutboundIntent::{AnnounceDir, AnnounceEntry, ReconcileAnnounce { path, kind, node }, Delete, Rename { from, to }}` + `admit_outbound_intent_into` — encapsulating private durable-journal checks over zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + targeted `collect_overlapping_pending_outbound` and allowing `ReconcileAnnounce` to supersede ONLY an exact-path matching `ClaimOp::Announce(kind, node)` via `is_blocked_except_matching_announce` / `CheckoutLockTrie::conflicts_with_excluding_one_at` — `admit_inspected_into` (`AdmissionPolicy::{Exclusive, Reconcile}` → `AdmitInspected::Admitted(AdmittedInspected)` → `apply_admitted_dirty` with `StageTarget::{BatchLocked, SingleReconcile}`), and path-bound unforgeable `DeletePermit<'a>` carrying private `(checkout_id, path)` constructed exclusively by `admit_delete_into` and consumed directly by `note_removed_into(permit, batch)`, covering ALL local steady outbound mutations including `Inspected::Absent` and `Inspected::Obstructed(CanonicalPath)` deletions—distinguishing pure replay of existing `Ready` `PendingDelete`s when `META` is absent from conflicts with `PendingRename` or strict-ancestor deletes—expanding ancestor dir deletes deepest-first, retaining blocked rescan observations in `absorb_walked_into` via `DirtyMode::FORCED_SUBTREE`, and immediately dispatching ready blocking unclaimed durable ops when subscribed), sharing `Slave::emit_pending_deletes_into` (minimal maximal root grouping, deepest-first remote-first emission via `to_wire_message`, separated from post-replay minimal-root local presence probing via `Slave::checkout_fs` (`meta::RootedFs<'_>`) preventing `ELOOP`/`ENOTDIR` on symlink loops or non-directory replacements, queuing `DirtyMode::FORCED_SUBTREE` on `Here` behind the active `Delete` claim) and `Slave::replay_pending_rename_into` + `Slave::emit_pending_rename_into` (remote-first immutable `to_payload` replay via `to_wire_message` + `meta::RootedFs` probing on `from` + transactional `CertifySubtree` + post-settlement `DirtyMode::FORCED_SUBTREE`, falling back to `SubtreeFallback::{Complete, RequiresReconciliation}` only upon settled authoritative Master rejection; `on_delete` and `remove_path_with_policy` also handle `ApplyError::EscapesRoot` cleanly when `meta::RootedFs::probe_presence` reports `PathPresence::Gone`). Exact-ID settlement via `settle_pending_delete` / `settle_pending_rename` returns `JournalSettlement::{Settled, Superseded}` guarding all four acceptance and rejection transitions (`LAST_SYNCED`, watermark, `undo_rename_disk`, fallback deletes, and stale rejection application, after completing all fallible `meta::RootedFs` observations before journal settlement in `settle_outbound_reject`) while removing individual rows in O(log N) only on matching `OperationId` and variant without rewriting sibling rows, and `index::apply_leaf` calls `cancel_pending_for_replacement(ck, path, meta.is_dir())` so recreating a directory preserves pending child deletions while non-directory replacement cancels the subtree. `PlannedBatch` ownership is hoisted to the outermost fallible boundary across `Slave::drain_crawl_until` (`rescan`/`finish_crawl` via `step_crawl_into`/`drain_hash_jobs_into`) and `Slave::drain_planned_batch` (`note_local`/`note_local_batch` via `plan_local_batch_owned`/`commit_hashed_batch_into`) as well as `pump_outbound`, `dispatch_path`, `commit_hashed_batch`, `crawl_step`, `apply_rescan_stats`, `on_subscribe_ack`, `on_root_ack`, and `on_dir_list`, calling `Slave::rollback_planned_batch` (`OperationRegistry::rollback_claim_handle`) on any error to release all provisional claim handles, re-enqueue rolled-back `Delete`/`Rename` claims into `JournalScheduler::ready_queue` via `enqueue_journal_ready`, clean `active_hash_gen`/`hashing`/`pending_hash`/rescan dependencies, drop uncommitted `deferred_index` mutations without touching `redb`, re-queue rolled-back `finished_rescans`, persist forced obligations, re-queue affected paths, and clear affected recovery convergence caches (with `Master::retire_unpublished_plan` unwinding unpublished master `HashPlan`s); and (4) atomic clearing upon verified completion (`index::apply_leaf` / `index::commit_leaves`, settlement clearing `PENDING_OUTBOUND`, or short-circuiting batched clears via `VerificationBatch::commit_clears` / `clear_hashes_unverified_ops`, with `Slave::commit_staged_tracking` keeping all fallible marker clears inside its staged-claim rollback guard) so watcher batches, forced subtree rediscovery, and unchanged rehash batches stay O(1) write transactions per batch, while `CentralWalk::ready` carries `SurveyEntry { found, previous }` and `Slave::absorb_walked_into`/`publish_planned_batch` and `Master::apply_survey` re-check `is_unresolved` and `current != previous` before adopting off-actor stats/surveys — preventing stale cached-hash commits across `stale_stat`, stale surveys, reconnects, restarts, planning errors, and mid-hash/blocked/post-rename crashes. Directory outcomes verify `mode` and `mtime_ns` and unconditionally schedule forced descendant reconciliation even when directory metadata matches; stale, torn, or replaced entries re-enter `DirtyMode::FORCED_SUBTREE` / `note_forced_subtree`. Shared pre-read `ctime_racy` (`is_ctime_racy` / `coarse_tick_passed` on both `HashSnapshot` and apply `TargetIdentity`) re-verifies `<= 64 KiB` regular files and symlinks regardless of delay, verifies delayed racy `> 64 KiB` files once the 20 ms coarse tick passes (`racy_delayed_large_file` on apply, single off-actor rehash on hash commit), and keeps non-racy verification O(1) `lstat` (bounded caveat: an in-place overwrite preserving size, mtime, and coarse kernel `ctime` on a regular file `> 64 KiB` when observation/installation, edit, and commit all complete within the same `< 20 ms` coarse tick on a coarse-`ctime` filesystem). |
| ✅ | §8 pure protocol rules & live chaos proof | `core/src/rules.rs` consolidates pure zero-I/O protocol decisions (`decide_cas`, `decide_incoming`, `decide_master_won_delete`, `decide_rename`, `should_retry_dir_mtime_cas`, `decide_under`, `decide_child` over typed `LocalReconcileState` → `WalkAction::ReplayPending`, `roots_match_for_checkout`, `route_rename_fanout`, `route_delete_fanout`), executed directly by production `Master`/`Slave` and verified by `core/tests/chaos_proof.rs` across 30 adversarial schedules. |
| ✅ | §8 bulk finish re-checks CAS, indexed `BulkApplyTracker` `PendingGen` + RAII `ActiveJobGuard` tracking, generation-scoped `CompletedTransferCache`, & validated settlement | `on_announce` records `WriteAuthority` (`SteadyCas` or `Recovery`) and `TransferId` on pending applies in `BulkApplyTracker`, which maintains encapsulated secondary indexes (`by_slot`: `scope -> checkout_id -> BTreeMap<CanonicalPath, HashSet<K>>`, `by_scope`: `scope -> keys`, and `by_path`: `BTreeMap<CanonicalPath, HashSet<K>>`, pruning empty inner collections) in strict 1-to-1 consistency with pending rows for `O(log P + K log P)` prefix drops (`remove_by_prefix`, `remove_by_checkout_under`). Each `PendingEntry` carries a monotonic non-zero `PendingGen` (never reset on clear/disconnect, separating reused `TransferId`s across disconnects, reconnects, or supersedes) and tracks per-job non-zero `BulkJobId` entries paired with weak liveness tokens (`Weak<()>`), handing an RAII `ActiveJobGuard` to `ApplyBulkJob` (only after `ApplyBulkJob::prepare` succeeds) and moving it into `ApplyBulkOutcome` so dropping a job or outcome on error, cancellation, or panic immediately releases its active registration without leaking active state (while `Master::apply_bulk`, `Slave::apply_bulk`, and `receive_bulk_stream` also eagerly call `cancel_apply_job`; key-only cancellation is removed). `cancel_apply_job`, `Retry`, and `plan_reask_idle` (`prune_dead_jobs`) prune dead entries and keep idle re-asks suppressed whenever any live concurrent job remains (`has_active_jobs`), while terminal settlement or removal atomically drops the entry and all its active jobs. Inbound `TransferResult` settlement on both master and slave uses `BulkApplyTracker::settle_matching`, enforcing exact `(key, checkout_id, path, outcome == Failed(_))` before clearing tracked transfers. `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership alongside `(transfer_id, checkout_id, path, want_hash)` before branching on `Ready` vs `Failed`, so cancelled jobs or stale pre-disconnect/superseded outcomes never mutate a live entry's retry budget and instead resolve as `NotPending`; unmatched `ApplyBulkOutcome`s consult `CompletedTransferCache::lookup_for_gen` (requiring matching `PendingGen` so stale older-generation outcomes never replay a newer generation's result, while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`), and otherwise return `Failed(UnknownTransfer)` — never guessing completion from live disk byte equality. `finish_apply_bulk` re-checks authority and `decide_cas` against the live `FileNode` before conditional publish; a losing concurrent bulk gets `TransferResult` (`Rejected`) and does not overwrite the winner. |
| ✅ | §8 directory CAS | Live directories CAS on `FileNode` like files (create, meta update, delete). `last_synced` stores that `FileNode`. `settle_outbound_reject` completes all fallible confined observations via `Slave::checkout_fs` (`meta::RootedFs<'_>`) before journal settlement, and `should_retry_dir_mtime_cas` allows at most one immutable retry on directory mtime-only drift, executed atomically via `replace_rejected_delete` / `replace_rejected_rename` → `RetryOutcome::{Persisted, Superseded}` (settling the prior `op_id`, allocating a fresh `JournalPosition` / `OperationId::Positioned` with persisted `retried: true` in `PENDING_OUTBOUND`, recording `ClaimHandle::{Full, DeleteRetryTransfer}`, and publishing via shared `Slave::publish_retry_batch` ONLY on `Persisted` with `OperationRegistry::rollback_claim_handle` preserving sibling transfers on rollback and infallible post-publish watermark reporting via `finalize_planned_batch` / `append_op_watermark_best_effort`). Mode or mtime `PermissionDenied` on an existing directory is a warn, not a session error. |
| ✅ | §8 type change in one master transaction | One `FileAnnounce`. CAS on the old `FileNode`. Delete then create in the accept, one `commit_leaves` batch, one `TransferResult` (`Accepted`). Fan-out `FileAnnounce` with previous `FileNode` as basis. |
| ✅ | §8 sidecar only for the content-hash loser | Slave announce apply, `TransferResult` (`Rejected`), and incoming `Delete` sidecar only when content differs (`decide_incoming`, `decide_master_won_delete`). Master `publish` does not sidecar a successful replace. |
| ✅ | §8 3-bucket crash-safe displacement, kind-typed `PreparedEntry`, `CommitPostcondition` + `commit_with` boundary, `Slave::on_commit_diverged`, `TargetSlotState` rollback/recovery, & modular `core/src/apply/` | Filesystem mutations live in modular `core/src/apply/` (`mod`, `transaction`, `displacement`, `recovery`, `rollback`, `staging`, `filesystem`, `sidecar`) and execute via kind-typed `PreparedEntry` inputs (`DirMetadata`, `RegularFileMetadata`, `SymlinkMetadata` paired with `FileSource`/`SymlinkSource`) and typed 4-stage transactions (`PreparedMutation` → `AppliedMutation` → `ValidatedMutation` → `CommittedMutation`) across 3 disjoint buckets: Bucket A (`.arborsync-tmp/*` excluding `displaced/` and `retained/`, disposable staging/trash wiped on startup), Bucket B (`.arborsync-tmp/displaced/`, active pending displacements and rollback target isolation `DisplacedDisposition::RollbackCheck` paired with durable v2 `.record` manifests carrying `mutation_id`, `staged_ino`, `staged_meta`, `expected_previous`, and `disposition`, alongside `COMMITTED_MUTATIONS` in `redb`), and Bucket C (`.arborsync-tmp/retained/` on Master, `.arborsync-conflicts/` on Slave, durably quarantined conflicts never wiped or auto-restored on startup). Directories stage with `(mode & 0o7777) | 0o700` so owner-writable directories already carry their final permission bits before swap while read-only directories preserve owner `rwx` until `finish_applied`, and slave directory reconciliation (`ensure_local_dir`) never calls symlink-following `create_dir_all`, preserving existing real directories and routing non-directory occupants (symlinks, regular files) through `.arborsync-conflicts/`. `ValidatedMutation::commit_with` encodes the `redb` commit boundary in the type system AND centrally enforces an explicit `CommitPostcondition` decoupled from `RollbackPlan` via `verify_postcondition` before invoking `db_commit` — verifying `LeafInstalled` (checking `(dev, ino)`, `EntryKind`, `ctime`/`nlink` change indicators, plus pre-read `ctime_racy` in `TargetIdentity::of_path_verified` and verified content/target fallback for `<= 64 KiB` regular files, symlinks, and delayed `> 64 KiB` files once `coarse_tick_passed` (`racy_delayed_large_file`) via `TargetIdentity::verify_live_for_commit`), `DirInstalled` (requiring exact permission bits `mode & 0o7777`), `Absent`, `RootEmpty`, or two-endpoint `Renamed` (both `from` absent and `to` intact), passing `InstalledObservation` into the commit callback or rolling back safely and returning `CommitOutcome::Diverged` without touching `redb` (leaving concurrent replacements untouched and quarantining displaced entries). All 6 slave commit paths route `CommitOutcome::Diverged` through unified `Slave::on_commit_diverged` (invalidating in-flight hash prefixes via `invalidate_hash_prefix`, marking `DirtyMode::FORCED_SUBTREE` — also used by all `schedule_rename_rediscovery` paths on slave and mirrored by `force_subtree` rename rediscovery on master — to propagate forced uncached re-hashing and vanished indexed-descendant discovery via `index::list_children` down replaced or diverging directory subtrees even if live stat matches the prior row, and clearing the checkout's convergence cache; delete divergence also clears stale `meta`/`last_synced` rows before forced re-observation so recreated identical files still announce with `basis = None`, `WalkAction::DropLocal` pumps outbound immediately, and `StagedAnnounce` decouples local `redb` index repair via `update_index` from master notification via `notify_master` so local reverts back to `last_synced` repair stale local rows without redundant announcements and re-pump descendants blocked by transient `Staged` claims). Once `db_commit` succeeds, post-commit rollback is unrepresentable and post-commit bookkeeping is infallible. Both live rollback and startup recovery (`recover_and_wipe_tmp_with_store` / `prepare_root_with_store`) classify obstructed non-directory or symlink ancestors via top-down `lstat` (`TargetSlotState`) as conflicts without ever following symlink ancestors, quarantining displaced entries into Bucket C and preserving replacements. Rollback isolates targets into Bucket B (`RollbackCheck`) or via atomic exchange and validates `TargetIdentity` (`(dev, ino, kind)` + `ExpectedEntry`), quarantining divergent entries to Bucket C so concurrent edits survive without resurrecting later deletes. Startup recovery is idempotent and crash-restartable, never discarding Bucket B entries on `(dev, ino)` alone: files/symlinks require `COMMITTED_MUTATIONS` or verified `observe_path_once_stable` equality against `staged_meta`, and directories strictly require empty-dir + exact `eff_mode == (staged_meta.mode() & 0o7777)` (`staged_matches_isolated`, no `0o700` wildcard), conservatively quarantining displaced entries on any mode mismatch. Only `CommittedMutation` authorizes reclaiming (`reclaim_with_store`) or detaching (`into_trash_path_with_store` → `MasterStep::ReclaimTrash`) displaced entries and pruning `MutationId`. |
| ✅ | §8 symlink-safe permission widening | Widening read-only parent/target directories during apply or delete uses `fchmodat`/`fstatat` with `AT_SYMLINK_NOFOLLOW`, and on Linux `O_PATH \| O_NOFOLLOW \| O_DIRECTORY` + `/proc/self/fd/<fd>` chmod for zero-TOCTOU safety. |
| ✅ | §9 streaming bulk & bounded RAM | Senders prepare `FulfillJob` → `PreparedFulfill` (`BulkSource::File` streams regular files in 256 KiB chunks; missing/changed files answer `TransferResult` (`Failed(TransferFailure::MissingHash)`), and no-op live matches answer `Failed(TransferFailure::KeepLive)`). Receivers stream whole files directly into `.arborsync-tmp` (`BulkStage` → `VerifiedContent`) with incremental `BLAKE3`, inline-verify symlinks `<= 8 KiB`, or stage deltas (`<= MAX_DELTA_BYTES = 16 MiB`) against a basis snapshot. |
| ✅ | §9 / §11 signature fits the control frame | `signature_request` skips delta when basis is `< MIN_DELTA_BASIS` (4 KiB), `> MAX_DELTA_BASIS`, symlink, or when `encode_control` would exceed 1 MiB, falling back cleanly to `Whole`. Signature errors log and fall back to `Whole`. |
| ✅ | §10 / §11 DirList fits the control frame | `list_children_page` / `page_dir_list` reads direct children from `CHILDREN` and splits listings under `MAX_DIR_LIST_PAYLOAD` (`MAX_CONTROL_FRAME / 4`) with `more` + cursor `after`. |
| ✅ | §11 cancel-safe reads & bounded bulk admission | `ControlReader` buffers partial reads in a cursor-based `ControlBuffer` (shrinking back to 64 KiB). `accept_bulk_with_permit` acquires an `OwnedSemaphorePermit` (`MAX_INBOUND_BULK = 16`) before `accept_uni`, then spawns `receive_bulk_stream` off the session `select!`. |
| ✅ | §10 `SubscribeReject` | Slave stores `denied_centrals`, omits those centrals on retry, and hangs up only if none remain. Cleared on checkout or pin reload. |
| ✅ | §10 slave-only directory walk | `on_dir_list` follows `AnnounceCreate` / `AnnounceCas` of a directory with `DirListRequest` for that path so nested leftover files announce in the same session. |
| ✅ | §11 single-owner actors, control writers & protocol `reask_idle` | Both daemons run `Actor<Master>` / `Actor<Slave>` (`src/actor.rs`) with shared helpers (`src/daemon.rs`), dedicated control writer tasks (slave prioritizes `urgent_tx` for `TransferResult` (`Rejected`) pulls and recovery control ahead of walk announces), and off-actor `SignatureJob`/`FulfillJob`/`ReclaimTrash`. Master's protocol-driven `plan_reask_idle` (`reask_idle`) prunes dead jobs and re-asks idle pending origin-bytes rows that have no live `ActiveJobGuard`-backed `BulkJobId` streams registered in `BulkApplyTracker` (`!pending.has_active_jobs(key)`) after one `reask_interval` without telemetry, keeping re-asks suppressed whenever any concurrent reconstruction job remains live; `receive_bulk_stream`, `Master::apply_bulk`, and `Slave::apply_bulk` pass `job.job_id()` to `cancel_apply_job` on error (key-only cancellation is removed), backed by automatic RAII `Drop` release via `ActiveJobGuard`. `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership before branching on `Ready` vs `Failed`, removing only that outcome's `BulkJobId` on `Retry` and consulting generation-scoped `CompletedTransferCache::lookup_for_gen` for unmatched outcomes (while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`), otherwise failing with `UnknownTransfer`. |
| ✅ | §7 / §10 slave crawl yields, unified `drain_crawl_until`, & authoritative `Hashing` claims | `SubscribeAck` rescan and leftover `DirListResponse` pages step `STEP_BUDGET = 64` entries per turn; rescan `fstatat`/directory reads run off-actor via descriptor-relative `meta::RootedFs::at_root` (`RootedFs::read_dir_names` in `RescanWalk` / `walk_children`), hashed announces batch up to 64 into one `commit_leaves` transaction, `DirListRequest` tracks per-page `Accepted` counts so stale pages do not delete freshly accepted files, synchronous `Slave::rescan()` / `Slave::finish_crawl()` share `drain_crawl_until` (owning one outer `PlannedBatch` across all checkouts/steps via `step_crawl_into` and `drain_hash_jobs_into`, buffering completed rescans in `finished_rescans` so all deferred deletes/renames, rescan prunes, and `PENDING_OUTBOUND` records commit in ONE atomic `write_batch_with_receipts` transaction inside `publish_planned_batch`—enforcing `is_blocked(..., LockKind::Subtree)` in Phase 1/2b for missing paths and `absent_unverified` plus `Point`/`Subtree` for `walk.found` and deferring blocked rescan paths to `DirtyMode::CHANGED` in Phase 3 so active `Announce` claims settle and update `LAST_SYNCED` before any delete basis is derived, immediately dispatching unblocked rescan-enqueued `PendingDelete`s in Phase 2b/3 when subscribed independent of `RootAck`, retaining blocked rescan observations in `absorb_walked_into` via `admit_outbound_intent_into` + `DirtyMode::FORCED_SUBTREE`, and rolling back unpublished claims, deferred mutations, and finished rescans across all checkouts on error—draining pre-existing `pending_hash` jobs and rolled-back dirty paths before stepping crawls, and honoring `Crawl::runnable()` including `inflight_stat == 0`), and outstanding `Hashing` claims remain authoritative over cached rescan observations via `Crawl::defer_to_hash` across `start_rescan`, `absorb_walked_into` (both sync `step_rescan_into` and async `apply_rescan_stats`), `enqueue_hash`, and multi-checkout `finish_rescan_hash` (with `SubscribeAck` `invalidate_all_hashes` clearing `awaiting_hash`), preventing stale same-stat cache hits or premature `RootReport`s while forced hashes are held externally. |
| ✅ | §12 dual QUIC/TCP TLS 1.3 transport | `core/src/transport/{mod,tls,tcp,framing}.rs` provides `Listener`/`Incoming`/`ClientEndpoint`/`Connection`/`SendStream`/`RecvStream` over `quinn` (`rustls-ring`) and `tokio-rustls` + `yamux`, sharing mutual TLS 1.3 Ed25519 SPKI pinning, ALPN domain separation (`arborsync-quic-v4` vs `arborsync-tcp-v4`), 10 s keep-alive, and 30 s idle timeout. |
| ✅ | §12 one live connection per `slave_id` | Replacing a session closes the previous `Connection` and signals the old task; `SessionGuard` detaches the session on exit without disturbing a replacement session's roster entry. |
| ➖ | §14 `quic_*` / `reconnect_*` | Not struct fields. Reconnect backoff is hardcoded (1 s, doubling, cap 60 s). |
| ✅ | Backpressure (`set_writable`) | `flush_outbox` sets `writable = false` when a polled batch exceeds `OUTBOX_BACKPRESSURE` (32), dropping excess fan-out and incrementing `fanout_dropped`; priority recovery frames (`RecoveryState`, `EpochCleared`) bypass fan-out backpressure. |
| ✅ | Interval status reports | Master and slave log a `status ` summary from `StatusLedger` each `status_interval_seconds` (default 5, `0` disables, max 3600) with `health=` (`idle`, `busy`, `stuck`, `failed`), counters, queue depths, `fanout_dropped=`, `last_error=`, and optional `recovery=`. Reload applies the interval live. No metrics port. |
| ✅ | §14 `[tune.hashing]` / `[tune.fulfill_parked]` | `workers` is `"nproc"` or 1–256 on both roles; slave `inflight` is 1–64 (default 4, plus 1 large lane `>= 16 MiB` via `FulfillAdmission`). Master `[tune.fulfill_parked]` is `TuneNotOnRole`. Both apply live on reload. No NixOS option. |
| ✅ | §13 parent-indexed `CHILDREN` table & atomic batches | `CHILDREN` (`(ck, parent, name) -> kind \|\| node`) updates atomically with `META` and `DIR_NODES` inside `commit_leaves`, `commit_leaves_with_dirs`, and `rename_subtree`, serving `list_children_page` and `hash_dir_from_children` without in-memory directory caches or hot-path repairs. `index::recompute_all` is dedicated to offline `arborsync recompute`. |
| ✅ | §13 `range_meta` bounded prefix & 32/64-byte `last_synced` | `for_each_in_prefix` stops at `descendant_range` (never scanning later siblings); stored keys rebuild via `CanonicalPath::from_stored`; `last_synced` decodes both 32-byte (`FileNode`) and 64-byte (`FileNode \|\| content_hash`) rows. |
| ✅ | §13 startup alignment & O(1) schema migration | `Master::open` surveys `central_root` on startup; `Slave::open` rescans any checkout lacking a `/` `DIR_NODES` row; `RedbStorage::open` creates missing tables, checks `SCHEMA_META` (`b"meta_schema_version"`) in O(1) — skipping `META` scans completely (0 rows) when already v3 and failing fast on unknown/future schema versions — backfills `CHILDREN` once if needed, and migrates pre-v3 databases in bounded `1024`-row batches within one atomic transaction using a lazily opened transaction-local depth-ordered temporary table `_migration_dirty_dirs_tmp` deleted via `txn.delete_table` before commit (or rolled back atomically on error), keeping peak auxiliary migration memory strictly O(`MIGRATION_BATCH_SIZE`) with zero persistent trace (repairing `META`, `CHILDREN`, ancestor `DIR_NODES`, and matching `LAST_SYNCED` rows, then stamping `SCHEMA_META = 3`). If a read ever encounters an unexpected legacy v2 row in a v3-stamped database, a zero-hot-path-overhead `saw_legacy_meta` flag triggers self-healing `repair_legacy_meta_if_seen` at rescan commit (`Master::adopt_survey` / `Slave::commit_rescan`). |
| ✅ | §14 config reload & `plan_reload` | `LoadedMaster::plan_reload` and `LoadedSlave::plan_reload` match §4 and `configuration.md` (live reload updates `PeerAllowlist`, ACLs, `max_checkouts_per_slave`, `max_connections`, rate limits, checkouts, intervals, log level, and `[tune]`). `spawn_config_watch` retries setup with backoff (`200 ms -> 30 s`); SIGHUP works independently. |
| ✅ | §4 `path` | `arborsync path --config PATH HOST_OR_CANONICAL` queries a running daemon over its Unix `control_socket` (`snapshot=daemon`), falls back to direct `RedbStorage::open_existing` offline (`snapshot=live`), and returns an actionable error if locked without an available control socket. |
| ✅ | §3 path safety (`confine_host`, descriptor-relative `meta::RootedFs<'a>` & `RootedTarget`, `TargetState`, & `Inspected::Obstructed`) | `confine_host` canonicalizes each existing ancestor and returns `PathError::EscapesRoot` when an ancestor leaves the root. Apply, ancestor mkdir, delete, and rename use it. Unified descriptor-relative `meta::RootedFs<'a>` and `RootedTarget` (returned by both `Slave::checkout_fs` and `Master::central_fs`, and used by `RescanWalk` / `walk_children` in `crawl.rs` via `RootedFs::read_dir_names` and async hashing in `hashing.rs` via `HashNeed.target: RootedTarget` → `RootedTarget::collect_for_hash`, with raw unconfined host-path inspection helpers private to `core/src/meta.rs`) walk descendant components via `open_dir_confined` / `open_parent_confined` (`openat(..., O_RDONLY \| O_NOFOLLOW \| O_DIRECTORY \| O_CLOEXEC)`), using `fstatat(..., AT_SYMLINK_NOFOLLOW)` (`EntryStat`), `openat(..., O_NOFOLLOW \| O_NONBLOCK)`, `readlinkat`, and `fdopendir` + `readdir` to eliminate host-path TOCTOU across observation, verification (`verify_snapshot`), directory crawling, and async hashing: `RootedFs::inspect_target` (`meta::TargetState::{Present(EntryStat), Missing, Obstructed(CanonicalPath), Unreadable}`) routes slave inbound `File`/`Dir`/`Symlink` winner application (`on_unbased_file_announce`, `apply_winner_or_meta`, `apply_file_meta_or_new`, `apply_new`) through `Slave::on_obstructed_target`, and `RootedFs::inspect_for_hash` (first-class `meta::Inspected::Obstructed(CanonicalPath)`) routes both Master (`note_changed_inner`, `adopt_survey`, `note_renamed`) and Slave (`drain_dirty_paths`, `admit_inspected_into` / `apply_admitted_dirty`, `dispatch_path`, `dispatch_rename_into`, `dir_index_matches_disk`, `reconcile.rs`) to remove stale indexed descendants (via `admit_delete_into` → path-bound `DeletePermit<'a>` carrying private `(checkout_id, path)` → `note_removed_into(permit, batch)` on Slave, `note_removed` on Master) and re-observe the obstructing ancestor (`DirtyMode::FORCED_SUBTREE` on Slave, `note_changed_inner` on Master) instead of failing with `ELOOP`, `ENOTDIR`, or `EscapesRoot`. |
| ✅ | §7 slave watcher death rescans | If `watch_checkout` returns `Err` or `WatchCommand::Restart`, the watcher thread logs (on `Err`), backs off 1 s, and re-arms with a fresh rescan. |
| ✅ | `arborsync restore` | `arborsync restore --config PATH --source DIR [--prefix CANONICAL] [--pretend]` copies one prefix from a directory into central while stopped, never fabricates ancestor directory metadata (collecting live ancestor metadata from disk and failing cleanly if an ancestor is missing or non-directory), commits in one `commit_leaves_with_dirs` batch, and seals `recovery_epochs`. `--pretend` writes nothing and prints paths a slave holding `--source` would pull. See [`restoring.md`](restoring.md). |
| ✅ | `arborsync recover` | Online two-key authoritative slave recovery over QUIC/TCP + local Unix `control_socket` (`control.sock`, mode `0600`). Authoritative slave persists a push-only shield (`source_recovery`) and drives recovery state through `SourceState` + `PathPolicy` (`core/src/slave/recovery.rs`, carrying no duplicated pending set while `OperationRegistry` owns in-flight `RecoveryPush`/`RecoveryDelete` ops), pushing creates/replaces/recursive deletes under `TreeAuthority::PushSource`, and supports `push`, `cancel`, `adopt-central`, `start` (`--wait`, `--include-connected-slaves`, `--replace`, `--token`, `--timeout`), `abort` (`--seal-partial`, `--resume-steady`), `status`, `wait`, and `epochs`. Master shares one `WriteAuthority` pipeline with durable `recovery_intents`, transactional `has_writes` accounting, pre-collected ancestor observations + infallible post-commit bookkeeping via `ValidatedMutation::commit_with`, and disk-verified recovery no-op/meta-only checks (`observe_path`), rejects non-authoritative overlapping writes (`recovery_in_progress`), pauses central watch/rescan mutations on `prefix` while tracking normalized per-prefix `last_observed` deltas in an ordered `ObservedTree` (`BTreeMap` ASCII prefix-range giving `O(log N)` leaf updates and `O(log N + K)` subtree pruning, compared via `recovery_meta_equivalent` ignoring POSIX directory mtime drift while advancing `change_gen` on genuine central changes), fans out live updates, gates auto-sealing on zero overlapping outstanding work (`has_outstanding_work_overlapping`), off-actor two-phase central verification (`MasterStep::VerifyRecoverySeal(SealVerifyJob)` running bounded `spawn_blocking` Pass 1 uncached BLAKE3 + `DirSnapshot`/`LeafSnapshot` and Pass 2 `recheck_seal_snapshots`), and an on-actor pre-seal `recheck_seal_snapshots` barrier in `finish_verify_recovery_seal` right before committing `Sealed` to `redb` (strict recovery isolation against concurrent external writers requires quiescing external writers to the central prefix during the final seal or using filesystem snapshot isolation), and enforces server-side epoch fencing (`epoch_unapplied`) with dual verification (`slave_epochs` + `applied_recovery`) plus quarantine (`adopt-central`) for brand-new non-empty checkouts. See [`restoring.md`](restoring.md). |
| ✅ | New file inside a new directory reaches the peer | `note_changed` on a ready directory walks children already on disk into the same `HashPlan` (`plan_existing_children` on master and slave). See [`fuzzing.md`](fuzzing.md). |

Topic documents:

| File | Role |
|---|---|
| `overview.md` | Mental model. Not normative. |
| `subscriptions.md` | §3, §4, interest, Subscribe |
| `building-updating-merkle-trees.md` | §5, §10 |
| `collecting-metadata.md` | §6 |
| `indexing.md` | §13 |
| `filesystem-scanning-watching.md` | §7 |
| `applying-updates.md` | §8, §9 |
| `pushing-updates.md` | §8–§10 (master push + fan-out) |
| `quic-transport.md` | §11, §12 |
| `configuration.md` | §14 |
| `restoring.md` | Online recovery (`arborsync recover`) and offline directory restore (`arborsync restore`) |
| `fuzzing.md` | Live multi-process schedule fuzzer (`arborsync-fuzz`) and deterministic `chaos_proof` suite |
