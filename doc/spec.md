# ArborSync Protocol & Data Specification (v6)

This document is the normative specification for ArborSync's architecture, data model, wire protocol, merge semantics, content-addressed transfer layer, apply safety, and preview mode.

---

## 1. Architecture & Topology

### 1.1 Star Topology & Single-Leader Master
ArborSync synchronizes a central directory tree (`central_root`) hosted by a single authoritative **master** daemon with any number of **slave** daemons.

- **Master** owns the canonical state of `central_root`, serializes all mutations through a single monotonic sequence counter (`master_seq`), enforces per-slave prefix ACLs, and serves content-addressed blobs and paginated change feeds.
- **Slaves** host one or more **checkouts**, each mapping a central prefix (`central`, e.g., `/src` or `/`) to a local directory (`local`). Multiple checkouts on the same slave may overlap in central space (e.g., `/src` and `/`); each checkout maintains an independent local directory, index partition, `synced_seq` cursor, and sync cycle, and never shares on-disk files directly across checkouts.
- **Non-goals**: peer-to-peer mesh sync, POSIX hard links, FIFO/socket/device nodes, extended attributes/ACLs, or partial-file locking. Special non-regular/non-dir/non-symlink entries are skipped.

### 1.2 Transports & Mutual Authentication
Master and slave communicate over **QUIC** (default) or **TCP with yamux stream multiplexing** (`master.transport = "quic" | "tcp" | "both"`).

- **TLS 1.3 mTLS with Ed25519 SPKI pinning**: Each node holds a 32-byte Ed25519 keypair (`arborsync keygen`) wrapped in a deterministic self-signed X.509 certificate (`CN=arborsync`, RFC 5280 sentinel validity). Both peers verify the exact raw 32-byte Ed25519 SubjectPublicKeyInfo against configured pinned keys — no CA hierarchy or DNS verification is used.
- **SNI & ALPN**:
  - SNI: `arborsync.internal`
  - QUIC ALPN: `arborsync-quic-v2`
  - TCP+yamux ALPN: `arborsync-tcp-v2`
- **Streams**: Each session opens one long-lived bidirectional **control stream** (length-prefixed `Envelope` frames) and any number of unidirectional **bulk streams** (content-addressed chunk transfers).
- **Allowlist & Rate Limiting**: Master enforces a live `PeerAllowlist` during the TLS handshake (hot-reloaded on `SIGHUP` or config file change; revoked peers are disconnected immediately) plus per-IP connection attempt rate limiting.

### 1.3 Prefix ACLs & Control Socket
- Each slave entry in `master.toml` lists one or more `public_keys` and `allowed_prefixes` (canonical paths).
- On `Subscribe`, master verifies every requested checkout `central` is covered by at least one `allowed_prefixes` entry for the authenticated peer key. If any checkout is denied, master replies `SubscribeReject { reason, denied_centrals }`; the slave filters out denied checkouts and re-subscribes.
- Every subsequent mutating or read request (`FileAnnounce`, `Delete`, `Rename`, `RootReport`, `GetChanges`) is verified against the subscribed checkout's `central` prefix.
- Both master and slave optionally expose a local Unix domain **control socket** (`control_socket`, `control_socket_mode`) for out-of-band `arborsync status` and `arborsync path` queries.

---

## 2. Path, Case & Unicode Normalization Policy

### 2.1 Canonical Wire Paths
All paths on the wire and in storage are `CanonicalPath` strings:
- Must begin with `/`.
- No trailing `/` except for the root `/`.
- No empty segments (`//`), `.`, `..`, or NUL (`\0`) bytes.
- Normalized to **Unicode NFC** (`unicode-normalization`). ASCII paths take a zero-allocation fast path.
- Top-level reserved directories `.arborsync-tmp` and `.arborsync-conflicts` (relative to `central_root` on master or `<checkout.local>` on slave) are **never** indexed, announced, deleted remotely, or synced.

### 2.2 On-Disk Spelling Preservation
- Wire paths are always NFC, but host filesystems (especially macOS APFS/HFS+) may store NFD or case-variant filenames.
- ArborSync preserves on-disk spelling locally: when resolving a canonical path to a host path, it looks up existing directory entries by NFC-equivalent (and, on case-insensitive volumes, case-folded NFC) spelling rather than forcibly renaming existing files.

### 2.3 Case-Insensitivity Detection & Collision Handling
- At startup (and on checkout registration), each slave probes its checkout root with `pathconf(_PC_CASE_SENSITIVE)` (on macOS/Unix) and reports `case_insensitive: bool` per checkout in `Subscribe`.
- **Master collision rejection**: Master checks for case-folded NFC sibling collisions (`fold_case_nfc`) on `FileAnnounce` and `Rename`. If a colliding sibling exists (and any connected or configured policy requires collision prevention), master rejects the mutation with `TransferFailure::CaseCollision { existing }`.
- **Slave diversion**: When a case-insensitive slave receives an incoming `FileAnnounce` or `Rename` whose target collides case-insensitively with a differently-spelled existing sibling on disk, the slave diverts the incoming entry to `<checkout>/.arborsync-conflicts/` rather than silently overwriting the sibling.

### 2.4 Local Change Detection & macOS FSEvents Catch-Up
- Both master and slave run filesystem watchers with configurable debounce (`watcher_debounce_ms`) plus periodic rescan (`rescan_interval_seconds`).
- On macOS, the FSEvents watcher persists its last processed event ID (`sinceWhen`) in the `FSEVENTS_CURSORS` redb table so daemon restarts catch up on missed filesystem events without a full blind walk.

---

## 3. Data Model & Merkle Tree

### 3.1 Typed Metadata & Canonical Modes
Every indexed entry is a typed `FileMetadata` with three variants (`EntryKind`: `File = 1`, `Dir = 2`, `Symlink = 3`):

| Kind | Fields | Canonical Mode | Content Hash |
| --- | --- | --- | --- |
| `File` | `size: u64`, `mtime_ns: i64`, `mode: u32`, `content_hash: ContentHash` | `0o100000 \| (perm & 0o7777)` | `BLAKE3(file_bytes)` |
| `Dir` | `mtime_ns: i64`, `mode: u32` | `0o040000 \| (perm & 0o7777)` | zeroed (`[0; 32]`) |
| `Symlink` | `size: u64`, `mtime_ns: i64`, `mode: u32`, `content_hash: ContentHash` | `0o120777` (constant across OSes) | `BLAKE3(target_bytes)` |

- **Directory mtime exclusion**: POSIX mutates directory `mtime` on every child add, remove, or rename. Directory `mtime_ns` is excluded from `DirMetadata` equality, `FileNode` hashing, Merkle `DirNode` hashing, and CAS comparisons. Only a directory's normalized permission bits (`mode`) participate in identity.
- Symlinks are never followed when hashing or statting (`lstat` / `O_NOFOLLOW`).

### 3.2 Merkle Tree (`FileNode` & `DirNode`)
All hashes are 32-byte BLAKE3 digests, strongly typed in memory (`ContentHash`, `FileNode`, `DirNode`, `SubtreeRoot`):

- **Leaf (`FileNode`)**:
  - Regular file or symlink:
    ```
    FileNode = BLAKE3(u8 kind || content_hash[32] || u64be size || i64be mtime_ns || u32be mode)
    ```
  - Directory:
    ```
    FileNode = BLAKE3(u8 Dir || u32be mode)
    ```
- **Directory (`DirNode`)**:
  - Direct children are sorted by entry name as raw UTF-8 bytes.
  - Each child contributes:
    ```
    entry = u8 kind || u32be name_len || name_utf8 || [u32be mode if kind == Dir] || child_hash[32]
    ```
    where `child_hash` is `FileNode` for files/symlinks and `DirNode` for subdirectories.
  - `DirNode = BLAKE3(concat(entries))`.
  - Empty directory hash is `BLAKE3("")`.

### 3.3 StatFingerprint & Racy-Clean Rule
Each `META` row (`MetaRow`, schema v5) stores `FileMetadata`, an optional POSIX `StatFingerprint { dev, ino, size, mtime_ns, ctime_ns }`, and `observed_at_ns: i64`.

During rescans and event inspection, ArborSync skips re-hashing a regular file only when:
1. All five `StatFingerprint` fields match the cached row, **and**
2. **Git's racy-clean rule** is satisfied: `mtime_ns + 1_000_000_000 < observed_at_ns` (the file was not modified within the same 1-second window in which it was hashed).

Symlinks are always re-read (`readlink`) because target strings are tiny and fast.

### 3.4 Storage & Rebuildable Cache Schema
State is stored in an embedded **redb** database (`index.redb` on master, `cache.redb` on slave), partitioned by `CheckoutId` (`""` on master, checkout id on slave):

- **Cache tables** (rebuilt automatically from disk on `META_SCHEMA_VERSION = 5` mismatch): `META`, `DIR_NODES`, `CHILDREN`, `CONTENT_INDEX`.
- **Durable sync-state tables**: `LAST_SYNCED`, `FSEVENTS_CURSORS`, `SYNCED_SEQ`, `SAVED_PLAN` (slave); `MASTER_SEQ`, `ENTRY_SEQ`, `TOMBSTONES`, `CHANGE_LOG`, `SLAVE_SYNCED_SEQ` (master).

If `RedbStorage::open` detects an incompatible `META_SCHEMA_VERSION`, it drops and recreates the rebuildable cache tables cleanly without requiring manual migration.

---

## 4. Versioning, Tombstones & Pull-Based Change Feed

### 4.1 Monotonic Master Sequence & Tombstones
Every committed mutation on master (from a slave CAS accept, local watcher, or rescan) advances the monotonic 64-bit `MASTER_SEQ` counter in the same redb write transaction as the index update:

- **Live entries**: `ENTRY_SEQ` maps `path -> seq` for every present entry.
- **Tombstones**: Deleting (or renaming away) a path writes `TOMBSTONES[path] = (seq, deleted_at_secs)`. Recreating a path deletes its tombstone.
- **Change log**: `CHANGE_LOG` maps `seq -> path` with strict 1:1 compaction (at most one row per path — its current live `ENTRY_SEQ` or active `TOMBSTONES` seq). Tombstone GC deletes only expired tombstone rows and never live `CHANGE_LOG` rows.

### 4.2 Pull-Based Change Feed
Master never pushes unbounded per-file queues to slaves. Instead:

1. When master commits a mutation under a subscribed slave's prefix (originating from another slave or master-local disk), master marks that slave dirty and emits a single coalesced **`ChangesAvailable { master_seq }`** wake-up.
2. On `SubscribeAck { checkouts, master_seq }` or `ChangesAvailable { master_seq }`, if `master_seq > checkout.synced_seq`, the slave sends:
   ```
   GetChanges { checkout_id, since_seq: checkout.synced_seq, limit: 256 }
   ```
3. Master scans `CHANGE_LOG` for `seq > since_seq` filtered to `checkout.central`, returning up to `limit` entries in:
   ```
   ChangesResponse { checkout_id, entries: Vec<ChangeEntry>, next_seq, master_seq, truncated }
   ```
   where each `ChangeEntry` is `{ path, seq, kind: Present(FileMetadata) | Deleted }`.
4. Within each page, the slave applies directories shallowest-first, files/symlinks next, and deletes deepest-first, then advances and persists `SYNCED_SEQ[checkout_id] = next_seq`. If `known_master_seq > synced_seq`, the slave immediately requests the next page.

### 4.3 Tombstone GC Horizon, Seq-Tagged `RootReport`/`RootAck`, & Feed Snapshots
The pull-based change feed (`GetChanges` / `ChangesResponse`) is the **sole** reconciliation mechanism. Because `CHANGE_LOG` is strictly 1:1 compacted per path, reading from `since_seq = 0` yields a complete, bounded, paginated snapshot of every live entry under `checkout.central`.

A slave initiates a **Feed Snapshot from `seq = 0`** in four cases:
1. **Initial sync** (`synced_seq == 0`).
2. **Lagging past tombstone GC**: Master retains `OLDEST_RETAINED_SEQ` as its tombstone garbage-collection horizon. If a slave requests `GetChanges` with `0 < since_seq < oldest_retained_seq`, master replies `ChangesResponse { truncated: true, master_seq, .. }`, and the slave restarts a feed snapshot from `since_seq = 0`.
3. **Genuine local drift**: Slaves periodically send `RootReport { checkout_id, path, root, seq: synced_seq }`. Master checks `matched = (seq == master_seq && roots_match(root, master_root))` and replies `RootAck { checkout_id, path, matched, master_root, seq: master_seq }`.
   - If `ack.seq > checkout.synced_seq`, master simply has newer changes; the slave pulls incrementally from `checkout.synced_seq` (no snapshot).
   - If `matched && ack.seq == checkout.synced_seq`, the checkout is converged and master records `SLAVE_SYNCED_SEQ[(peer, checkout_id)] = master_seq` and runs tombstone GC.
   - If `!matched && ack.seq == checkout.synced_seq` while the checkout is idle, the slave initiates a feed snapshot from `since_seq = 0`.
4. **`--safe` preview/verification**: Builds the `SyncPlan` from incremental feed pages or a `safe_only` feed snapshot from `since_seq = 0` (including on `truncated: true`) without mutating disk or sending commits.

During a live feed snapshot, the slave tracks all `Present` paths in `seen`, preserves local edits/deletes when master is still at `last_synced`, and on completion sweeps local indexed paths absent from `seen` (dropping unchanged synced entries `DropLocal` child-before-parent, marking new/modified entries dirty to push), advances `synced_seq = master_seq`, and confirms convergence via `RootReport`.

### 4.4 Per-Entry `base_seq`, `synced_seq`, and `authoritative`
- Each `LAST_SYNCED` row records `(node: FileNode, content_hash, meta, base_seq: Option<u64>)`.
- Outbound `FileAnnounce`, `Delete`, and `Rename` carry `basis` (`FileNode`), optional `basis_meta`, and `base_seq`.
- On master, a CAS check succeeds if `base_seq` matches `ENTRY_SEQ[path]` (fast path) **or** if `basis` matches the current `FileNode` (or three-way merge resolves cleanly).
- Setting `authoritative: true` on `FileAnnounce` or `Delete` bypasses stale `base_seq`/CAS checks (used for explicit force-push / conflict-resolution workflows).

---

## 5. Three-Way Merge & Conflict Resolution

ArborSync merges changes using the common ancestor (`base = last_synced_meta`), local state (`local`), and remote state (`remote`):

### 5.1 Independent Field Merge (Content, Mode, Mtime)
When both `local` and `remote` are present and have the same `EntryKind`:
- **Content**: If only one side changed content relative to `base`, take the changed content. If both sides changed content to the same `content_hash`, no conflict. If both sides changed content to **different** hashes (or changed to different `EntryKind`s), it is a **content conflict**.
- **Mode**: If only one side changed `mode` relative to `base`, take the changed `mode` (`ApplyMetaOnly` when content is unchanged). If both changed `mode` concurrently, master's mode wins.
- **Mtime**: For regular files/symlinks, if only one side changed `mtime_ns`, take the changed `mtime_ns`; if both changed `mtime_ns` concurrently, take `max(local.mtime_ns, remote.mtime_ns)`. For directories, `mtime_ns` is ignored.

### 5.2 Delete Semantics (`DropLocal` & Unindexed Preservation)
- **`DropLocal`**: When master deleted a path (`ChangeKind::Deleted` or absent in a feed snapshot) and `local` matches `base` (`last_synced` node or `last_synced_content`), the slave removes the local entry cleanly without creating a sidecar.
- **Concurrent edit vs. delete**: When master deleted a path that was previously synced (`last_synced.is_some()`), and `local` was modified to different content, the slave preserves the local content as a conflict sidecar and removes the live path (master wins).
- **Never delete unindexed entries**: If `last_synced` is `None` (a newly created local file/directory, or a path recreated locally right after a local rename/delete), a remote tombstone `ChangeKind::Deleted` **never** deletes the unindexed local entry; the local entry remains on disk to be pushed to master.

### 5.3 Conflict Sidecars
- On any content/kind conflict (whether via `TransferResult(Rejected)` on push or incoming divergence on pull), **master wins the live path**.
- The losing local copy is preserved atomically under:
  ```
  <checkout>/.arborsync-conflicts/<relative_path>.<first_12_hex_of_content_hash>
  ```
- Conflict sidecars live inside the reserved `.arborsync-conflicts` tree and are never synced back to master.

---

## 6. Content-Addressed FastCDC Transfers (Protocol v6)

### 6.1 Wire Framing & Limits
- `PROTOCOL_VERSION = 6`, `PROTOCOL_PREAMBLE = b"arborsync-v6"`.
- Control stream: `u32be length || bincode(Envelope { version: 6, msg: ProtocolMessage })`. Maximum frame size: `MAX_CONTROL_FRAME = 1 MiB`. Oversized frames or trailing bytes terminate the connection.
- Bulk stream: `u32be header_len || bincode(BulkHeader { content_hash, chunk_count, size }) || chunk_records...`.
  - Each chunk record is `ChunkHash[32] || u32be chunk_len || chunk_bytes[chunk_len]` (`CHUNK_RECORD_HEADER_LEN = 36`).
  - Maximum single chunk size: `MAX_BULK_CHUNK = 16 MiB`.

### 6.2 FastCDC Chunking & Single-`.part` Staging Layout
- ArborSync uses a zero-dependency streaming **FastCDC** chunker with a 256-entry Gear rolling hash table and normalized two-level cut-point masks:
  - `MIN_CHUNK = 16 KiB`
  - `AVG_CHUNK = 64 KiB`
  - `MAX_CHUNK = 256 KiB`
- Each chunk is identified by `ChunkHash = BLAKE3(chunk_bytes)`; the whole file is identified by `ContentHash = BLAKE3(file_bytes)`.
- `<root>/.arborsync-tmp/` holds **only** active in-flight `<unique>.part` staging files (no persistent chunk or blob cache):
  - Each transfer allocates one `.part` file sized to `manifest.size`, writes matched local basis chunks and verified incoming network chunks directly at their manifest offset(s) via `pwrite` (`write_all_at`) with zero per-chunk fsyncs, verifies the completed `.part` file with one streaming BLAKE3 pass and one `sync_all()`, and atomically renames / `RENAME_SWAP`s that exact `.part` file into the live destination.
  - Every `.part` file is immediately unlinked on any error, hash mismatch, rejection, cancellation, or peer disconnect, and `<root>/.arborsync-tmp/` is wiped cleanly at startup in `Master::open` and `Slave::open`.

### 6.3 Upload-Then-Commit Handshake (Slave -> Master)
For non-empty regular files and symlinks:
1. Slave computes the FastCDC manifest and sends:
   ```
   BlobOffer { content_hash, size, chunks: Vec<ChunkRef>, hint_path }
   ```
2. Master checks live `CONTENT_INDEX` (and any ready staged upload for the same peer):
   - If master already has the verified blob (e.g., dedup hit from another live path), master immediately replies **`BlobReady { content_hash }`**.
   - Otherwise master allocates a single `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from an ACL-allowed basis file at `hint_path`, and replies **`NeedChunks { content_hash, missing: Vec<ChunkHash> }`** listing only the chunks it still lacks.
3. Slave opens a bulk stream and streams only the requested `missing` chunks. (If the local file changed or vanished before streaming, slave sends **`BlobMissing { content_hash }`**, master unlinks the `.part` file, and slave marks the path dirty to re-offer the new version.)
4. Master verifies every received chunk hash in memory, `pwrite`s it to the `.part` file, performs one whole-file BLAKE3 verification and one `sync_all()`, and replies **`BlobReady { content_hash }`**.
5. Upon receiving `BlobReady`, the slave releases the queued **`FileAnnounce`**. Master atomically installs the staged `.part` file by direct rename (or CoW-clones from a live `CONTENT_INDEX` hit), unlinks any unconsumed `.part` file immediately on rejection/no-op/disconnect, and replies **`TransferResult { id, checkout_id, path, outcome, master_seq }`**.

### 6.4 Download Handshake (Master -> Slave)
When a slave needs content for an incoming `FileMetadata` (from `ChangesResponse` or `FileAnnounce`):
1. **Zero-transfer dedup**: Slave first checks live `CONTENT_INDEX` across **all** its checkouts for a verified local copy of `content_hash`. If found, it stages a `.part` file via CoW clone/copy with zero network transfer.
2. Otherwise slave sends **`NeedBlob { content_hash }`**.
3. Master replies **`BlobManifest { content_hash, size, chunks }`** (or **`BlobMissing { content_hash }`** if the source disappeared).
4. Slave allocates one `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from live basis files at the target path(s), and sends **`NeedChunks { content_hash, missing }`**.
5. Master streams only the missing chunks over a bulk stream; slave verifies each chunk in memory, `pwrite`s it to `.part`, verifies the whole `.part` file and fsyncs once, and atomically installs it by direct rename (CoW-cloning for any additional concurrent waiters for the same blob).

---

## 7. Idempotent Apply & Batched Slave Sync Cycles

### 7.1 Atomic Apply & CoW Staging
All live filesystem mutations go through the `apply` layer:
- **Copy-on-Write**: Staging from local dedup sources uses `clonefile` on macOS and `ioctl(FICLONE)` on Linux, falling back to a streaming copy if the filesystem does not support reflinks.
- **Atomic swap**: Replacing an existing live entry uses `renameatx_np(RENAME_SWAP)` on macOS and `renameat2(RENAME_EXCHANGE)` on Linux so the live path is never absent mid-replace and the displaced entry is captured in a temporary path for post-swap verification or sidecar preservation.
- **Precondition verification**: `Create`, `Replace`, `Remove`, and `Rename` check expected on-disk metadata before committing and report `Diverged` on concurrent modification rather than clobbering.
- **Hash verification**: Before installing any regular file, its staged bytes are verified against `FileMetadata.content_hash()`.

### 7.2 Symlink-Safe Root Confinement
Every path operation traverses from the checkout root (or `central_root`) component-by-component without following symlinks (`O_NOFOLLOW` / `openat`). If any intermediate component is a symlink (or attempts to escape the root), the operation fails with `EscapesRoot` and refuses to touch anything outside the root.

### 7.3 Batched Per-Checkout Slave Sync Cycles
Each checkout runs an explicit state machine (`Observe -> Diff -> Transfer/Commit -> Apply`) with:
- **Dirty coalescing**: Rapid local watcher events on the same path merge via a commutative/idempotent `DirtyMode` lattice; parents are drained before children.
- **In-flight subtree protection**:
  - An in-flight `Delete` or `Rename` blocks overlapping descendant/ancestor mutations until `TransferResult` settles, preventing out-of-order races (such as rename-and-recreate in the same debounce window).
  - An in-flight `FileAnnounce` for a directory pipelines child announcements while preventing duplicate announcements on the same path.
- **Echo suppression without blind timers**: After applying a remote update, the slave writes `META` and `LAST_SYNCED` atomically with the on-disk `StatFingerprint`. Subsequent watcher echoes that match the indexed metadata produce no outbound messages, while an immediate genuine local edit (content, mode, or mtime) announces right away.

---

## 8. Safe Preview Mode (`arborsync slave --safe`)

Safe mode lets operators preview all pending sync actions before any local file or master state is modified.

1. **Read-only preview (`arborsync slave --safe`)**:
   - Connects to master, subscribes, and pulls all pending `ChangesResponse` pages without mutating disk, advancing `synced_seq`, or sending any `BlobOffer`/`FileAnnounce`/`Delete`/`Rename`.
   - Walks each checkout's local tree and computes a deterministic `SyncPlan` classifying every differing path into one of six actions: `PULL`, `DELETE_LOCAL`, `UPDATE_MODE`, `CONFLICT`, `PUSH_EDIT`, `PUSH_DELETE`.
   - Computes a deterministic **BLAKE3 plan hash** over `(checkout_id, master_seq, sorted [(path, action)])`, prints the human-readable plan report and hash, persists a `SavedSyncPlan { checkout_id, master_seq, plan_hash, local_fingerprints }` in `SAVED_PLAN`, and holds the checkout without mutating anything.

2. **Verified live execution (subsequent `arborsync slave`)**:
   - On startup, if `SAVED_PLAN` contains a saved plan for a checkout, the slave enters `VerifyingSaved` mode: it pulls the current changes from master and recomputes a fresh `SyncPlan` and local `StatFingerprint { dev, ino, size, mtime_ns, ctime_ns }` map.
   - **Match**: If `saved.master_seq == fresh.master_seq`, `saved.plan_hash == fresh.plan_hash`, and all local fingerprints match, the slave clears `SAVED_PLAN`, transitions to `Live`, and executes the sync.
   - **Drift**: If either master (`master_seq`) or any local file changed since the `--safe` preview, the slave logs a warning with the updated plan, refreshes `SAVED_PLAN`, and **holds** the checkout without mutating disk until the operator re-reviews.
