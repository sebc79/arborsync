# ArborSync Protocol & Data Specification (v9)

This document is the normative specification for ArborSync's architecture, data model, wire protocol, merge semantics, content-addressed transfer layer, apply safety, and preview mode.

---

## 1. Architecture & Topology

### 1.1 Star Topology & Single-Leader Master
ArborSync synchronizes a central directory tree (`central_root`) hosted by a single canonical **master** daemon with any number of **slave** daemons.

- **Master** owns the canonical state of `central_root`, serializes all mutations through a single monotonic sequence counter (`master_seq`), enforces per-slave prefix ACLs, and serves content-addressed blobs and byte-capped paginated change feeds.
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
- **Sleep and wake**: Slaves poll wall-clock vs. monotonic-clock drift every 2 s in both the active session loop and the reconnect backoff loop (exponential backoff from 1 s, capped at 15 s). If `wall_elapsed > mono_elapsed + 5s` (host suspend/wake; backward wall-clock steps do not trigger), the slave closes any stale connection (`host_wake`), resets reconnect backoff to 1 s, reconnects immediately, and queues a local rescan of every checkout.

### 1.3 Prefix ACLs & Control Socket
- Each slave entry in `master.toml` lists one or more `public_keys` and `allowed_prefixes` (canonical paths).
- On `Subscribe`, master verifies every requested checkout `central` is covered by at least one `allowed_prefixes` entry for the authenticated peer key. If any checkout is denied, master replies `SubscribeReject { reason, denied_centrals }`; the slave filters out denied checkouts and re-subscribes.
- Every subsequent request (`Commit`, `RootReport`, `GetChanges`, and blob hint/source lookups in `BlobOffer`, `NeedBlob`, `NeedChunks`) is verified against the subscribed checkout's `central` prefix and peer `allowed_prefixes`.
- Both master and slave optionally expose a local Unix domain **control socket** (`control_socket`, `control_socket_mode`) for out-of-band `arborsync status` and `arborsync path` queries.

---

## 2. Path, Case & Unicode Normalization Policy

### 2.1 Canonical Wire Paths
All paths on the wire and in storage are `CanonicalPath` strings:
- Must begin with `/`.
- No trailing `/` except for the root `/`.
- No empty segments (`//`), `.`, `..`, or NUL (`\0`) bytes.
- Normalized to **Unicode NFC** (`unicode-normalization`). ASCII paths take a zero-allocation fast path.
- Top-level reserved directories `.arborsync-tmp` and `.arborsync-conflicts` (relative to `central_root` on master or `<checkout.local>` on slave) are **never** indexed, committed, deleted remotely, or synced.

### 2.2 On-Disk Spelling Preservation
- Wire paths are always NFC, but host filesystems (especially macOS APFS/HFS+) may store NFD or case-variant filenames.
- ArborSync preserves on-disk spelling locally: when resolving a canonical path to a host path, it looks up existing directory entries by NFC-equivalent (and, on case-insensitive volumes, case-folded NFC) spelling rather than forcibly renaming existing files.

### 2.3 Case-Insensitivity Detection & Collision Handling
- At startup (and on checkout registration), each slave probes its checkout root with `pathconf(_PC_CASE_SENSITIVE)` (on macOS/Unix) and reports `case_insensitive: bool` per checkout in `Subscribe`.
- **Master collision rejection**: Master checks for case-folded NFC sibling collisions (`fold_case_nfc`) on `Commit` (put and rename). If a colliding sibling exists under any subscribed case-insensitive checkout, master rejects the mutation with `TransferFailure::CaseCollision { existing }`.
- **Slave diversion**: When a case-insensitive slave applies an incoming `ChangeKind::Present` entry whose target collides case-insensitively with a differently-spelled existing sibling on disk, the slave diverts the incoming entry to `<checkout>/.arborsync-conflicts/` rather than silently overwriting the sibling.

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

### 3.3 `StatFingerprint` & Racy-Clean Rule
Each `META` row (`MetaRow`, schema v6) stores `FileMetadata`, an optional POSIX `StatFingerprint { dev, ino, size, mtime_ns, ctime_ns }`, and `observed_at_ns: i64`.

During rescans and event inspection, ArborSync skips re-hashing a regular file only when:
1. All five `StatFingerprint` fields match the cached row, **and**
2. **Git's racy-clean rule** is satisfied: `mtime_ns < observed_at_ns` and `ctime_ns < observed_at_ns`.

Symlinks are always re-read (`readlink`) because target strings are tiny and fast.

### 3.4 Storage & Schema v6
State is stored in an embedded **redb** database (`index.redb` on master, `cache.redb` on slave), partitioned by `CheckoutId` (`""` on master, checkout id on slave):

- **Index tables**: `META`, `DIR_NODES`, `CHILDREN`, `CONTENT_INDEX` (maps `(checkout_id, content_hash, path)` directly to live installed files on disk).
- **Sync-state tables**: `LAST_SYNCED`, `FSEVENTS_CURSORS`, `SYNCED_SEQ`, `SAVED_PLAN` (slave); `MASTER_SEQ` (stores `seq` and `oldest_retained_seq`), `ENTRY_SEQ`, `TOMBSTONES`, `CHANGE_LOG`, `SLAVE_SYNCED_SEQ` (master).

If `RedbStorage::open` detects a `META_SCHEMA_VERSION = 6` mismatch, it drops and recreates all database tables cleanly and rebuilds the index from disk without migrations.

---

## 4. Versioning, Tombstones, Pull Feed & Unified `Commit`

### 4.1 Monotonic Sequence, 1:1 Compacted `CHANGE_LOG` & Tombstone-Only GC
Every committed mutation on master (from a slave `Commit`, local watcher, or rescan) advances the monotonic 64-bit `MASTER_SEQ` counter in the same redb write transaction as the index update:

- **Live entries**: `ENTRY_SEQ` maps `path -> seq` for every present entry.
- **Tombstones**: Deleting (or renaming away) a path writes `TOMBSTONES[path] = (seq, deleted_at_secs)`. Recreating a path deletes its tombstone.
- **1:1 compacted change log**: `CHANGE_LOG` maps `seq (u64be) -> path` with strict 1:1 compaction — writing or deleting a path removes any prior `CHANGE_LOG` row for that path before inserting the new `seq`, so each path has at most one row in `CHANGE_LOG` (its current live `ENTRY_SEQ` or active tombstone seq).
- **Persisted `SLAVE_SYNCED_SEQ` & tombstone-only GC**:
  - Master persists per-`(peer, checkout_id)` confirmed progress monotonically in `SLAVE_SYNCED_SEQ` (updated on converged `RootReport` and unbounded sequential `GetChanges` pulls).
  - At startup and on config reload, master prunes `SLAVE_SYNCED_SEQ` entries for peers removed from `master.toml`; on `Subscribe`, master prunes entries for checkouts no longer subscribed by that peer.
  - Master runs tombstone GC at startup, on config reload, on `Subscribe`, and as slaves advance `SLAVE_SYNCED_SEQ`. A tombstone is reclaimed when `tomb_seq <= min_slave_synced_seq` **or** `now_secs - deleted_at_secs >= TOMBSTONE_MAX_AGE_SECS` (7 days).
  - GC deletes **only** expired tombstones (from `TOMBSTONES` and their matching `CHANGE_LOG` rows) — **never** live `CHANGE_LOG` rows — and advances `oldest_retained_seq` to at least the highest reclaimed tombstone seq.

### 4.2 Byte-Capped, 4-Way Pipelined Pull-Based Change Feed
Master never pushes unbounded per-file queues to slaves. Instead:

1. When master commits a mutation under a subscribed slave's prefix (from another slave or master-local disk), master marks that slave dirty and emits a single coalesced **`ChangesAvailable { master_seq }`** wake-up.
2. On `SubscribeAck { checkouts, master_seq }` or `ChangesAvailable { master_seq }`, if `master_seq > checkout.synced_seq`, the slave pulls changes via:
   ```
   GetChanges { checkout_id, since_seq, until_seq: Option<u64>, max_bytes }
   ```
   with `max_bytes = CHANGES_PAGE_MAX_BYTES` (`1 MiB`, clamped by master to `1..=1 MiB`).
   - When `target_seq - start_seq <= 256`, the slave sends one unbounded request (`until_seq: None`).
   - When the span exceeds 256, the slave splits `(start_seq, target_seq]` into up to **4** disjoint bounded windows (`until_seq: Some(end)`) and pipelines up to 4 `GetChanges` requests in flight concurrently.
3. Master scans `CHANGE_LOG` for `since_seq < seq <= until_seq.unwrap_or(master_seq).min(master_seq)` filtered to `checkout.central`, capping encoded entry bytes to `max_bytes` (always including at least one entry if present), and replies:
   ```
   ChangesResponse { checkout_id, since_seq, entries: Vec<ChangeEntry>, next_seq, master_seq, truncated }
   ```
   where each `ChangeEntry` is `{ path, seq, kind: Present(FileMetadata) | Deleted }`.
4. If a bounded window hits `max_bytes` before `window_end`, the slave pipelines the remainder `(next_seq, window_end]`. Out-of-order pages are buffered by `since_seq` and drained strictly in ascending contiguous order.
5. Within each ready page, the slave applies directories shallowest-first, files/symlinks next, and deletes deepest-first, then advances and persists `SYNCED_SEQ[checkout_id] = next_seq`. After a pipelined wave completes, the slave emits a `RootReport` so master confirms progress in `SLAVE_SYNCED_SEQ`.

### 4.3 Feed-Only Reconciliation & Seq-Tagged `RootReport`/`RootAck`
The pull-based change feed (`GetChanges` / `ChangesResponse`) is the **sole** reconciliation mechanism. Because `CHANGE_LOG` is strictly 1:1 compacted per path and GC never removes live entries, reading from `since_seq = 0` yields a complete, bounded, paginated snapshot of every live entry under `checkout.central`.

A slave initiates a **Feed Snapshot from `seq = 0`** in four cases:
1. **Initial sync** (`synced_seq == 0`).
2. **Lagging past tombstone GC**: If `0 < since_seq < oldest_retained_seq`, master replies `ChangesResponse { truncated: true, .. }`, and the slave drains any active wave and restarts a feed snapshot from `since_seq = 0`.
3. **Genuine local drift**: Slaves send seq-tagged `RootReport { checkout_id, path, root, seq: synced_seq }`. Master checks `matched = (seq == master_seq && roots_match(root, master_root))` (skipping subtree root lookup when `seq != master_seq`) and replies `RootAck { checkout_id, path, matched, seq: master_seq }`.
   - `ack.seq > checkout.synced_seq`: master is ahead; pull incrementally from `synced_seq` (no snapshot).
   - `matched && ack.seq == checkout.synced_seq`: converged; master records `SLAVE_SYNCED_SEQ[(peer, checkout_id)] = master_seq` and runs tombstone GC.
   - `!matched && ack.seq == checkout.synced_seq` while the checkout is idle: initiate a feed snapshot from `since_seq = 0` (at most once per `seq`).
4. **`--safe` preview/verification**: Builds the `SyncPlan` from incremental feed pages or a `safe_only` feed snapshot from `since_seq = 0` (including on `truncated: true`) without mutating disk or sending commits.

During a live feed snapshot, the slave tracks all `Present` paths in `seen`, preserves local edits/deletes when master is still at `last_synced`, and on completion sweeps local indexed paths absent from `seen` (dropping unchanged synced entries child-before-parent, marking new/modified entries dirty to commit), advances `synced_seq = master_seq`, and confirms convergence via `RootReport`.

### 4.4 Unified `Commit` & Seq-Only CAS
All slave-to-master mutations use a single control message:
```
Commit { transfer_id, checkout_id, ops: Vec<CommitOp> }
CommitOp { path, base_seq: Option<u64>, base: Option<FileMetadata>, new: Option<FileMetadata> }
```
- **1 op, `new: Some(meta)`** — Put (create or update a file, directory, or symlink).
- **1 op, `new: None`** — Delete `path`.
- **2 ops, `[CommitOp { path: from, new: None, .. }, CommitOp { path: to, new: Some(to_new), .. }]`** — Atomic rename from `from` to `to`, executed in one master redb write transaction after atomic filesystem rename.
- Any other op count or shape fails with `TransferFailure::InvalidCommit`.

Each `LAST_SYNCED` row on slave records `(node: FileNode, content_hash, meta: Option<FileMetadata>, base_seq: Option<u64>)`. Master enforces **seq-only CAS** against `ENTRY_SEQ`:
- **Put**:
  - Idempotent no-op if `current == Some(&new)` (`Accepted` at `live_seq`).
  - Fast path if creating (`current == None && base_seq == None && base == None`) or updating at exact version (`current.is_some() && base_seq == ENTRY_SEQ[path]`).
  - Concurrent update (`base_seq.is_some() && current.is_some()` with `base_seq != live_seq`): delegates to pure `merge_cas(base, live, new)`, which performs a three-way merge over content and metadata (yielding `new` when `live == base`, and resolving disjoint content/metadata edits; see §5.1).
  - Any other mismatch returns `TransferOutcome::Rejected(current)`.
- **Delete**: Idempotent `Accepted` if already absent; otherwise requires `base_seq.is_some() && base_seq == ENTRY_SEQ[path]` (and no children for directories), else `Rejected(Some(current))`.
- **Rename**: Idempotent `Accepted` if `from` is already absent and `to == Some(&to_new)`; otherwise requires `from_seq == ENTRY_SEQ[from]` with unchanged kind and content, plus a target CAS check on `to`:
  - If `to` is absent on master: requires `to_seq == None && to_base == None`, applied with a no-replace rename (`RENAME_EXCL` / `RENAME_NOREPLACE`).
  - If `to` exists on master (e.g., atomic save renaming a synced temp file over an existing target): requires `to_seq == ENTRY_SEQ[to]` and compatible replacement kind (non-dir over non-dir, or dir over an empty dir), applied with one atomic replacing filesystem rename after verifying both `from` and `to` on disk.
  - Both cases commit in a single master redb write transaction that tombstones `from` (and any replaced subtree) and records `to` at the new seq. Any seq mismatch or incompatible target returns `TransferOutcome::Rejected(current)`.
  - On the slave, renaming a locally created path that was never synced to master (`from` has no `base_seq`) drops local index state for `from` and commits `to` as a normal `Put` with `to`'s `LAST_SYNCED` `base_seq`.

Master replies to every `Commit` with `TransferResult { id, checkout_id, path, outcome: Accepted(Option<FileNode>) | Rejected(Option<FileMetadata>) | Failed(TransferFailure), master_seq }`.

---

## 5. Three-Way Merge & Conflict Resolution

ArborSync merges concurrent changes using the common ancestor (`base = last_synced.meta`), live state, and incoming state:

### 5.1 Independent Field Merge (`merge_cas` & Inbound Rules)
On master `Commit` when `base_seq != ENTRY_SEQ[path]`, `merge_cas(base, live, new)` enforces:
- **Structural rejection & `live == base` merge**: Rejects if `base` or `live` is `None`, or if `EntryKind` changed on either side. When `live == base` (master changed an entry and reverted it back to `base`), the three-way merge yields the slave's `new` value cleanly.
- **Directories**: Accepts `new` if master did not change `mode` (`live.mode == base.mode`), accepts `live` if slave did not change `mode` or both sides set the same `mode`, and rejects conflicting directory mode changes.
- **Regular files & symlinks**:
  - **Content**: If only one side changed `(size, content_hash)` relative to `base`, take that side's content (slave-only metadata edits against master content edits need no upload). If both changed content identically, no conflict. If both changed content differently, reject as conflict.
  - **Mode**: If only slave changed `mode` relative to `base`, take slave's `mode`; otherwise master's (`live`) `mode` wins.
  - **Mtime**: Follows the side that changed content; if content is unchanged (or changed identically) and only slave changed `mtime_ns`, take slave's `mtime_ns`; otherwise master's (`live`) `mtime_ns` wins.

On slave inbound `ChangeKind::Present`: identical `FileNode` refreshes `last_synced` (`NoopRefresh`); matching kind and content updates metadata only (`ApplyMetaOnly`); local unchanged from `last_synced` applies cleanly (`Apply`); if master changed only metadata while slave has unsynced local content edits, slave defers (`DeferToLocalContent`) and commits so master's `merge_cas` merges both cleanly; otherwise slave preserves a conflict sidecar and applies master's entry (`SidecarThenApply`).

### 5.2 Delete Semantics (`DropLocal` & Unindexed Preservation)
- **`DropLocal`**: When master deleted a path (`ChangeKind::Deleted` or absent in a feed snapshot) and `local` matches `last_synced` (node or content hash) or is a directory, the slave removes the local entry cleanly without creating a sidecar.
- **Concurrent edit vs. delete**: When master deleted a previously synced path (`last_synced.is_some()`) and `local` was modified to different content, the slave preserves the local content as a conflict sidecar and removes the live path (master wins).
- **Never delete unindexed entries**: If `last_synced` is `None` (a newly created local file/directory, or a path recreated locally right after a local rename/delete), a remote `ChangeKind::Deleted` **never** deletes the unindexed local entry; it remains on disk to be committed to master.

### 5.3 Conflict Sidecars
- On any content/kind conflict (via `TransferOutcome::Rejected` on push or incoming divergence on pull), **master wins the live path**.
- The losing local copy is preserved atomically under:
  ```
  <checkout>/.arborsync-conflicts/<relative_path>.<first_12_hex_of_content_hash>
  ```
- Conflict sidecars live inside the reserved `.arborsync-conflicts` tree and are never synced back to master.

---

## 6. Content-Addressed FastCDC Transfers (Protocol v9)

### 6.1 Wire Framing & Limits
- `PROTOCOL_VERSION = 9`, `PROTOCOL_PREAMBLE = b"arborsync-v9"`.
- Control stream: `u32be length || bincode(Envelope { version: 9, msg: ProtocolMessage })`. Maximum frame size: **`MAX_CONTROL_FRAME = 2 MiB`** (`CHANGES_PAGE_MAX_BYTES = 1 MiB`). Oversized frames, mismatched versions, or trailing bytes terminate the connection.
- Bulk stream: `u32be header_len || bincode(BulkHeader { content_hash, chunk_count, size }) || framed_chunks...`.
  - Transport chunks are `u32be len || bytes` (`len <= MAX_BULK_CHUNK = 16 MiB`) whose concatenation has exact length `header.size` and contains chunk records `ChunkHash[32] || u32be chunk_len || chunk_bytes[chunk_len]` (`CHUNK_RECORD_HEADER_LEN = 36`).

### 6.2 FastCDC Chunking & Single-`.part` Staging Lifecycle
- ArborSync uses a zero-dependency streaming **FastCDC** chunker with a 256-entry Gear rolling hash table and normalized two-level cut-point masks:
  - `MIN_CHUNK = 16 KiB`
  - `AVG_CHUNK = 64 KiB`
  - `MAX_CHUNK = 256 KiB`
- Each chunk is identified by `ChunkHash = BLAKE3(chunk_bytes)`; the whole file is identified by `ContentHash = BLAKE3(file_bytes)`.
- **`CONTENT_INDEX` points directly at live installed files** — there is no persistent chunk or blob cache on disk.
- `<root>/.arborsync-tmp/` holds **only** active in-flight `<unique>.part` files (plus transient swap/trash entries during atomic install/remove):
  - Each transfer allocates one `.part` file sized to `manifest.size`, writes matched local basis chunks and verified incoming network chunks directly at their manifest offset(s) via `pwrite` (`write_all_at`) with zero per-chunk fsyncs.
  - On completion, the receiver performs **one** streaming whole-file BLAKE3 verification pass and **one** `sync_all()`, then atomically installs that exact `.part` file via rename / `RENAME_SWAP` (`RENAME_EXCHANGE` on Linux) without re-hashing or re-fsyncing.
  - **RAII & startup cleanup**: In-flight and finalized `.part` handles unlink automatically on `Drop` (any error, hash mismatch, rejection, cancellation, or peer disconnect), and `<root>/.arborsync-tmp/` is wiped cleanly at startup (`Master::open`, `Slave::open`) and checkout reload.

### 6.3 Upload-Then-Commit Handshake (Slave -> Master)
For non-empty regular files and symlinks:
1. Slave computes the FastCDC manifest and sends:
   ```
   BlobOffer { content_hash, size, chunks: Vec<ChunkRef>, hint_path }
   ```
2. Master checks live `CONTENT_INDEX` and any ready staged upload for the same peer:
   - If master already has the verified blob, it immediately replies **`BlobReady { content_hash }`**.
   - Otherwise master allocates one `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from an ACL-allowed live basis file at `hint_path`, and replies **`NeedChunks { content_hash, missing: Vec<ChunkHash> }`**.
3. Slave opens a bulk stream and streams only the requested `missing` chunks. (If the local file changed or vanished before streaming, slave sends **`BlobMissing { content_hash }`**, master drops and unlinks the `.part` file, and slave marks the path dirty to re-offer.)
4. Master verifies each received chunk hash in memory, `pwrite`s it to `.part`, performs one whole-file BLAKE3 verification and one `sync_all()`, and replies **`BlobReady { content_hash }`**.
5. Upon receiving `BlobReady`, the slave releases the queued **`Commit`**. Master atomically installs the staged `.part` file by direct rename (or CoW-clones from a live `CONTENT_INDEX` hit), unlinks any unconsumed `.part` file immediately via RAII on rejection/no-op/disconnect, and replies **`TransferResult { id, checkout_id, path, outcome, master_seq }`**.

### 6.4 Download Handshake (Master -> Slave)
When a slave needs content for an incoming `FileMetadata` from `ChangesResponse`:
1. **Zero-transfer dedup**: Slave first checks live `CONTENT_INDEX` across **all** its checkouts for a verified local copy of `content_hash`. If found, it stages a `.part` file via CoW clone/copy with zero network transfer.
2. Otherwise slave sends **`NeedBlob { content_hash }`**.
3. Master ACL-checks `CONTENT_INDEX` and replies **`BlobManifest { content_hash, size, chunks }`** (or **`BlobMissing { content_hash }`** if the source disappeared).
4. Slave allocates one `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from live basis files at the target path(s), and sends **`NeedChunks { content_hash, missing }`**.
5. Master streams only the missing chunks over a bulk stream; slave verifies each chunk in memory, `pwrite`s it to `.part`, verifies the whole `.part` file and fsyncs once, and atomically installs it by direct rename (CoW-cloning for any additional concurrent waiters for the same blob).

---

## 7. Idempotent Apply & Batched Slave Sync Cycles

### 7.1 Atomic Apply & CoW Staging
All live filesystem mutations go through the `apply` layer:
- **Copy-on-Write**: Staging from local dedup sources uses `clonefile` on macOS and `ioctl(FICLONE)` on Linux, falling back to a streaming copy if the filesystem does not support reflinks.
- **Atomic swap**: Replacing an existing live entry uses `renameatx_np(RENAME_SWAP)` on macOS and `renameat2(RENAME_EXCHANGE)` on Linux so the live path is never absent mid-replace and the displaced entry is captured in a temporary path for post-swap verification or sidecar preservation.
- **Precondition verification**: Conditional create, replace, remove, and rename operations check expected on-disk metadata before committing and report `Diverged` on concurrent modification rather than clobbering.
- **Single-pass hash verification**: Regular file content is verified once against `FileMetadata.content_hash()` before install.

### 7.2 Symlink-Safe Root Confinement
Every path operation traverses from the checkout root (or `central_root`) component-by-component without following symlinks (`O_NOFOLLOW` / `openat`). If any intermediate component is a symlink (or attempts to escape the root), the operation fails with `EscapesRoot` and refuses to touch anything outside the root.

### 7.3 Batched Per-Checkout Slave Sync Cycles
Each checkout runs an explicit state machine (`Observe -> Diff -> Transfer/Commit -> Apply`) with:
- **Dirty coalescing**: Rapid local watcher events on the same path merge via a commutative/idempotent `DirtyMode` lattice; parents are drained before children.
- **In-flight subtree protection**:
  - An in-flight delete or rename `Commit` blocks overlapping descendant/ancestor mutations until `TransferResult` settles, preventing out-of-order races (such as rename-and-recreate in the same debounce window).
  - An in-flight directory put `Commit` pipelines child commits while preventing duplicate commits on the same path.
- **Echo suppression without blind timers**: After applying a remote update, the slave writes `META` and `LAST_SYNCED` atomically with the on-disk `StatFingerprint`. Subsequent watcher echoes that match the indexed metadata produce no outbound messages, while an immediate genuine local edit (content, mode, or mtime) commits right away.

---

## 8. Safe Preview Mode (`arborsync slave --safe`)

Safe mode lets operators preview all pending sync actions before any local file or master state is modified.

1. **Read-only preview (`arborsync slave --safe`)**:
   - Connects to master, subscribes, and pulls all pending `ChangesResponse` pages without mutating disk, advancing `synced_seq`, or sending any `BlobOffer` or `Commit`.
   - Walks each checkout's local tree and computes a deterministic `SyncPlan` classifying every differing path into one of six actions: `PULL`, `DELETE_LOCAL`, `UPDATE_MODE`, `CONFLICT`, `PUSH_EDIT`, `PUSH_DELETE`.
   - Computes a deterministic **BLAKE3 plan hash** over `(checkout_id, sorted [(path, action, seq)])` — where `seq` is the master `ChangeEntry.seq` for master-driven entries (`PULL`, `UPDATE_MODE`, `CONFLICT`, tombstone `DELETE_LOCAL`, and `DeferToLocalContent` `PUSH_EDIT`; `None` for snapshot-sweep `DELETE_LOCAL` after tombstone GC) or `LAST_SYNCED.base_seq` for local pushes (`PUSH_EDIT`, `PUSH_DELETE`) — captures each planned path's `Option<StatFingerprint>` (`{ dev, ino, size, mtime_ns, ctime_ns }`), prints the human-readable plan report and hash, persists `SavedSyncPlan { plan_hash, entries, fingerprints }` in `SAVED_PLAN`, and holds the checkout without mutating anything.

2. **Verified live execution (subsequent `arborsync slave`)**:
   - On startup, if `SAVED_PLAN` contains a saved plan for a checkout, the slave enters `VerifyingSaved` mode: it pulls the checkout's own change feed (`GetChanges` filtered to `checkout.central`) and recomputes a fresh `SyncPlan` and `StatFingerprint` map.
   - **Match**: If `saved.plan_hash == fresh.plan_hash` and `saved.fingerprints == fresh.fingerprints`, the slave clears `SAVED_PLAN`, transitions to `Live`, and executes the sync. Writes outside the checkout that advance master's global `master_seq` without touching paths in `checkout.central` do **not** invalidate the saved plan.
   - **Drift**: If any planned path changed on master (new per-entry `seq` or changed action) or locally (`StatFingerprint`), or if any new change appeared inside the checkout since the `--safe` preview, the slave logs a warning with the updated plan, refreshes `SAVED_PLAN`, and **holds** the checkout without mutating disk until the operator re-reviews.
