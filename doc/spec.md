# ArborSync Protocol & Data Specification (v12)

This document is the normative specification for ArborSync's architecture, data model, wire protocol, merge semantics, content-addressed transfer layer, apply safety, and preview mode.

---

## 1. Architecture & Topology

### 1.1 Star Topology & Single-Leader Master
ArborSync synchronizes a central directory tree (`central_root`) hosted by a single canonical **master** daemon with any number of **slave** daemons.

- **Master** owns the canonical state of `central_root`, serializes all mutations through a single monotonic sequence counter (`master_seq`), enforces per-slave prefix ACLs, and serves content-addressed blobs and byte-capped paginated change feeds.
- **Slaves** host one or more **checkouts**, each mapping a central prefix (`central`, e.g., `/src` or `/`) to a local directory (`local`). Multiple checkouts on the same slave may overlap in central space (e.g., `/src` and `/`); each checkout maintains an independent local directory, index partition, `synced_seq` cursor, and sync cycle, and never shares on-disk files directly across checkouts.
- **Non-goals**: peer-to-peer mesh sync, POSIX hard links, FIFO/socket/device nodes, extended attributes/ACLs, or partial-file locking. Special non-regular/non-dir/non-symlink entries are skipped.

### 1.2 Transports & Mutual Authentication
Master and slave communicate over **QUIC** or **TCP with yamux stream multiplexing** (`master.transport = "both" | "quic" | "tcp"`, default `"both"`; `slave.transport = "quic" | "tcp"`, default `"quic"`).

- **TLS 1.3 mTLS with Ed25519 SPKI pinning**: Each node holds a 32-byte Ed25519 keypair (`arborsync keygen`) wrapped in a deterministic self-signed X.509 certificate (`CN=arborsync`, RFC 5280 sentinel validity). Both peers verify the exact raw 32-byte Ed25519 SubjectPublicKeyInfo against configured pinned keys — no CA hierarchy or DNS verification is used.
- **SNI & ALPN**:
  - SNI: `arborsync.internal`
  - QUIC ALPN: `arborsync-quic-v2`
  - TCP+yamux ALPN: `arborsync-tcp-v2`
- **Streams**: Each session opens one long-lived bidirectional **control stream** (length-prefixed `Envelope` frames) and any number of unidirectional **bulk streams** (content-addressed chunk transfers).
- **Allowlist & Rate Limiting**: Master enforces a live `PeerAllowlist` during the TLS handshake (hot-reloaded on `SIGHUP` or config file change; revoked peers are disconnected immediately) plus per-IP connection attempt rate limiting.
- **Sleep and wake**: Slaves run a `WakeDetector` polling wall-clock vs. monotonic-clock drift every 2 s in both the active session loop and the reconnect backoff loop (exponential backoff from 1 s, capped at `MAX_BACKOFF = 15 s`). If `wall_elapsed > mono_elapsed + 5s` (host suspend/wake; backward wall-clock steps do not trigger), the slave closes any stale connection (`host_wake`), resets reconnect backoff to 1 s, reconnects immediately, and queues a local rescan of every checkout (complementing the periodic `rescan_interval_seconds` safety-net walk, default `900`).

### 1.3 Prefix ACLs & Control Socket
- Each slave entry in `master.toml` lists one or more `public_keys` and `allowed_prefixes` (canonical paths).
- On `Subscribe { slave_id, checkouts: Vec<CheckoutRef> }` (where `CheckoutRef` is `{ id, central, case_insensitive, conflicts: u64 }`), master verifies every requested checkout `central` is covered by at least one `allowed_prefixes` entry for the authenticated peer key. If any checkout is denied, master replies `SubscribeReject { reason, denied_centrals }`; the slave filters out denied checkouts and re-subscribes.
- Every subsequent request (`Commit`, `RootReport`, `GetChanges`, and blob hint/source lookups in `BlobOffer`, `NeedBlob`, `NeedChunks`) is verified against the subscribed checkout's `central` prefix and peer `allowed_prefixes`.
- Both master and slave expose a local Unix domain **control socket** (`control_socket`, defaulting to `control.sock` beside `db_path`; `control_socket_mode`, defaulting to `0600`) for out-of-band `arborsync path` queries (and slave `GetPlan` queries). Periodic daemon status summaries are logged every `status_interval_seconds` (default `5`, `0` disables).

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
- ArborSync preserves on-disk Unicode spelling locally: when resolving a canonical path to a host path, it looks up existing directory entries by NFC-equivalent spelling (with a fast path for ASCII paths) rather than forcibly renaming existing NFD files.

### 2.3 Case-Insensitivity Detection & Collision Handling
- At startup (and on checkout registration), each slave probes its checkout root with `pathconf(_PC_CASE_SENSITIVE)` on macOS (defaulting to `false` on non-macOS platforms) and reports `case_insensitive: bool` per checkout in `Subscribe`.
- **Master collision rejection**: Master checks for case-folded NFC sibling collisions (`fold_case_nfc`) on `Commit` (put and rename). If a colliding sibling exists under any subscribed case-insensitive checkout, master rejects the mutation with `TransferFailure::CaseCollision { existing }`.
- **Slave diversion**: When a case-insensitive slave applies an incoming `ChangeKind::Present` entry whose target collides case-insensitively with a differently-spelled existing sibling on disk, the slave diverts the incoming entry to `<checkout>/.arborsync-conflicts/` rather than silently overwriting the sibling.

### 2.4 Local Change Detection & macOS FSEvents Catch-Up
- Both master and slave run filesystem watchers with configurable debounce (`watcher_debounce_ms`, default `200`, range `200..=500`) plus periodic rescan (`rescan_interval_seconds`, default `900`, minimum `1`).
- On macOS, the FSEvents watcher persists its last processed event ID (`sinceWhen`) in the `FSEVENTS_CURSORS` redb table so daemon restarts catch up on missed filesystem events without a full blind walk.

---

## 3. Data Model & Merkle Tree

### 3.1 Typed Metadata & Canonical Modes
Every indexed entry is a typed `FileMetadata` with three variants (`EntryKind`: `File = 1`, `Dir = 2`, `Symlink = 3`):

| Kind | Fields | Canonical Mode | Content Hash |
| --- | --- | --- | --- |
| `File` | `size: u64`, `mtime_ns: i64`, `mode: u32`, `content_hash: ContentHash` | `0o100000 \| (perm & 0o7777)` | `BLAKE3(file_bytes)` |
| `Dir` | `mtime_ns: i64`, `mode: u32` | `0o040000 \| (perm & 0o7777)` | zeroed (`[0; 32]`) |
| `Symlink` | `size: u64`, `mtime_ns: i64`, `content_hash: ContentHash` (constant `mode`) | `0o120777` (constant across OSes) | `BLAKE3(target_bytes)` |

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
Each `META` row (`MetaRow`, schema v7) stores `FileMetadata`, an optional POSIX `StatFingerprint { dev, ino, size, mtime_ns, ctime_ns }`, and `observed_at_ns: i64`.

During rescans and event inspection, ArborSync skips re-hashing a regular file only when:
1. All five `StatFingerprint` fields match the cached row, **and**
2. **Git's racy-clean rule** is satisfied: `mtime_ns < observed_at_ns` and `ctime_ns < observed_at_ns`.

Symlinks are always re-read (`readlink`) because target strings are tiny and fast.

### 3.4 Storage & Schema v7
State is stored in an embedded **redb** database (`index.redb` on master, `cache.redb` on slave), partitioned by `CheckoutId` (`""` on master, checkout id on slave):

- **Index tables**: `META`, `DIR_NODES`, `CHILDREN`, `CONTENT_INDEX` (maps `(checkout_id, content_hash, path)` directly to live installed files on disk).
- **Sync-state tables**: `LAST_SYNCED`, `FSEVENTS_CURSORS`, `SYNCED_SEQ`, `SAVED_PLAN` (slave); `MASTER_SEQ` (stores `seq` and `oldest_retained_seq`), `ENTRY_SEQ`, `TOMBSTONES`, `TOMBSTONES_BY_SEQ`, `CHANGE_LOG`, `SLAVE_SYNCED_SEQ` (master).

If `RedbStorage::open` detects a `META_SCHEMA_VERSION = 7` mismatch, it drops and recreates all database tables cleanly and rebuilds the index from disk without migrations.

---

## 4. Versioning, Tombstones, Pull Feed & Unified `Commit`

### 4.1 Monotonic Sequence, 1:1 Compacted `CHANGE_LOG` & Tombstone-Only GC
Every committed mutation on master (from a slave `Commit`, local watcher, or rescan) advances the monotonic 64-bit `MASTER_SEQ` counter in the same redb write transaction as the index update:

- **Live entries**: `ENTRY_SEQ` maps `path -> seq` for every present entry.
- **Tombstones**: Deleting (or renaming away) a path writes `TOMBSTONES[path] = seq` (for O(log N) lookup by path) and `TOMBSTONES_BY_SEQ[seq (u64be)] = (deleted_at_secs (u64le) || path)` (for seq-ordered GC). Recreating a path deletes its rows from both tables.
- **1:1 compacted change log**: `CHANGE_LOG` maps `seq (u64be) -> path` with strict 1:1 compaction — writing or deleting a path removes any prior `CHANGE_LOG` row for that path before inserting the new `seq`, so each path has at most one row in `CHANGE_LOG` (its current live `ENTRY_SEQ` or active tombstone seq).
- **Cached `SLAVE_SYNCED_SEQ` & off-path tombstone GC**:
  - Master maintains per-`(peer, checkout_id)` confirmed progress monotonically in memory (updated on converged `RootReport` and sequential `GetChanges` pulls — **zero** durable writes on `GetChanges` or `RootReport`) and flushes dirty/removed entries to `SLAVE_SYNCED_SEQ` on peer disconnect, on a 60 s timer, and at shutdown.
  - At startup (`Master::open`) and on config reload, master prunes entries for peers removed from `master.toml` (startup flushes pruned rows to disk); on `Subscribe`, master prunes entries for checkouts no longer subscribed by that peer.
  - Master runs tombstone GC **only** at startup (`Master::open`) and on an hourly timer (3600 s) — never on the request path. GC checks the first entry of `TOMBSTONES_BY_SEQ` in O(1) (returning with zero write transaction if unexpired), then scans `TOMBSTONES_BY_SEQ` in ascending `seq` order and stops at the first unexpired tombstone (O(removed)). A tombstone is reclaimed when `tomb_seq <= min_slave_synced_seq` **or** `now_secs - deleted_at_secs >= TOMBSTONE_MAX_AGE_SECS` (7 days).
  - GC deletes **only** expired tombstones (from `TOMBSTONES`, `TOMBSTONES_BY_SEQ`, and their matching `CHANGE_LOG` rows) — **never** live `CHANGE_LOG` rows — and advances `oldest_retained_seq` to at least the highest reclaimed tombstone seq.

### 4.2 Serial, Byte-Capped Pull-Based Change Feed
Master never pushes unbounded per-file queues to slaves. Instead:

1. When master commits a mutation under a subscribed slave's prefix (from another slave or master-local disk), master marks that slave dirty and emits a single coalesced **`ChangesAvailable { master_seq }`** wake-up.
2. On `SubscribeAck { checkouts, master_seq }` or `ChangesAvailable { master_seq }`, if `master_seq > checkout.synced_seq` and no `GetChanges` is currently in flight for that checkout, the slave pulls changes via:
   ```
   GetChanges { checkout_id, since_seq, after_path, max_bytes }
   ```
   with `max_bytes = CHANGES_PAGE_MAX_BYTES` (`1 MiB`, clamped by master to `1..=1 MiB`). At most **one** `GetChanges` is outstanding per checkout at any time.
3. Master reads a consistent MVCC byte-capped page (always including at least one entry if one exists in range) and replies:
   ```
   ChangesResponse { checkout_id, entries: Vec<ChangeEntry>, next_seq, next_after_path, master_seq, truncated }
   ```
   where each `ChangeEntry` is `{ path, seq, kind: Present(FileMetadata) | Deleted }`:
   - **Incremental (`since_seq > 0`, `after_path: None`)**: Master scans `CHANGE_LOG` for `since_seq < seq <= master_seq` filtered to `checkout.central`, returning `next_after_path: None` and `truncated: since_seq < oldest_retained_seq`.
   - **Path-ordered prefix snapshot (`since_seq == 0`)**: Master ranges live `META` strictly under `checkout.central` (never scanning `CHANGE_LOG` or paths outside `checkout.central`) starting strictly after `after_path` (if `Some`), looking up each path's `ENTRY_SEQ` in the same read transaction. If capped by `max_bytes`, master returns `next_seq: 0, next_after_path: Some(last_path)`; once the prefix is exhausted, master returns `next_seq: master_seq, next_after_path: None`.
   - Master confirms `SLAVE_SYNCED_SEQ[(peer, checkout_id)]` monotonically in memory (`next_seq` when `entries` is empty, `!truncated`, and `after_path.is_none()`; otherwise `since_seq.min(master_seq)`) with zero durable writes on `GetChanges`.
4. Pages are applied strictly in arrival order. When another page is needed (`next_after_path.is_some()` during a snapshot, or `next_seq < known_master_seq` during incremental catch-up), the slave emits the next `GetChanges` **before** applying the received page so the next round trip overlaps local apply while preserving the at-most-one-in-flight invariant.
5. While catch-up or a snapshot is in flight (including initial reconnect catch-up), outbound local commits and initial rescans for that checkout wait until catch-up settles so offline local changes under deleted folders never race ahead of master deletes.

### 4.3 Unified Entry Decision, O(page) Re-Snapshot & Seq-Tagged `RootReport`/`RootAck`
The pull-based change feed (`GetChanges` / `ChangesResponse`) is the **sole** reconciliation mechanism, and **every** feed entry — whether incremental or from a re-snapshot — is decided by **one** unified rule (`apply_feed_entry`) of `(entry, LAST_SYNCED row, local state)` with no snapshot-specific apply branches:

- **`ChangeKind::Present(meta)` with `entry.seq > 0 && last_synced.base_seq == Some(entry.seq)`** (master unchanged since this slave synced it): apply nothing; inspect local state and mark dirty to push if local was edited or deleted offline (or refresh `META` if already equal to `last_synced`).
- **`ChangeKind::Present(meta)` with `entry.seq != last_synced.base_seq`** (master changed it, or slave never synced it): run the standard inbound merge rules (§5.1).
- **`ChangeKind::Deleted`** (both real incremental tombstones and snapshot-missing deletes synthesized by the merge-join): apply the unified delete-wins rule (§5.2).

A slave initiates a **Path-Ordered Re-Snapshot (`since_seq = 0`)** in four cases:
1. **Initial sync** (`synced_seq == 0`).
2. **Lagging past tombstone GC**: If `0 < since_seq < oldest_retained_seq`, master replies `ChangesResponse { truncated: true, .. }`, and the slave immediately starts a snapshot from `since_seq = 0, after_path: None`.
3. **Genuine local drift**: Slaves send seq-tagged `RootReport { checkout_id, path, root, seq: synced_seq, conflicts }`. Master checks `matched = (seq == master_seq && roots_match(root, master_root))` (skipping subtree root lookup when `seq != master_seq`), updates the slave's in-memory per-checkout conflict count, and replies `RootAck { checkout_id, path, matched, seq: master_seq }` (no `master_root`).
   - `ack.seq > checkout.synced_seq`: master is ahead; pull incrementally from `synced_seq` (no snapshot).
   - `matched && ack.seq == checkout.synced_seq`: converged; master records `SLAVE_SYNCED_SEQ[(peer, checkout_id)] = master_seq` in memory.
   - `!matched && ack.seq == checkout.synced_seq` while the checkout is idle: initiate a snapshot from `since_seq = 0, after_path: None` (at most once per `seq`).
4. **`--safe` preview/verification**: Builds the `SyncPlan` from incremental feed pages or a path-ordered snapshot (`since_seq = 0`) without mutating disk or sending commits.

**O(page) streaming merge-join during re-snapshot**: The slave keeps only `start_seq` (captured on page 1 from `master_seq`) and `merge_cursor: Option<CanonicalPath>` — no checkout-sized `seen` set or absent-path buffer:
1. For each page `(entries, next_after_path)`, the slave reads only the `LAST_SYNCED` slice under `checkout.central` in `(merge_cursor, next_after_path]` (or all remaining rows on the final page where `next_after_path` is `None`).
2. A two-pointer merge-join in path order pairs matching `(entry, Some(ls_row))`, passes new master paths as `(entry, None)`, and synthesizes `(ChangeEntry { path, seq: 0, kind: Deleted }, Some(ls_row))` for any `LAST_SYNCED` path absent from the master page.
3. The page batch is sorted (directories shallowest-first, files/symlinks next, deletes deepest-first) and executed through the single unified entry decision function, then `merge_cursor` advances to `next_after_path`.
4. On the final page (`next_after_path == None`), any remaining local `META` path under `checkout.central` with no `LAST_SYNCED` row is genuinely new (deleted directories and their contents were already moved to `.arborsync-conflicts/` and removed) and is marked dirty to commit. The slave persists `SYNCED_SEQ = start_seq`, pulls an incremental `GetChanges(start_seq)` tail if `known_master_seq > start_seq`, runs any deferred reconnect rescan, and confirms convergence via `RootReport`.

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

### 5.2 Delete Semantics (Delete Wins Over Offline Edits & New Files in Deleted Folders)
Incremental tombstones and snapshot-synthesized deletes follow the exact same rule:
- **Unchanged local entry**: When master deleted a previously synced path (`last_synced.is_some()`) and the local file or symlink matches `last_synced` (node or content hash), the slave deletes the local copy cleanly without creating a sidecar and clears its index and `LAST_SYNCED` state.
- **Delete wins over offline edit**: When master deleted a previously synced file or symlink that the slave edited offline (local differs from `last_synced`), the slave moves the local version into `.arborsync-conflicts/` (preserving its relative path), deletes the live path, and clears its index, `LAST_SYNCED`, and pending dirty state. The delete stands and nothing is resurrected on master.
- **New files in a deleted or moved folder**: When master deleted a previously synced directory, the slave moves **all** remaining local files and symlinks inside it that differ from `LAST_SYNCED` or have no `LAST_SYNCED` row (including newly created offline files and non-UTF-8 entries) into `.arborsync-conflicts/` preserving their relative paths, then removes the entire directory tree and clears all index, `LAST_SYNCED`, and dirty state under that prefix. Those files are **not** pushed and the folder is **not** recreated on master.
- **Unindexed standalone files outside deleted folders**: If `last_synced` is `None` for a standalone path (not inside a deleted directory), a remote `ChangeKind::Deleted` does not delete the unindexed local entry; it remains on disk to be committed to master.

### 5.3 Conflict Sidecars & Status Visibility
- On any content/kind conflict (via `TransferOutcome::Rejected` on push, incoming divergence on pull, delete-wins under §5.2, or case-insensitive collision under §2.3), **master wins the live path**.
- The losing copy is preserved atomically under:
  ```
  <checkout>/.arborsync-conflicts/<canonical_relative>--<first_16_hex_of_content_hash>
  ```
- Conflict sidecars live inside the reserved `.arborsync-conflicts` tree and are never synced back to master.
- **Visibility**: Every conflict file a slave creates is logged at `warn` level with its checkout id and original canonical path, tracked in memory (`conflict_count` and newest 5 original paths — derived directly from `<checkout>/.arborsync-conflicts/` at startup and refreshed on rescan, with no database table), displayed in `SlaveStatus` (`conflicts=<n> recent_conflicts=<p1>,...` when `conflicts > 0`), and reported per checkout to master via `Subscribe` (`CheckoutRef.conflicts`) and `RootReport` (`conflicts`, queued when a new conflict is recorded) so `MasterStatus` displays aggregate (`conflicts=<total>`), per-slave (`conflicts=<n>`), and per-checkout (`checkout_conflicts=<ck>:<n>,...`) conflict counts.

### 5.4 Moves
Changes do not follow moves. A folder or file move is treated as a delete at the old path plus creates at the new path; offline edits, new files, and deletes under the old path follow §5.2 (offline edits and new files under the old path are preserved in `.arborsync-conflicts/`, nothing is recreated at the old path, and an offline delete inside a moved folder is lost so the file reappears under the new folder).

---

## 6. Content-Addressed FastCDC Transfers (Protocol v12)

### 6.1 Wire Framing & Limits
- `PROTOCOL_VERSION = 12`, `PROTOCOL_PREAMBLE = b"arborsync-v12"`.
- Control stream: `u32be length || bincode(Envelope { version: 12, msg: ProtocolMessage })`. Maximum frame size: **`MAX_CONTROL_FRAME = 2 MiB`** (`CHANGES_PAGE_MAX_BYTES = 1 MiB`). Oversized frames, mismatched versions, or trailing bytes terminate the connection.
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

### 7.2 Symlink-Safe Root Confinement (`HostPath`)
Every filesystem read, stat, hash, chunking, and mutation below a checkout root or `central_root` goes through a single resolver, `HostPath::resolve` (and `HostPath::resolve_in_checkout`, which delegates to it), walking component-by-component from the bound root without following symlinks while preserving on-disk NFC-equivalent spelling for non-ASCII components. Unchecked host-path joins are absent from production code. If any ancestor component is a symlink (or escapes the root), resolution returns `EscapesRoot`: reads, rescans, and local checks treat the path as absent (skipping it and never reading, statting, or hashing through the symlink), and mutations refuse to touch anything outside the root.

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
   - Walks each checkout's local tree and computes a deterministic `SyncPlan` classifying every differing path into one of six actions: `PULL`, `DELETE_LOCAL`, `UPDATE_MODE`, `CONFLICT`, `PUSH_EDIT`, `PUSH_DELETE` (using the same unified §5.1/§5.2 delete-wins and new-file-in-deleted-folder `CONFLICT` rules for both incremental and snapshot feeds).
   - Computes a deterministic **BLAKE3 plan hash** over `(checkout_id, sorted [(path, action, seq)])` (domain-tagged `arborsync-plan-v2`, with no global `master_seq`) — where `seq` is the master `ChangeEntry.seq` for master-driven entries (`PULL`, `UPDATE_MODE`, `CONFLICT`, tombstone `DELETE_LOCAL`, and `DeferToLocalContent` `PUSH_EDIT`), `LAST_SYNCED.base_seq` for local edits/deletes of synced entries (`PUSH_EDIT`, `PUSH_DELETE`), or `None` for snapshot-sweep `DELETE_LOCAL` after tombstone GC and unsynced local creates / files in deleted folders — captures each planned path's `Option<StatFingerprint>` (`{ dev, ino, size, mtime_ns, ctime_ns }`), persists `SavedSyncPlan { plan_hash, entries, fingerprints }` in `SAVED_PLAN`, holds each checkout without mutating anything, and once all checkouts are ready prints each plan report and hash to stdout and exits cleanly.

2. **Verified live execution (subsequent `arborsync slave`)**:
   - On startup, if `SAVED_PLAN` contains a saved plan for a checkout, the slave enters `VerifyingSaved` mode: it pulls the checkout's own change feed (`GetChanges` filtered to `checkout.central`) and recomputes a fresh `SyncPlan` and `StatFingerprint` map.
   - **Match**: If `saved.plan_hash == fresh.plan_hash` and `saved.fingerprints == fresh.fingerprints`, the slave clears `SAVED_PLAN`, transitions to `Live`, and executes the sync. Writes outside the checkout that advance master's global `master_seq` without touching paths in `checkout.central` do **not** invalidate the saved plan.
   - **Drift**: If any planned path changed on master (new per-entry `seq` or changed action) or locally (`StatFingerprint`), or if any new change appeared inside the checkout since the `--safe` preview, the slave logs a warning with the updated plan, refreshes `SAVED_PLAN`, and **holds** the checkout without mutating disk until the operator re-reviews.
