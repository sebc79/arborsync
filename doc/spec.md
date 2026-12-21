# ArborSync Protocol & Data Specification (v16)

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
- Both master and slave expose a local Unix domain **control socket** (`control_socket`, defaulting to `control.sock` beside `db_path`; `control_socket_mode`, defaulting to `0600`) for out-of-band `arborsync path`, `arborsync status`, `arborsync sync --wait`, and slave `GetPlan` queries. Periodic daemon status summaries are logged every `status_interval_seconds` (default `5`, `0` disables) from the exact same `MasterStatus` / `SlaveStatus` struct returned over the control socket (control-socket `Status` queries take a read-only snapshot without resetting periodic flow counters):
  - **`arborsync status [--config PATH] [--json]`**: Auto-detects master vs. slave config and prints either the human-readable status lines (`MasterStatus::lines` / `SlaveStatus::lines`) or pretty-printed JSON (`--json`).
    - `MasterStatus` reports `health`, `connected`, `master_epoch`, `master_seq`, `flow`, `queues`, `last_error`, `disk_full` (`Option<{ dir, free_bytes, since }>`), `storage_failed` (`Option<String>`), and per-slave `slaves` (`slave_id`, `connected`, `health`, `flow`, `queues`, `last_error`, and per-checkout `checkouts: [{ id, synced_seq, lag, conflicts }]`).
    - `SlaveStatus` reports `health`, `link` (`"connected" | "reconnecting" | "disconnected"`), `flow`, `queues`, `last_error` (retaining the disconnect/version-mismatch reason while disconnected), `storage_failed` (`Option<String>`), aggregate `conflicts` / `recent_conflicts`, and per-checkout `checkouts: [{ id, catchup ("idle"|"pulling"|"snapshot"), known_master_seq, synced_seq, lag, dirty, in_flight_commits, pending_downloads, tmp_bytes, conflicts, recent_conflicts, last_catchup_at, held, disk_full (Option<{ dir, free_bytes, needed_bytes, since }>), central_disk_full (Option<{ since }>) }]`.
  - **`arborsync sync --wait [--timeout SECS] [--config PATH] [PATH]`** (slave): End-to-end sync barrier for the checkout containing `PATH` (or `cwd`, falling back to all checkouts). Immediately returns if disconnected, held, or disk-full; otherwise observes `PATH` directly (or runs a fresh stat-only rescan of the target checkout(s)), waits for all local hashes/uploads/commits to settle on master, probes master via `GetChanges` to discover the current `master_seq`, and waits until `synced_seq >= master_seq`, `Catchup::Idle`, and all downloads/installs settle. Exit codes:
    - `0`: synced (local writes reached central and central's latest state reached local).
    - `1`: timed out (`--timeout SECS`, default `300`, including if master becomes unreachable or stalls mid-wait).
    - `2`: not connected (slave daemon offline or not subscribed to master).
    - `3`: held (target checkout held by `--safe` or a drifted `SAVED_PLAN`).
    - `4`: synced with conflicts (one or more conflict sidecars were created during the wait, reported after the barrier completes).
    - `5`: disk full (target checkout has `disk_full` or `central_disk_full`, or daemon storage failed; sync resumes automatically once space is freed).
  - **Agent / automation workflow**: Run `arborsync sync --wait --timeout 120` at the end of a task, before a VM or laptop may sleep, and before reading files expected from another machine (treat exit code `5` as an operator-actionable out-of-space pause).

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
- **Master collision rejection**: Master checks for case-folded NFC sibling collisions (`fold_case_nfc`) on every `Put` in a `Commit` (ignoring paths deleted in the same `Commit`). If a colliding sibling exists under any subscribed case-insensitive checkout, master rejects the mutation with `TransferFailure::CaseCollision { existing }`.
- **Slave diversion**: When a case-insensitive slave applies an incoming `ChangeKind::Present` entry whose target collides case-insensitively with a differently-spelled existing sibling on disk, the slave diverts the incoming entry to `<checkout>/.arborsync-conflicts/` rather than silently overwriting the sibling.

### 2.4 Local Change Detection & macOS FSEvents Catch-Up
- Both master and slave run filesystem watchers with configurable debounce (`watcher_debounce_ms`, default `200`, range `200..=500`) plus periodic rescan (`rescan_interval_seconds`, default `900`, minimum `1`).
- On macOS, the FSEvents watcher persists its last processed event ID (`sinceWhen`) in the `FSEVENTS_CURSORS` redb table so daemon restarts catch up on missed filesystem events without a full blind walk.

### 2.5 Ignore Rules
- **Invariant**: An ignored path is **never** indexed, hashed, committed, applied, or deleted by sync on any machine where it is ignored. Watchers drop ignored paths before debouncing, rescans never descend into ignored directories (`is_dir = true`), and `--safe` preview plans omit ignored and untracked paths.
- **Configuration & defaults**:
  - `master.toml` accepts a top-level `ignore = [...]` list anchored at `central_root`. When omitted, it defaults to `DEFAULT_IGNORES = [".DS_Store", "._*", "*.swp", "*.swx", "*~", ".~lock.*"]`. Specifying `ignore` explicitly (including `ignore = []`) replaces the defaults.
  - Master is authoritative for cluster-wide ignores and sends its `ignore` pattern list to every slave in `SubscribeAck`.
  - Each checkout entry in `slave.toml` accepts an optional `ignore = [...]` list (default `[]`) anchored at that checkout's local root; effective checkout ignores are the union of master's ignores (evaluated against central paths) and the checkout's local ignores (evaluated against checkout-relative paths).
- **Pattern syntax**:
  - Blank patterns are ignored; segments are NFC-normalized.
  - Trailing `/` marks a directory-only rule (matches a directory entry itself when `is_dir == true` and always matches all descendants underneath a matching directory segment).
  - Leading `/` anchors matching at root segment `0` (`central_root` for master patterns, checkout root for slave-local patterns); unanchored patterns match at any segment depth (single-segment patterns match any component; multi-segment patterns match any contiguous subpath).
  - Within a segment, `*` matches 0+ characters and `?` matches 1 Unicode scalar; a `**` segment matches 0+ whole path segments. Negation (`!`) is not supported (`!` is literal).
- **Transitions & live reload**:
  - **Becoming ignored**: On startup (`Master::open`, `Slave::open`), live reload (`Master::reload`, `Slave::reload`), or `SubscribeAck`, previously tracked paths matching the new ignore rules are untracked without deleting any files on disk. Master removes them from `META`/`CHILDREN`/`DIR_NODES`/`CONTENT_INDEX`/`ENTRY_SEQ` and writes `ChangeKind::Untracked` markers in `TOMBSTONES` / `TOMBSTONES_BY_SEQ` / `CHANGE_LOG` (reusing the same O(removed) tombstone GC lifecycle); master also drops connected sessions when `ignore` changes so slaves immediately reconnect and receive the updated `SubscribeAck.ignore`. Slaves drop `META`/`LAST_SYNCED`/pending state on `ChangeKind::Untracked` (or local untrack, or snapshot merge-join for ignored paths) and leave files on disk untouched.
  - **Becoming un-ignored**: Removing a pattern from master's `ignore` triggers a rescan so files on disk are indexed and synced as normal creates. Removing a pattern from a slave checkout's local `ignore` resets that checkout's `synced_seq` to `0` (preserving `LAST_SYNCED`) and re-subscribes so un-ignored paths sync cleanly in both directions.
- **`.git` guidance**: `.git/` is not ignored by default. Concurrent writes to `.git/` from multiple machines can corrupt repository metadata; either use a `.git` repository on only one machine at a time or add `".git/"` to `ignore`. For developer trees, adding `"node_modules/"`, `"target/"`, and `".venv/"` is recommended.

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
Each `META` row (`MetaRow`, schema v9) stores `FileMetadata`, an optional POSIX `StatFingerprint { dev, ino, size, mtime_ns, ctime_ns }`, and `observed_at_ns: i64`.

During rescans and event inspection, ArborSync skips re-hashing a regular file only when:
1. All five `StatFingerprint` fields match the cached row, **and**
2. **Git's racy-clean rule** is satisfied: `mtime_ns < observed_at_ns` and `ctime_ns < observed_at_ns`.

Symlinks are always re-read (`readlink`) because target strings are tiny and fast.

### 3.4 Storage & Schema v9
State is stored in an embedded **redb** database (`index.redb` on master, `cache.redb` on slave), partitioned by `CheckoutId` (`""` on master, checkout id on slave):

- **Index tables**: `META`, `DIR_NODES`, `CHILDREN`, `CONTENT_INDEX` (maps `(checkout_id, content_hash, path)` directly to live installed files on disk).
- **Sync-state tables**: `LAST_SYNCED`, `FSEVENTS_CURSORS`, `SYNCED_SEQ` (16-byte `master_epoch (u64le) || synced_seq (u64le)` per checkout), `SAVED_PLAN` (slave); `MASTER_SEQ` (stores `seq`, `master_epoch`, and `oldest_retained_seq`), `ENTRY_SEQ`, `TOMBSTONES` (9-byte `seq (u64le) || kind (u8)`: `0 = Deleted`, `1 = Untracked`), `TOMBSTONES_BY_SEQ`, `CHANGE_LOG`, `SLAVE_SYNCED_SEQ` (master).

If `RedbStorage::open` detects a `META_SCHEMA_VERSION = 9` mismatch (or a non-16-byte `SYNCED_SEQ` row, or a non-9-byte `TOMBSTONES` row), it drops and recreates all database tables cleanly, generates a fresh non-zero `master_epoch`, and rebuilds the index from disk without migrations.

**Disk-full reserve & `StorageFailed` recovery**:
- Both daemons enforce a non-configurable **`DISK_RESERVE = 64 MiB`** headroom via `statvfs` before allocating `.part` staging files (`BlobManifest`, `BlobOffer`) or writing conflict sidecars (`write_sidecar`, `write_incoming_sidecar`), and classify `ENOSPC`, `EDQUOT`, `ErrorKind::StorageFull`, and `ErrorKind::QuotaExceeded` as out-of-space.
- **Slave local disk full**: drops in-flight/pending downloads for that checkout (unlinking `.part` files), stops sending `NeedBlob`/`NeedChunks`, pauses feed apply without advancing `synced_seq` past unapplied entries or writing `LAST_SYNCED`, keeps sessions open and uploads/other checkouts running, and polls every 5 s until `free >= needed + DISK_RESERVE` to resume catch-up from `synced_seq`.
- **Central disk full**: drops staged `.part` files, rolls back any partial mid-commit disk writes without advancing `master_seq` or writing index rows, enters `disk_full`, answers `BlobOffer`s with `TransferFailure::NoSpace` while still accepting commits needing no new content (deletes, renames, mode changes, empty files, dirs), and clears once `free >= 2 * DISK_RESERVE` (polled every 5 s). Slaves receiving `TransferFailure::NoSpace` re-mark all commit ops dirty, pause uploads for that checkout (`central_disk_full`), and retry one commit with exponential backoff (`5s -> 10s -> 20s -> 40s -> 60s`), clearing `central_disk_full` on the first accepted commit.
- **Database write failure (`StorageFailed`)**: if any `redb` write returns `StorageError::Io` or `PreviousIo`, the daemon drops its core state and active sessions without exiting, keeps its control socket serving `Status` (`storage_failed: Some(reason)`) and `SyncWait` (`DiskFull`, exit `5`), and polls `available_bytes(db_dir)` every 5 s until `free >= DISK_RESERVE` and `RedbStorage::open` succeeds to restart cleanly.

---

## 4. Versioning, Tombstones, Pull Feed & Unified `Commit`

### 4.1 Monotonic Sequence, Master Epoch, 1:1 Compacted `CHANGE_LOG` & Tombstone-Only GC
Every database creation or schema-mismatch reset writes a fresh CSPRNG non-zero 64-bit **`master_epoch`** under `MASTER_SEQ["master_epoch"]` (preserved across normal restarts). A slave's `synced_seq` and every `LAST_SYNCED.base_seq` are meaningful **only** for the `master_epoch` that issued them; positions from another database are never compared with new seqs.

Every committed mutation on master (from a slave `Commit`, local watcher, or rescan) advances the monotonic 64-bit `MASTER_SEQ` counter in the same redb write transaction as the index update:

- **Live entries**: `ENTRY_SEQ` maps `path -> seq` for every present entry.
- **Tombstones & untracked markers**: Deleting (or renaming away) a path writes `TOMBSTONES[path] = (seq (u64le) || 0u8)` and `TOMBSTONES_BY_SEQ[seq (u64be)] = (deleted_at_secs (u64le) || path)`; untracking a newly ignored path writes `TOMBSTONES[path] = (seq (u64le) || 1u8)` with the same `TOMBSTONES_BY_SEQ` entry so untracked markers share the exact O(removed) tombstone GC lifecycle and 1:1 `CHANGE_LOG` compaction. Recreating a path deletes its rows from both tables.
- **1:1 compacted change log**: `CHANGE_LOG` maps `seq (u64be) -> path` with strict 1:1 compaction — writing or deleting a path removes any prior `CHANGE_LOG` row for that path before inserting the new `seq`, so each path has at most one row in `CHANGE_LOG` (its current live `ENTRY_SEQ` or active tombstone seq).
- **Cached `SLAVE_SYNCED_SEQ` & off-path tombstone GC**:
  - Master maintains per-`(peer, checkout_id)` confirmed progress monotonically in memory (updated on converged `RootReport` and sequential `GetChanges` pulls — **zero** durable writes on `GetChanges` or `RootReport`) and flushes dirty/removed entries to `SLAVE_SYNCED_SEQ` on peer disconnect, on a 60 s timer, and at shutdown.
  - At startup (`Master::open`) and on config reload, master prunes entries for peers removed from `master.toml` (startup flushes pruned rows to disk); on `Subscribe`, master prunes entries for checkouts no longer subscribed by that peer.
  - Master runs tombstone GC **only** at startup (`Master::open`) and on an hourly timer (3600 s) — never on the request path. GC checks the first entry of `TOMBSTONES_BY_SEQ` in O(1) (returning with zero write transaction if unexpired), then scans `TOMBSTONES_BY_SEQ` in ascending `seq` order and stops at the first unexpired tombstone (O(removed)). A tombstone is reclaimed when `tomb_seq <= min_slave_synced_seq` **or** `now_secs - deleted_at_secs >= TOMBSTONE_MAX_AGE_SECS` (7 days).
  - GC deletes **only** expired tombstones (from `TOMBSTONES`, `TOMBSTONES_BY_SEQ`, and their matching `CHANGE_LOG` rows) — **never** live `CHANGE_LOG` rows — and advances `oldest_retained_seq` to at least the highest reclaimed tombstone seq.

### 4.2 Serial, Byte-Capped Pull-Based Change Feed
Master never pushes unbounded per-file queues to slaves. Instead:

1. When master commits a mutation under a subscribed slave's prefix (from another slave or master-local disk), master marks that slave dirty and emits a single coalesced **`ChangesAvailable { master_seq }`** wake-up.
2. On `SubscribeAck { checkouts, master_seq, master_epoch, ignore }` or `ChangesAvailable { master_seq }`, if `master_seq > checkout.synced_seq` and no `GetChanges` is currently in flight for that checkout, the slave pulls changes via:
   ```
   GetChanges { checkout_id, since_seq, after_path, max_bytes }
   ```
   with `max_bytes = CHANGES_PAGE_MAX_BYTES` (`1 MiB`, clamped by master to `1..=1 MiB`). At most **one** `GetChanges` is outstanding per checkout at any time.
3. Master reads a consistent MVCC byte-capped page (always including at least one entry if one exists in range) and replies:
   ```
   ChangesResponse { checkout_id, entries: Vec<ChangeEntry>, next_seq, next_after_path, master_seq, truncated }
   ```
   where each `ChangeEntry` is `{ path, seq, kind: Present(FileMetadata) | Deleted | Untracked }`:
   - **Incremental (`since_seq > 0`, `after_path: None`)**: Master scans `CHANGE_LOG` for `since_seq < seq <= master_seq` filtered to `checkout.central`, returning `next_after_path: None` and `truncated: since_seq < oldest_retained_seq`.
   - **Path-ordered prefix snapshot (`since_seq == 0`)**: Master ranges live `META` strictly under `checkout.central` (never scanning `CHANGE_LOG` or paths outside `checkout.central`) starting strictly after `after_path` (if `Some`), looking up each path's `ENTRY_SEQ` in the same read transaction. If capped by `max_bytes`, master returns `next_seq: 0, next_after_path: Some(last_path)`; once the prefix is exhausted, master returns `next_seq: master_seq, next_after_path: None`.
   - Master confirms `SLAVE_SYNCED_SEQ[(peer, checkout_id)]` monotonically in memory (`next_seq` when `entries` is empty, `!truncated`, and `after_path.is_none()`; otherwise `since_seq.min(master_seq)`) with zero durable writes on `GetChanges`.
4. Pages are applied strictly in arrival order. When another page is needed (`next_after_path.is_some()` during a snapshot, or `next_seq < known_master_seq` during incremental catch-up), the slave emits the next `GetChanges` **before** applying the received page so the next round trip overlaps local apply while preserving the at-most-one-in-flight invariant.
5. While catch-up or a snapshot is in flight (including initial reconnect catch-up), outbound local commits and initial rescans for that checkout wait until catch-up settles so offline local changes under deleted folders never race ahead of master deletes.

### 4.3 Unified Entry Decision, O(page) Re-Snapshot & Seq-Tagged `RootReport`/`RootAck`
The pull-based change feed (`GetChanges` / `ChangesResponse`) is the **sole** reconciliation mechanism, and **every** feed entry — whether incremental or from a re-snapshot — is decided by **one** unified rule (`apply_feed_entry`) of `(entry, LAST_SYNCED row, local state)` with no snapshot-specific apply branches:

- **`ChangeKind::Present(meta)` with `entry.seq > 0` and master unchanged** (`last_synced.base_seq == Some(entry.seq)`, or across a `master_epoch` reset where `last_synced.base_seq == None && last_synced.node == file_node(&meta)` — in which case `apply_change_batch` adopts `base_seq = Some(entry.seq)` in one transaction per page): apply nothing; inspect local state and mark dirty to push if local was edited or deleted offline (or refresh `META` if already equal to `last_synced`).
- **`ChangeKind::Present(meta)` with master changed or never synced**: run the standard inbound merge rules (§5.1).
- **`ChangeKind::Deleted`** (both real incremental tombstones and snapshot-missing deletes synthesized by the merge-join): if ignored locally or by master, drop stale index/`LAST_SYNCED` rows without touching disk; otherwise apply the unified delete-wins rule (§5.2).
- **`ChangeKind::Untracked`** (emitted when master starts ignoring a tracked path, or synthesized by snapshot merge-join for an ignored `LAST_SYNCED` path): drop `META`, `DIR_NODES`, `CHILDREN`, `CONTENT_INDEX`, `LAST_SYNCED`, and pending/dirty state without touching disk.

A slave initiates a **Path-Ordered Re-Snapshot (`since_seq = 0`)** in five cases:
1. **Initial sync** (`synced_seq == 0`).
2. **Master epoch change**: On `SubscribeAck { checkouts, master_seq, master_epoch }`, if a checkout's persisted `(master_epoch, synced_seq)` has `(old_epoch != 0 && old_epoch != master_epoch) || (old_epoch == 0 && synced_seq > 0)`, the slave logs a warning and atomically resets that checkout in one redb write transaction (`SYNCED_SEQ[ck] = (master_epoch, 0)`, clears `base_seq = None` on all `LAST_SYNCED` rows for `ck` while preserving `node`, `content_hash`, and `meta`, and removes `SAVED_PLAN[ck]`), then starts a full path-ordered re-snapshot (`since_seq = 0`). If the checkout was started in `--safe` mode or had a pre-reset `SAVED_PLAN`, it computes the fresh snapshot plan and holds without mutating disk or master.
3. **Lagging past tombstone GC**: If `0 < since_seq < oldest_retained_seq`, master replies `ChangesResponse { truncated: true, .. }`, and the slave immediately starts a snapshot from `since_seq = 0, after_path: None`.
4. **Genuine local drift**: Slaves send seq-tagged `RootReport { checkout_id, path, root, seq: synced_seq, conflicts }`. Master checks `matched = (seq == master_seq && roots_match(root, master_root))` (skipping subtree root lookup when `seq != master_seq`), updates the slave's in-memory per-checkout conflict count, and replies `RootAck { checkout_id, path, matched, seq: master_seq }` (no `master_root`).
   - `ack.seq > checkout.synced_seq`: master is ahead; pull incrementally from `synced_seq` (no snapshot).
   - `matched && ack.seq == checkout.synced_seq`: converged; master records `SLAVE_SYNCED_SEQ[(peer, checkout_id)] = master_seq` in memory.
   - `!matched && ack.seq == checkout.synced_seq` while the checkout is idle: initiate a snapshot from `since_seq = 0, after_path: None` (at most once per `seq`).
5. **`--safe` preview/verification**: Builds the `SyncPlan` from incremental feed pages or a path-ordered snapshot (`since_seq = 0`) without mutating disk or sending commits.

**O(page) streaming merge-join during re-snapshot**: The slave keeps only `start_seq` (captured on page 1 from `master_seq`) and `merge_cursor: Option<CanonicalPath>` — no checkout-sized `seen` set or absent-path buffer:
1. For each page `(entries, next_after_path)`, the slave reads only the `LAST_SYNCED` slice under `checkout.central` in `(merge_cursor, next_after_path]` (or all remaining rows on the final page where `next_after_path` is `None`).
2. A two-pointer merge-join in path order pairs matching `(entry, Some(ls_row))`, passes new master paths as `(entry, None)`, and synthesizes `(ChangeEntry { path, seq: 0, kind: Deleted }, Some(ls_row))` for any `LAST_SYNCED` path absent from the master page.
3. The page batch is sorted (directories shallowest-first, files/symlinks next, deletes deepest-first) and executed through the single unified entry decision function, then `merge_cursor` advances to `next_after_path`.
4. On the final page (`next_after_path == None`), any remaining local `META` path under `checkout.central` with no `LAST_SYNCED` row is genuinely new (deleted directories and their contents were already moved to `.arborsync-conflicts/` and removed) and is marked dirty to commit. The slave persists `SYNCED_SEQ = start_seq`, pulls an incremental `GetChanges(start_seq)` tail if `known_master_seq > start_seq`, runs any deferred reconnect rescan, and confirms convergence via `RootReport`.

### 4.4 Unified Generic Multi-Op `Commit` & Seq-Only CAS
All slave-to-master mutations use a single control message:
```
Commit { transfer_id, checkout_id, ops: Vec<CommitOp> }
CommitOp { path, base_seq: Option<u64>, base: Option<FileMetadata>, new: Option<FileMetadata> }
```
- Each `CommitOp` is either a **Put** (`new: Some(meta)`) or a **Delete** (`new: None`).
- `ops` must be non-empty and contain no duplicate paths; otherwise master fails the commit with `TransferFailure::InvalidCommit`.
- There is no separate rename message or special-case rename op: a rename of `a` to `b` is expressed as a generic multi-op `Commit` carrying `Put(b)` and `Delete(a)` in one transaction.

Each `LAST_SYNCED` row on slave records `(node: FileNode, content_hash, meta: Option<FileMetadata>, base_seq: Option<u64>)`. Master validates every op in `ops` (ACL, reserved names, ignore rules failing with `TransferFailure::Ignored`, case collisions ignoring paths deleted in the same commit, and seq-only CAS against `ENTRY_SEQ`) before mutating disk or redb:
- **Put**:
  - Idempotent no-op if `current == Some(&new)` (`Accepted` at `live_seq`).
  - Fast path if creating (`current == None && base_seq == None && base == None`) or updating at exact version (`current.is_some() && base_seq == ENTRY_SEQ[path]`).
  - Concurrent update (`base.is_some() && current.is_some()` with `base_seq != live_seq` or `base_seq == None` after an epoch reset): delegates to pure `merge_cas(base, live, new)`, which performs a three-way merge over content and metadata (yielding `new` when `live == base`, and resolving disjoint content/metadata edits; see §5.1).
  - Any other mismatch (or replacing a non-empty directory with a non-directory when children remain outside the commit's deletes, or having a non-directory ancestor not replaced by a directory in the commit) returns `TransferOutcome::Rejected(current)`.
- **Delete**: Idempotent `Accepted` if already absent; otherwise requires `base_seq.is_some() && base_seq == ENTRY_SEQ[path]` and (for directories) no remaining live children outside the commit's deletes, else `Rejected(Some(current))`.

Execution and atomicity on master:
- **Local `rename(2)` optimization**: If a `Put(b)` has the same non-empty kind and content hash as a `Delete(a)` in the same `Commit` (and `b` is not replacing a directory, and no other `Put` in the commit still needs `a`), master verifies `a` (and `b` when replacing) is unchanged on disk (via clean `StatFingerprint` without re-hashing, falling back to full verification) and executes one atomic `rename(2)` from `a` to `b` instead of copying and unlinking. Otherwise `Put(b)` installs from the peer's staged `.part` file or CoW-clones from `CONTENT_INDEX`, or fails with `TransferFailure::MissingBlob`.
- **Single redb transaction, puts before deletes**: Master writes all missing ancestors, then all `Put`s (shallowest-first, assigning lower `seq`s), then all `Delete`s (deepest-first, assigning higher `seq`s) in **one** ACID redb write transaction so consumers always see `Present(b)` before `Deleted(a)` in the change feed.
- Master replies to every `Commit` with `TransferResult { id, checkout_id, path, outcome: Accepted(Option<FileNode>) | Rejected(Option<FileMetadata>) | Failed(TransferFailure), master_seq, op_seqs }`, where `op_seqs` carries the exact per-op `ENTRY_SEQ` / `TOMBSTONES` seq (in `ops` order) so the slave records the exact `base_seq` for every op and fast-forwards `synced_seq` when `op_seqs` covers `(synced_seq, master_seq]` bijectively.

On local observation (both slave and master), watchers emit only `Changed` / `Metadata` / `Removed` (no OS rename pairing). To skip re-hashing moved files (even 50 MB or `0o000` files), observation matches newly-present regular files against absent or moved-from `META` rows by `(dev, ino, size, mtime_ns)` (deliberately omitting `ctime_ns`, which POSIX updates on rename):
- **Synced source (`from` has `base_seq` and matching synced content)**: Slave pairs `[Put(to), Delete(from)]` into one multi-op `Commit` and sends it directly without a `BlobOffer` (falling back once to `BlobOffer -> NeedChunks -> Commit` only if master replies `TransferFailure::MissingBlob`). Similarly, a `Put` whose content hash already exists in a synced `LAST_SYNCED` entry on the slave skips `BlobOffer` (with the same `MissingBlob` fallback); pure creates commit before overwrites in the same batch so chained swaps (`mv a a.old; mv a.new a`) clone on master with zero bulk transfer.
- **Unsynced source (e.g. atomic save `write .notes.md.tmp` -> `rename .notes.md.tmp notes.md`)**: Slave drops local index state for the unsynced temp path (taking over any pending `BlobOffer` for it) and commits a single-op `Put(notes.md)` using `notes.md`'s existing `LAST_SYNCED.base_seq`, with zero re-hashing and zero conflict.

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

## 6. Content-Addressed FastCDC Transfers (Protocol v16)

### 6.1 Wire Framing & Limits
- `PROTOCOL_VERSION = 16`, `PROTOCOL_PREAMBLE = b"arborsync-v16"` (adds `TransferFailure::NoSpace`).
- Control stream: `u32be length || bincode(Envelope { version: 16, msg: ProtocolMessage })` (where `SubscribeAck { checkouts, master_seq, master_epoch, ignore }` carries the master database's non-zero 64-bit epoch and authoritative ignore pattern list). Maximum frame size: **`MAX_CONTROL_FRAME = 2 MiB`** (`CHANGES_PAGE_MAX_BYTES = 1 MiB`). Oversized frames, mismatched versions, or trailing bytes terminate the connection.
- Bulk stream: `u32be header_len || bincode(BulkHeader { content_hash, chunk_count, size }) || framed_chunks...`.
  - Transport chunks are `u32be len || bytes` (`len <= MAX_BULK_CHUNK = 16 MiB`) whose concatenation has exact length `header.size` and contains chunk records `ChunkHash[32] || u32be chunk_len || chunk_bytes[chunk_len]` (`CHUNK_RECORD_HEADER_LEN = 36`).

### 6.2 FastCDC Chunking, Single-`.part` Staging & Catch-Up Trash Lifecycle
- ArborSync uses a zero-dependency streaming **FastCDC** chunker with a 256-entry Gear rolling hash table and normalized two-level cut-point masks:
  - `MIN_CHUNK = 16 KiB`
  - `AVG_CHUNK = 64 KiB`
  - `MAX_CHUNK = 256 KiB`
- Each chunk is identified by `ChunkHash = BLAKE3(chunk_bytes)`; the whole file is identified by `ContentHash = BLAKE3(file_bytes)`.
- **`CONTENT_INDEX` points directly at live installed files** — there is no persistent chunk or blob cache on disk.
- `<root>/.arborsync-tmp/` holds **only**:
  1. Active in-flight `<unique>.part` files (plus transient swap/trash entries during atomic install/remove):
     - Each transfer allocates one `.part` file sized to `manifest.size`, writes matched local basis chunks and verified incoming network chunks directly at their manifest offset(s) via `pwrite` (`write_all_at`) with zero per-chunk fsyncs.
     - `PartBuilder` stores only the `.part` file's `PathBuf` (never holding an open `File` descriptor while idle); each creation, basis fill, chunk write, or finalization opens the file with `O_NOFOLLOW`, performs its I/O, and closes it on return, keeping open file descriptors bounded by a small constant regardless of how many files are syncing.
     - On completion, the receiver performs **one** streaming whole-file BLAKE3 verification pass and **one** `sync_all()`, then atomically installs that exact `.part` file via rename / `RENAME_SWAP` (`RENAME_EXCHANGE` on Linux) without re-hashing or re-fsyncing.
  2. **Catch-up trash-as-source (`<checkout>/.arborsync-tmp/trash/`)**: During active catch-up (incremental or snapshot), when a slave applies a remote `ChangeKind::Deleted(a)` for an unchanged regular file (matching `LAST_SYNCED` and `META`), it moves `a` into `<checkout>/.arborsync-tmp/trash/<unique>` and indexes `(content_hash, size, trash_path)` in memory instead of unlinking immediately, so a later `ChangeKind::Present(b)` on a subsequent feed page can rename that file directly into `b` without re-transferring or copying bytes.
  - **Bounded lifecycle, RAII & startup cleanup**: In-flight and finalized `.part` handles unlink automatically on `Drop`. Catch-up trash is reclaimed immediately (`unlink` all remaining files + remove `trash/` dir) as soon as catch-up returns to `Catchup::Idle`, on `reset_catchup` / `reset_session_state`, and on `Checkout::drop`. `<root>/.arborsync-tmp/` is also wiped cleanly at startup (`Master::open`, `Slave::open`) and checkout reload.

### 6.3 Upload-Then-Commit Handshake & Transfer Backpressure (Slave -> Master)
Each slave caps in-flight blob transfers at **`MAX_IN_FLIGHT_BLOBS = 64`** per direction (at most 64 active `BlobOffer`s and at most 64 active `NeedBlob`s concurrently). Excess uploads and downloads are queued in FIFO order and promoted as active transfers complete, abort, fail, or are cancelled (and cleared on session reset).

For non-empty regular files and symlinks whose content is not already known to be synced on master (renames and copies of already-synced files skip directly to step 5, falling back once to step 1 on `TransferFailure::MissingBlob`):
1. Slave computes the FastCDC manifest and sends:
   ```
   BlobOffer { content_hash, size, chunks: Vec<ChunkRef>, hint_path }
   ```
2. Master checks live `CONTENT_INDEX` and any ready staged upload for the same peer:
   - If master already has the verified blob, it immediately replies **`BlobReady { content_hash }`**.
   - Otherwise master allocates one `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from an ACL-allowed live basis file at `hint_path`, and replies **`NeedChunks { content_hash, missing: Vec<ChunkHash> }`**.
3. Slave opens a bulk stream and streams only the requested `missing` chunks. (If the local file changed or vanished before streaming, slave sends **`BlobMissing { content_hash }`**, master drops and unlinks the `.part` file, and slave marks the path dirty to re-offer.)
4. Master verifies each received chunk hash in memory, `pwrite`s it to `.part`, performs one whole-file BLAKE3 verification and one `sync_all()`, and replies **`BlobReady { content_hash }`**.
5. Upon receiving `BlobReady` (or directly for renames/synced copies), the slave sends **`Commit`**. Master atomically installs via direct `rename(2)` from a paired `Delete` in the same commit, from the peer's staged `.part` file, or by CoW-cloning from a live `CONTENT_INDEX` hit, unlinks any unconsumed `.part` file immediately via RAII on rejection/no-op/disconnect, and replies **`TransferResult { id, checkout_id, path, outcome, master_seq, op_seqs }`**.

### 6.4 Download Handshake & Zero-Transfer Rename Invariant (Master -> Slave)
**Invariant**: The content of a renamed file never crosses the network again; every machine holding an unchanged local copy renames (or CoW-clones) that copy locally.

When a slave applies an incoming non-empty `FileMetadata` from `ChangesResponse` (incremental or re-snapshot), it resolves the content in strict three-step order:
1. **Local rename (zero copy, zero transfer, zero re-hash on clean `StatFingerprint`)**:
   - First check active `catchup_trash` (files stashed in `<checkout>/.arborsync-tmp/trash/` by earlier deletes in the same catch-up); if found, pop and atomically rename/swap it directly into the target path.
   - Else check unchanged regular files slated for `ChangeKind::Deleted(a)` later on the same feed page; if found, move `a` through `trash/` into the target path via atomic rename/swap and mark `a` already moved so its delete only clears index state.
2. **Local dedup clone/copy (zero network transfer)**:
   - Search live `CONTENT_INDEX` across **all** checkouts on this slave (plus any remaining catch-up trash entries) for a verified local copy of `content_hash`. If found, stage a `.part` file via CoW clone (`clonefile` / `FICLONE`) or copy and install atomically.
3. **Network fetch (`NeedBlob`)**:
   - Only if Steps 1 and 2 find no unchanged local copy anywhere on the slave (for example, local `a` was edited offline and sidecared to `.arborsync-conflicts/` under §5.2), slave sends **`NeedBlob { content_hash }`**.
   - Master ACL-checks `CONTENT_INDEX` and replies **`BlobManifest { content_hash, size, chunks }`** (or **`BlobMissing { content_hash }`** if the source disappeared).
   - Slave allocates one `.arborsync-tmp/<unique>.part` file, `pwrite`s any matching chunks from live basis files at the target path(s), and sends **`NeedChunks { content_hash, missing }`**.
   - Master streams only the missing chunks over a bulk stream; slave verifies each chunk in memory, `pwrite`s it to `.part`, verifies the whole `.part` file and fsyncs once, and atomically installs it by direct rename (CoW-cloning for any additional concurrent waiters for the same blob).

---

## 7. Idempotent Apply & Batched Slave Sync Cycles

### 7.1 Atomic Apply & CoW Staging
All live filesystem mutations go through the `apply` layer:
- **Copy-on-Write**: Staging from local dedup sources uses `clonefile` on macOS and `ioctl(FICLONE)` on Linux, falling back to a streaming copy if the filesystem does not support reflinks.
- **Atomic swap**: Replacing an existing live entry uses `renameatx_np(RENAME_SWAP)` on macOS and `renameat2(RENAME_EXCHANGE)` on Linux so the live path is never absent mid-replace and the displaced entry is captured in a temporary path for post-swap verification or sidecar preservation.
- **Precondition verification**: Conditional create, replace, and remove operations check expected on-disk metadata before committing (comparing directories by normalized `mode` and emptiness, excluding kernel-mutated directory `mtime`) and report `Diverged` on concurrent modification rather than clobbering.
- **Single-pass hash verification**: Regular file content is verified once against `FileMetadata.content_hash()` before install.

### 7.2 Symlink-Safe Root Confinement (`HostPath`)
Every filesystem read, stat, hash, chunking, and mutation below a checkout root or `central_root` goes through a single resolver, `HostPath::resolve` (and `HostPath::resolve_in_checkout`, which delegates to it), walking component-by-component from the bound root without following symlinks while preserving on-disk NFC-equivalent spelling for non-ASCII components. Unchecked host-path joins are absent from production code. If any ancestor component is a symlink (or escapes the root), resolution returns `EscapesRoot`: reads, rescans, and local checks treat the path as absent (skipping it and never reading, statting, or hashing through the symlink), and mutations refuse to touch anything outside the root.

### 7.3 Unified Local-Change Observation & Batched Slave Sync Cycles
Both `Master` (for `central_root`) and each `Slave` checkout turn filesystem events and cooperative incremental rescans into verified `Observation`s through one `Observer` implementation (`observe.rs`):
- **Single cooperative rescan & rename reuse**: Rescans step cooperatively in bounded stat batches (off-actor `lstat`), enforcing `HostPath` confinement, git's racy-clean `StatFingerprint::matches_clean` rule, and `(dev, ino, size, mtime_ns)` `RenameLookup` without re-hashing unchanged or renamed files.
- **Fingerprint-verified hash acceptance (no hash generations)**: `Observer` tracks each in-flight off-actor hash by the `pre_stat: StatFingerprint` observed right before scheduling. Every path that enters `Observer.hashing` leaves it either by finishing or by being re-queued: a completed `HashDone` is accepted only if the path is still tracked and its live on-disk `StatFingerprint` matches both `pre_stat` and `HashDone.stat`; whenever `live_stat != pre_stat` or `HashDone.stat != live_stat` (or a live file was briefly absent while hashed), the stale result is dropped and a fresh `HashNeed` is re-queued. Concurrent index writes or deletes drop overlapping in-flight entries directly from `Observer`.

Each checkout additionally runs a batched sync cycle (`Observe -> Diff -> Transfer/Commit -> Apply`) with:
- **Dirty coalescing**: Rapid local watcher events on the same path merge via a commutative/idempotent `DirtyMode` lattice; parents are drained before children.
- **In-flight subtree protection**:
  - An in-flight structural delete `Commit` blocks overlapping descendant/ancestor mutations until `TransferResult` settles, and every in-flight `Commit` tracks all of its op paths uniformly.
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
   - **Drift**: If any planned path changed on master (new per-entry `seq` or changed action) or locally (`StatFingerprint`), if `master_epoch` rotated since the `--safe` preview, or if any new change appeared inside the checkout since the `--safe` preview, the slave logs a warning with the updated plan, refreshes `SAVED_PLAN`, and **holds** the checkout without mutating disk until the operator re-reviews.
