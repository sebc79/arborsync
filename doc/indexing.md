# Indexing and Database

Normative source: `spec.md` §13. redb is the only backend.

## Why redb

Embedded, single-file, crash-safe, MVCC, range queries on path keys. v1 does not ship `sled`, Postgres, or a `--db-backend` flag. There is no zero-downtime backend switch and no export/import story beyond “copy the redb file while the daemon is stopped.”

## API (`RedbStorage`)

Reads use a consistent MVCC snapshot (`RedbReadTxn`). Writes go through `RedbStorage::write_batch` (`RedbWriteBatch`) so metadata, parent-indexed children, directory nodes, and `last_synced` commit atomically inside one write transaction. Tests use `RedbStorage::in_memory()` (an in-memory `redb` backend exercising the exact same storage code).

```rust
pub struct CheckoutId(String); // Master: CheckoutId::master() (""), Slave: CheckoutId::new(id)

impl RedbStorage {
    pub fn open(path: &Path) -> Result<Self, RedbStoreError>;
    pub fn open_existing(path: &Path) -> Result<Self, RedbStoreError>;
    pub fn in_memory() -> Result<Self, RedbStoreError>;

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError>;
    pub fn get_meta(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileMetadata>, RedbStoreError>;
    pub fn get_dir_node(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<DirNode>, RedbStoreError>;
    pub fn get_last_synced(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileNode>, RedbStoreError>;
    pub fn get_last_synced_content(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<ContentHash>, RedbStoreError>;
    pub fn range_meta(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError>;
    pub fn range_dir_nodes(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError>;
    pub fn range_last_synced(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError>;

    pub fn write_batch<T>(&self, f: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>) -> Result<T, RedbStoreError>;
    pub fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), RedbStoreError>;
    pub fn repair_legacy_meta_if_seen(&self) -> Result<bool, RedbStoreError>;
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

`CheckoutId::master()` (`""`) is the master’s global tree. Slaves pass the checkout’s stable string id (`CheckoutId::new(id)`, which forbids NUL `0x00` and SOH `0x01`).

`range_*` is inclusive of `prefix` itself and every canonical path where `interest(prefix, path)` holds (`spec.md` §2), implemented with a bounded `redb` range on the concatenated key.

## Key layout and tables

Path-keyed tables (`meta`, `dir_nodes`, `last_synced`, `unverified_hashes`, `pending_outbound`, `applied_recovery`) use:

```
key = checkout_id bytes || 0x00 || canonical path UTF-8
```

The parent-indexed `children` table uses:

```
key = checkout_id bytes || 0x00 || parent_path UTF-8 || 0x00 || child_name UTF-8
```

`0x00` cannot appear in UTF-8, so checkout and parent-directory ranges stay strictly isolated and naturally ordered by raw UTF-8 child name. All bincode-encoded table values are decoded via strict `decode_bincode`, rejecting trailing bytes (`RedbStoreError::Bincode`) rather than silently ignoring extra payload. All 15 persistent `redb` tables in `core/src/storage.rs`:

1. `schema_meta` — database-global schema version metadata (`b"meta_schema_version"` → `u16le META_SCHEMA_VERSION` = 3, `b"pending_outbound_schema_version"` → `u16le PENDING_OUTBOUND_SCHEMA_VERSION` = 5, `b"committed_ops_schema_version"` → `u16le COMMITTED_OPS_SCHEMA_VERSION` = 3, and per-checkout `b"outbound_op_seq\0" || ck` → `(u64le generation, u64le next_seq)` monotonic journal-position counter). Serves as an O(1) startup completion marker: reopening an already-current database skips scanning `meta`, `pending_outbound`, and `committed_operations` completely (0 rows scanned), unknown/future schema versions fail fast with `RedbStoreError::UnsupportedMetaSchema` / `UnsupportedJournalSchema` / `UnsupportedCommittedOpsSchema`, and fresh or pre-current databases stamp current versions atomically once migration completes.
2. `meta` — `(ck, path)` → `u16le META_SCHEMA_VERSION || bincode(FileMetadata)` (`META_SCHEMA_VERSION = 3`, canonical POSIX file-type bits in `FileMetadata` with matching derived `children`/`dir_nodes` hashes; pre-v3 databases are migrated atomically on `RedbStorage::open` in bounded `1024`-row batches using a transaction-local depth-ordered temporary table `_migration_dirty_dirs_tmp` deleted before commit so peak auxiliary memory stays strictly O(`MIGRATION_BATCH_SIZE`) with zero persistent trace, `RedbStorage::open_existing` decodes v2 read-only, and unexpected v2 rows encountered during reads trip a zero-hot-path-overhead `saw_legacy_meta` flag repaired via `repair_legacy_meta_if_seen` at rescan commit).
3. `dir_nodes` — `(ck, path)` → 32 raw bytes (`DirNode`).
4. `children` — `(ck, parent_path, child_name)` → 33 raw bytes (`u8 EntryKind || 32-byte FileNode/DirNode`). Maintained atomically by `put_meta`, `del_meta`, `del_meta_prefix`, `put_dir_node`, and `del_dir_node` inside the same write batch. On open, if `children` is empty while `meta` is non-empty, `RedbStorage::open` backfills `children` once in one transaction.
5. `last_synced` — `(ck, path)` → 32 raw bytes (`FileNode`) or 64 bytes (`FileNode || content_hash`) when the agreed content hash is known. Both widths decode; incoming `Delete` uses the stored content hash to skip meta-only sidecars.
6. `unverified_hashes` — master & slave: `(ck, path)` → empty marker recording paths whose cached regular-file content hash is suspect/unresolved and MUST NOT be reused by stat-cache lookups via `IndexedMeta`. Cleared atomically on verified completion (`index::apply_leaf`, `VerificationBatch::commit_clears`), remapped atomically inside `index::apply_rename_in_batch`, and certified via policy-bound `VerificationReceipt`s (`VerificationPolicy` + `RedbStorage::write_batch_with_receipts` / `VerificationScopes::persist_for_checkout`).
7. `pending_outbound` — slave: `(ck, op.key_path())` → `b"ASPO" || u16le(5) || bincode(StoredPendingOutboundV4)` persisting individual uncommitted steady-state `Delete(PendingDelete)` (`#[must_use]`, carrying separate cross-session `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}` where `LegacyOperationId(NonZeroU128)` statically forbids all-zero legacy IDs, private `NonZeroU64` monotonic `JournalPosition`, and `DurableDeleteBasis::Leaf(FileNode)` or `Directory { basis, mode, retried }`) and validated non-overlapping `Rename(PendingRename::Leaf(LeafRename) | PendingRename::Subtree(DirectoryRename))` (`#[must_use]`, carrying separate `OperationId`, monotonic `JournalPosition`, persisted `retried: bool` on directory renames, `ImmutableRenamePayload` preserving the exact wire `to_new` metadata across all retries/reconnects, and `SubtreeFallback::{Complete(Vec<PendingDeleteSpec>), RequiresReconciliation}` for authoritative rejection fallback, with `InvalidRenameRetirement` feeding newly persisted fallback deletes directly into `schedule_committed_deletes_into`) atomically alongside `PENDING_OUTBOUND_SEQ`, `META` mutations, and `SCHEMA_META[outbound_op_seq]` advancement in `Slave::publish_planned_batch` (enforcing `is_blocked` admission checks in Phase 1/2b — deferring blocked rescan paths to `DirtyMode::CHANGED` in Phase 3 so active `Announce` claims settle before deriving delete bases — and immediately dispatching rescan-enqueued `PendingDelete`s in Phase 2b/3 when subscribed, independent of `RootAck`) via inseparable transactional `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)` (journal position allocation via private `peek_next_journal_position` and raw insertion via private `put_pending_outbound` are non-public so callers cannot allocate sequence numbers without persisting a row). Before mutating any table, private `put_pending_outbound` enforces strict transactional journal invariants (`RedbStoreError::JournalInvariant`): matching active checkout generation, `OperationId::Positioned` matching `op.position()`, strict payload immutability for existing `(ck, path)` rows (idempotent no-op ONLY on byte-equivalent reinsertion; `JournalInvariant` on any payload mutation for the same `op_id` or `position`), uniqueness of both `JournalPosition` (`0x00`) and `LegacyOperationId` (`0x01`) across distinct paths, and a monotonic watermark guard rejecting any new insertion with `seq < SCHEMA_META[outbound_op_seq].next_seq`. `RedbStorage::open` atomically migrates legacy grouped v1 rows, unversioned individual v1 rows, `ASPO` v2 rows (preserving historical non-zero 16-byte random identities verbatim as `OperationId::Legacy(LegacyOperationId)` alongside a freshly allocated `JournalPosition`), `ASPO` v3 rows, and `ASPO` v4 rows into `ASPO` v5 envelopes (`migrate_pending_outbound_to_v5`) — preserving destination-namespace descendants (`LAST_SYNCED` + `META` directory modes) when migrating legacy directory renames (or tagging `SubtreeFallback::RequiresReconciliation` if destination metadata is absent), seeding `outbound_op_seq`, and rebuilding `pending_outbound_seq` completely (including the `0x02` rename-destination index) before stamping `pending_outbound_schema_version = 5`. Rows are settled individually in O(log N) via exact-ID settlement (`settle_pending_delete(ck, path, expected_op_id)` / `settle_pending_rename(ck, from, expected_op_id)` returning `JournalSettlement::{Settled(op), Superseded}` so callers guard acceptance/rejection transitions against already-superseded operations), replaced atomically on one-shot directory mtime-drift retries via `replace_rejected_delete` / `replace_rejected_rename` returning `RetryOutcome::{Persisted(op), Superseded}` (eliminating unjournaled retries), cancelled via `cancel_pending_for_replacement`, and dropped on remote overwrite/delete and `delete_checkout`.
8. `pending_outbound_seq` — slave: secondary index over `pending_outbound` maintained atomically on every insert, exact-ID settlement, cancellation, migration, and `delete_checkout`, using three prefixes: `0x00 || ck || 0x00 || generation_be || seq_be` → `key_path` for monotonic `JournalPosition` ordering, `0x01 || ck || 0x00 || legacy_16` → `key_path` for unsettled `OperationId::Legacy(LegacyOperationId)` rows, and `0x02 || ck || 0x00 || to || 0x00 || from` → `from` for unsettled `PendingRename` destination subtrees. Enables strictly O(log N) zero-decode `checkout_op_watermark(ck)` → `CheckoutWatermark { generation, settled_seq, legacy_ops_settled }` (with `CheckoutWatermark::UNVERIFIED = (0, 0, false)` as the conservative storage-error fallback authorizing zero positioned or legacy reclamation), 1-seek `has_any_pending_outbound(ck)` (used by `on_root_ack(matched=true)` to avoid full journal scans when idle), zero-decode O(depth) `has_unsettled_journal_cover(ck, path)` (fast-pathing empty journals in 1 `0x00` seek, then checking exact path and strict ancestors against `pending_outbound` for `PendingDelete.path` / `PendingRename.from` and against `0x02` for `PendingRename.to`), zero-decode `has_unsettled_journal_overlap(ck, prefix)` (additionally checking strict descendants under `pending_outbound` and `0x02` with zero row decodes for subtree/rename admission), and targeted `collect_overlapping_pending_outbound(ck, paths)` (returning only overlapping durable ops for immediate blocking dispatch without full-checkout scans).
9. `recovery_epochs` — master: canonical prefix → `bincode(MasterRecoveryMark)` (`Replacing`, `Recovering`, or `Sealed` with 128-bit `EpochId` and monotonic `seq`), plus `\0next_seq` (`u64le`).
10. `recovery_intents` — master: canonical prefix → durable pre-mutation recovery write/delete intent, cleared atomically inside the index `write_batch` alongside `recovery_epochs.has_writes` or resolved safely on reopen after crash.
11. `slave_epochs` — master: `(slave_id || 0x00 || checkout_id || 0x00 || prefix)` → `bincode(SlaveEpochRecord)` for server-side epoch clearance verification.
12. `applied_recovery` — slave: `(ck, prefix)` → `bincode(AppliedEpochRecord)` recording epochs cleared by that checkout.
13. `source_recovery` — slave: `ck` → `bincode(SourceRecovery)` persisting an armed authoritative recovery push shield across disconnects and restarts.
14. `committed_mutations` — master & slave: 16-byte random `MutationId` → empty marker written atomically in the index `write_batch` whenever a filesystem mutation creates a durable v2 `.arborsync-tmp/displaced/*.record`, enabling 3-bucket crash-restartable startup recovery (`core/src/apply/recovery.rs`) without resurrecting committed deletes or retained conflicts; pruned best-effort after reclaiming/detaching the displaced entry or on startup recovery.
15. `committed_operations` — master: `(0x00 || slave_id || 0x00 || checkout_id || 0x00 || generation_be || seq_be)` for `OperationId::Positioned(JournalPosition)` and `(0x03 || slave_id || 0x00 || checkout_id || 0x00 || legacy_16)` for migrated `OperationId::Legacy(LegacyOperationId)` → `b"ASCO" || u16le(3) || bincode(CommittedOpOutcome)` persisting committed steady-state `Delete` and `Rename` outcomes atomically inside the master's index `write_batch` with **watermark-controlled reclamation** (no blind FIFO cap that could evict an unsettled entry): `RedbStorage::open` atomically migrates pre-current `ASCO` v1 rows from tag `0x00` to tag `0x03` (`OperationId::Legacy(LegacyOperationId)`), validates and re-encodes `ASCO` v2 rows at tag `0x00`, and removes legacy `0x01`/`0x02` FIFO metadata before stamping `committed_ops_schema_version = 3`. Positioned `0x00` rows remain durable until the slave reports a contiguous `settled_seq` via `Subscribe` (`CheckoutRef { op_generation, settled_op_seq, legacy_ops_settled }`) or `OpWatermark { checkout_id, generation, settled_seq, legacy_ops_settled }` (with abandoned generations reclaimed on `Subscribe` via `reclaim_stale_operation_generations` without touching `0x03` legacy rows), while migrated `0x03` legacy rows are reclaimed exclusively via `reclaim_legacy_committed_operations` when `legacy_ops_settled == true`, enabling exact idempotent cross-session replay of both positioned and legacy `OperationId`-tagged `Delete` and `Rename` requests after arbitrarily many subsequent commits, disconnects, or restarts.

The `u16le` schema prefix on `meta` rows prevents an incompatible encoding change from silently misinterpreting stored rows (`RedbStoreError::UnsupportedMetaSchema`).

No `slave_subscriptions` table. Active interest is process memory, rebuilt from `Subscribe` after connect. Persisting it would go stale on crash; the slave always resubscribes.

## Transactions

All index mutations flow through `index::commit_leaves`, `index::commit_leaves_with_dirs`, and `index::rename_subtree` inside a single `RedbStorage::write_batch` ACID transaction:

1. Apply leaf `meta` puts/deletes (and `last_synced` updates). Every `meta` change atomically updates the corresponding parent entry in `children`; deleting a path or replacing a directory with a non-dir drops the prefix across `meta`, `children`, `dir_nodes`, and (when adopting) `last_synced`.
2. Sort dirty directories deepest-first from each changed path's ancestors up to `/`. For each live dirty directory, scan only its direct children in `children` (`hash_dir_from_children`) to compute its new `DirNode` via `BLAKE3` and write `dir_nodes` (which simultaneously updates that directory's entry in its parent's `children` row). Non-live directories have their `dir_nodes` row deleted.
3. Commit the single `redb` write transaction.

`index::rename_subtree` performs directory and file renames atomically in one write batch: remapping `from` and all indexed descendants to `to`, moving descendant `last_synced` rows, and recomputing all affected `dir_nodes` and ancestors.

Slave `rescan` commits every changed leaf and local delete in one `commit_leaves` batch, and batched hashed announces (up to 64 ready or when hashing workers are idle) share one `commit_leaves` batch. Origin `TransferResult` (`Accepted`) writes `last_synced` in a following batch. Stored keys are rebuilt with `CanonicalPath::from_stored`, avoiding re-parsing.

If apply-to-disk fails, do not commit. When a recoverable displacement occurs, its v2 `.record` `MutationId` is recorded in `committed_mutations` inside the same `write_batch` as the index update. If commit fails, isolate-first `TargetIdentity`-verified rollback (`core/src/apply/rollback.rs`, checking `(dev, ino)` plus expected `ExpectedEntry`) restores the displaced entry without clobbering concurrent or same-inode in-place external writes (preserving both versions on mismatch), and startup `prepare_root_with_store` / `prepare_slave_root_with_store` / `prepare_opened_root_with_store` (`core/src/apply/recovery.rs`, returning `PreparedRoot` owning the recovered `meta::RootHandle`) resolves any un-reclaimed `.arborsync-tmp/displaced/*.record` manifests against `committed_mutations` before rescan + reconcile align `last_synced` / `DirNode`.

## Queries

```rust
// Master: every file under /src
storage.range_meta(&CheckoutId::master(), &CanonicalPath::parse("/src")?)?;
// Slave checkout "bak": same canonical prefix, isolated by ck
storage.range_meta(&CheckoutId::new("bak"), &CanonicalPath::parse("/src")?)?;
```

Directory child lists for reconcile (`list_children_page`, `list_children_range`) and `DirNode` hashing (`hash_dir_from_children`) scan the parent-indexed `children` table directly (`visit_dir_children`) with cursor `after` — touching only direct children in raw UTF-8 order without walking descendants or filtering sibling names. `range_meta` / `range_dir_nodes` / `range_last_synced` scan full descendant ranges bounded by `descendant_range`.

## Checkout removal

`delete_checkout(ck)` atomically drops all keys for `ck` across `meta`, `dir_nodes`, `children`, `last_synced`, `unverified_hashes`, `pending_outbound`, `pending_outbound_seq`, `applied_recovery`, `source_recovery`, and `schema_meta[outbound_op_seq]`. Files on disk are not touched.

## Crash safety

redb WAL + atomic commit. `RedbStorage::open` creates any missing tables and inspects `schema_meta[b"meta_schema_version"]` in O(1): an already-v3 database skips scanning `meta` completely (0 rows scanned), an unknown or future schema version fails fast with `RedbStoreError::UnsupportedMetaSchema`, and a fresh or pre-v3 database (missing `schema_meta` or version `2`) backfills `children` once if needed and atomically migrates legacy schema-v2 `meta` rows to schema v3 in bounded `1024`-row batches (`MIGRATION_BATCH_SIZE`, using lexicographical successor cursors and a lazily opened transaction-local temporary `redb` table `_migration_dirty_dirs_tmp` keyed by `(depth_be_u64, checkout_id, 0x00, canonical_path)` — drained deepest-first and deleted via `txn.delete_table` inside the same write transaction before commit, or rolled back on error — so zero persistent trace remains and peak auxiliary migration memory stays strictly O(`MIGRATION_BATCH_SIZE`) regardless of tree or directory count) before stamping `schema_meta = 3` in the same transaction (canonicalizing POSIX file-type bits, repairing derived `children` and ancestor `dir_nodes` bottom-up, and conservatively updating `last_synced` only when it matches the exact pre-upgrade legacy `FileNode`). As a self-healing fallback, decoding any unexpected schema-v2 row during normal reads sets an atomic `saw_legacy_meta` flag (zero overhead on v3 reads) and `repair_legacy_meta_if_seen` runs the bounded-batch atomic repair during `Master::adopt_survey` / `Master::rescan` and `Slave::commit_rescan` (before emitting `RootReport`). Because `meta`, `children`, and `dir_nodes` always commit together inside one ACID transaction, hot-path directory repair is unnecessary: `Master::open` surveys `central_root` on startup to align disk and index, `Slave::open` rescans any checkout lacking a `/` `dir_nodes` row, and offline `arborsync recompute` (`index::recompute_all`) exists for manual maintenance if an operator ever wants a full bottom-up verification/rebuild.

There is no “graceful degradation to read-only with automatic reconnect” — this is a local file, not a server. Open errors are fatal to startup (log and exit). Runtime commit errors are logged; the daemon stays up and retries on the next event.

## Config

```toml
db_path = "/var/lib/arborsync/index.redb"   # master
# db_path = "/var/cache/arborsync/cache.redb"  # slave
```

No `db_backend`, no `db_max_readers` requirement. Optional redb cache sizing may be added later as a single integer; it is not part of v1.

## Maintenance

Compaction is redb’s. SIGHUP reloads config. It does not compact. A future admin subcommand may call it. Not a second database product.
