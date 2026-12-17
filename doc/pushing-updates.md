# Pushing Updates from the Master

Normative source: `spec.md` §8–§10.

The master pushes **decisions**, not guessed deltas. Disconnected slaves are not queued; they catch up with reconcile.

## Fast path (someone just committed)

A commit is either:

- the master watcher/rescan applied a local FS change to the global index, or
- the master accepted a slave `FileAnnounce`, `Delete`, or `Rename` (CAS succeeded).

Then:

1. Recompute ancestor `DirNode`s (`building-updating-merkle-trees.md`).
2. Look up interested **connected** checkouts: `central` is a prefix of the changed path (`spec.md` §2).
3. Skip the `(slave_id, checkout_id)` pair that just committed, when the commit came from a slave.
4. For each remaining `(slave_id, checkout_id)`, send `FileAnnounce` or `Delete` with that target `checkout_id`. `basis` is the pre-commit `FileNode`. Rename fan-out follows `rules::route_rename_fanout`: `Rename` when both paths sit strictly inside the checkout, bottom-up `Delete`s when the source leaves or encloses the checkout, and top-down create `FileAnnounce`s when the destination enters or encloses the checkout. Delete fan-out similarly follows `rules::route_delete_fanout` so a narrower checkout root itself is never deleted.
5. The **recipient** asks for bytes (`SignatureRequest` + bulk stream) if it decides to apply (`applying-updates.md`).

Do not send `MerkleUpdate` proofs. Do not generate a `copia` delta until a recipient has sent a signature (or asked for whole-file).

## Interest examples

Changed `/src/project1/file.txt`:

| Checkout `central` | Notified? |
|---|---|
| `/` | yes |
| `/src` | yes |
| `/src/project1` | yes |
| `/src/project1/file.txt` | yes (single-file map) |
| `/src/project1/subdir` | no |
| `/src/project2` | no |
| `/src2` | no |

## Slave-originated commit

1. Slave watcher or rescan observes a local entry. `StagedAnnounce` decouples local `redb` index repair (`update_index`) from master notification (`notify_master`) so local reverts back to `last_synced` repair stale local rows (and clear the checkout convergence cache) without emitting redundant `FileAnnounce`s, while releasing any transient `Staged` claim and re-pumping blocked descendants (`Slave::commit_staged_tracking` executes all fallible `!update_index` unverified marker clears via `VerificationBatch::commit_clears` inside its staged-claim rollback guard). Off-actor `HashNeed::run` captures a pre-read-`ctime_racy` kernel `HashSnapshot` classified infallibly at commit time via `HashDone::verify_at` -> `VerifiedHash` (`Present`, `Absent`, `Rediscover`, `Unresolved`) across all four worker outcomes (`File`, `Absent`, `Skipped`, `Io`) on both slave and master (`commit_hashed_batch`, classifying per-entry filesystem verification errors like `ELOOP` as `Unresolved` without aborting sibling batch items, and cleanly retiring both the failing entry and all remaining unprocessed `HashDone` items on fatal batch errors): directory outcomes check `mode` and `mtime_ns` and unconditionally schedule forced descendant reconciliation even when directory metadata matches; stale, torn, or replaced completions (`Rediscover`) are dropped and re-queued with `DirtyMode::FORCED_SUBTREE` / `note_forced_subtree`; and persistently unreadable/special/failing entries (`Unresolved`) follow a unified 4-stage verification obligation lifecycle across both `Slave` and `Master` backed by `UNVERIFIED_HASHES` in `redb` (`IndexedMeta`) and shared storage-level `VerificationBatch` + `UnverifiedClearOp` + `VerificationScopes` + unforgeable `VerificationReceipt` tokens (whose `commit_clears` runs only on `Ok`): (1) 3-stage local event ingestion (`plan_local_batch` / `plan_local_batch_owned` on both `Master` and `Slave` normalizes all events, deduplicates `Changed`/`Removed` exact entries and overlapping/duplicate `Renamed` subtrees via `VerificationScopes::persist_for_checkout` — eliminating O(R × N) duplicate rename-hint scans by scanning each minimal non-overlapping subtree once in ONE read txn + ONE `VerificationBatch::commit_marks` write txn BEFORE touching disk and minting a `VerificationReceipt` whose `newly_marked` set lets clean unblocked renames keep the fast path — and only then runs fallible inspection, with `Slave::drain_rename_hints` preserving remaining unprocessed hints on mid-queue error), plus `(ck, path)`-bound `PersistedCoverage` (`from_receipt` / `NONE`, derived from policy-bound `VerificationReceipt` minted strictly after `txn.commit()?` via `VerificationPolicy`) on `DirtyMode` and receipt-upgraded `persisted: bool` on `RenameHint` eliminating O(K × N) repeated blocked-subtree `range_meta` scans across intervening outbound pumps (resetting coverage whenever a fresh unpersisted forced mutation merges in), direct `Skipped` walks, same-stat forced inspection (`inspect_for_hash_forced`), `Slave::on_commit_diverged`, atomic local renames (`index::apply_rename_in_batch` / `index::rename_subtree_verified` with `RenameVerification::MarkDestinationFiles`), and `Slave::persist_in_flight_obligations` before session reset/disconnect/`SubscribeAck`/`abort_rescan`/recovery preemption; (2) worker claim / generation allocation (`active_hash_gen`, `hashing`, `OperationRegistry`); (3) outer-boundary single-txn publication or explicit rollback (`PlannedBatch` on `Slave` owning every provisional `ClaimId` — `Hashing`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull` — queueing local `Delete`, `Rename`, `DeferredJournalOp`, and `CertifySubtree` `redb` mutations in `DeferredIndexQueue` with O(depth) `PathScopes`-backed `has_delete_cover` and buffering completed `RescanWalk`s in `finished_rescans` until `Slave::publish_planned_batch` commits all deferred ops, finished rescans, normalized individually-keyed `PENDING_OUTBOUND` rows — `DurableOutboundOp::Delete(PendingDelete)` with `DurableDeleteBasis` + `DirCasBasis` and validated `DurableOutboundOp::Rename(PendingRename)` with non-stat-cacheable `RenameEvidence` — and post-rename `VerificationPolicy` certifications inside ONE single ACID `write_batch_with_receipts` transaction, with `settle_pending_delete` / `settle_pending_rename` settling individual rows in O(log N) and `cancel_pending_for_replacement` preserving pending child deletes when recreating a directory, and outer `PlannedBatch` ownership hoisted across `Slave::drain_crawl_until` and `Slave::drain_planned_batch`, calling `Slave::rollback_planned_batch` on any error to unwind every provisional claim, `active_hash_gen`/`hashing`/`pending_hash`/rescan dependency, drop uncommitted deferred index/journal mutations without touching `redb`, re-queue rolled-back finished rescans, persist forced obligations, re-queue affected paths, and clear affected recovery convergence caches, alongside `Master::retire_unpublished_plan` on `Master`); and (4) atomic clearing upon verified completion (`index::apply_leaf` / `index::commit_leaves` or short-circuiting batched clears via `VerificationBatch::commit_clears` / `clear_hashes_unverified_ops`, keeping O(1) write txns per watcher batch, forced rediscovery, or unchanged rehash batch) so future `Metadata` events, `rescan`/`adopt_survey` (`CentralWalk::ready` carries `SurveyEntry { found, previous }`, with commit-time `is_unresolved` and `current != previous` re-checks against stale off-actor stats/surveys), reconciliations, renames, reconnects, planning errors, and restarts bypass cached content hashes until a verified observation or deletion clears them. Under shared `is_ctime_racy` / `coarse_tick_passed` (with pre-read `ctime_racy` captured before file/symlink reads on both `HashSnapshot` and apply `TargetIdentity::of_path_verified`), `<= 64 KiB` regular files and symlinks re-verify regardless of delivery delay, delayed racy `> 64 KiB` files trigger one off-actor rehash (or verified apply check via `racy_delayed_large_file`) once the 20 ms coarse tick passes, and non-racy checks stay O(1) `lstat` (bounded caveat: an in-place overwrite preserving size, mtime, and coarse kernel `ctime` on a regular file `> 64 KiB` when observation/installation, edit, and commit all complete within the same `< 20 ms` coarse tick on a coarse-`ctime` filesystem). Diverged commit paths (`on_commit_diverged`), all slave rename rediscovery/fallback paths (`schedule_rename_rediscovery`), and successful indexed directory/file renames (deferred behind the `Rename` `Subtree` claim with `DirtyMode::FORCED_SUBTREE.with_persisted(PersistedCoverage::from_receipt(...))` until settlement on slave, plus restored `from` subtrees on `CasReject` rename undo, and mirrored by `note_forced_subtree` in `Master::note_renamed`) queue forced subtree verification (`DirtyMode::FORCED_SUBTREE` / `force_subtree`) — preserving the atomic `ProtocolMessage::Rename` fast path and emitting zero extra messages when unchanged while catching same-stat edits and vanished descendants (with synchronous `Slave::drain_planned_batch` draining pre-existing `pending_hash` jobs alongside `outer.plan.hash` under one owned `PlannedBatch`).
2. Slave sends `FileAnnounce` with `transfer_id`, `checkout_id` = that checkout, and `basis = last_synced` (`None` if never synced).
3. Master CAS (`applying-updates.md`). On success: write `central_root`, index, `TransferResult { id, checkout_id, path, outcome: Accepted(Some(new FileNode)) }`, fan-out. On failure: `TransferResult` (`Rejected`); slave sidecars if needed and pulls. Non-CAS terminal errors return `TransferResult` (`Failed(TransferFailure)`).
4. Origin slave sets `last_synced` from `Accepted` (`None` → clear `last_synced` after a delete). Other slaves set `last_synced` after they apply.

## Slow path (reconcile)

Missed watchers, offline periods, apply failures:

1. Slave `RootReport` for each checkout central.
2. Master `RootAck` (compare to `dir_nodes[central]`).
3. On mismatch, slave walks `DirList*` and 3-way (`spec.md` §10). A wide directory is more than one `DirListResponse` when one frame would exceed 1 MiB. Walks are bidirectional: the slave both pulls and announces. Initial sync is the same walk with empty `last_synced`.

Master never walks a slave unsolicited. Master never stores a per-slave update queue, “max_queued_updates,” or retry buffer of file contents.

Reconnect = new connection + `Subscribe` + `restore_pending_outbound_into` (replaying revalidated durable `PENDING_OUTBOUND` deletes via `emit_pending_deletes_into` and renames via `replay_pending_rename_into` + `emit_rename_into` — preserving cross-session `OperationId`s that Master deduplicates idempotently via `COMMITTED_OPERATIONS`, verifying uncached `RenameEvidence` with transactional `CertifySubtree` and `replay_to_node` acceptance, or atomically degrading `LeafRename` to `PendingDelete(from)` and `DirectoryRename` to its complete pre-rename `source_deletes` subtree snapshot on divergence — before stepping rescans) + this slow path (where `LocalReconcileState::{PendingDelete, PendingRename}` → `WalkAction::ReplayPending` also replays unsettled local deletes/renames during `DirListResponse` walks under `TreeAuthority::Steady` instead of resurrecting them, while `TreeAuthority::Restore` pulls central cleanly). `RootReport` on `SubscribeAck` uses the current index and does not wait for the subscribe rescan to finish. New index rows from that walk are announced as they are found. Synchronous `Slave::rescan()` and `Slave::finish_crawl()` share `drain_crawl_until`, owning one outer `PlannedBatch` across all checkouts and crawl/hash steps (via `step_crawl_into` and `drain_hash_jobs_into`, buffering completed rescans in `finished_rescans` so all deferred ops, rescan prunes, and `PENDING_OUTBOUND` records commit in ONE atomic `write_batch_with_receipts` transaction inside `publish_planned_batch`, and rolling back all unpublished claims, deferred ops, and finished rescans on any error), draining pre-existing `pending_hash` jobs and rolled-back dirty paths before stepping crawls, and honoring `Crawl::runnable()` (including `inflight_stat == 0`). Across both sync and async daemon paths, outstanding `Hashing` claims are authoritative over cached rescan observations via `Crawl::defer_to_hash` (in `start_rescan`, `absorb_walked_into` for both `step_rescan_into` and `apply_rescan_stats`, `enqueue_hash`, and multi-checkout `finish_rescan_hash`), while commit-time infallible `VerifiedHash` freshness classification (`HashDone::verify_at` across `File`, `Absent`, `Skipped`, and `Io`, including per-entry error isolation such as `ELOOP`, fatal batch-error retirement cleanup, directory `mtime_ns` verification, and unconditional forced descendant reconciliation for verified directory outcomes) rejects delayed or replaced completions (removing stale `walk.found` entries and re-queuing `DirtyMode::FORCED_SUBTREE` before a rescan can finish) while `Unresolved` entries release worker claims without looping and persist `UNVERIFIED_HASHES` in `redb` (`IndexedMeta`, with `Slave::persist_in_flight_obligations` preserving in-flight hashes and queued forced dirty subtrees across disconnects/`SubscribeAck`/`abort_rescan`, `inspect_for_hash_forced` protecting mid-hash crashes, and `absorb_walked_into`/`commit_rescan` re-checking `is_unresolved` against stale off-actor stats) so future rescans, `Metadata` events, reconciliations, renames, reconnects, and restarts bypass cached content hashes until resolved, ensuring forced hashes complete with fresh bytes before a rescan can adopt a stale same-stat cache hit or emit a premature `RootReport`. “Resume interrupted transfer” = the next walk notices the path still differs and transfers again. There is no byte-range resume. A leftover directory that exists only on the slave is announced, then the slave sends `DirListRequest` for that path so nested files are announced before the next rescan.

## What is not a push trigger

- Application heartbeats (QUIC keep-alive only).
- Wall-clock age of a file.
- File-type priority (config vs docs).
- Administrative “force push this blob to offline nodes.”

A manual resync is a future `arborsync slave reconcile` subcommand, or wait for the next rescan `RootReport`. SIGHUP on the slave reloads config. It does not start reconcile.

## Backpressure

Specified: if a slave’s control stream is blocked, stop sending it more announces. The next `RootReport` after it catches up repairs anything missed. Do not grow an unbounded in-memory queue.

As built: `flush_outbox` calls `set_writable(peer, false)` when a polled batch is longer than `OUTBOX_BACKPRESSURE` (32). The writer task sets `writable` true after that batch is written. `set_writable(false)` clears leftover outbox frames and increments `fanout_dropped` on the master status line; priority recovery frames (`RecoveryState`, `EpochCleared`) bypass fan-out backpressure. Slow apply on the slave is the slave’s problem. The master does not snapshot file contents for it.

`Master::pending` (`BulkApplyTracker`) holds in-flight bulk transfers keyed by `(peer, TransferId)` with encapsulated secondary indexes (`by_slot`: `scope -> checkout_id -> BTreeMap<CanonicalPath, HashSet<K>>`, `by_scope`: `scope -> keys`, and `by_path`: `BTreeMap<CanonicalPath, HashSet<K>>`) so path lookups, cancellations, `disconnect` cleanup, and prefix drops (`remove_by_prefix`, `remove_by_checkout_under`) run in `O(log P + K log P)` without linear scans. Each `PendingEntry` carries a monotonic non-zero `PendingGen` (never reset on clear/disconnect, separating reused `TransferId`s across disconnects, reconnects, or supersedes) and owns per-job `BulkJobId` active-stream registrations paired with weak liveness tokens (`Weak<()>`), handing an RAII `ActiveJobGuard` to `ApplyBulkJob` and moving it into `ApplyBulkOutcome` so dropping a job or outcome on error, cancellation, or panic immediately releases its active registration (while key-only cancellation is removed in favor of `cancel_apply_job`). `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership alongside `(transfer_id, checkout_id, path, want_hash)` before branching on `Ready` vs `Failed`: `Retry` removes only that outcome's `BulkJobId` and prunes dead entries (keeping live overlapping jobs registered), terminal decisions atomically remove the pending entry and all its active jobs, and unmatched outcomes route through `CompletedTransferCache::lookup_for_gen` to replay exact terminal outcomes only for the matching `PendingGen` (while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`, invalidated on disconnect, checkout drop, or transfer reuse), so stale older-generation, cancelled, unknown, or invalidated outcomes always fail with `TransferFailure::UnknownTransfer` rather than touching a live entry or guessing completion from live disk byte equality. Inbound `TransferResult` settlement on master goes through `BulkApplyTracker::settle_matching`, enforcing exact `(key, checkout_id, path, outcome == TransferOutcome::Failed(_))` before clearing pending transfers and their active jobs so mismatched or non-`Failed` replies never disturb live transfers. On the slave, `OperationRegistry` (`core/src/slave/operations.rs`) is the single authoritative owner of all 10 in-flight `ClaimOp` kinds (`Hashing`, `Staged`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundTransfer`, `InboundMeta`, `InboundPull`) with ID-only secondary indexes (including `BulkApplyTracker<TransferId, ClaimId>` with symmetric `PendingGen` + RAII `ActiveJobGuard` tracking, `InboundMeta` with RAII `MetaJobGuard` + `reap_dead_inbound_meta`, and `CheckoutLockTrie`). `OperationRegistry::settle_transfer` enforces a strict 6×3 `(id, checkout_id, path, outcome, expected_node)` validation matrix before consuming any claim:

| `ClaimOp` | `Accepted(node)` | `Rejected(_)` | `Failed(_)` |
|---|---|---|---|
| `Announce` | `path == op_path` and `node == Some(expected_node)` | `path == op_path` | `path == op_path` |
| `Delete` | `id` in `remaining` at `path` and `node == None` | `id` in `remaining` at `path` | `id` in `remaining` at `path` |
| `Rename` | `path == to` and `node == Some(expected_to_node)` (or `Some(replay_to_node)` on `OperationId` replay) | `path == from \|\| path == to` | `path == from \|\| path == to` |
| `RecoveryPush` | `path == op_path` and `node == Some(expected_node)` | disallowed | `path == op_path` |
| `RecoveryDelete` | `path == op_path` and `node == None` | disallowed | `path == op_path` |
| `InboundTransfer` | disallowed | disallowed | `path == op_path` (via `pending_bulk.settle_matching`) |

Any mismatched `(id, checkout_id, path)`, disallowed outcome variant, or unexpected `FileNode` (such as `Accepted(None)` on an `Announce` or a mismatched `FileNode` version) returns `None` without mutating `last_synced`, releasing locks, or consuming the operation. For protocol-level liveness independent of telemetry, `Master::plan_reask_idle` (`reask_idle`) re-sends `SignatureRequest`s for pending origin-bytes rows that have no active reconstruction jobs in flight (`!pending.has_active_jobs(key)`) once they have waited at least one `reask_interval` (`status_interval_seconds`, or 5 s when status logging is disabled), keeping re-asks suppressed whenever any concurrent reconstruction job for that transfer remains active.

## Offline

Disconnect drops interest. The 1000-update queue in earlier drafts is gone. Catch-up cost is the Merkle walk, not a replay log.

## Observability

Log at `info`: connect/disconnect, Subscribe accept/reject, CAS accept/reject counts, reconcile starts, apply failures. Each `status_interval_seconds` (default 5, `0` disables, max 3600) the daemons also log a structured `status ` summary from `StatusLedger` (`core/src/status.rs`). The master logs one aggregate line plus one line per slave. Each line reports `health=` (`idle`, `busy`, `stuck`, or `failed`), interval counters (`in`, `out`, `cas_ok`, `cas_rej`, `apply_ok`, `apply_fail`, `bulk_in`, `bulk_out`, `bytes_in`, `bytes_out`, `dir_list`, `root`, `local`, `rescan`, `flushed`), queue depths (`pending`, `outbox`, `writable`, `fanout_dropped` on master; `pending`, `pending_pulls`, `pending_renames`, `parked`, `sending`, `work` on slave), `last_error=`, and `recovery=` when a recovery, fence, or quarantine is active. Local inspection and recovery operations talk to the daemon's Unix `control_socket` (`control.sock`) via `arborsync recover` and `arborsync path`. No HTTP metrics port in v1.

## Config knobs that remain

```toml
watcher_debounce_ms = 200
rescan_interval_seconds = 60
status_interval_seconds = 5

[tune.hashing]
workers = "nproc"

[tune.fulfill_parked]
inflight = 4
```

`[tune.fulfill_parked]` is slave-only. See `configuration.md`.

Removed: `push_debounce_ms` as a second debounce (the watcher debounce is enough), `max_queued_updates_per_slave`, `max_push_attempts`, `enable_delta_caching`, `max_delta_cache_size_mb`, `push_batch_size` as a correctness parameter. A sender may coalesce multiple control messages in one syscall; that is not a specified batch protocol.
