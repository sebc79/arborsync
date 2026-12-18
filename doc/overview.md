# How ArborSync is put together

Start here. [`spec.md`](spec.md) is the contract. This page is the picture that contract sits in.

You are looking at a central-master file sync daemon. One process owns a tree. Other processes check out prefixes of that tree onto their own disks. A change anywhere is accepted or rejected on the master. The live path everywhere then follows that decision. The loser is copied aside, never overwritten.

The binary is `arborsync`. The library is `arborsync-core`. Tests drive `Master` and `Slave` directly with injected messages and real or in-memory `redb` storage. The binary runs each engine inside a single-owner `Actor<Master>` / `Actor<Slave>` (`src/actor.rs`) on a dedicated OS thread and owns QUIC/TCP transport, `notify`, signals, control sockets, and reconnect (`src/daemon.rs`, `src/master.rs`, `src/slave.rs`).

## The star

There is one master and many slaves. There is no second master, no shard, and no shared cluster secret.

The master binds `central_root` on disk and listens on UDP and/or TCP (`transport = "both"` by default). Each slave opens one QUIC or TCP connection and authenticates mutually with TLS 1.3 (`rustls` + `ring`) using deterministic self-signed X.509v3 Ed25519 certificates and strict leaf SPKI pinning (no session tickets/resumption, ALPN `arborsync-quic-v4` vs `arborsync-tcp-v4`, wire `PROTOCOL_VERSION = 4` / `arborsync-v4`). After the handshake, the master looks the peer's verified 32-byte Ed25519 public key up in `[[slaves]]`. The matching row supplies `slave_id` and `allowed_prefixes`. An unknown key is rejected during TLS verification.

A slave then sends `Subscribe` with checkout ids, central prefixes, and each checkout's `CheckoutWatermark { generation, settled_seq, legacy_ops_settled }` only (local paths stay on the slave; defaulting conservatively to `CheckoutWatermark::UNVERIFIED = (0, 0, false)` on storage read error), allowing the master to reclaim acknowledged positioned (`0x00`) and settled legacy (`0x03`) `COMMITTED_OPERATIONS` entries while preserving unsettled `OperationId::{Positioned, Legacy(LegacyOperationId)}` rows across disconnects. The master records interest for the connected session and forgets it on disconnect. Offline slaves keep no queue. Catch-up is reconnect plus reconcile.

## Canonical path

Every index key, Merkle walk, and wire path is a **canonical path**. That is an absolute path in the logical tree, never including `central_root`.

The OS file `/central/src/foo.rs` is canonical `/src/foo.rs`. The hierarchy root is `/`. Sibling `/src` does not match `/src2`. Prefix means equal, or the longer path starts with the prefix plus `/`. `/` matches everything.

In-tree symlinks are first-class. The scan stores the target and does not follow it. Following would escape the checkout and duplicate leaves. Only `central_root` and each checkout `local` are `canonicalize`d, and only at process open.

Reserved names at those roots are `.arborsync-tmp` and `.arborsync-conflicts`. They are not indexed and not synced. The watcher still sees them. Core drops the event.

## Checkout

A checkout is `{ id, central, local }` on one slave.

- `id` is a stable string and the index prefix for that checkout. Changing it is remove plus add.
- `central` is the canonical prefix this checkout cares about.
- `local` is the absolute host path.

Local paths on one slave must not overlap. `/opt/a` and `/opt/a/b` are illegal. `/opt/a` and `/opt/ab` are fine. Central prefixes on one slave may overlap. A backup host often maps `/src` and `/` at once. Each checkout is an independent replica with its own `last_synced` and its own sidecars.

A checkout is interested in canonical path `P` when `central` is a prefix of `P`. Fan-out is one announce per interested `(slave_id, checkout_id)`. The pair that just committed is skipped.

## Directory hash tree

Each index is a path-addressed tree, not a flat Merkle leaf list. Do not reach for `rs_merkle`.

A file or symlink has a `FileNode`:

```
BLAKE3(kind || content_hash || size || mtime_ns || mode)
```

A directory has a `DirNode`: BLAKE3 of its children, sorted as raw UTF-8 names. The empty directory is `BLAKE3("")`. The path is the walk from `/`. It is not hashed into the node.

`FileNode` is the CAS object. `DirNode` is recomputed after children change. Insert and delete touch only ancestor directory hashes.

If two subtree roots differ, the slave asks for that directory's child list and recurses where hashes differ. Cost follows the symmetric difference. There is no inclusion proof.

## How a change travels

```mermaid
sequenceDiagram
    participant Disk as Slave disk
    participant Slave as Slave
    participant Master as Master
    participant Other as Other checkout

    Disk->>Slave: watcher or rescan
    Slave->>Master: FileAnnounce
    alt recipient needs bytes
        Master->>Slave: SignatureRequest
        Slave->>Master: bulk Whole or Delta
    end
    Master->>Slave: TransferResult (Accepted / Rejected / Failed)
    Master->>Other: FileAnnounce, Delete, or Rename
```

The fast path is the watcher. `notify-debouncer-full` keeps Create, Write, Remove, Rename, and `Modify(Metadata)`. The binary maps `notify::Event` to `WatchEvent`, then core `to_local_events` produces `LocalEvent`. A same-window same-checkout rename is one `ProtocolMessage::Rename`. Unpaired or cross-checkout rename stays Delete plus Create. Apply is `fs::rename` plus index update, not a bulk copy. Config reload also uses `notify-debouncer-full` on the config's parent directory.

The slave updates that checkout's index (`StagedAnnounce` decouples `update_index` from `notify_master` so local reverts back to `last_synced` repair stale `redb` rows without redundant announces and re-pump descendants blocked by transient `Staged` claims) and, when `notify_master` is true (`FileNode != last_synced` or recovery push), sends `FileAnnounce`. Inbound control transitions return unified `MasterStep` / `SlaveStep` effects so disk-heavy work (Copia signature generation, bulk file streaming via `FulfillJob` → `PreparedFulfill`, off-actor two-phase recovery seal verification via `MasterStep::VerifyRecoverySeal`, and background trash reclamation via `CommittedMutation::into_trash_path_with_store` / `remove_trash`) runs off the actor thread. The recipient sends `SignatureRequest`; the sender opens a unidirectional bulk stream carrying either whole bytes (streamed directly from an open regular file via `BulkSource::File`) or a `copia` delta. A whole-file apply streams each chunk directly into `.arborsync-tmp` with incremental `BLAKE3` (`BulkStage` → `VerifiedContent`), `fsync`s, then publishes through conditional 4-stage apply transactions (`PreparedMutation` → `AppliedMutation` → `ValidatedMutation::commit_with` enforcing explicit `CommitPostcondition` via `verify_postcondition` → `CommittedMutation`) in `core/src/apply/` with durable v2 `.arborsync-tmp/displaced/*.record` manifests linked by `MutationId` to `COMMITTED_MUTATIONS` in `redb`, isolate-first, validate-second rollback (`TargetSlotState` obstructed-ancestor quarantine), and unified `Slave::on_commit_diverged` divergence handling across all 6 slave commit paths (using `DirtyMode::FORCED_SUBTREE`, shared with all slave `schedule_rename_rediscovery` paths and mirrored by master's `force_subtree` rename rediscovery, to propagate forced uncached rehashing and vanished indexed-descendant discovery down replaced or diverging directory subtrees). A delta patches onto a tmp file the same way.

`commit_leaves`, `commit_leaves_with_dirs`, and `rename_subtree` update `META`, the parent-indexed `CHILDREN` table, every dirty ancestor `DIR_NODES`, and `LAST_SYNCED` inside a single `redb` ACID write batch (no in-memory directory cache). Slave `rescan` and batched hashed announces (up to 64 ready or when hashing workers are idle) share a single `commit_leaves` batch. Each dirty ancestor computes its `DirNode` directly from its UTF-8-ordered direct-child range in `CHILDREN` (`hash_dir_from_children`). The master then fans out to connected interested checkouts (steady-state and recovery writes share one unified `WriteAuthority` pipeline).

There is no time-based `inflight` echo suppression map. Applied writes update disk and index atomically so subsequent watcher events matching the indexed `FileMetadata` are idempotent no-ops while immediate real edits are never swallowed; per-path monotonic hash generations (`active_hash_gen`) discard superseded off-actor hashes, and worker-captured pre-read-`ctime_racy` `HashSnapshot`s are classified infallibly against live disk at commit time via `HashDone::verify_at` -> `VerifiedHash` (`Present`, `Absent`, `Rediscover`, `Unresolved`) across `File`, `Absent`, `Skipped`, and `Io` on both slave and master (isolating per-entry verification errors like `ELOOP` as `Unresolved` without aborting sibling batch items, and retiring failing + remaining unprocessed items on fatal batch errors): directory outcomes verify `mode` and `mtime_ns` and unconditionally reconcile descendants even when directory metadata matches, stale/replaced completions re-enter forced subtree reconciliation (`DirtyMode::FORCED_SUBTREE` / `note_forced_subtree`), persistent `Unresolved` entries follow a unified 4-stage verification obligation lifecycle across both `Slave` and `Master` over `UNVERIFIED_HASHES` in `redb` (`IndexedMeta`) and shared storage-level `VerificationBatch` + `UnverifiedClearOp` + `VerificationScopes` + unforgeable `VerificationReceipt` tokens (`commit_clears` only on `Ok`): (1) 3-stage local event ingestion (`plan_local_batch` / `plan_local_batch_owned` on both `Master` and `Slave` normalizes events, deduplicates exact entries and overlapping/duplicate `Renamed` subtrees via `VerificationScopes::persist_for_checkout` — eliminating O(R × N) duplicate rename-hint scans in ONE read txn + ONE `VerificationBatch::commit_marks` write txn BEFORE touching disk and minting a `VerificationReceipt` whose `newly_marked` set lets clean unblocked renames keep the fast path — and then runs fallible inspection, with `Slave::drain_rename_hints` preserving remaining unprocessed hints on mid-queue error), plus `(ck, path)`-bound `PersistedCoverage` (`from_receipt` / `NONE`, derived from policy-bound `VerificationReceipt` minted strictly after `txn.commit()?` via `VerificationPolicy`) on `DirtyMode` and receipt-upgraded `persisted: bool` on `RenameHint` avoiding O(K × N) repeated blocked-subtree scans across intervening pumps, same-stat forced inspection (`inspect_for_hash_forced`), atomic local renames (`index::apply_rename_in_batch` / `index::rename_subtree_verified` with `RenameVerification::MarkDestinationFiles`), and disconnect/reset/`SubscribeAck`/`abort_rescan` (`persist_in_flight_obligations`); (2) worker claim / generation allocation (`active_hash_gen`, `hashing`, `OperationRegistry`); (3) outer-boundary single-txn publication or explicit rollback (`PlannedBatch` on `Slave` owning every provisional `ClaimId` — `Hashing`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull` — queueing local `Delete`, `Rename`, and `CertifySubtree` `redb` mutations in `DeferredIndexQueue` with O(depth) `PathScopes`-backed `has_delete_cover` and buffering completed `RescanWalk`s in `finished_rescans` until `Slave::publish_planned_batch` commits all deferred ops, finished rescans, normalized individually-keyed `PENDING_OUTBOUND` rows (`ASPO` v5 `DurableOutboundOp::Delete(PendingDelete)` with separated `OperationId::{Positioned(JournalPosition), Legacy(LegacyOperationId)}` where `LegacyOperationId(NonZeroU128)` forbids all-zero legacy IDs, monotonic `NonZeroU64` `JournalPosition`, and `DurableDeleteBasis` + persisted `retried: bool`, plus validated `DurableOutboundOp::Rename(PendingRename)` with persisted `retried: bool`, `ImmutableRenamePayload`, and `SubtreeFallback::{Complete, RequiresReconciliation}` — enqueued inseparably via `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)` with provisional `Staged` claims and admission-checked rescan-enqueued `PendingDelete`s (`publish_planned_batch` Phase 1/2b `is_blocked` checks deferring blocked paths to `DirtyMode::CHANGED` in Phase 3 so active `Announce` claims settle before delete bases are derived) committed and emitted in Phase 2b/3 of `publish_planned_batch` when subscribed, replayed remote-first via `to_wire_message` (gated by checkout- and operation-scoped `JournalKey { checkout_id, op_id }` → `JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { path }, RequiresReconciliation}` + executable `FailureDisposition::{AwaitSubscription, AwaitRecovery, RetireAndReconcile, DeferForReconciliation}` in `OperationRegistry` / `settle_outbound_failure`, with `AwaitingRecovery { path }` preserved across `clear_outbound_checkout` and cleared only via scoped `clear_journal_recovery_blocks_for(checkout_id, prefix)`) with checkout-owned `CheckoutFs` confined observations backed by `meta::{inspect_target_confined, inspect_for_hash_confined, probe_presence_confined, is_live_dir_confined, observe_confined}` (`TargetState` + `Slave::on_obstructed_target` for inbound applies, and `Inspected::Obstructed(CanonicalPath)` behind `CheckoutFs::inspect_for_hash` across `drain_dirty_paths`, `apply_inspected_dirty`, `dispatch_path`, `dispatch_rename_into`, `dir_index_matches_disk`, and `reconcile.rs`, scheduling `DirtyMode::FORCED_SUBTREE` on the obstructing ancestor and removing stale indexed descendants via `OutboundIntent::Delete` instead of failing with `ELOOP`/`ENOTDIR`/`EscapesRoot`) before journal settlement or authoritative rejection fallback, with immutable dir-CAS retries atomically persisted via `replace_rejected_delete` / `replace_rejected_rename` → `RetryOutcome::{Persisted, Superseded}` and published via `ClaimHandle::{Full, DeleteRetryTransfer}` + `publish_retry_batch`, settled in O(log N) per row via exact-ID `JournalSettlement::{Settled, Superseded}` guarding all acceptance/rejection transitions, indexed in `PENDING_OUTBOUND_SEQ` (`0x00` position, `0x01` legacy, `0x02` rename-dest) for O(log N) zero-decode `checkout_op_watermark`, 1-seek `has_any_pending_outbound`, unified `OutboundIntent` (`AnnounceDir`, `AnnounceEntry`, `Delete`, `Rename { from, to }`) admission via `admit_outbound_intent_into` / `admit_durable_journal_intent_into` over zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + targeted `collect_overlapping_pending_outbound` dispatching ready blocking durable ops when subscribed (covering `Inspected::Absent` / `Inspected::Obstructed` deletes and retaining blocked rescan observations in `absorb_walked_into` via `DirtyMode::FORCED_SUBTREE`), and cancelled with `cancel_pending_for_replacement` so recreating a directory preserves pending child deletes), and post-rename `VerificationPolicy` certifications inside ONE single ACID `write_batch_with_receipts` transaction, with outer `PlannedBatch` ownership hoisted across `Slave::drain_crawl_until` and `Slave::drain_planned_batch`, calling `Slave::rollback_planned_batch` on any error to unwind every provisional claim, `active_hash_gen`/`hashing`/`pending_hash`/rescan dependency, drop uncommitted deferred index ops without touching `redb`, re-queue rolled-back finished rescans, persist forced obligations, re-queue affected paths, and clear convergence caches, alongside `Master::retire_unpublished_plan` on `Master`); and (4) atomic clearing upon verified completion (`index::apply_leaf` / `index::commit_leaves` or short-circuiting batched clears via `VerificationBatch::commit_clears` / `clear_hashes_unverified_ops` for O(1) write txns per batch, with `Slave::commit_staged_tracking` keeping all fallible marker clears inside its staged-claim rollback guard, and re-checked alongside `CentralWalk::ready` `SurveyEntry { found, previous }` (`current != entry.previous.as_ref()`) in `absorb_walked_into`/`commit_rescan`/`apply_survey` to reject stale off-actor stats/surveys until resolved), and pre-read `ctime_racy` (`is_ctime_racy` / `coarse_tick_passed`, shared with apply `TargetIdentity::of_path_verified` + `racy_delayed_large_file`) re-verifies `<= 64 KiB` regular files and symlinks regardless of delay, verifies delayed racy `> 64 KiB` files once the 20 ms coarse tick passes, and keeps non-racy files O(1) `lstat` (bounded caveat: an in-place overwrite preserving size, mtime, and coarse kernel `ctime` on a regular file `> 64 KiB` when observation/installation, edit, and commit all complete within the same `< 20 ms` coarse tick on a coarse-`ctime` filesystem).

## CAS and the sidecar

The master is the replica of record. Pure zero-I/O protocol decisions live in `core/src/rules.rs` (`decide_cas`, `decide_incoming`, `decide_master_won_delete`, `decide_rename`, `should_retry_dir_mtime_cas`, `decide_under`, `decide_child`, `roots_match_for_checkout`, `route_rename_fanout`, `route_delete_fanout`) and are executed directly by production `Master` and `Slave`. The winner is whatever CAS commits on the master.

- Create: `basis` is `None`. Accept if the path is absent.
- Update or delete: accept if the live `FileNode` equals `basis`.
- Success: `TransferResult` (`Accepted`). The origin slave sets `last_synced` from that reply.
- Failure: `TransferResult` (`Rejected`). The slave writes its bytes under `.arborsync-conflicts` when content differs, then adopts the winner. Non-CAS terminal errors return `TransferResult` (`Failed(TransferFailure)`).

The sidecar path is `{local}/.arborsync-conflicts/{canonical}--{first 16 hex chars of the losing content hash}`. Announce apply, `TransferResult` (`Rejected`), and incoming `Delete` skip the sidecar when only metadata changed.

Type change (file to dir, or the reverse) is one master transaction. The master accepts when `FileNode(previous)` equals `basis`, deletes the old kind, creates the new kind, and fans out one `FileAnnounce`.

Master `publish` writes the new live file and does not sidecar a successful replace. Slave apply follows the table above.

## Reconcile

Watchers drop events. Correctness is the slow path.

After `SubscribeAck` (where `clear_session()` resets per-`(checkout_id, op_id)` `JournalDispatchState` to `Ready` while preserving queued local `rename_hints` across session reset), after every rescan, and after reconnect, the slave first replays BOTH `Ready` immutable durable `PendingDelete` and `PendingRename` operations remote-first (`restore_pending_outbound_into`, sharing `emit_pending_deletes_into`, `replay_pending_rename_into`, and `emit_pending_rename_into` over `to_wire_message` with separated `JournalPosition` / `OperationId::{Positioned, Legacy(LegacyOperationId)}`, immutable `ImmutableRenamePayload`, `CheckoutFs` confined observations via `meta::{inspect_target_confined, inspect_for_hash_confined, probe_presence_confined, is_live_dir_confined, observe_confined}`, transactional dir-CAS retries via `RetryOutcome::{Persisted, Superseded}` + `ClaimHandle` / `publish_retry_batch`, `JournalSettlement`-guarded acceptance/rejection transitions, unified `OutboundIntent` admission via `admit_outbound_intent_into` / `admit_durable_journal_intent_into` over zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap` + targeted `collect_overlapping_pending_outbound`, and watermark-controlled deduplication before authoritative rejection fallback) before stepping rescans, and sends `RootReport` for each checkout. The master replies `RootAck` with `matched` and its subtree root; when `matched == true`, `on_root_ack` checks 1-seek `has_any_pending_outbound` and dispatches any remaining unclaimed durable ops immediately. On mismatch the slave walks `DirListRequest` and `DirListResponse` (reading directly from the parent-indexed `CHILDREN` table) and runs a 3-way on `last_synced` and typed `LocalReconcileState` (replaying unsettled steady-state `PendingDelete`/`PendingRename` entries via `WalkAction::ReplayPending` — clearing `RequiresReconciliation` via `clear_journal_reconciliation_for` — instead of resurrecting them, while `TreeAuthority::Restore` pulls central cleanly). A wide directory arrives as more than one `DirListResponse` when one frame would exceed `MAX_DIR_LIST_PAYLOAD` (`MAX_CONTROL_FRAME / 4`).

- Local equals last-synced and master differs: pull.
- Master equals last-synced and local differs: announce.
- Both differ: announce, then expect `TransferResult` (`Accepted` or `Rejected`).
- Name only on the slave: announce create, including when local still equals `last_synced`. That agreement is cleared first. `Master::open` surveys the disk, so an index row for a file that is gone does not keep the roots matched.

Initial populate is the same walk with `last_synced` empty. A directory that exists only on the slave is announced, then the slave sends `DirListRequest` for that path so nested leftover files are in the same session. The slave binary writes those announces on a task that does not own `read_control`, so inbound `SignatureRequest`s can start leftover bulk. File reads for those asks run off the actor and session tasks. `kick` admits the next parked ask from the size stored when the ask was parked, not a redb walk of the parked set. Leftover dir-list pages wait while asks are parked or in flight. Rescan hashing still steps during that fulfill. A second ask for the same path and hash is dropped while that ask is parked or in flight. After the send finishes, master's protocol-driven `reask_idle` (`plan_reask_idle`) prunes dead entries and re-asks pending origin-bytes rows that have no live RAII `ActiveJobGuard`-backed `BulkJobId` streams registered in `BulkApplyTracker` once they exceed one re-ask interval (independent of telemetry), keeping idle re-asks suppressed whenever any concurrent reconstruction job remains live. Every pending row carries a monotonic `PendingGen` separating reused `TransferId`s across disconnects/supersedes: `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership, and unmatched outcomes consult generation-scoped `CompletedTransferCache::lookup_for_gen` (while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`), replying `Failed(UnknownTransfer)` for stale older-generation, cancelled, or unknown transfers. A pull `SignatureRequest` after `TransferResult` (`Rejected`) uses an urgent writer lane (`urgent_tx`) so master copies are not stuck behind the leftover announce flood.

Rescan is a full `stat` walk, not a dirty-subtree walk. `collect_for_rescan` hashes again only when kind, size, or mtime disagree with the index. Mode is not a miss. `LocalEvent::Metadata`, `Rename`, and master `survey_central` reuse cached hashes the same way, whereas `LocalEvent::Changed` (Create/Write watcher events) forces a regular-file rehash on both master and slave, and `DirtyMode::FORCED_SUBTREE` (used by `on_commit_diverged`, all `schedule_rename_rediscovery` fallback paths, deferred post-rename destination verification, and `CasReject` rename-undo restoration on slave, mirrored by `force_subtree` / `note_forced_subtree` in `Master::note_renamed`) propagates forced uncached rehashing and vanished indexed-descendant detection across replaced, renamed, or diverging directory subtrees while preserving the atomic `ProtocolMessage::Rename` fast path (emitting zero extra traffic when unchanged). Synchronous `Slave::rescan()` and `Slave::finish_crawl()` share `drain_crawl_until` (owning one outer `PlannedBatch` across all checkouts and crawl/hash steps via `step_crawl_into` and `drain_hash_jobs_into`, and synchronous `Slave::drain_planned_batch` drains pre-existing `pending_hash` jobs alongside `outer.plan.hash` under one owned `PlannedBatch`), draining pre-existing `pending_hash` jobs before stepping crawls and honoring `Crawl::runnable()` (including `inflight_stat == 0`), while outstanding `Hashing` claims remain authoritative over cached rescan observations via `Crawl::defer_to_hash` across `start_rescan`, `absorb_walked_into` (`step_rescan_into` and `apply_rescan_stats`), `enqueue_hash`, and multi-checkout `finish_rescan_hash` (paired with infallible commit-time `VerifiedHash` / `HashSnapshot` freshness classification via `HashDone::verify_at`, fatal batch-error retirement cleanup, and persistent `UNVERIFIED_HASHES` / `IndexedMeta` cached-hash bypass across future `Metadata`, `rescan`/`adopt_survey` with stale-stat/survey re-checks, reconciliations, renames, reconnects, and restarts) so externally held or racing forced hashes never produce stale cache hits, stale commits, or premature `RootReport`s. The 60 s timer is `recv_timeout` on the notify channel, so a busy tree delays rescan. Rescan `lstat` runs off the actor and session tasks, 64 names at a time, so `read_control` and the hash pump stay live while those stats are in flight. A partial directory is not a delete. A dir-list `Delete` waits until that rescan finishes. The session announces new index rows as stats return, and sends `RootReport` on `SubscribeAck` before the walk finishes so leftover copy can start. Known index rows still reconcile via that `RootReport`. Interval `status` keeps printing. The slave watch thread queues a rescan; the session drains it. The master watch thread surveys `central_root` off-actor (reading a consistent `redb` read snapshot into `CentralWalk::ready` as `SurveyEntry { found, previous }`) and submits confirmed rows to `Actor<Master>` (rejecting stale entries whenever `current != entry.previous.as_ref()`), so inbound applies never block behind the walk.

## Identity and reload

`arborsync keygen --out PATH` writes a 32-byte Ed25519 secret at mode `0600` and prints `hex:` plus 64 hex digits. That pin is what TLS 1.3 SPKI verification authenticates.
`arborsync path` prints the disk row and the index row for one host or canonical path, including `last_synced`, so a missing file can be compared on the master and the slave. It queries a running daemon over `control.sock` (`snapshot=daemon`) or opens the unlocked DB directly when offline (`snapshot=live`).
`master` and `slave` log that pin at startup after they read the secret file.

Config is TOML. `--config` and `ARBORSYNC_CONFIG` pick the file. `ARBORSYNC_LOG_LEVEL` overrides `log_level`. Key material does not go in the environment.

SIGHUP and a watch on the config's parent directory reload live fields: log level, rate limits, ACL rows, extra public keys, checkout add or remove, debounce, rescan interval, status interval, `[tune.hashing].workers`, and slave `[tune.fulfill_parked].inflight`. `listen_addr`, `db_path`, `central_root`, `master_addr`, and key paths need a restart. Changing slave `slave_id` also needs a restart.

A new session with a valid key for an already-connected `slave_id` replaces the old session. The binary `close`s the previous connection and signals the old task. Roster interest switches on the new `Subscribe`.

On `SubscribeReject` the slave records `denied_centrals`, omits those prefixes from the next `subscribe()`, and stays on the same connection when any checkout remains. All denied is hangup. Cleared when checkouts or pins change.

Tightening `allowed_prefixes` drops those checkouts from interest and leaves the connection up. The slave is not told. Later `RootReport`s for those ids come back `not_subscribed`.

## Where the code lives

| Question | Look here |
|---|---|
| Contract | `doc/spec.md` |
| Framing, `ProtocolMessage` | `core/src/protocol.rs`, `core/src/transport/framing.rs` |
| TLS 1.3 mTLS, QUIC/TCP (`yamux`), attempt limiter | `core/src/transport/{mod,tls,tcp}.rs` |
| Pure protocol decision rules | `core/src/rules.rs` |
| TOML and reload plan | `core/src/config.rs` |
| Hop knobs | `core/src/tune.rs` |
| Off-actor hash jobs & `VerifiedHash` / `HashSnapshot` freshness | `core/src/hashing.rs`, `core/src/meta.rs` |
| Canonical paths, reserved names, overlap | `core/src/path.rs` |
| `FileNode` and `DirNode` | `core/src/merkle.rs`, `core/src/hash.rs` |
| Stat, normalized `FileMetadata` payloads, hash, skip devices | `core/src/meta.rs` |
| Atomic leaf/subtree commits & `recompute_all` | `core/src/index.rs` |
| redb tables (15 persistent incl. `unverified_hashes`, `pending_outbound` `ASPO` v5 with inseparable `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)`, separated `JournalPosition` / `OperationId::{Positioned, Legacy(LegacyOperationId)}` + transactional `JournalInvariant` payload-immutability & watermark checks + persisted `retried: bool` + `ImmutableRenamePayload` + `SubtreeFallback::{Complete, RequiresReconciliation}` + `JournalSettlement` / `RetryOutcome`, `pending_outbound_seq` `0x00`/`0x01`/`0x02` secondary index for O(log N) zero-decode `CheckoutWatermark`, 1-seek `has_any_pending_outbound`, zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap`, & targeted `collect_overlapping_pending_outbound`, `committed_operations` `ASCO` v3 with `0x00` positioned + `0x03` legacy keys and `legacy_ops_settled` watermark reclamation, and `outbound_op_seq` in `schema_meta` + transaction-local `_migration_dirty_dirs_tmp` deleted before commit), strict `decode_bincode`, `IndexedMeta` lookup, policy-bound `VerificationReceipt`s, O(1) startup markers, bounded-batch O(`MIGRATION_BATCH_SIZE`)-RAM v2 -> v3 migration, & self-healing rescan fallback | `core/src/storage.rs` |
| CAS, watermark-reclaimed idempotent `OperationId` replay ledger (`ASCO` v3 + `OpWatermark` / `CheckoutRef` with `legacy_ops_settled`), fan-out, roster, off-actor seal verify, `MasterStep` | `core/src/master/` |
| Consolidated `OperationRegistry` (`operations.rs`, incl. `JournalKey { checkout_id, op_id }` → `JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { path }, RequiresReconciliation}`, scoped `clear_journal_recovery_blocks_for(checkout_id, prefix)` & `clear_journal_reconciliation_for`, executable `FailureDisposition::{AwaitSubscription, AwaitRecovery, RetireAndReconcile, DeferForReconciliation}`, `ClaimHandle::{Full, DeleteRetryTransfer}` + `rollback_claim_handle`, `clear_session()` preserving `rename_hints`, `InboundMeta` RAII `MetaJobGuard` O(dropped) retirement queue + persistent `needs_pump` + strictly observational `take_status()`), unified journal-backed outbound admission (`OutboundIntent`, `admit_outbound_intent_into`, `admit_durable_journal_intent_into`, `DirtyMode::FORCED_SUBTREE`, `StagedAnnounce` index/notify split, `schedule_rename_rediscovery`), `CheckoutFs` confined observations (`inspect_target` → `meta::TargetState` + `on_obstructed_target`, `inspect_for_hash` → `meta::Inspected::Obstructed(CanonicalPath)`), `publish_retry_batch`, `Crawl::defer_to_hash`, unified `on_commit_diverged` & `drain_crawl_until`, apply, walk, `SlaveStep` | `core/src/slave/` |
| Recovery types & local control socket | `core/src/recovery.rs`, `core/src/control.rs` |
| Streaming `BulkStage`, 4-stage apply tx (`commit_with` + `CommitPostcondition` / `verify_postcondition`), 3-bucket recovery, isolate-first rollback, sidecar | `core/src/apply/` (`mod`, `transaction`, `displacement`, `recovery`, `rollback`, `staging`, `filesystem`, `sidecar`) |
| Pending bulk tracker (`BulkApplyTracker` ordered prefix indexes, `PendingGen` + RAII `ActiveJobGuard` per-job ownership, generation-scoped `CompletedTransferCache`, & `settle_matching`) | `core/src/bulk_tracker.rs` |
| `copia` signature, streaming `FulfillJob`, patch | `core/src/transfer.rs` |
| Status ledger (`idle`/`busy`/`stuck`/`failed`) | `core/src/status.rs` |
| Single-owner actor & shared daemon shell | `src/actor.rs`, `src/daemon.rs` |
| Accept, watch, SIGHUP, CLI subcommands | `src/master.rs`, `src/slave.rs`, `src/reload.rs`, `src/watch.rs`, `src/recover.rs`, `src/path_dump.rs` |
| Watch kinds to `LocalEvent` | `core/src/watch.rs` |
| Live adversarial chaos proof suite | `core/tests/chaos_proof.rs` |

Tests construct `Master` and `Slave` over `RedbStorage::in_memory()` (or on-disk tempfiles) and drive `Master::handle` / `Master::step_session` and `Slave::handle` / `Slave::step` directly, executing the exact same transition paths as the daemons. Live transport tests in `core/tests/transport.rs` and `tests/sync.rs` cover both QUIC/UDP and TCP (`tokio-rustls` + `yamux`).

## Status

`spec.md` §16 items 1 through 8 are built. `[tune.hashing]` and slave `[tune.fulfill_parked]` apply on SIGHUP. Reconnect backoff is 1 s, doubling, cap 60 s. `flake.nix` and `nix/module.nix` expose `services.arborsync.master` so NixOS can run that same `arborsync master` binary. There is no NixOS option for the tune tables.

`core/tests/scenarios.rs` covers the §16.8 cases through `handle` and `note_local` on `RedbStorage::in_memory()`. `core/tests/chaos_proof.rs` drives real production `Master` and `Slave` engines on real filesystems and `redb` across 30 deterministic adversarial schedules (verifying ACL confinement, Merkle/disk consistency, zero silent data loss, concurrent conflicts/recovery/crash-restart, and bounded quiescent convergence). `src/watch.rs` starts a real `notify-debouncer-full` thread. `tests/sync.rs` starts master and slave over QUIC and TCP and asserts post-connect sync.

`arborsync-fuzz` is a separate workspace binary that starts isolated `arborsync master` and `arborsync slave` processes under a temp directory. A connected master's `status` line stayed `health=busy` on every sampled second while rescan windows and root-report windows alternated (`pending=0` on those lines), while the slave line reached `health=idle`. See [fuzzing.md](fuzzing.md).

A directory create that lands while children are already on disk walks those children into the same `HashPlan`. Seed 8 (`--steps 16 --slaves 1`) and the shrunk seed 6 `nested/z` artifact exit 0.

## What to read next

| If you need | Open |
|---|---|
| The contract | [`spec.md`](spec.md) |
| Checkout, ACL, Subscribe | [`subscriptions.md`](subscriptions.md) |
| Node encodings and the walk | [`building-updating-merkle-trees.md`](building-updating-merkle-trees.md) |
| Stat, mode, symlinks | [`collecting-metadata.md`](collecting-metadata.md) |
| redb tables and batches | [`indexing.md`](indexing.md) |
| Watcher and rescan | [`filesystem-scanning-watching.md`](filesystem-scanning-watching.md) |
| CAS, sidecar, `copia` | [`applying-updates.md`](applying-updates.md) |
| Fan-out and reconcile triggers | [`pushing-updates.md`](pushing-updates.md) |
| Frames, TLS 1.3 mTLS, QUIC/TCP streams | [`quic-transport.md`](quic-transport.md) |
| TOML, reload, env | [`configuration.md`](configuration.md) |
| Recover or restore a prefix | [`restoring.md`](restoring.md) |
| Run a private campaign | [`fuzzing.md`](fuzzing.md) |
