# Applying Updates

Normative source: `spec.md` §8 and §9.

## Incoming messages

On the control stream: `FileAnnounce`, `Delete`, `Rename`, `TransferResult` (`Accepted` / `Rejected` / `Failed`).  
On a bulk stream: `BulkHeader` plus raw whole-file bytes, symlink target bytes, or a `copia` delta.

`MerkleUpdate` with a proof is not a message. Path translation uses the message’s `checkout_id` + canonical `path` → `local.join(relative(central, path))`. Reject if the resolved path is outside that checkout’s `local`. Directories: apply mkdir / rmdir only, no bulk. Symlinks: bulk body is the target.

## CAS table (slave receiving from master)

Master is the replica of record. Pure zero-I/O conflict decisions live in `core/src/rules.rs` (`decide_cas`, `decide_incoming`, `decide_master_won_delete`, `decide_rename`, `should_retry_dir_mtime_cas`) and are executed directly by production `Master` and `Slave`. Live path converges to the committed version. `basis` is the pre-change `FileNode` (or `None` for create). `new` is the incoming `FileMetadata`.

| Local | Action |
|---|---|
| absent and create (`basis` is `None`) | apply `new` |
| `FileNode(local) == basis` | apply `new` |
| `FileNode(local) == FileNode(new)` | no-op; set `last_synced` |
| `content_hash` differs from `new` | sidecar local bytes; apply `new` |
| `content_hash` matches, meta differs | apply meta (mode, mtime); no sidecar |
| absent and `basis` is `Some` (we never had it, or already deleted) | apply `new` (create) |

After a successful apply: write `meta`, recompute ancestor `DirNode`s, and set `last_synced = FileNode(new)`. Because disk and index update atomically, subsequent matching watcher echoes are idempotent no-ops (`spec.md` §7).

## CAS table (master receiving from slave)

Steady-state CAS writes and online recovery writes share one unified `WriteAuthority` (`SteadyCas` | `Recovery`) pipeline on master. Under `SteadyCas`, accept iff:

- create (`basis` is `None`) and the path is absent, or
- `FileNode(current) == basis`.

Then atomic-write `central_root`, update the global index, reply `TransferResult` (`Accepted`), and fan out (`pushing-updates.md`) to every interested checkout except the announcing `(slave_id, checkout_id)`.

Otherwise `TransferResult` (`Rejected(current)`). The announcing slave sidecars its local bytes if `content_hash` differs, then pulls `current` (or deletes if `current` is `None`). For directory deletes and renames whose rejection reflects only directory `mtime` drift (same mode, still a directory), `rules::should_retry_dir_mtime_cas` allows at most one retry against master's current directory `FileNode`. A rejected rename moves the entry back to `from` first and, when the restored entry is a directory or regular file kept at `from` (rejected at `to`, or rejected at `from` with a directory winner), schedules `DirtyMode::FORCED_SUBTREE` on `from` so any same-stat edits or vanished descendants that moved back are reconciled (while recreated-path preservation on `from` likewise schedules `DirtyMode::FORCED_SUBTREE`). If that move fails, the sidecar, delete, and pull use the path that still has the bytes. Non-CAS terminal failures return `TransferResult` (`Failed(TransferFailure)`).

Meta-only mismatch (same `content_hash`, different `FileNode`): no sidecar; the loser adopts winner metadata.

A kind change with `FileNode(current) == basis` is Accept. The master deletes the old kind, then creates the new kind, in that one accept.

## Sidecar

```
{local}/.arborsync-conflicts/{canonical-relative}--{first 16 hex chars of local content_hash}
```

Create parent directories as needed. Overwrite that exact sidecar name if it already exists (same losing content). Do **not** write `file.conflict-DATE.ext` next to the live file. The reserved directory is not watched, not indexed, not synced. Conflict copies therefore cannot fan out.

No `conflict_resolution` knob, no `max_conflict_files_per_dir`, no `max_update_age_seconds`.

## Atomic write

1. Ensure parent dirs exist. A directory announce sets `mode & 0o7777` on every directory that create creates. Parent dirs created only to hold a file or symlink use `0o755` after create. When updating or removing entries inside read-only directories, permission widening is symlink-safe (`fchmodat`/`fstatat` with `AT_SYMLINK_NOFOLLOW`, and on Linux `O_PATH | O_NOFOLLOW | O_DIRECTORY` + `/proc/self/fd/<fd>` chmod for zero-TOCTOU widening) and restores original directory modes afterward.
2. Stage bytes off the actor thread (`ApplyBulkJob` → `BulkStage` → `VerifiedContent`):
   - Whole files stream directly into `{root}/.arborsync-tmp/{unique}` (same filesystem) one chunk at a time while computing incremental `BLAKE3` without a post-fsync re-read.
   - Small symlinks (`<= 8 KiB`) verify inline in RAM without creating a throwaway temp file, then call `symlink` after removing the previous name.
   - Deltas (capped at `MAX_DELTA_BYTES = 16 MiB`) snapshot the live basis into `.arborsync-tmp`, stage the delta file, and patch onto a fresh temp file.
3. Verify `BLAKE3` matches `new.content_hash` and `fsync` the temp file to produce `VerifiedContent` (unhashed bytes cannot reach the live tree). Mismatch: drop temp file, send `SignatureRequest` with empty signature (whole-file retry) once; still wrong → log, keep the previous live file, leave `last_synced` unchanged.
4. Set temp mode (`mode & 0o7777`) and mtime (`filetime`, announced `mtime_ns`).
5. Publish via kind-typed `PreparedEntry` inputs (`DirMetadata`, `RegularFileMetadata`, `SymlinkMetadata` paired with `FileSource`/`SymlinkSource`) and typed 4-stage conditional filesystem transactions (`PreparedMutation` → `AppliedMutation` → `ValidatedMutation` → `CommittedMutation`) in `core/src/apply/` (`mod`, `transaction`, `displacement`, `recovery`, `rollback`, `staging`, `filesystem`, `sidecar`). Staged directories use `(mode & 0o7777) | 0o700` so owner-writable directories already carry their final permission bits before swap/rename while read-only directories preserve owner `rwx` for cross-parent rename/exchange until `finish_applied` sets their final mode and mtime. Temporary and recovery state is split into **three disjoint buckets**:
   - **Bucket A** (`.arborsync-tmp/*` excluding `displaced/` and `retained/`): disposable staging and post-commit trash, unconditionally wiped on startup.
   - **Bucket B** (`.arborsync-tmp/displaced/`): active pending displacements and rollback target isolation (`DisplacedDisposition::RollbackCheck`) paired with durably `fsync`ed v2 `.record` manifests (`mutation_id`, `staged_ino`, `staged_meta`, `expected_previous`, and `disposition`), with parent directories `fsync`ed before mutating the live tree.
   - **Bucket C** (`.arborsync-tmp/retained/` on Master, `.arborsync-conflicts/` on Slave): durably quarantined conflicts that startup cleanup never deletes and startup recovery never auto-restores into the live tree (preventing retained conflicts from resurrecting subsequently deleted live files).
6. Commit the index batch via `ValidatedMutation::commit_with`, which encodes the `redb` commit boundary in the type system AND centrally enforces an explicit `CommitPostcondition` decoupled from `RollbackPlan` (`verify_postcondition`) before invoking `db_commit`: callers pre-collect ancestor observations and delete-fanout snapshots before calling `commit_with`; `verify_postcondition` verifies `LeafInstalled` (`(dev, ino)`, `EntryKind`, `ctime`/`nlink` change indicators, plus coarse-window verified content fallback for same-stat in-place overwrites), `DirInstalled` (exact permission bits `mode & 0o7777`), `Absent`, `RootEmpty`, or two-endpoint `Renamed` (`from` absent and `to` intact), returning `CommitOutcome::Diverged` after safe rollback if disk changed concurrently (never mutating `redb`). Otherwise the batch atomically commits `META`, `CHILDREN`, `DIR_NODES`, `LAST_SYNCED`, and `COMMITTED_MUTATIONS` (recording `MutationId`), and post-commit bookkeeping (including bumping `active_hash_gen`, updating recovery `last_observed`, and fan-out) is strictly infallible with post-commit rollback unrepresentable. On pre-commit validation, sidecar, or `redb` commit failure, rollback runs **isolate-first, validate-second** verification: `TargetIdentity` captures `(dev, ino, kind)` plus expected `ExpectedEntry` (verified metadata + content hash), classifies obstructed non-directory or symlink ancestors top-down via `lstat` (`TargetSlotState`) as conflicts without ever following symlink ancestors, isolates the live target out of the live namespace into Bucket B (`DisplacedDisposition::RollbackCheck`) or via atomic exchange first, and validates the isolated entry (`observe_path_once_stable` / empty-dir check) before discarding it — detecting in-place writes to the same inode and preserving both versions (`RollbackError::TargetChanged`, quarantining displaced entries into Bucket C) if an external writer intervened. Only `CommittedMutation` authorizes reclaiming (`reclaim_with_store`) or detaching (`into_trash_path_with_store`) the displaced entry and pruning `MutationId` from `COMMITTED_MUTATIONS`.

Never patch in place. On crash recovery (`recover_and_wipe_tmp_with_store` / `prepare_root_with_store`), every step is idempotent and crash-restartable, resolving Bucket B (`.arborsync-tmp/displaced/*.record`) before wiping Bucket A (and never deleting or auto-restoring Bucket C), then rescan + reconcile align `last_synced`:

1. **Partial quarantine cleanup**: if `.entry` was already moved to Bucket C (`retained/`) before a crash removed its `.record`, finish `.info` metadata if missing and delete `.record` without touching the live tree.
2. **Index committed** (`mutation_id` present in `COMMITTED_MUTATIONS`): reclaim `.entry` + `.record` and prune `mutation_id` without resurrecting committed deletes or writing spurious sidecars.
3. **Verified uncommitted staging / rollback check**: Bucket B entries are **never** discarded on `(dev, ino)` alone — discard `.entry` + `.record` only when `(dev, ino)` matches `staged_ino` **and** verified content+metadata (`observe_path_once_stable`, or empty dir with strict exact mode `eff_mode == (staged_meta.mode() & 0o7777)` in `staged_matches_isolated`, with no `0o700` wildcard) matches `staged_meta`.
4. **Uncommitted `RollbackCheck` (modified target)**: if a rollback-isolated live entry did not match `staged_meta`, classify the live slot top-down via `lstat` (`TargetSlotState`) without following symlink ancestors; restore via `rename_noreplace` if unobstructed and absent, or quarantine into Bucket C if occupied or obstructed by a non-directory or symlink ancestor.
5. **Uncommitted `PreserveAsConflict` / `RestoreIfMissing`**: slave rescues into `.arborsync-conflicts/` (Bucket C, preserving non-UTF-8 child names via raw-byte-escaped paths) and deletes `.record`; master classifies the live slot top-down via `lstat` (`TargetSlotState`) — quarantining into Bucket C if an ancestor is obstructed by a non-directory or symlink (preserving the replacement without ever following symlink ancestors), restoring via `rename_noreplace` when absent, or atomically swapping back **only** when v2 `mutation_id` + `staged_ino` + verified `staged_meta` (including exact directory permission mode `eff_mode == (staged_meta.mode() & 0o7777)` with no `0o700` wildcard) prove `target` still holds the unmodified uncommitted staged entry (re-verifying the swapped-out entry and conservatively quarantining to Bucket C on any mode mismatch, race, or legacy v1 ambiguity).
6. **Corrupt / orphaned / missing `.entry`**: leave untouched in Bucket B (`displaced/`), do not remove `displaced/`, and log a warning.

Directory create / reconcile: apply uses kind-typed `PreparedEntry::Dir(DirMetadata)` through `PreparedMutation`, setting `mode & 0o7777` and mtime before indexing. During reconcile (`ensure_local_dir`), the slave never calls symlink-following `create_dir_all`: it preserves existing real local directories (indexing their live metadata without creating conflicts) and routes non-directory occupants (such as symlinks or regular files) through conflict-preserving displacement into `.arborsync-conflicts/`. Centrally, `ValidatedMutation::commit_with` enforces explicit `CommitPostcondition` verification (`verify_postcondition`, decoupled from `RollbackPlan`) across every create, replace, metadata update, delete, root wipe, and rename path before invoking the database transaction — proving `LeafInstalled` (including `ctime`/`nlink` and coarse-window verified content fallback), `DirInstalled` (exact permission bits), `Absent`, `RootEmpty`, or two-endpoint `Renamed`, passing `InstalledObservation` into the commit callback, or rolling back safely and returning `CommitOutcome::Diverged` (skipping DB commit, preserving concurrent replacements, and quarantining displaced entries). All 6 slave commit paths route `CommitOutcome::Diverged` through unified `Slave::on_commit_diverged`, which invalidates in-flight hash prefixes (`invalidate_hash_prefix`), marks `DirtyMode::FORCED_SUBTREE` (`force_rehash = true`, `force_subtree = true`, propagating forced uncached rehashing AND vanished indexed-descendant discovery via `index::list_children` down the entire diverging directory subtree even when live stat matches the prior row), and clears the checkout's convergence cache (delete divergence additionally clears stale index and `last_synced` rows before forced re-observation, `ensure_local_dir` omits `DirListRequest` on divergence, `WalkAction::DropLocal` pumps outbound immediately, `StagedAnnounce` decouples local `redb` index repair via `update_index` from master notification via `notify_master` so local reverts back to `last_synced` repair stale local rows without redundant announces and re-pump descendants blocked by transient `Staged` claims, synchronous `Slave::rescan()` / `Slave::finish_crawl()` share `drain_crawl_until` to drain queued `pending_hash` jobs before stepping crawls, and outstanding `Hashing` claims stay authoritative over cached rescan observations via `Crawl::defer_to_hash` across `start_rescan`, `absorb_walked`, `enqueue_hash`, and multi-checkout `finish_rescan_hash` so externally held forced hashes never produce premature `RootReport`s). `PermissionDenied` on mode or mtime is a warn; the directory stays and apply continues, while a missing parent or create failure fails the apply.  
Directory delete: children first (index prefix delete + FS remove), then `remove_dir`. Files and symlinks use `remove_file`.  
File delete: `remove_file` after the CAS check.

Type change deletes the old kind, then creates the new kind, in one master accept. The wire message is one `FileAnnounce` with `basis = FileNode(previous)`. Slaves apply the same pair in order. Reconcile Pull on the slave can still `remove_path` then mkdir.

## Content transfer

Recipient-driven (`spec.md` §9). After the slave (or master) **decides it will apply** `want_hash`:

1. If no local basis, basis size `< 4 KiB` (`MIN_DELTA_BASIS`), basis size `> MAX_DELTA_BASIS`, kind is symlink, or `encode_control` of the `SignatureRequest` would exceed 1 MiB: `SignatureRequest` with empty `signature` → sender prepares a streaming `FulfillJob` → `PreparedFulfill::Bulk` (`BulkEncoding::Whole`, streaming regular files directly from an open `O_NOFOLLOW | O_NONBLOCK` descriptor in 256 KiB chunks via `BulkSource::File`). A `SignatureRequest` for a directory or a fulfill that cannot send bytes (missing file, hash mismatch, or non-regular entry) replies `TransferResult` (`Failed(TransferFailure::MissingHash)`), and live no-op matches reply `Failed(TransferFailure::KeepLive)`.
2. Else: `copia` signature streamed from the live file → sender produces `BulkEncoding::Delta` (when smaller than the whole file and `<= MAX_DELTA_BYTES = 16 MiB`, else falls back to streaming `Whole`) → receiver snapshots the basis into `.arborsync-tmp`, patches the delta onto a fresh temp file, and verifies `BLAKE3`.
3. Sender that does not have `want_hash` replies `TransferResult` (`Failed(TransferFailure::MissingHash)`) and the recipient waits for the next reconcile.
4. Each `PendingEntry` in `BulkApplyTracker` carries a monotonic non-zero `PendingGen` (separating reused `TransferId`s across disconnects, reconnects, or supersedes) and tracks per-job `BulkJobId` active-stream registrations paired with weak liveness tokens (`Weak<()>`), issuing an RAII `ActiveJobGuard` to `ApplyBulkJob` (only after `ApplyBulkJob::prepare` succeeds) and moving it into `ApplyBulkOutcome` so dropping a job or outcome on error, cancellation, or panic immediately releases its active registration (while `Master::apply_bulk`, `Slave::apply_bulk`, and `receive_bulk_stream` also eagerly call `cancel_apply_job`; key-only cancellation is removed). `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership alongside `(transfer_id, checkout_id, path, want_hash)` before branching on `Ready` vs `Failed`: `Retry` removes only that outcome's `BulkJobId` and prunes dead entries (leaving live overlapping jobs registered), terminal `Commit` / `Failed` atomically remove the pending entry and all its active jobs, and unmatched outcomes (including cancelled jobs or stale pre-disconnect/superseded reconstructions) consult generation-scoped `CompletedTransferCache::lookup_for_gen` (while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`) — replaying the recorded terminal outcome only on an exact match, while stale older-generation, unknown, superseded, or invalidated transfers always fail with `TransferResult` (`Failed(TransferFailure::UnknownTransfer)`) rather than touching a live transfer or guessing completion from live disk byte equality.

Do not compute a delta against a remembered remote snapshot. Do not put bodies in bincode.

## Delete and rename

**Delete** applies only if local `FileNode == basis` (or `== last_synced`). Otherwise the slave sidecars local bytes if `content_hash` differs from the last-synced content, then deletes. A meta-only FileNode miss writes no sidecar. If local is already absent: no-op, clear `last_synced`. Dirs never sidecar on delete.

Master deletes use **atomic delete-before-reclaim**: steady-state empty directory deletes use kernel-atomic `rmdir` (returning `Rejected` if non-empty), while regular file/symlink deletes and force-removes displace the live path into `{central_root}/.arborsync-tmp/displaced/` with a durable v2 `.record` manifest (`MutationId`) and fsync its parent directory before committing the index alongside `COMMITTED_MUTATIONS` (if index commit fails, isolate-first `TargetIdentity`-verified rollback restores the displaced entry without clobbering concurrent writes). Once committed, `CommittedMutation::into_trash_path_with_store` moves the entry into disposable `.arborsync-tmp/trash-*`, deletes the `.record`, and prunes `MutationId` from `COMMITTED_MUTATIONS`, returning `MasterStep::ReclaimTrash { reply, trash }` so the daemon recursively removes it off-actor via `remove_trash`. Because the live path is already gone before `TransferResult` (`Accepted`) and the committed `MutationId` is durable in `redb`, unrelated and overlapping operations proceed immediately without a wipe barrier, and a crash before background cleanup cannot resurrect the deleted path.

**Rename** applies when `from` and `to` land in the same debounce window and the same checkout. The host path moves with `fs::rename`. Parent directories of `to` are created. Mode and mtime come from `to_new` (`filetime`, symlink times for symlinks). Children of a directory move with the rename, and `index::rename_subtree` atomically remaps `from` and all indexed descendants (including `last_synced` and dirty `DIR_NODES`) to `to` in a single `redb` write batch.

Master CAS accepts the delete of `from` (`FileNode == from_basis`) and the create of `to` (`to` absent, with no non-directory ancestor). A miss on `from` is `TransferResult` (`Rejected` on `from`). A live `to` is `TransferResult` (`Rejected` on `to`). Success replies `TransferResult` (`Accepted` with `None` on `from` and `Some(...)` on `to`). Fan-out follows `rules::route_rename_fanout`: `Rename` when both paths sit strictly inside the checkout, `DeleteFrom` when the source leaves or encloses the checkout (emitting bottom-up strict descendant deletes so the checkout root itself is never deleted), `AnnounceTo` when the destination enters or encloses the checkout (emitting top-down creates), and `Skip` otherwise. Delete fan-out similarly follows `rules::route_delete_fanout`.

Slave apply uses `RenameAction`. `from` absent and `to` already matching `to_new` is `NoopRefresh`. Both absent is `CreateAtTo`. Matching `from_basis` or `last_synced` is `Apply`. Divergent file content sidecars `from`, then renames live. A destination whose `content_hash` differs from `to_new` is sidecared before that rename. After apply, `last_synced` on `from` is cleared and `last_synced` on `to` becomes `FileNode(to_new)`. All rename rediscovery and fallback paths on both slave (`schedule_rename_rediscovery` → `DirtyMode::FORCED_SUBTREE`) and master (`rediscover_rename_paths` → `note_forced_subtree` / `force_subtree`) propagate forced uncached rehashing and vanished indexed-descendant detection down replaced directory subtrees (covering reserved/overlapping endpoints, non-steady mode, unindexed sources, absent destinations, content/directory mismatches, and recreated sources). Successful indexed directory and regular-file renames likewise keep the atomic `ProtocolMessage::Rename` fast path while independently scheduling forced destination reconciliation (`DirtyMode::FORCED_SUBTREE` deferred behind the `Rename` `Subtree` claim until settlement on slave, plus restored `from` reconciliation on `CasReject` rename undo, and `note_forced_subtree` on master), emitting zero extra traffic when unchanged while catching same-stat edits and vanished descendants.

Unpaired or cross-checkout rename stays Delete plus Create (`filesystem-scanning-watching.md`).

Master `publish` writes the new live file. It does not write a sidecar. Spec §8 reserves the sidecar for the loser.

## Echo

There is no time-based `inflight` suppression table. Applied writes update disk and index atomically (including mode and mtime), so subsequent watcher events matching the indexed `FileMetadata` are idempotent no-ops while immediate real edits (such as a `chmod` or write right after apply) are never swallowed. Asynchronous off-actor hashes carry both a per-path monotonic generation (`active_hash_gen`, bumped on every apply, delete, rename, or newer local event) and a `HashSnapshot` verified against live disk at commit time (`HashDone::is_fresh_for_file`) so delayed, stale, or torn hashes are discarded and re-queued via forced subtree verification instead of committing stale bytes.

## Same-slave overlap

Fan-out is per `checkout_id`. The originating checkout does not re-apply. A second checkout on the same slave whose `central` covers the path receives a normal `FileAnnounce` and runs this document independently (its own `last_synced` and sidecar).

## Failures

- Permission denied / disk full / file busy: log, skip that path, do not advance `last_synced`. Next reconcile retries.
- Path length / invalid name on this OS: log, skip.
- Partial success across a batch of files is allowed; each path is independent except rename’s two paths.
