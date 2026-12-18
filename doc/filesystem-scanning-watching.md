# Filesystem Scanning and Watching

Normative source: `spec.md` §7.

## Watcher

- File watches use `notify` 8 + `notify-debouncer-full` 0.5, recursive.
- Config reload also uses `notify-debouncer-full` 0.5 (non-recursive) on the config parent directory, ignoring `Access` events so reading the config does not self-trigger.
- Debounce default 200 ms (config `watcher_debounce_ms`, allowed 200–500).
- Master: one watch on `central_root`.
- Slave: one watch per checkout `local`.
- Events under `.arborsync-tmp` and `.arborsync-conflicts` still fire. Core drops them when the path's first component after the watch root is a reserved name.

`notify-debouncer-full` keeps event kinds and pairs `RenameMode::From` with `RenameMode::To` in one debounce window when both paths are present. The binary maps `notify::Event` to `WatchEvent` at the process edge. Core `to_local_events` turns those into `LocalEvent`. Core does not import notify.

A `need_rescan()` event runs the existing rescan path. It is not mapped as a file event.

## Event mapping

| `WatchKind` | `LocalEvent` |
|---|---|
| Create or Write | `Changed` if the path is inside the watch |
| Metadata | `Metadata` if the path is inside the watch |
| Remove | `Removed` if the path is inside the watch |
| Rename with both paths canonical | `Renamed { from, to }` |
| Rename with only `from` | `Removed` |
| Rename with only `to` | `Changed(to)` |
| Path outside the watch | dropped |

| What is on disk | Action |
|---|---|
| File or symlink present after Create or Write | `LocalEvent::Changed` forces a regular-file rehash on both master and slave (catching same-size/same-mtime rewrites); symlinks always re-read target; index, announce if `FileNode != last_synced` (slave) or meta changed (master) |
| Metadata (chmod or mtime) | `LocalEvent::Metadata` reuses cached regular-file hash when kind, size, and mtime match (`collect_for_rescan`), then the same announce rule |
| Directory present | index, recompute ancestors, no bulk |
| Remove, path still present | same as a write. `git checkout` unlinks and recreates inside one debounce window. Deleting from the event alone accepts on the master, rejects (`TransferResult::Rejected`) the new bytes with no current file, and the slave sidecars then removes the live file |
| Path gone after stat | `note_removed`. Announce `Delete` if an index row exists |
| Same-window same-checkout rename | one `ProtocolMessage::Rename`. Apply is `fs::rename` plus index update. Debounced watcher batches ingest atomically into the slave outbound scheduler (`core/src/slave/outbound.rs`), backed by `Slave`'s single authoritative `OperationRegistry` (`core/src/slave/operations.rs`), which separates dirty-path observation (`dirty` top-down set + `rename_hints`) from in-flight hierarchical locks (`CheckoutLockTrie`: `Point` lock for directory announces so children pipeline; `Subtree` lock for files, symlinks, background hashes, inbound applies/pulls, deletes, and renames). All 9 in-flight `ClaimOp` kinds (`Hashing`, `Staged`, `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundTransfer`, `InboundPull`) live in `OperationRegistry` with ID-only secondary indexes and strict 6×3 `settle_transfer_scoped` validation across `(id, checkout_id, path, outcome, expected_node)`. `pump_outbound` drains unblocked rename hints first, then dirty paths shallowest-depth-first, so recreating `from` right after `mv dir dir.bak && mkdir -p dir/...` or editing/deleting/renaming a file while an announce or hash is in flight waits cleanly for `TransferResult` (`Accepted`/`Rejected`/`Failed`) or local terminal settlement instead of emitting a stale basis |
| Unpaired or cross-checkout rename | `Removed` plus `Changed`, which is Delete plus Create |

`last_synced` absent and the file exists: treat as create (leftover local file, or first run).

## Echo

There is no time-based `inflight` suppression table. Applied writes update disk and index atomically (on both master and slave), so subsequent watcher events matching the indexed `FileMetadata` (kind, size, mtime, mode, content hash) are idempotent no-ops while immediate real edits (such as a `chmod` or write right after apply) are never swallowed. Asynchronous off-actor hashes carry a per-path monotonic generation (`active_hash_gen`) bumped on every apply, delete, rename, or newer local event so delayed stale hash completions are discarded.

Never announce when `FileNode(local) == last_synced`.

## Rescan

The interval is `recv_timeout` on the notify channel (default 60 s). A busy tree postpones rescan.

1. Full `stat` walk of `central_root` or the checkout `local` (`collecting-metadata.md`). Not "changed subtrees only." The master watch thread surveys `central_root` off-actor (reading a consistent `redb` read snapshot) and submits confirmed rows to `Actor<Master>` for commit.
2. Compare to the index: missing on disk → local delete; missing in index → local create; size/mtime/kind differ → treat as write. A master path is deleted only when a stat taken inside the actor commit still says it is gone. A surveyed row is written only when that later stat still matches.
3. Slave hashes again only when size, mtime, or kind disagree with the stored row (`collect_for_rescan`). Mode is not a miss. Master `survey_central` / `survey_central_handle` (`rescan_off_lock`, sharing the pinned `meta::RootHandle` opened at `Master::open`) also uses `collect_for_rescan`, and slave `RescanWalk` / `RescanStat` share each checkout's pinned `meta::RootHandle` via `RootedFs::at_handle`. Every `RootedFs` observation runs `ensure_live_root()`, and `Slave::apply_rescan_stats`, `step_rescan_into`, `publish_planned_batch` Phase 1, and `Master::adopt_survey` validate live-root identity + `RootHandle::same_root` and abort detached rescans without committing or announcing.
4. Rescan `lstat` runs off the actor and session tasks, 64 names at a time, so `status`, `read_control`, and the hash pump stay live while those stats are in flight. A partial directory is not a delete. A path missing from the walk is deleted only when a later stat returns not found. A dir-list `Delete` waits until that rescan finishes. A name that is new or changed in the index is `FileAnnounce`d when its stat returns. The slave holds hashed announces until 64 are ready or hashing workers are idle, then one `commit_leaves` writes them. `SubscribeAck` starts a rescan and sends the current `RootReport` before the walk finishes, so leftover `DirList*` can start immediately on rows already in the index (directory hashes stay atomically consistent via the `CHILDREN` table). Known index rows still reconcile via that `RootReport`. Leftover pages take the next turn when both a rescan and a page are queued. When the walk ends, one `commit_leaves` batch writes deletes and leftover diffs, and a `RootReport` (`spec.md` §10) pulls missed remote changes. `Slave::rescan` still drains the walk for tests. The watch thread only queues a rescan; the session drains it. An announce whose index row already matches disk skips redundant index writes. A `DirListRequest` records the checkout's `Accepted` (`TransferResult`) count; `apply_dir_child` suppresses `AnnounceDelete` on that page when the count has moved since the request, and later requests record their own counts without clearing older pages.

Rescan exists because inotify/kqueue/NFS drop events. It cannot know dirty subtrees without walking.

## Recovery vs watching

Watching is the fast path. Correctness is reconcile:

- Slave `RootReport` ↔ master `RootAck`.
- Walk `DirList*` on mismatch. Continue with `DirListRequest.after` while `more` is true.
- 3-way with `last_synced`. A name only on the slave is announced, including when local still equals `last_synced`.

Triggers: after each rescan, after `SubscribeAck`, after reconnect. Not “after every batch of FS events” (that is the announce fast path).

## Watcher death

If the watch handle dies (unmount, overflow): log, drop the handle, rescan immediately, re-arm the watch. The daemon does not exit. Overflow is why rescan exists. If re-arm fails again immediately, sleep one second before the next attempt so a broken watch cannot spin the CPU.

## Integration

- Index writes: `indexing.md` batches.
- Ancestor `DirNode` updates: `building-updating-merkle-trees.md`.
- Announce / apply: `pushing-updates.md`, `applying-updates.md`.
- Conflicts: never based on mtime.
