# Building and Updating Path Merkle Trees

Normative source: `spec.md` §5 and §10. This document is the procedure for those sections.

## Role

ArborSync compares **directory hashes**, not inclusion proofs over a flat leaf list. Each index (the master’s global tree, and one tree per slave checkout) is a path-addressed tree: a directory’s hash is BLAKE3 of its sorted children; a file or symlink’s hash is a `FileNode` over content and metadata. The path is the walk from `/`, not a field inside the leaf.

Do not use `rs_merkle`. That crate’s proofs cannot enumerate a set difference, and its leaf indices move on insert or delete.

## Node encodings

These byte layouts are part of the on-disk and on-the-wire contract. Change them only with an `Envelope.version` bump and a rebuild of every index.

**Kinds:** `File = 1`, `Dir = 2`, `Symlink = 3`.

```
FileNode = BLAKE3(
    u8 kind
    || content_hash                 # 32 bytes
    || u64be size
    || i64be mtime_ns
    || u32be mode
)

# children sorted by name as raw UTF-8
entry    = u8 kind || u32be name_len || name || [u8; 32] child_node
DirNode  = BLAKE3(concat(entries))
```

- File `content_hash` = BLAKE3(file bytes), streamed.
- Symlink `content_hash` = BLAKE3(target bytes from the OS).
- Empty directory: `DirNode = BLAKE3("")` (no entries). First-class; do not omit empty dirs from the parent.

`FileNode` is the CAS token for files, symlinks, and directories. `DirNode` is never CAS’d as content; it is recomputed after child mutations.

## What is stored

| Key | Value |
|---|---|
| `(checkout_id, path)` in `meta` | `FileMetadata` (`File \| Dir \| Symlink`, schema v3) |
| `(checkout_id, dir path)` in `dir_nodes` | `DirNode` (32 bytes) |
| `(checkout_id, parent dir, child name)` in `children` | `u8 kind \|\| 32-byte child FileNode/DirNode` |
| `(checkout_id, path)` in `last_synced` | last agreed `FileNode` (32 bytes) or `FileNode \|\| content_hash` (64 bytes), including directories |
| `(checkout_id, path)` in `pending_outbound` | normalized individual `ASPO` v5 `DurableOutboundOp` (`#[must_use]` `PendingDelete` or validated `#[must_use]` `PendingRename` enqueued inseparably via `enqueue_pending_delete` / `enqueue_pending_rename(PendingRenameSpec)` with separated `OperationId::{Positioned, Legacy(LegacyOperationId)}`, monotonic `JournalPosition`, persisted `retried: bool`, `ImmutableRenamePayload`, and `SubtreeFallback`, including commit-time admission-checked dispatch of rescan-enqueued `PendingDelete`s when subscribed and direct `schedule_committed_deletes_into` scheduling for `InvalidRenameRetirement` fallback deletes), indexed by `pending_outbound_seq` (`0x00` position, `0x01` legacy, `0x02` rename-dest for zero-decode `has_unsettled_journal_cover` / `has_unsettled_journal_overlap`, 1-seek `has_any_pending_outbound`, and targeted `collect_overlapping_pending_outbound`), scheduled per `JournalKey { checkout_id, op_id }` by `JournalScheduler` (`JournalDispatchState::{Ready, AwaitingSubscription, AwaitingRecovery { dep: RecoveryDependency }, Deferred { attempted_in }}`, per-checkout `ready_queue`, and monotonic `reconcile_round`) + executable `FailureDisposition`, type-safe `EphemeralClaimId` (`release_ephemeral`) vs `DurableClaimId` (`release_durable` requiring `ReleaseDisposition`: `Settled`, `Requeue`, `AwaitRecovery(RecoveryDependency)`, `AwaitSubscription`, `DeferForReconciliation`, `Superseded`; `clear_outbound_checkout`/`clear_outbound_under` release via `Requeue` while `drop_checkout` uses `Superseded` and purges `journal_scheduler`), and single-map `TransferState` (`InFlight(ClaimId)` / `Settling(ClaimId)` in `transfer_to_claim`) + scoped `OperationRegistry::settle_transfer_scoped` taking separate `on_ephemeral(SettledEphemeral) -> Result<T, E>` and `on_durable(SettledDurable) -> Result<(ReleaseDisposition, T), E>` callbacks (backed by internal RAII `DurableSettlementGuard`, retaining durable `Delete`/`Rename` claims in `Settling` across fallible redb/FS work and statically enforcing durable `ReleaseDisposition` finalization at compile time on `Ok` or automatic requeue via `ReleaseDisposition::Requeue` on `Err`/unwind), settled via `JournalSettlement::{Settled, Superseded}` and retried via `RetryOutcome::{Persisted, Superseded}` + `ClaimHandle::{Ephemeral, Durable, DeleteRetryTransfer}` / `publish_retry_batch` |

Master uses `checkout_id = ""`. Cache **every** directory node, not a handful of “important” subtrees. The subtree root of a checkout is `dir_nodes[central]` (or the file’s `FileNode` if `central` names a file).

## Initial build

1. Walk the tree (`central_root` or checkout `local`). Skip reserved names (`.arborsync-tmp`, `.arborsync-conflicts`).
2. Collect `FileMetadata` for files, symlinks, and directories (see `collecting-metadata.md`).
3. Bottom-up: compute `FileNode` for each non-dir; compute `DirNode` from sorted children; write `meta` + `dir_nodes` in one batch per directory if memory requires chunking, otherwise one batch for the tree.
4. `last_synced` stays empty until the first successful reconcile/apply for that path.

## Incremental update

On a changed path `P` (file, symlink, or directory metadata):

1. Re-read metadata; compute `FileNode` for files/symlinks (or keep directory metadata for a dir).
2. Inside one `redb` ACID write batch (`commit_leaves` / `commit_leaves_with_dirs`), apply leaf `meta` puts/deletes and `last_synced` updates. Every `put_meta`, `del_meta`, `del_meta_prefix`, `put_dir_node`, and `del_dir_node` updates the parent-indexed `children` table atomically inside the same transaction.
3. Sort affected directories deepest-first from each changed path's ancestors up to `/`. For each live dirty directory, scan only its direct-child range in `children` (`hash_dir_from_children`, already stored in raw UTF-8 name order), compute the new `DirNode` via `BLAKE3`, and write `dir_nodes` (which also updates that directory's entry in its parent's `children` row). Non-live directories have their `dir_nodes` row removed.
4. Commit the single write batch covering all leaf mutations, `children` updates, ancestor `DirNode`s, and `last_synced`. Slave rescans and batched hashed announces (up to 64 ready or when hashing workers are idle) share a single `commit_leaves` batch.

Insert: new `meta` + `children` row, then ancestor recompute.  
Delete: remove `meta`, `children`, and `dir_nodes` for the path (and descendants if it was a dir), then ancestor recompute.  
Rename (same checkout, one debounce window): `index::rename_subtree` atomically remaps `from` and any indexed directory descendants to `to` in a single `redb` write batch, moving descendant `last_synced` rows and recomputing all affected `dir_nodes` and ancestors. Unpaired or cross-checkout rename stays independent Delete plus Create.

No global leaf array, no “rebuild on insert.”

## Comparing two trees

Given roots `A` and `B` for the same canonical directory path:

- Equal → that subtree is in sync.
- Differ → exchange `DirList` (`name`, `kind`, `node_hash`) for that directory, then:
  - name only in A or only in B → that child is a create or delete (see `spec.md` §10 for which side announces). A slave-only directory is announced, then the slave sends `DirListRequest` for that path so its children are in the same session;
  - both present, `kind` differs → type change. One `FileAnnounce`, CAS on the old `FileNode`, delete then create in the accept. Reconcile Pull on the slave can still remove then mkdir.
  - both present, hashes differ, both dirs → recurse;
  - both present, hashes differ, both files/symlinks → 3-way using `last_synced` (`spec.md` §10).

This is the entire “difference narrowing” protocol (`rules::decide_under`, `rules::decide_child` over typed `LocalReconcileState::{Absent, Present(FileNode), PendingDelete, PendingRename}` → `WalkAction::ReplayPending` for unsettled steady-state local deletes/renames — consulting `is_journal_op_ready` without bypassing `Deferred { attempted_in }`, enforcing a strict single-retry-per-round bound while `on_root_ack` calls `advance_reconcile_round` and drains `JournalScheduler::ready_queue` on both `matched == true` and `matched == false` to release deferred ops with `attempted_in < new_round` and dispatch recovery-unblocked ops independent of Merkle-tree membership — and `rules::roots_match_for_checkout` in `core/src/rules.rs`). Direct child lists are read straight from the `children` table with cursor pagination (`list_children_page`). There is no Merkle inclusion proof and no `proof: Vec<u8>` field.

Complexity is O(directory entries touched + size of the symmetric difference), not O(log n) in the total file count. That is the correct bound for a path tree.

## Slave tree vs master tree

A slave checkout of `/src` stores only nodes under `/src` (paths still stored as canonical `/src/...`, not rewritten to be relative to `/src`). Its root is `DirNode("/src")`. That value is **equal** to the master’s `dir_nodes["/src"]` when the checkout is in sync, because the encoding does not include siblings of `/src`.

A flat global binary tree cannot make that equality hold. This encoding can.

## Integrity

- After every committed batch, `DirNode(P)` equals a recomputation from its direct children in `children` / `meta` / `dir_nodes` because all three tables update atomically in the same `redb` write transaction. For offline maintenance, `arborsync recompute` calls `index::recompute_all` to walk the master index from `/`, rewrite any missing, stale, or orphaned `dir_nodes`, and clear `last_synced` on leaves directly inside repaired directories.
- A mismatched root is not “corrupt”; it is a reconcile trigger. Rebuild from the filesystem only when the index is unreadable (redb recovery failure). Then reconcile.

## Non-goals (struck from earlier drafts)

- Cached “subtree roots” that are internal nodes of a binary hash tree.
- `tree.update_leaf(index, hash)` / leaf-index maps.
- O(log n) set reconciliation via proofs.
- Hashing the canonical path into the leaf.
- Configurable tree depth limits, “tree pruning for unused subtrees,” or streaming a flat leaf vector.
