# Applying Updates

Normative source: `spec.md` §8 and §9.

## Incoming messages

On the control stream: `FileAnnounce`, `Delete`, `Rename`, `CasAccept`, `CasReject`.  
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

After a successful apply: write `meta`, recompute ancestor `DirNode`s, set `last_synced = FileNode(new)`, register `inflight` so the watcher ignores this write (`spec.md` §7).

## CAS table (master receiving from slave)

Steady-state CAS writes and online recovery writes share one unified `WriteAuthority` (`SteadyCas` | `Recovery`) pipeline on master. Under `SteadyCas`, accept iff:

- create (`basis` is `None`) and the path is absent, or
- `FileNode(current) == basis`.

Then atomic-write `central_root`, update the global index, reply `CasAccept`, and fan out (`pushing-updates.md`) to every interested checkout except the announcing `(slave_id, checkout_id)`.

Otherwise `CasReject { path, current }`. The announcing slave sidecars its local bytes if `content_hash` differs, then pulls `current` (or deletes if `current` is `None`). For directory deletes and renames whose `CasReject` reflects only directory `mtime` drift (same mode, still a directory), `rules::should_retry_dir_mtime_cas` allows at most one retry against master's current directory `FileNode`. A rejected rename moves the file back first. If that move fails, the sidecar, delete, and pull use the path that still has the bytes.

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
5. `rename` over the live path and fsync the parent directory.
6. Commit the index batch (`META`, `CHILDREN`, `DIR_NODES`, `LAST_SYNCED`) + `inflight`.

Never patch in place. Crash between rename and index: rescan sees the new bytes; reconcile sets `last_synced`.

Directory create: `create_dir_all`, then `set_permissions` with the announced `mode & 0o7777` on each directory that call created, then mtime, then index. `PermissionDenied` on mode or mtime is a warn. The directory stays and the apply continues. A missing parent or a create failure still fails the apply.  
Directory delete: children first (index prefix delete + FS remove), then `remove_dir`. Files and symlinks use `remove_file`.  
File delete: `remove_file` after the CAS check.

Type change deletes the old kind, then creates the new kind, in one master accept. The wire message is one `FileAnnounce` with `basis = FileNode(previous)`. Slaves apply the same pair in order. Reconcile Pull on the slave can still `remove_path` then mkdir.

## Content transfer

Recipient-driven (`spec.md` §9). After the slave (or master) **decides it will apply** `want_hash`:

1. If no local basis, basis size `< 4 KiB` (`MIN_DELTA_BASIS`), basis size `> MAX_DELTA_BASIS`, kind is symlink, or `encode_control` of the `SignatureRequest` would exceed 1 MiB: `SignatureRequest` with empty `signature` → sender prepares a streaming `FulfillJob` → `PreparedFulfill::Bulk` (`BulkEncoding::Whole`, streaming regular files directly from an open `O_NOFOLLOW | O_NONBLOCK` descriptor in 256 KiB chunks via `BulkSource::File`). A `SignatureRequest` for a directory or a fulfill that cannot send bytes (missing file, hash mismatch, or non-regular entry) replies `Error { code: "missing_hash", .. }` on the control stream.
2. Else: `copia` signature streamed from the live file → sender produces `BulkEncoding::Delta` (when smaller than the whole file and `<= MAX_DELTA_BYTES = 16 MiB`, else falls back to streaming `Whole`) → receiver snapshots the basis into `.arborsync-tmp`, patches the delta onto a fresh temp file, and verifies `BLAKE3`.
3. Sender that does not have `want_hash` replies `Error` and the recipient waits for the next reconcile.

Do not compute a delta against a remembered remote snapshot. Do not put bodies in bincode.

## Delete and rename

**Delete** applies only if local `FileNode == basis` (or `== last_synced`). Otherwise the slave sidecars local bytes if `content_hash` differs from the last-synced content, then deletes. A meta-only FileNode miss writes no sidecar. If local is already absent: no-op, clear `last_synced`. Dirs never sidecar on delete.

Master deletes use **atomic delete-before-reclaim** (`apply::trash_live`): before committing the index or returning `CasAccept`, master atomically renames the live path into `{central_root}/.arborsync-tmp/trash-*` and fsyncs its parent directory (if the index commit subsequently fails, `restore_trash` rolls the rename back). Master then returns `MasterStep::ReclaimTrash { reply, trash }` so the daemon recursively removes the isolated trash path on a blocking thread off the actor via `reclaim_trash`. Because the live path is already gone before `CasAccept`, unrelated and overlapping operations proceed immediately without a wipe barrier, and a crash before background cleanup cannot resurrect the deleted path because startup clears `.arborsync-tmp/`.

**Rename** applies when `from` and `to` land in the same debounce window and the same checkout. The host path moves with `fs::rename`. Parent directories of `to` are created. Mode and mtime come from `to_new` (`filetime`, symlink times for symlinks). Children of a directory move with the rename, and `index::rename_subtree` atomically remaps `from` and all indexed descendants (including `last_synced` and dirty `DIR_NODES`) to `to` in a single `redb` write batch.

Master CAS accepts the delete of `from` (`FileNode == from_basis`) and the create of `to` (`to` absent, with no non-directory ancestor). A miss on `from` is `CasReject { path: from }`. A live `to` is `CasReject { path: to }`. Success replies `CasAccept` on `from` (`file_node: None`) and `to` (`file_node: Some(...)`). Fan-out follows `rules::route_rename_fanout`: `Rename` when both paths sit strictly inside the checkout, `DeleteFrom` when the source leaves or encloses the checkout (emitting bottom-up strict descendant deletes so the checkout root itself is never deleted), `AnnounceTo` when the destination enters or encloses the checkout (emitting top-down creates), and `Skip` otherwise. Delete fan-out similarly follows `rules::route_delete_fanout`.

Slave apply uses `RenameAction`. `from` absent and `to` already matching `to_new` is `NoopRefresh`. Both absent is `CreateAtTo`. Matching `from_basis` or `last_synced` is `Apply`. Divergent file content sidecars `from`, then `rename_live`. A destination whose `content_hash` differs from `to_new` is sidecared before that rename. After apply, `last_synced` on `from` is cleared and `last_synced` on `to` becomes `FileNode(to_new)`. Inflight arms on `to`.

Unpaired or cross-checkout rename stays Delete plus Create (`filesystem-scanning-watching.md`).

Master `publish` writes the new live file. It does not write a sidecar. Spec §8 reserves the sidecar for the loser.

## Echo

`inflight[(checkout_id, canonical)] = content_hash` before the live `rename`, `mkdir`, or meta apply, until 2× debounce elapses. Dirs arm `ContentHash::ZERO`. The first matching-hash watcher event is the echo and is not announced. The arm stays until the window ends, so a later `Remove` is still dropped. A later event after that echo, including a mode-only change with the same content hash, announces as usual.

Set announced mtime on the file **before** clearing `inflight`.

## Same-slave overlap

Fan-out is per `checkout_id`. The originating checkout does not re-apply. A second checkout on the same slave whose `central` covers the path receives a normal `FileAnnounce` and runs this document independently (its own `last_synced`, sidecar, `inflight`).

## Failures

- Permission denied / disk full / file busy: log, skip that path, do not advance `last_synced`. Next reconcile retries.
- Path length / invalid name on this OS: log, skip.
- Partial success across a batch of files is allowed; each path is independent except rename’s two paths.
