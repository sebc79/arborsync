# Collecting Metadata

Normative source: `spec.md` §6.

## Structure

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileMetadata {
    File(RegularFileMetadata), // size, mtime_ns (i64, negative allowed), mode (S_IFREG | perms), content_hash
    Dir(DirMetadata),          // mtime_ns, mode (S_IFDIR | perms)
    Symlink(SymlinkMetadata),  // size (target bytes), mtime_ns, mode (SYMLINK_MODE 0o120777), content_hash
}

pub enum EntryKind { File = 1, Dir = 2, Symlink = 3 }
```

`FileMetadata` wraps `RegularFileMetadata`, `DirMetadata`, and `SymlinkMetadata` directly as canonical payloads whose private fields enforce normalized POSIX file-type bits (`S_IFREG`, `S_IFDIR`, `SYMLINK_MODE = 0o120777`) across all constructors, mutators, and wire/storage deserialization boundaries (while preserving the wire and `redb` schema v2 layout). Directories carry no `size` or `content_hash` at the type level (making invalid directory rows unrepresentable at compile time), and kind-specific payloads pair directly with `FileSource`/`SymlinkSource` (accepting only verified `VerifiedContent` sources) inside `PreparedEntry` so apply mutations cannot mix entry kinds or unverified sources. When computing a directory's `FileNode`, `size()` returns `0` and `content_hash()` returns `ContentHash::ZERO`. The directory’s identity in the Merkle tree is `DirNode`, stored separately in `dir_nodes`. Do not put `DirNode` into `content_hash`.

## Paths

Index keys are **canonical** (`spec.md` §1): `/src/foo.rs`, never `/central/src/foo.rs` and never the slave’s local path. Conversion:

- Master: `canonical = "/" + relative(central_root, os_path)` with `/` for the root itself.
- Slave: `canonical = checkout.central` joined with `relative(checkout.local, os_path)`.

UTF-8 only. Reject non-UTF-8 names (log, skip). `central_root` and each `local` are `canonicalize`d and recovered at startup via `prepare_root_with_store` / `prepare_slave_root_with_store` / `prepare_opened_root_with_store`, which return `#[must_use] PreparedRoot` owning the recovered `meta::RootHandle` (`Arc<OwnedFd>` + `(dev, ino)` + `display_root`, verified via `verify_configured_matches_handle` checking both `handle.verify_live_root()` and `fs::metadata(configured)` `(dev, ino)` before and after recovery); `Master::open` and `Checkout::new` (`Slave::open`, `Slave::reload`) consume `PreparedRoot` directly with zero second `RootHandle::open` by pathname, sharing that single pinned handle across `RootedFs::from_handle` / `RootedFs::at_handle`, `RootedTarget`, `HashNeed`, `RescanWalk`, `RescanStat`, `walk_children`, `dir_index_matches_disk`, and `survey_central_handle` (`rescan_off_lock`). Parse also `canonicalize`s a local that already exists before the overlap check. `Slave::open` rejects resolved overlap.

## Scan

**Initial and rescan:** descriptor-relative recursive walk via `RootedFs::read_dir_names` (`open_dir_confined_from_fd` anchored directly at `root_fd` via `openat(root_fd, ".", ...)` for root and `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` for descendants + `fdopendir`/`readdir` in `RescanWalk` / `walk_children`, without reopening the root pathname). `RootedFs::read_dir_names` returns explicit `DirectoryListing::{Entries(Vec<String>), Missing, Obstructed(CanonicalPath), Unreadable}` rather than collapsing unreadable/missing/obstructed into `Option`, and `walk_children` enforces `skip_missing_or_not_dir` and `skip_eperm` on `DirectoryListing`; `RootedFs::ensure_live_root()` runs at the entry of **every** observation method (`probe_presence`, `still_present`, `is_live_dir`, `observe`, `observe_complete`, `observe_complete_with_identity`, `inspect_target`, `inspect_for_hash`, `read_dir_names`, `check_regular_readable`, `verify_snapshot`) to detect root-path substitution (`ENOTDIR` for regular file, inode mismatch for swapped symlink/directory) uniformly across root and descendant paths. Skip `.arborsync-tmp` and `.arborsync-conflicts` at the tree root being walked. For each entry:

1. Confined `fstatat(..., AT_SYMLINK_NOFOLLOW)` via `open_parent_confined_from_fd` (`DirFdHandle::Borrowed(root_fd)` for top-level entries; `EntryStat`, never following intermediate symlinks or leaving the pinned root descriptor).
2. Classify: file, dir, symlink, or other. Other (devices, sockets, FIFOs): log a warn with the host path and return `None` (or `CompleteObservation::Special` under strict `RootedFs::observe_complete`).
3. Fill `size`, `mtime_ns`, and `mode`. `mtime_ns` is `st_mtime * 1e9 + st_mtime_nsec` from `EntryStat` (negative stamps included). Do not use `Metadata::modified()` and do not skip the path when that clock is missing.
4. **Hash decision:**
   - File (`collect_for_rescan` / `RootedFs::inspect_for_hash`): hash if no index row, or stored size, mtime, or kind differ. Mode is not a miss. The returned row carries the fresh mode. Periodic rescans, `LocalEvent::Metadata`, `Rename`, and master `survey_central` / `survey_central_handle` (`rescan_off_lock`) use this.
   - `LocalEvent::Changed` (Create/Write watcher events) forces a regular-file rehash on both master and slave (`force_rehash`), catching same-size, same-mtime rewrites without reusing the cached hash.
   - Off-actor hashing receives a `HashNeed` carrying `target: RootedTarget` (pinned `RootHandle` + `CanonicalPath`) and executes `RootedTarget::collect_for_hash` using confined `open_parent_confined_from_fd` + `openat(..., O_NOFOLLOW | O_NONBLOCK)` / `readlinkat` + `fstatat(..., AT_SYMLINK_NOFOLLOW)`, eliminating both intermediate symlink swaps and post-activation root-pathname swaps across async worker boundaries. `HashDone` carries `root_identity: Option<(u64, u64)>` and `HashDone::verify_at` unconditionally gates on `fs.ensure_live_root()` + root-identity match before matching `HashOutcome`, so detached or mismatched roots uniformly return `VerifiedHash::Unresolved` across `File`, `Absent`, `Obstructed`, `Skipped`, and `Io`. Ancestor obstructions are preserved end-to-end as `Collected::Obstructed(rel_anc)` → `HashOutcome::Obstructed(rel_anc)` → `VerifiedHash::Obstructed(central_anc)` (verified live via `fs.inspect_target(path)`). `collect_from_path` hashes a file unconditionally. The miss path falls through to it.
   - Symlink: always read the target via confined `readlinkat` and hash it (`meta::RootedFs::inspect_for_hash` does not reuse by size/mtime).
   - Dir: no content hash. Always re-collect.
5. Streaming BLAKE3 for files.

Rescan is a **full `stat` walk** of the checkout or `central_root`. It is not limited to “changed subtrees.”

**Watcher:** after debounce, `LocalEvent::Changed` forces a regular-file rehash while `LocalEvent::Metadata` reuses the cached hash when kind, size, and mtime match (`collect_for_rescan`). ENOENT during that read is treated as delete.

## Unix mode

**Kept:** file type bits, `rwx` ugo, setuid, setgid, sticky.  
**Ignored:** UID, GID, xattrs, ACLs, BSD flags.

Apply: `set_permissions` with `mode & 0o7777` on files and directories after the rename lands. Symlinks always record the canonical mode `SYMLINK_MODE = 0o120777` across platforms (avoiding Linux vs. macOS umask divergence, since `lchmod` is not portable). When widening read-only directories during apply or removal, permission changes are symlink-safe (`AT_SYMLINK_NOFOLLOW`, and Linux `O_PATH | O_NOFOLLOW | O_DIRECTORY` + `/proc/self/fd`). mtime is applied via `filetime::set_symlink_file_times` (or `set_file_mtime` for non-links) using the announced `mtime_ns`.

## Symlinks

In-tree: first-class. `content_hash = BLAKE3(target)`, `size = target.len()`, `mode = SYMLINK_MODE (0o120777)`. Apply with `std::os::unix::fs::symlink` after removing the previous entry if needed. Broken targets are valid.

Do not resolve in-tree links during scan, index, or apply. Resolving duplicates the target as a second leaf and can walk out of the checkout. Confined descriptor-relative traversal anchored at the pinned `meta::RootHandle` (`open_dir_confined_from_fd` / `open_parent_confined_from_fd` via `DirFdHandle::Borrowed(root_fd)` for top-level entries, `openat(root_fd, ".", ...)` for root, and `openat(..., O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` for descendants, without reopening the root pathname), universal `RootedFs::ensure_live_root()` validation at the entry of every `RootedFs` observation method (`probe_presence`, `still_present`, `is_live_dir`, `observe`, `observe_complete`, `observe_complete_with_identity`, `inspect_target`, `inspect_for_hash`, `read_dir_names`, `check_regular_readable`, `verify_snapshot`), leaf inspection (`fstatat(..., AT_SYMLINK_NOFOLLOW)` → `EntryStat`), symlink reads (`readlinkat`), directory reads (`fdopendir` + `readdir` via `RootedFs::read_dir_names` → `DirectoryListing`), strict completeness observations (`RootedFs::observe_complete` / `RootedFs::observe_complete_with_identity` → `(CompleteObservation::{Present(VerifiedMetadata), Absent, Obstructed(CanonicalPath), Unreadable, Special}, Option<meta::FileIdentity>)`, with unconfined path observation removed), and regular file opens (`openat(..., O_NOFOLLOW | O_NONBLOCK)` / `open_regular_nofollow` verifying `fstat` is a regular file) eliminate host-path and root-path-substitution TOCTOU across observation, verification, crawling, offline restore (`RestoreDestination` capability-backed materialization, `RestoreContext` pre-materialization under shared `DescriptorBudget::RESTORE_DEFAULT`, `CompleteManifest.dir_identities` / `ExpectedDirectory` + upfront `validate_and_prepare_central_dir`, `RestorePlan` with explicit `PlannedLeaf::{Install, Retain, Delete}`, strictly conditional mutations including `ExpectedEntry::DirExact { mode, dev, ino }` with iterative `Vec<TraversalFrame>` traversal and spillable `WidenStack`, single-pass `VerifiedDestinationManifest` with canonical `restore_entry_matches`, and `RootedFs::inspect_target`), bulk staging (`ApplyBulkJob` pinned to `RootHandle` with `snapshot_basis_rooted`, `BulkStage::create(&RootHandle)`), apply mutations (`PreparedMutation`/`PreparedRename`/`write_sidecar_hashed`/`write_sidecar_hashed_at`/`rescue_and_reclaim_displaced_at`/`rename_in_root` and descriptor-relative `apply/recovery.rs` returning `PreparedRoot` anchored on `RootHandle`/`RootedTarget`), and async hashing (`HashNeed.target: RootedTarget` → `RootedTarget::collect_for_hash`, `HashDone.root_identity` verified unconditionally in `HashDone::verify_at`), so symlinks fail with `ELOOP` and FIFOs never block. A path that changed kind between `fstatat` and open is retried (bounded) and re-collected cleanly.

## Errors

- `EACCES` / `EPERM` (`PermissionDenied`): regular sync/rescan walks (`skip_eperm = true`) log a warn with the host path and continue the walk (`DirectoryListing::Unreadable` / `Observation::Unreadable`); completeness-critical walks (`walk_children` with `skip_eperm = false`, and offline restore `CompleteManifest` using `RootedFs::observe_complete` → `CompleteObservation::Unreadable`) fail closed with `PermissionDenied` rather than treating unreadable directories or files as empty or absent.
- Transient I/O: specified as retry once, then skip. As built: the error propagates.
- Non-UTF-8 names: log and skip (matches spec).
- Partial trees are allowed only when a name is skipped as `None` / `CompleteObservation::Special` (special files).

## Batching

Index writes commit through `index::commit_leaves`, `index::commit_leaves_with_dirs`, and `index::rename_subtree` inside a single `redb` ACID write batch covering `meta`, the parent-indexed `children` table, affected ancestor `dir_nodes`, and `last_synced` (no in-memory directory cache). Slave `rescan` commits every changed leaf and local delete in one `commit_leaves` batch, and batched hashed announces (up to 64 ready or when hashing workers are idle) share a single `commit_leaves` batch. Each dirty ancestor recomputes its `DirNode` directly from its direct-child range in `children` (`hash_dir_from_children`). `TransferResult` (`Accepted`) on the origin slave writes `last_synced` in a following batch.

## Hardlinks

Two names, two rows, two `FileNode`s. Applying one name does not try to recreate a hardlink. Content may be identical; that is fine.
