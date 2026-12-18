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

`FileMetadata` wraps `RegularFileMetadata`, `DirMetadata`, and `SymlinkMetadata` directly as canonical payloads whose private fields enforce normalized POSIX file-type bits (`S_IFREG`, `S_IFDIR`, `SYMLINK_MODE = 0o120777`) across all constructors, mutators, and wire/storage deserialization boundaries (while preserving the wire and `redb` schema v2 layout). Directories carry no `size` or `content_hash` at the type level (making invalid directory rows unrepresentable at compile time), and kind-specific payloads pair directly with `FileSource`/`SymlinkSource` inside `PreparedEntry` so apply mutations cannot mix entry kinds or sources. When computing a directory's `FileNode`, `size()` returns `0` and `content_hash()` returns `ContentHash::ZERO`. The directory’s identity in the Merkle tree is `DirNode`, stored separately in `dir_nodes`. Do not put `DirNode` into `content_hash`.

## Paths

Index keys are **canonical** (`spec.md` §1): `/src/foo.rs`, never `/central/src/foo.rs` and never the slave’s local path. Conversion:

- Master: `canonical = "/" + relative(central_root, os_path)` with `/` for the root itself.
- Slave: `canonical = checkout.central` joined with `relative(checkout.local, os_path)`.

UTF-8 only. Reject non-UTF-8 names (log, skip). `central_root` and each `local` are `canonicalize`d at `Master::open` / `Slave::open` (symlinks resolved there only). Parse also `canonicalize`s a local that already exists before the overlap check. `Slave::open` rejects resolved overlap.

## Scan

**Initial and rescan:** recursive walk. Skip `.arborsync-tmp` and `.arborsync-conflicts` at the tree root being walked. For each entry:

1. `symlink_metadata` (do not follow).
2. Classify: file, dir, symlink, or other. Other (devices, sockets, FIFOs): log a warn with the host path and return `None`.
3. Fill `size`, `mtime_ns`, and `mode`. `mtime_ns` is `st_mtime * 1e9 + st_mtime_nsec` from `symlink_metadata` (negative stamps included). Do not use `Metadata::modified()` and do not skip the path when that clock is missing.
4. **Hash decision:**
   - File (`collect_for_rescan`): hash if no index row, or stored size, mtime, or kind differ. Mode is not a miss. The returned row carries the fresh mode. Periodic rescans, `LocalEvent::Metadata`, `Rename`, and master `survey_central` use this.
   - `LocalEvent::Changed` (Create/Write watcher events) forces a regular-file rehash on both master and slave (`force_rehash`), catching same-size, same-mtime rewrites without reusing the cached hash.
   - `collect_from_path` hashes a file unconditionally. The miss path falls through to it.
   - Symlink: always read the target and hash it (`meta::RootedFs::inspect_for_hash` does not reuse by size/mtime).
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

Do not resolve in-tree links during scan, index, or apply. Resolving duplicates the target as a second leaf and can walk out of the checkout. Regular file reads (`open_regular_nofollow` / `hash_file`) open with `O_NOFOLLOW | O_NONBLOCK` and verify `fstat` is a regular file, so symlinks fail with `ELOOP` and FIFOs never block. A path that changed kind between `symlink_metadata` and open is retried (bounded) and re-collected cleanly.

## Errors

- `EACCES` / `EPERM` (`PermissionDenied`): log a warn with the host path, return `None`, continue the walk.
- Transient I/O: specified as retry once, then skip. As built: the error propagates.
- Non-UTF-8 names: log and skip (matches spec).
- Partial trees are allowed only when a name is skipped as `None` (special files).

## Batching

Index writes commit through `index::commit_leaves`, `index::commit_leaves_with_dirs`, and `index::rename_subtree` inside a single `redb` ACID write batch covering `meta`, the parent-indexed `children` table, affected ancestor `dir_nodes`, and `last_synced` (no in-memory directory cache). Slave `rescan` commits every changed leaf and local delete in one `commit_leaves` batch, and batched hashed announces (up to 64 ready or when hashing workers are idle) share a single `commit_leaves` batch. Each dirty ancestor recomputes its `DirNode` directly from its direct-child range in `children` (`hash_dir_from_children`). `TransferResult` (`Accepted`) on the origin slave writes `last_synced` in a following batch.

## Hardlinks

Two names, two rows, two `FileNode`s. Applying one name does not try to recreate a hardlink. Content may be identical; that is fine.
