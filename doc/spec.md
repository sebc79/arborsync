**Full Specification: ArborSync – Selective Subtree File Synchronization Daemon**

**Version:** 2.0 (September 2026)

**Normative.** This file is the source of truth. Start with [`overview.md`](overview.md) for the mental model. Topic documents under `doc/` expand procedures. They must not add requirements that contradict this file.

**Purpose:** A lightweight, bidirectional, central-master file sync daemon:

- one central hierarchy on the master;
- arbitrary subtree checkouts to arbitrary local paths on slaves;
- path-Merkle indexing (mode, mtime, size, content hash);
- rsync-style block deltas via `copia`;
- filesystem watching plus periodic full metadata rescans;
- mutually authenticated QUIC/UDP or TCP (Noise XX, per-slave static keys);
- prefix ACLs per slave;
- Unix permissions preserved (no UID/GID);
- compare-and-swap on content hash; the loser is kept, never overwritten.

**Name:** ArborSync (crate / binary: `arborsync`)

```
arborsync master [--config /etc/arborsync/master.toml]
arborsync slave  [--config ~/.config/arborsync/slave.toml]
arborsync keygen --out PATH
arborsync restore [--config /etc/arborsync/master.toml] --source DIR [--prefix /] [--pretend]
arborsync recover <push|cancel|adopt-central|start|finish|abort|status|wait|epochs>
arborsync recompute [--config /etc/arborsync/master.toml]
arborsync path [--config /etc/arborsync/master.toml] PATH
```

Config is TOML only.

---

### 0. Non-goals (v1)

- Multi-master, master-of-masters, sharded registries, or a networked SQL backend.
- A second embedded database (`sled`) or `--db-backend` switch.
- Shared cluster PSK as the authenticator; Noise PSK modifier; QUIC 0-RTT (mutating RPCs must not use 0-RTT even if a crate later grows it).
- Automatic QUIC-to-TCP fallback, UID/GID, xattrs, ACLs, BSD flags, hardlink preservation.
- Metrics HTTP port, config templating / include files, file-type push priority.
- Rejecting updates by wall-clock age.

---

### 1. Core requirements

- Master holds one filesystem hierarchy bound at `central_root` (example host path: `/central`) and one global index.
- **Canonical paths** are absolute paths in the *logical* hierarchy, never including `central_root`. The hierarchy root is `/`. A file the OS sees as `/central/src/foo.rs` has canonical path `/src/foo.rs`. This string is the only path that appears in the index, the Merkle tree, and the wire protocol.
- A **checkout** is `{ id, central, local }`:
  - `id`: stable UTF-8 string, unique among that slave’s checkouts. Not a recycled integer.
  - `central`: canonical prefix (e.g. `/src`, or `/` for a full replica).
  - `local`: absolute host path on the slave.
- **Local paths on one slave must not overlap** (neither `/a` and `/a/b` nor identical paths). **Central prefixes on one slave may overlap** (e.g. `/src` → `/opt/src` and `/` → `/backup/central` on the same host).
- Each checkout has its own index (metadata, directory hashes, last-synced hashes), updated by that checkout’s watcher and rescan.
- Bidirectional: a change in any checkout CAS-applies on the master, then fans out to every other interested checkout (including another checkout on the originating slave).
- Transport: QUIC/UDP and/or TCP, both authenticated with Noise `XX` and persisted X25519 static keys. By default (`transport = "both"`), the master listens on both UDP and TCP on `listen_addr` and serves mixed QUIC/UDP and TCP slaves concurrently; each slave selects `transport = "quic"` (default) or `transport = "tcp"`. Master authorizes the peer key against a slave ACL and restricts that slave to configured central prefixes.
- Metadata: Unix mode (type + perms + setuid/setgid/sticky), mtime, size. Ignore UID/GID.
- Conflicts: CAS on content hash. Live path always converges to the CAS winner. The loser’s bytes are written under a reserved, unsynced sidecar. mtime is preserved metadata, never an arbiter.
- Daemonized, Rust-only, no extra processes.

---

### 2. Architecture

**Master** (`arborsync master`)

- Watches `central_root`.
- Maintains the global path-Merkle index (no checkout prefix).
- Listens on UDP and/or TCP (`transport = "both"` default, or `"quic"` / `"tcp"`).
- Authenticates slaves by static public key; enforces prefix ACL.
- Accepts `Subscribe` (checkout id + central prefix only; local paths stay on the slave).
- On local change or accepted slave CAS: write the tree, recompute affected directory hashes, push to interested checkouts. Do not queue payloads for disconnected slaves.

**Slave** (`arborsync slave`)

- Reads TOML. Validates no local-path overlap before connecting.
- One QUIC or TCP connection to the master. Identifies as `slave_id`, bound to its static key.
- Per-checkout watchers and indexes (keys prefixed by checkout id).
- Translates canonical ↔ local using that checkout’s mapping.
- Drives reconcile after subscribe, every rescan interval, and on reconnect.

**Shared library** (`arborsync-core`): types, framing, path-Merkle, storage trait, delta helpers, transport.

**Interest rule** (single definition): a checkout is interested in a canonical path `P` iff `checkout.central` is a prefix of `P`. Prefix means `P == central` or `P` starts with `central` + `/`. `/` matches everything. Sibling `/src` does not match `/src2`.

**Data-flow example**

1. Slave `dev-alice` (ACL `/src`, `/docs`) has checkout `src` (`/src` → `/opt/projects/src`).
2. Slave `backup-1` (ACL `/`) has checkout `src` (`/src` → `/opt/src`) and checkout `bak` (`/` → `/backup/central`) — same-slave central overlap.
3. `/opt/projects/src/foo.rs` changes on alice/`src`. Alice updates that checkout’s index and sends `FileAnnounce { checkout_id = "src", ... }`.
4. Master CAS-applies onto `central_root` + global index, `CasAccept`s alice/`src`, then announces to every other interested checkout. `backup-1`/`src` and `backup-1`/`bak` both apply. alice/`src` does not.

---

### 3. Checkout identity and overlap

Restricted slave (`dev-alice`, ACL `/src` + `/docs`):

```toml
checkouts = [
    { id = "src",  central = "/src",  local = "/opt/projects/src" },
    { id = "docs", central = "/docs", local = "/opt/projects/docs" },
]
```

Same-slave central overlap requires `allowed_prefixes = ["/"]` (e.g. `backup-1`):

```toml
checkouts = [
    { id = "src", central = "/src", local = "/opt/src" },
    { id = "bak", central = "/",    local = "/backup/central" },
]
```

- Changing `id` or `central` is a remove + add: drop that id’s index rows; leave files on disk.
- Removing a checkout unsubscribes it and drops its index; files on disk are untouched.
- Adding a checkout subscribes and runs initial reconcile (slave root empty or leftover files vs master).
- Config file is watched; those add/remove rules apply at runtime.

**Overlap test (local):** two absolute paths overlap iff they are equal or one is a parent of the other after canonicalization (symlink-resolved at config load only). Reject the config.

**Overlap (central):** allowed. Master emits one announce per interested `(slave_id, checkout_id)`.

---

### 4. Identity and prefix ACL

Every node has a persisted X25519 static keypair (`arborsync keygen`).
`master` and `slave` log the public pin at startup after they read the secret file.
The pin is `hex:` plus 64 hex digits, the same form `keygen` prints to stdout.

- Slave config: `slave_id`, `slave_key_path`, `master_public_keys` (one or more pins, for master-key rotation).
- Master config: `master_key_path` and a list of slaves:

```toml
[[slaves]]
id = "dev-alice"
public_keys = ["hex:…"]          # current, plus previous during rotation
allowed_prefixes = ["/src", "/docs"]
```

Handshake: Noise `XX_25519_ChaChaPoly_BLAKE2s` via `quinn-hyphae`. After XX, each side has the peer’s static public key.

- Slave disconnects if the master’s key is not in `master_public_keys`.
- Master looks up the peer key in `[[slaves]]`. Unknown key: disconnect. `slave_id` in `Subscribe` must match that ACL row.
- Every `Subscribe` checkout `central` must be under at least one `allowed_prefixes` entry (same prefix rule as interest). Otherwise `SubscribeReject`.
- Announces, deletes, and mkdirs from a slave for a path outside its ACL are rejected.
- `allowed_prefixes = ["/"]` is a full-replica grant.
- One live connection per `slave_id`. A new session with a valid key for that id replaces the old connection.

**Rotation**

- Slave key: add the new public key to `public_keys`, reload master, switch the slave key, then drop the old key.
- Master key: add the new public key to every slave’s `master_public_keys` first, rotate the master key, then remove the old pin.

**Reloadable** without restart: log level, rate limits, `max_connections` (new accepts only), `max_checkouts_per_slave` (enforced on the next `Subscribe`; live interest is not pruned), ACL rows (add/remove slaves, prefixes, extra public keys), slave `master_public_keys`, slave `checkouts` (add/remove per §3), watcher debounce, rescan interval, status interval, and `[tune]` knobs (`hashing.workers` on both roles; slave `fulfill_parked.inflight`).  
**Not reloadable:** `listen_addr`, `transport`, `db_path`, `central_root`, key *paths*, `control_socket`, `control_socket_mode`, `master_addr`, slave `slave_id`, slave `peer_socket`, slave `peer_socket_mode`.

---

### 5. Path Merkle

One tree per index (master global; one per slave checkout). This is a **directory hash tree**, not a flat `rs_merkle` leaf list. Do not use `rs_merkle`.

**Kinds:** `File = 1`, `Dir = 2`, `Symlink = 3`.

**File / symlink node** (the CAS object for a non-dir):

```
FileNode = BLAKE3(
    u8 kind
    || content_hash          # 32 bytes
    || u64be size
    || i64be mtime_ns        # Unix nanoseconds; negative allowed
    || u32be mode            # st_mode including type bits
)
```

- File `content_hash` = BLAKE3 of raw file bytes.
- Symlink `content_hash` = BLAKE3 of the target bytes as returned by the OS (no extra NUL). `size` is the target length.

**Directory node:**

```
# each child, names sorted as raw UTF-8 bytes:
entry = u8 kind || u32be name_len || name || 32-byte child_FileNode_or_DirNode
DirNode = BLAKE3(concat(entries))
```

The empty directory hash is `BLAKE3("")` (no entries). Directories are first-class: an empty dir is a node.

**Path is location, not payload.** `/src/foo.rs` is the walk `/` → `src` → `foo.rs`. Do not hash the path into the node.

**Subtree root** of a checkout is `DirNode(central)` if `central` is a directory, or the `FileNode` if someone maps a single file (allowed). Master caches every directory’s `DirNode` in the DB.

**Reconcile is a tree walk, not an inclusion proof.** If two roots differ, exchange that directory’s child list `(name, kind, node_hash)`, recurse where hashes differ, then transfer or delete only those files. Complexity follows the size of the symmetric difference, not a binary-tree proof.

Insert and delete change only ancestor `DirNode`s. No global leaf-index shift.

---

### 6. Metadata

```rust
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileMetadata {
    pub kind: EntryKind,       // File | Dir | Symlink
    pub size: u64,
    pub mtime_ns: i64,
    pub mode: u32,
    pub content_hash: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub enum EntryKind { File = 1, Dir = 2, Symlink = 3 }
```

`FileNode` / `DirNode` are computed from this plus, for dirs, the child list.

**Collection:** `std::fs::symlink_metadata` + streaming BLAKE3. `mtime_ns` is `st_mtime * 1e9 + st_mtime_nsec`, including negative stamps. Hash only when size or mtime differs from the index, or the row is missing (rescan). Watcher events always re-read metadata; hash files when kind is File and content may have changed (Write/Create), and always re-hash on size/mtime mismatch.

**Mode:** preserve type bits, `rwx` for ugo, setuid/setgid/sticky. Never read or write UID/GID. Apply file/dir perms with `std::fs::set_permissions` using `mode & 0o7777`. Set mtime with the `filetime` crate (not `std::os::unix::fs::FileExt` — that API is `read_at`/`write_at`).

**Symlinks:** resolve *only* the checkout `local` and master’s `central_root` at config load. In-tree symlinks are first-class: store the target, do not follow. Following would escape the checkout and duplicate leaves.

**Skipped:** device files, sockets, FIFOs. Log and continue. Hardlinks are two independent paths (same bytes, two index rows).

**Reserved names** at a checkout root (and at `central_root`): `.arborsync-tmp`, `.arborsync-conflicts`. Not indexed, not watched, not synced.

---

### 7. Change detection

- File watches use `notify` 8 + `notify-debouncer-full` 0.5, recursive, debounce default 200 ms (configurable 200–500). Config reload stays on `notify-debouncer-mini`.
- Master: one watch on `central_root`.
- Slave: one watch per checkout `local`.
- Events: Create, Write, Remove, Rename, chmod/mtime (`Modify(Metadata)`).
- **Rename:** if both `from` and `to` land in the same debounce window *and* both are inside the same checkout, announce `Rename`. Otherwise treat as Delete + Create.
- **Rescan every 60 s** (configurable): full `stat` walk of the checkout (or `central_root`). Not “changed subtrees only” — the rescan exists because events were missed. Hash only on size/mtime mismatch or missing row. A directory hash that does not match its indexed children is rewritten from those children, and `last_synced` is cleared on the files that hash left out, so the following reconcile announces them. Then reconcile with master. On the master, the watch thread stats and reads the index without the session mutex and locks only to commit. A path is deleted only when a later stat says it is gone. A surveyed row is written only when a later stat still matches.
- **Echo suppression:** each side keeps `inflight: (checkout_id, canonical_path) → expected content_hash`. A watcher event whose current content hash equals `inflight` is ignored and the entry cleared. After apply, set the announced mtime *before* releasing inflight, so the write does not look like a new local edit.
- Never push a path whose local `FileNode` equals `last_synced`.

---

### 8. CAS, apply, and conflicts

Master is the replica of record. The **winner** is whatever CAS commits on the master. Every live path converges to that. The **loser** is preserved.

**Version identity:** `FileNode` (content + meta).  
**Conflict** (sidecar) only when **content_hash** differs. Meta-only CAS failure: adopt the winner’s metadata, no sidecar.

**Slave → master announce**

```
FileAnnounce { checkout_id, path, new: FileMetadata, basis: Option<FileNode> }
```

`checkout_id` is the announcing checkout (slave → master) or the target checkout (master → slave). Master skips fan-out to the pair that just committed; it does not put origin fields on the wire.

- Create: `basis = None`; master accepts if the path is absent.
- Update: master accepts if current `FileNode == basis`.
- Success: master writes the file under `central_root` (atomic apply), updates index, recomputes ancestor `DirNode`s, replies `CasAccept { checkout_id, path, file_node: Some(...) }`, fans out one `FileAnnounce` per other interested checkout. The origin slave sets `last_synced` from `CasAccept`.
- Failure: `CasReject { checkout_id, path, current }`. Slave writes its local bytes to the sidecar (if content differs), then pulls `current` onto the live path and sets `last_synced`.
- `kind = Dir`: announce only, no bulk stream. `kind = Symlink`: bulk body is the target bytes (`Whole`).

**Delete**

```
Delete { checkout_id, path, basis: FileNode }
```

Master accepts iff current `FileNode == basis`, then removes the path, replies `CasAccept { checkout_id, path, file_node: None }`, fans out `Delete` with that basis.

Replica delete on a slave: delete the live path only if local `FileNode == last_synced` (or `==` announced basis). If local content differs, sidecar the local bytes, then delete the live path (master won).

**Master → slave announce** (watcher or fan-out)

Same `FileAnnounce` / `Delete` with `origin` = master (no checkout) and `basis` = the pre-change `FileNode` (or `None` for create). Slave:

| Local state | Action |
|---|---|
| absent, create | apply |
| `FileNode == basis` | apply |
| `FileNode == new` | no-op, refresh `last_synced` |
| content_hash differs | sidecar local, apply incoming |
| content_hash same, meta differs | apply incoming meta |

**Atomic apply:** write to `{checkout_local}/.arborsync-tmp/<unique>` (same filesystem), `fsync`, `rename` over the target, then update the index. Never patch in place. Directories: `create_dir_all` with mode; deletes are children-first. Corrupt delta → request `WholeFile` once; still fail → leave last good live file, log, wait for next reconcile.

**Sidecar path:** `{checkout_local}/.arborsync-conflicts/{canonical-relative}--{content_hash_hex[0..16]}`. Create parent dirs as needed. Never place conflict files beside the original under a syncable name.

**Type change** (file ↔ dir ↔ symlink): one `FileAnnounce`. CAS on the old `FileNode`. Accept deletes then creates, one `commit_leaf_with`, one `CasAccept`. Fan-out uses the previous `FileNode` as basis.

**Same-slave central overlap:** apply per checkout independently. Origin checkout is skipped on fan-out; the other local copy is updated via announce, not by copying locally out-of-band.

There is no `latest-wins` / `local-wins` / `manual` policy knob and no `max_update_age_seconds`.

---

### 9. Content transfer (`copia`)

Recipient-driven. Never compute a forward delta against a cached snapshot of the other side.

1. After a successful CAS decision (or a pull the slave already knows it wants), the **recipient** of bytes sends `SignatureRequest { checkout_id, path, want_hash, signature }` where `signature` is `copia`’s signature of the local basis, or empty if there is no basis / size < 4 KiB / first create / symlink / `encode_control` of that request would exceed 1 MiB. An empty signature means the sender must use `encoding = Whole`.
2. Sender replies on a **bulk stream**: raw file bytes (`Whole`), symlink target bytes (`Whole`), or a `copia` delta (`Delta`). Directories have no bulk transfer. The body is sent as chunks of at most 16 MiB. A whole-file apply writes each chunk to `.arborsync-tmp` and hashes that file. A chunk larger than 16 MiB is refused before that chunk is allocated. The logical body may be larger than 1 GiB.
3. Recipient verifies BLAKE3 == `want_hash` before rename (`want_hash` is `content_hash`, not `FileNode`).

`copia` is the delta engine only. Do not use its hub/bisync CLI protocol.

---

### 10. Reconcile (slave-driven)

After `SubscribeAck`, every rescan interval, and on reconnect:

1. Slave sends `RootReport { checkout_id, path: central, root }` for each checkout. The `SubscribeAck` report uses the current index and does not wait for a still-running rescan walk. Before that report, directory hashes that do not match indexed children are rewritten, so a stale parent hash cannot match the master and hide a slave-only file. Names the walk indexes in that session are announced as they are found.
2. Master replies `RootAck { matched, master_root }`.
3. On mismatch (or empty slave), slave walks:
   - `DirListRequest` / `DirListResponse` for the directory (`name`, `kind`, `node_hash`). A listing that would exceed the 1 MiB control frame is split. `DirListResponse.more` means later names remain. The slave must not treat those unsent names as absent. It continues with `DirListRequest.after` set to the last name on the page.
   - Name only on master → pull create (or `Mkdir`).
   - Name only on slave → `FileAnnounce` create when `last_synced` is absent or local still equals it. The slave clears `last_synced` before that announce so the bytes are offered again with `basis = None`. If local differs, announce CAS. A `Delete` here used to confirm a master file that was already gone and then never offer the slave's copy again. After a create or CAS announce of a directory, the slave also sends `DirListRequest` for that path. The master lists the directory after it applies the announce. That walk covers nested leftover files in the same session.
   - Both present, hashes differ → recurse if dir; if file, 3-way on `last_synced`:
     - local == last_synced, master != last_synced → pull;
     - local != last_synced, master == last_synced → announce CAS;
     - both differ and local != master → announce CAS; expect `CasReject` or win; §8 handles the loser.

A stored restore epoch changes the slave-only arm for paths that epoch covers. `Subscribe` is answered with `RestoreEpochs` and then `SubscribeAck` when the master has at least one epoch. No stored epoch keeps a single `SubscribeAck`. The slave keeps an epoch whose generation is greater than the row in `applied_epochs`. It also sends `RootReport` for each unapplied prefix the checkout central covers. `RootAck` with `matched` true on that prefix stores the generation and drops the epoch. While it is unapplied, `decide_under` with `TreeAuthority::Restore` deletes a slave-only path (`DropLocal`) instead of announcing it. `DropLocal` sidecars the live file only when its content hash differs from the stored last-synced content hash. Both present, different hashes, and not two directories, is a pull even when local differs from `last_synced`. Two directories with different hashes still recurse. `decide_child` is unchanged, so a path outside every unapplied epoch still announces a slave-only create. The operator steps are in [`restoring.md`](restoring.md).

Initial populate is this walk with `last_synced` empty.

Master does **not** buffer updates for offline slaves. Reconnect + reconcile is the only catch-up.

---

### 11. Wire protocol

**Framing.** Quinn streams are byte streams. Every control message is:

```
u32be length || bincode(Envelope)
Envelope { version: u16 = 1, msg: ProtocolMessage }
```

One long-lived **control stream** (opened by the slave after handshake). **Bulk streams** are one transfer each: a framed `BulkHeader`, then chunks of at most 16 MiB (`u32be len || bytes`) whose concatenation is `size` bytes. Do not put file bodies inside bincode.

Handshake preamble / first Noise payload: ASCII `arborsync-v1`. Hyphae has no ALPN; this is the version pin. Mismatch → disconnect.

```rust
pub struct CheckoutRef { pub id: String, pub central: String }
pub struct CheckoutAck { pub id: String, pub central: String, pub master_root: [u8; 32] }

pub enum ProtocolMessage {
    Subscribe { slave_id: String, checkouts: Vec<CheckoutRef> },
    SubscribeAck { checkouts: Vec<CheckoutAck> }, // id, central, master_root
    SubscribeReject { reason: String, denied_centrals: Vec<String> },

    RootReport { checkout_id: String, path: String, root: [u8; 32] },
    RootAck { checkout_id: String, path: String, matched: bool, master_root: [u8; 32] },
    DirListRequest { checkout_id: String, path: String, after: Option<String> },
    DirListResponse {
        checkout_id: String,
        path: String,
        after: Option<String>,
        entries: Vec<DirEntry>,
        more: bool,
    },

    FileAnnounce {
        checkout_id: String,           // origin (slave→master) or target (master→slave)
        path: String,
        new: FileMetadata,
        basis: Option<[u8; 32]>,       // FileNode; None = create
    },
    Delete {
        checkout_id: String,
        path: String,
        basis: [u8; 32],
    },
    Rename {
        checkout_id: String,
        from: String,
        to: String,
        from_basis: [u8; 32],
        to_new: FileMetadata,
    },
    CasAccept { checkout_id: String, path: String, file_node: Option<[u8; 32]> }, // None = delete
    CasReject { checkout_id: String, path: String, current: Option<FileMetadata> },

    SignatureRequest { checkout_id: String, path: String, want_hash: [u8; 32], signature: Vec<u8> },
    Error { code: String, message: String },
    Disconnect { reason: String },
    RestoreEpochs { epochs: Vec<RestoreEpoch> },

    // Online recovery & server-enforced epoch fencing (appended after RestoreEpochs):
    RecoveryState { entries: Vec<RecoveryEntry> },
    EpochReport { checkouts: Vec<CheckoutEpochReport>, claims: Vec<RecoveryClaim> },
    RecoveryPush { checkout_id: String, epoch_id: EpochId, path: String, new: FileMetadata },
    RecoveryDelete { checkout_id: String, epoch_id: EpochId, path: String, recursive: bool },
    RecoveryRootReport { checkout_id: String, epoch_id: EpochId, path: String, root: Option<SubtreeRoot>, rescan_complete: bool },
    EpochCleared { checkout_id: String, epochs: Vec<ClearedEpoch> },
    RecoveryPreviewResult { checkout_id: String, preview_id: EpochId, prefix: String, creates: u64, replaces: u64, deletes: u64, sample: Vec<PreviewChange> },
}

pub struct RestoreEpoch { pub prefix: String, pub generation: u64 }

pub struct DirEntry { pub name: String, pub kind: EntryKind, pub node_hash: [u8; 32] }

pub struct BulkHeader {
    pub path: String,
    pub checkout_id: String,
    pub want_hash: [u8; 32],
    pub encoding: BulkEncoding, // Whole = 1, Delta = 2
    pub size: u64,
}
```

`RestoreEpochs` and the online recovery messages (`RecoveryState` through `RecoveryPreviewResult`) are appended after the base `ProtocolMessage` variants, so existing variant indexes stay valid. When the master has active or sealed recovery epochs overlapping a slave's checkouts, it sends `RecoveryState` before `SubscribeAck` (and keeps legacy `RestoreEpochs` for prefixes not yet represented in `recovery_epochs`). Slaves pipeline `EpochReport` immediately after `Subscribe`. Priority recovery control frames (`RecoveryState`, `EpochCleared`) bypass normal fan-out backpressure (`set_writable(false)`). An older slave that cannot decode `RecoveryState` or does not send `EpochReport` is fenced server-side (`epoch_unapplied`) and cannot push stale files.

Paths in every message are canonical. `checkout_id` is required on slave-scoped messages so a slave with central overlap can route to the right local tree. Keep-alive is QUIC’s; no application `Heartbeat`.

A payload whose bytes after the length start with `asp1` is a peer frame, not a `ProtocolMessage`. Tag `1` is a directory. Tag `2` is a report. A malformed `asp1` frame is skipped and logged. A malformed file frame still drops the session. `Roster::push` still accepts only `ProtocolMessage`. The directory lives in one slot on the live slave and is written on the control stream before the next file batch. `set_writable(false)` clears the file outbox and leaves that slot.

The report is the slave's own pace and queue depth. Pace is `idle`, `busy`, or `stuck`. `Health::Failed` is reported as `stuck`. The status line still prints `failed`. Queue depth is the saturating sum of pending, pending pulls, pending renames, parked, sending, and work. The slave sends a report every 5 seconds while the session is up, including when `status_interval_seconds` is 0. A replaced session uses a new generation. The first report of that generation applies even when the sequence went backwards. A duplicate sequence is ignored. A report from an older generation is ignored.

The directory is `Waiting` until this link has received one. `Current` lists every other ACL id and may be empty. The local slave is omitted. An id that has never subscribed is disconnected, idle, depth 0, and not fresh. Disconnect keeps the last pace and depth, clears presence, and is not fresh. Fresh is true only while the card is connected and the master accepted a report within three report periods (15 seconds). Silence does not change pace.

A co-located client reads one snapshot from the slave's unix socket and then the connection closes. That frame uses `aspv`, not `asp1`. The query does not touch the status ledger. The socket mode defaults to `0660` so a process in the slave's group can connect. `peer_socket_mode` is an octal string (`600` restores owner-only). Connecting requires write permission on the socket.

---

### 12. Transport

- Transports: master defaults to `transport = "both"` (binding both UDP and TCP on `listen_addr` so QUIC/UDP and TCP slaves connect concurrently on the same port), and can also be restricted to `"quic"` or `"tcp"`. Slaves select `transport = "quic"` (default, UDP via `quinn` 0.11 + `quinn-hyphae` 0.1) or `transport = "tcp"` (TCP with `hyphae-handshake` Noise XX + encrypted credit-based stream multiplexer). The hyphae **PSK modifier and QUIC 0-RTT are not implemented** — do not specify them.
- Pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s`.
- Listen: UDP and TCP (`both`, default), UDP only (`quic`), or TCP only (`tcp`), default `0.0.0.0:8443`.
- Slave verifies master static key; master maps slave static key → ACL.
- Unknown keys and `slave_id` mismatches are disconnects, rate-limited per source IP. A checkout `central` outside `allowed_prefixes` is `SubscribeReject` (not a disconnect and not a rate-limit hit).
- Reconnect: exponential backoff, then `Subscribe` + reconcile. No 0-RTT, no replay of announces. The new session gets a new peer-report generation, so a late report from the previous task does not land on the new card. The directory for that slave goes back to `Waiting` until the master sends one.
- Both transports expose the same session surface in `arborsync_core::transport` (`Listener`, `Incoming`, `ClientEndpoint`, `Connection`, `SendStream`, `RecvStream`): peer static key, one bidirectional control stream, concurrent unidirectional bulk streams, best-effort datagrams, keep-alive (10 s ping / 30 s idle timeout), and `close`.

---

### 13. Storage

**redb only.** No backend switch.

```rust
pub struct CheckoutId(pub String); // master: CheckoutId("")

pub trait Storage: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;
    fn open(path: &std::path::Path) -> Result<Self, Self::Error> where Self: Sized;

    fn get_meta(&self, ck: &CheckoutId, path: &str) -> Result<Option<FileMetadata>, Self::Error>;
    fn get_dir_node(&self, ck: &CheckoutId, path: &str) -> Result<Option<[u8; 32]>, Self::Error>;
    fn get_last_synced(&self, ck: &CheckoutId, path: &str) -> Result<Option<[u8; 32]>, Self::Error>;
    fn range_meta(&self, ck: &CheckoutId, prefix: &str)
        -> Result<Vec<(String, FileMetadata)>, Self::Error>;
    fn range_dir_nodes(&self, ck: &CheckoutId, prefix: &str)
        -> Result<Vec<(String, [u8; 32])>, Self::Error>;

    fn begin_write(&self) -> Result<WriteBatch<'_>, Self::Error>;
    fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), Self::Error>;
}

pub trait WriteBatch {
    fn put_meta(&mut self, ck: &CheckoutId, path: &str, meta: &FileMetadata) -> Result<(), Error>;
    fn del_meta(&mut self, ck: &CheckoutId, path: &str) -> Result<(), Error>;
    fn del_meta_prefix(&mut self, ck: &CheckoutId, prefix: &str) -> Result<(), Error>;
    fn put_dir_node(&mut self, ck: &CheckoutId, path: &str, node: [u8; 32]) -> Result<(), Error>;
    fn del_dir_node(&mut self, ck: &CheckoutId, path: &str) -> Result<(), Error>;
    fn del_dir_prefix(&mut self, ck: &CheckoutId, prefix: &str) -> Result<(), Error>;
    fn put_last_synced(&mut self, ck: &CheckoutId, path: &str, file_node: [u8; 32]) -> Result<(), Error>; // stored value may be 32 or 64 bytes
    fn del_last_synced(&mut self, ck: &CheckoutId, path: &str) -> Result<(), Error>;
    fn commit(self) -> Result<(), Error>;
}
```

A metadata change and its ancestor `DirNode` updates and `last_synced` write commit in **one** batch. The earlier sketch with `get`/`put` outside `transaction()` is not the API.

**Tables:** `meta` (ck, path) → `FileMetadata`; `dir_nodes` (ck, path) → `[u8;32]`; `last_synced` (ck, path) → 32-byte `FileNode`, or 64 bytes (`FileNode` || `content_hash`) when the agreed content hash is stored. Master `ck` is the empty string. `restore_epochs` maps a canonical prefix to a legacy restore mark (`Replacing` / `Sealed`). `recovery_epochs` maps a canonical prefix to a `MasterRecoveryMark` (`Recovering` or `Sealed` with 128-bit `EpochId` and monotonic `seq`, plus `\0next_seq`). `slave_epochs` records server-side clearance `(slave_id, checkout_id, prefix) → SlaveEpochRecord` for dual verification. On the slave: `applied_epochs` stores legacy restore generations, `applied_recovery` stores `(ck, prefix) → AppliedEpochRecord`, and `source_recovery` stores persisted local push-only recovery shields (`ck → SourceRecovery`) that survive disconnects and restarts.

---

### 14. Configuration (summary)

**Master** `/etc/arborsync/master.toml`

```toml
central_root = "/central"
listen_addr = "0.0.0.0:8443"
transport = "both"              # both (default) | quic | tcp
master_key_path = "/etc/arborsync/master.key"
db_path = "/var/lib/arborsync/index.redb"
log_level = "info"
watcher_debounce_ms = 200
rescan_interval_seconds = 60
status_interval_seconds = 5
max_checkouts_per_slave = 100
max_connections = 100
max_connection_attempts_per_minute = 60

# [tune.hashing]
# workers = "nproc"

[[slaves]]
id = "dev-alice"
public_keys = ["hex:32-byte-x25519-public"]
allowed_prefixes = ["/src", "/docs"]

[[slaves]]
id = "backup-1"
public_keys = ["hex:32-byte-x25519-public"]
allowed_prefixes = ["/"]
```

**Slave** `~/.config/arborsync/slave.toml`

```toml
slave_id = "dev-alice"
master_addr = "master.example.com:8443"
transport = "quic"              # quic (default) | tcp
slave_key_path = "~/.config/arborsync/slave.key"
master_public_keys = ["hex:32-byte-master-public"]
db_path = "/var/cache/arborsync/cache.redb"
log_level = "info"
max_checkouts_per_slave = 100
watcher_debounce_ms = 200
rescan_interval_seconds = 60
status_interval_seconds = 5
# peer_socket = "/var/cache/arborsync/peers.sock"  # omitted: peers.sock beside db_path
# peer_socket_mode = "660"                        # octal, omitted means 660

# [tune.hashing]
# workers = "nproc"
# [tune.fulfill_parked]
# inflight = 4

checkouts = [
    { id = "src",  central = "/src",  local = "/opt/projects/src" },
    { id = "docs", central = "/docs", local = "/opt/projects/docs" },
]
```

A `/` checkout on `dev-alice` is `SubscribeReject`ed. Full-replica / overlap checkouts belong on a slave whose ACL includes `/` (see `backup-1` in §3).

Both sides enforce the same `max_checkouts_per_slave`. Config files are `0600` (they hold key *paths*, and slaves hold master pins). Private key files are `0600`.

`rescan_interval_seconds` of `0` is a parse error. A zero timeout would walk on every watch pass.

`[tune.hashing].workers` is `"nproc"` or 1 through 256 on both roles. `[tune.fulfill_parked].inflight` is 1 through 64 on the slave. Omit both tables for those defaults. `0` is a parse error. A `[tune]` hop other than `hashing` or `fulfill_parked` is a parse error. Master `[tune.fulfill_parked]` is `TuneNotOnRole`. Both knobs apply on SIGHUP. There is no NixOS option for either key.

CLI overrides: `--config PATH`. Env: `ARBORSYNC_CONFIG`, `ARBORSYNC_LOG_LEVEL`. Do not put key material in the environment.

---

### 15. Workspace and dependencies

```
arborsync/
├── Cargo.toml          # workspace, binary `arborsync`
├── flake.nix           # package + NixOS module
├── flake.lock
├── nix/                # module.nix, eval fixture
├── core/               # arborsync-core
└── src/                # master / slave / keygen / recompute / path subcommands
```

```toml
[dependencies]
arborsync-core = { path = "core" }
tokio = { version = "1", features = ["full"] }
quinn = { version = "0.11", default-features = false, features = ["runtime-tokio"] }
quinn-hyphae = "0.1.0-beta.0"
copia = "0.3"
notify = "8"
notify-debouncer-full = "0.5"
notify-debouncer-mini = "0.5"
redb = "2"
bincode = "2"
serde = { version = "1", features = ["derive"] }
blake3 = "1"
time = { version = "0.3", features = ["serde"] }
filetime = "0.2"
clap = { version = "4", features = ["derive"] }
log = "0.4"
env_logger = "0.11"
thiserror = "2"
anyhow = "1"
```

Quinn is `runtime-tokio` only. Hyphae supplies crypto. See [`quic-transport.md`](quic-transport.md).

---

### 16. Implementation status

Status icons: ✅ built · ⚠️ partial · ❌ open · ➖ struck.

Items 1–7 below are in `arborsync-core` and the `master`, `slave`, and `keygen` binaries.

1. ✅ `core`: `FileMetadata`, path-Merkle encode/hash, `Storage` + redb, frame codec, canonical-path helpers, local-overlap check. Reserved names are dropped on local watch and rescan, and rejected on the wire.
2. ✅ `keygen` + config parse/validate (ACL, pins, checkouts).
3. ✅ Master: watch `central_root`, index, QUIC XX accept, ACL, Subscribe, CAS apply to disk, fan-out, log public pin at startup.
4. ✅ Slave: connect, pin check, Subscribe, per-checkout watch, announce, apply, sidecar, log public pin at startup.
5. ✅ Bulk `copia` streams; whole-file fallback. A whole-file body is written to `.arborsync-tmp` one chunk at a time and hashed from that file. A delta is patched from a streamed basis snapshot. Peak RAM for a whole file is one 16 MiB chunk. Bodies larger than 1 GiB still sync.
6. ✅ Reconcile walk + rescan + reconnect.
7. ✅ Config watch for checkout add/remove; SIGHUP ACL/log/status-interval/tune reload.
8. ✅ Tests: `core/tests/scenarios.rs` covers reserved dirs (local skip), two checkouts on one slave (`/src` and `/`), CAS conflict, echo suppression, ACL deny, and rescan-as-missed-watcher. Those tests call `handle`, `note_local`, and `rescan` on `MemoryStorage`. `src/watch.rs` starts a real `notify-debouncer-full` thread and asserts a FileAnnounce after a post-arm write. `tests/sync.rs` starts master and slave over QUIC and asserts a post-connect write crosses. Wire reserved-name reject is covered in `core/tests/master.rs` and `core/tests/slave.rs`. `tests/cli.rs` sends SIGHUP after an ACL row is removed and waits for the close plus a refused reconnect, and rewrites the slave config and waits for resubscribe from the config watch.

**✅ Framing and storage.** `decode_control` reads `Envelope.version`, then `ProtocolMessage`. An unknown version is `FrameError::UnsupportedVersion`, including a v2 variant index under version 2. On-disk `FileMetadata` is `u16le META_SCHEMA_VERSION || bincode` with its own `meta_bincode_config`. Wire frames use `wire_bincode_config`. Both configs are `bincode::config::standard()` today. The schema prefix is what stops a wire change from silently reinterpreting stored rows.

**Against this spec**

| | Requirement | As built |
|---|---|---|
| ✅ | §3 overlap after symlink-resolved canonicalize | Parse checks tilde-expanded paths and `canonicalize`s a local that already exists. `Slave::open` and checkout-add reload `canonicalize` again and reject `LocalOverlap` on the resolved paths. |
| ✅ | §4 startup public pin | After `read_static_key`, `master` and `slave` log `hex:` plus 64 hex digits. Same form as `keygen` stdout. |
| ✅ | §14 / quic-transport key file `0600` on read | `write_static_key` creates the file mode `0600`. `read_static_key` rejects any other mode with `KeyError::InsecureMode` before it loads the bytes. |
| ✅ | §4 / §14 config files `0600` | `LoadedMaster::load` / `LoadedSlave::load` reject a file whose mode is not `0600` (`ConfigError::InsecureMode`). `parse` does not check mode. The NixOS unit copies `services.arborsync.master.configFile` to `/run/arborsync/master.toml` with mode `0600` and passes that path to `--config`. |
| ✅ | §4 / §12 unknown-key rate limit | `AttemptLimiter::limited` drops the accept before XX. After XX, unknown key records `allow` and closes. `slave_id` mismatch is `Reply::Hangup` (the binary also `allow`s). Prefix deny stays `SubscribeReject` and does not call `allow`. |
| ✅ | §6 reserved names on the wire | Local watch, rescan, and `note_local` skip `.arborsync-tmp` and `.arborsync-conflicts`. Master `on_announce`, `classify_delete`, `on_rename`, `plan_fulfill`, and `on_dir_list` reply `reserved_name` when the path is reserved at `central_root` or at the subscribed checkout root. Slave inbound announce, delete, and rename drop the same paths and do not apply them. |
| ✅ | §6 skip device, socket, FIFO | `collect_from_path` / `collect_for_rescan` return `Ok(None)` and log a warn for device, socket, and FIFO. The walk continues. `PermissionDenied` also returns `Ok(None)`. The §7 rescan row is the delete that follows. |
| ✅ | §6 / §7 hash only on size/mtime miss | `inspect_for_hash` reuses `content_hash` for a regular file when kind, size, and mtime match. Mode is not a miss. The returned row carries the fresh mode. Symlinks and directories always `collect_from_path`. Rescan walks, Create, Write, Metadata, and same-window Rename use it. A miss falls through to `collect_from_path`. |
| ✅ | §7 event kinds and same-window `Rename` | `notify-debouncer-full` 0.5 keeps Create, Write, Remove, Rename, and `Modify(Metadata)`. Same-window same-checkout rename is one `ProtocolMessage::Rename`. Unpaired or cross-checkout rename stays Delete plus Create. Apply is `fs::rename` plus index update, not a bulk copy. |
| ✅ | §7 a `Remove` stats before delete | Master and slave treat a `Remove` whose path still exists as a write. `git checkout` unlinks and recreates inside the debounce window. Deleting from the event alone accepted the delete, rejected the new bytes, and removed the live file. |
| ✅ | §7 / §8 slave outbound scheduler serializes conflicting CAS ops | `Slave` ingests debounced watcher batches atomically (`plan_local_batch`) into `core/src/slave/outbound.rs` (`dirty` top-down set, `rename_hints`, and hierarchical `OutboundOp` claims: `Point` lock for directory announces so children pipeline; `Subtree` lock for files, symlinks, in-flight hashes, deletes, and renames). `pump_outbound` dispatches unblocked rename hints first and dirty paths shallowest-depth-first (so parent dirs always precede children), re-pumping on `CasAccept`, `CasReject`, hash completion, inbound apply completion, and `missing_hash` fulfill aborts (with forced rehash). Eliminates stale-basis `CasReject { current: None }` across directory rename+recreate swaps (`mv dir dir.bak && mkdir -p dir/... && cp`), delete+recreate, chained swaps, and file edit/delete/rename races while a hash or announce is in flight. |
| ✅ | §7 inflight before apply | Armed before the live `rename` / `mkdir` / meta apply. Files, symlinks, dirs (`ContentHash::ZERO`), and meta-only apply all arm. |
| ✅ | §8 bulk finish re-checks CAS | `on_announce` stores the announce `basis` on `PendingApply`. `finish_apply_bulk` runs `decide_cas` against the live `FileNode` before publish. A second checkout's pending for the same path gets `CasReject` and does not overwrite the winner. |
| ✅ | §8 directory CAS | Live directories CAS on `FileNode` like files (create, meta update, delete). `last_synced` stores that `FileNode`. Master-local dir edits still `commit` as replica of record, same as files. Mode or mtime `PermissionDenied` on an existing directory is a warn, not a session error. |
| ✅ | §8 type change in one master transaction | One `FileAnnounce`. CAS on the old `FileNode`. Delete then create in the accept. One `commit_leaf_with`. One `CasAccept`. Fan-out `FileAnnounce` with previous `FileNode` as basis. |
| ✅ | §8 sidecar only for the content-hash loser | Slave announce apply, `CasReject`, and incoming `Delete` use `sidecar_if_content_differs`. Delete compares live `content_hash` with the last-synced content hash. Master `publish` does not sidecar a successful replace. |
| ✅ | §8 children-first directory delete | `remove_live` removes each child, then `remove_dir`. Files and symlinks use `remove_file`. |
| ✅ | Unrelated paths proceed during a directory delete | `prepare_delete` commits the index and returns `CasAccept` before `remove_live`. The binary runs `remove_live` on `spawn_blocking`. While that walk runs, the prefix stays in `wipes`. The watcher and rescan skip a path that prefix covers. Overlapping `FileAnnounce`, `Delete`, and `Rename` stay queued on the connection until `finish_wipe`. Other paths and other connections proceed. A failed `remove_live` logs, drops the prefix, and the next rescan indexes files still on disk. |
| ✅ | §9 patch from the live file into tmp | Specified as built. Spec §8 says never patch in place. A delta snapshots the live file into `.arborsync-tmp` and patches onto that file. A whole body is streamed into tmp one chunk at a time. |
| ✅ | §9 / §11 signature fits the control frame | `signature_request` omits the `copia` signature when `encode_control` would exceed 1 MiB. The recipient then asks for `Whole`. An oversized `SignatureRequest` used to fail `encode_control` and drop the session. |
| ✅ | §10 / §11 DirList fits the control frame | `page_dir_list` splits a directory listing so each `DirListResponse` prefers `MAX_DIR_LIST_PAYLOAD` (`MAX_CONTROL_FRAME / 4`). One child that exceeds that still goes if `encode_control` succeeds. `more` keeps the slave from treating unsent names as master-absent. An unpaged 50k-file listing used to fail `encode_control` and drop the session. |
| ✅ | §11 bulk read is not cancelled by `select!` | Master and slave `accept_uni` inside `select!`, then `read_bulk` after that arm wins. Cancelling `accept_bulk` mid-body dropped the `RecvStream` and Quinn sent `STOP_SENDING` 0. |
| ✅ | §11 control read keeps bytes across `select!` | `ControlReader.pending` retains bytes that a cancelled `read_control` already copied. Quinn `read` is cancel-safe. A cancelled `read_exact` used to treat leftover path bytes as the next length prefix. |
| ✅ | §10 `SubscribeReject` | Slave stores `denied_centrals`. `subscribe()` omits those centrals. On `SubscribeReject`, insert, log, and `Reply::Send(vec![subscribe()])` if any checkout remains, else `Reply::Hangup`. Cleared on a checkout or pin reload. Master prefix-deny stays `SubscribeReject`. `doc/subscriptions.md` matches that. |
| ✅ | §10 slave-only directory walk | `on_dir_list` follows `AnnounceCreate` / `AnnounceCas` of a directory with `DirListRequest` for that path. Nested leftover files are announced in the same session. A walk that only announced the directory used to stall resume of a tree dropped into the checkout. |
| ✅ | §11 slave control write is not on the session `select!` | The slave binary owns a writer task for the control `SendStream` and a spawned `write_bulk`. The session task keeps `read_control` live. A leftover walk that wrote a whole `Reply::Send` before reading filled the 1.25 MiB stream window with unread `SignatureRequest`s and never opened bulk. Leftover file reads run on `spawn_blocking`. Up to four small bulks can be in flight. One file larger than 16 MiB uses the large lane. Extra inbound `SignatureRequest`s stay parked with the announced size from that ingest. `kick` admits from that size, not a redb walk. Leftover dir-list pages wait while asks are parked or in flight. Rescan hashing still steps so a leftover send does not stall the rest of the tree. A second `SignatureRequest` for the same `(checkout_id, path, want_hash)` is dropped while that ask is parked or in flight. After the send finishes, a later ask fulfills again. The master re-sends when a fresh gauge shows no fulfill work and the pending row is older than one status interval. A finished ask used to be remembered for the whole session, so the master held `origin_bytes` while the slave sat idle. Watcher plus leftover walk used to fulfill the same ask twice. The second bulk hit `unknown_transfer` and held later leftover asks behind a full-file send. `apply_bulk` treats a missing pending row as success when the live bytes already hash to `want_hash`. Inbound `Error` is recorded and not echoed as `unsupported`. Outbound pull `SignatureRequest`s after `CasReject` take a second writer lane that the control task prefers over leftover `FileAnnounce`s. |
| ✅ | §7 / §10 slave crawl yields | `SubscribeAck` rescan and leftover `DirListResponse` pages walk at most 64 names per session turn. A new or changed index row is announced in that turn. The slave holds hashed announces until 64 are ready or hashing workers are idle, then one `commit_leaves` writes them. `SubscribeAck` sends the current `RootReport` before a long walk finishes. Leftover pages are stepped before a queued rescan. The watch thread queues `request_rescan` and does not drain the walk. `status` and `read_control` stay live. `Slave::rescan` drains the walk for tests. A 300k-file walk that ran inside one `handle` used to mute `status 5s` and stop reading control. A `commit_leaves` of more than one path marks new children stale and rebuilds each directory concat once. Splicing every new name walked every sibling, so one wide directory held the session task inside `crawl_step` and the 5s line stopped. Waiting for the whole walk before `RootReport` left leftover files on the slave. Rescan `lstat` runs off the session task, 64 names at a time, so `read_control` and the hash pump stay live while those stats are in flight. A partial directory is not a delete. A dir-list `Delete` waits until that rescan finishes. Each `DirListRequest` records the `CasAccept` count. `AnnounceDelete` on that page waits while the count is ahead of the request. A later request does not clear an older page's count. A nested listing used to zero the shared counter and delete files the master had just stored. Known index rows still reconcile via the `SubscribeAck` `RootReport`. |
| ✅ | §11 master control write is not on the session `select!` | `dispatch_master` and `flush_outbox` enqueue onto a writer task. Master `write_bulk` is spawned. The session keeps `read_control` and `accept_uni` live while the control window is full. |
| ✅ | §12 one live connection per `slave_id` | Replacing a session `close`s the previous `Connection` and signals the old task. `accept_session` runs the read loop in a block, then `release_session` removes the roster entry and calls `Master::disconnect` on a normal exit. A replaced session calls `drop_pending` and does not `disconnect`, so the new roster entry stays. `Reply::Hangup` breaks the loop, so `disconnect` runs. `dispatch_master` does not call `conn.close`. Unknown-key, max-connection, replacement, and ACL reload do close. |
| ✅ | §12 `Transport` trait | `Transport` is a live session. It exposes the peer static key, one control stream pair, on-demand bulk, best-effort datagrams, and `close`. `impl Transport for quinn::Connection` is the QUIC path. The master and slave binaries and `core/tests/transport.rs` call the trait. `MemoryTransport::pair` is the in-memory test impl and has no datagrams. `pair_with_datagrams` is the opt-in. Most unit tests still call `handle`. |
| ➖ | §14 `quic_*` / `reconnect_*` | Struck in `doc/configuration.md`. Not struct fields. Reconnect is 1 s, doubling, cap 60 s. |
| ✅ | §11 / §12 keep-alive | Idle timeout stays at the Quinn 30 s default. `listen` and `client_endpoint` set `keep_alive_interval` to 10 s. No application `Heartbeat`. |
| ✅ | Backpressure (`set_writable`) | `flush_outbox` polls the batch and `set_writable(peer, false)` when the batch is longer than 32. The writer task sets `writable` true after that batch is written. `set_writable(false)` clears the leftover outbox and increments `fanout_dropped` on that interval. |
| ✅ | In-flight bulk after disconnect | `Master::disconnect` drops pending rows whose `peer` is the disconnected peer. `release_session` calls it on a normal session exit, including an error return. A replaced session calls `drop_pending` and leaves the roster, so the new task keeps its entry and the old bulk cannot finish. |
| ✅ | Interval status reports | Master and slave log a `status ` summary each `status_interval_seconds` (default 5, `0` disables, max 3600). Health is `idle`, `busy`, `stuck`, or `failed`. Each line also names `bottleneck=` (the hop that is limiting progress), with `age=` and `depth=` when a wait is open. The master adds one line per slave and prints `fanout_dropped=` on the master queue fields. Reload applies the interval live. No metrics port. |
| ✅ | §14 `[tune.hashing]` / `[tune.fulfill_parked]` | `workers` is `"nproc"` or 1 through 256 on both roles. Slave `inflight` is 1 through 64. Defaults are `"nproc"` and 4. `0` and `[tune.origin_bytes]` fail parse. Master `[tune.fulfill_parked]` is `TuneNotOnRole`. Both knobs apply on SIGHUP. Hash work and master fulfill run on `spawn_blocking`. Slave leftover inflight is `FulfillAdmission`. No NixOS option. |
| ✅ | Bottleneck side-channel | The slave sends its own `bottleneck=` verdict to the master as a 25-byte QUIC datagram each status period. Not a `ProtocolMessage`. A missing or stale gauge prints `hint=absent` or `hint=stale` on that slave line only. An old peer keeps syncing. |
| ✅ | §13 `range_meta` stops at the prefix | `for_each_in_prefix` ends at the exclusive descendant bound, not `checkout_end`. Stored keys use `CanonicalPath::from_stored`. Loading `/src/drop/d00` during leftover hashing no longer walks later siblings such as `/zzz`. |
| ✅ | §7 slave rescan deletes only a path a later stat calls gone | `commit_rescan` stats a path missing from the walk. `NotFound` deletes it. `PermissionDenied` keeps the indexed row. A deleted file still leaves the index. |
| ✅ | §5 / §7 rescan commit refreshes the live directory cache | `commit_rescan` writes through `index::commit_leaves`, then drops `self.dirs` for that checkout. The next `write_indexes` reloads children from the index. |
| ✅ | §6 in-tree symlinks are not followed | `hash_file` opens with `O_NOFOLLOW`. A symlink is not hashed as the target file. If the path became a symlink after the first stat, `collect_from_path` reads it again as a link. |
| ✅ | §8 rename keeps a destination whose content differs | `on_rename` calls `sidecar_local` on `to` before `rename_live` when that row's `content_hash` differs from `to_new`. Directories still do not sidecar. |
| ✅ | §8 failed rename undo uses the path that still has the bytes | `on_cas_reject` sidecars `to` when `undo_rename_disk` fails, then `remove_path` and `apply_new` use `to`. |
| ✅ | §8 `CasAccept` memory follows the durable commit | `on_cas_accept` calls `write_last_synced`, which `commit`s, before `clear_pending_rename` and the `cas_since_dir_list` increment. |
| ✅ | §11 bulk body has a size cap | Each chunk is at most 16 MiB. `chunk_len` refuses a longer chunk before it is allocated. The QUIC apply path writes chunks to `.arborsync-tmp`. A file larger than 1 GiB still syncs. `read_bulk` still concatenates for the in-memory transport. |
| ✅ | §11 a failed fulfill answers the ask | `FulfillPlan::run` returns `Reply::Send` when the file is missing, the hash does not match, or the transfer fails. The `BulkHost` task writes that message on the control stream. |
| ✅ | §14 `rescan_interval_seconds` rejects 0 | `LoadedMaster::parse` and `LoadedSlave::parse` return `ConfigError::RescanIntervalZero`. `max_connections = 0` still refuses every new peer. |
| ✅ | §7 `repair_dir_nodes` clears `last_synced` on leaves the hash left out | A file or symlink under a repaired directory loses `last_synced`. Directories stay. |
| ✅ | §7 inflight covers a failed apply | `publish`, `finish_apply`, and `apply_rename` arm `inflight` before the live write and disarm if that apply fails. |
| ✅ | §14 slave checkout reload is one commit | `Slave::reload` validates resolved local overlap on a provisional checkout set, then deletes/inserts index rows and assigns `cfg` only after that check succeeds. |
| ✅ | §4 reload lists match `plan_reload` | §4 Reloadable / Not reloadable match `plan_reload` for both roles, including slave checkouts, `master_public_keys`, `max_connections`, and `max_checkouts_per_slave`. `slave_id` is not reloadable. Debounce, rescan interval, status interval, and tune reload. Shrinking `max_checkouts_per_slave` does not prune live interest (next `Subscribe` enforces). `configuration.md` Applied live still omits `max_checkouts_per_slave`. |
| ✅ | §4 `keygen --out` | Clap requires `--out`. `keygen::run` writes that path. |
| ✅ | §4 `path` | `arborsync path --config PATH HOST_OR_CANONICAL` prints disk, index, dir node, and last_synced for that path on a master or slave. A locked index is copied and marked `snapshot=copy`. |
| ✅ | §6 created directories use the announced mode | `mkdir_live` creates missing parents, then sets `mode & 0o7777` on each directory that call created, then mtime. Umask does not leave the announced mode. File and symlink parents, and rename destinations, use `0o755` via the same helper. |
| ✅ | §7 type-change echo | The first matching-hash watcher event is the echo. The arm stays until 2× debounce, so a `Remove` after that `Create` is still dropped and cannot delete the CAS winner. A later mode-only change still announces. |
| ✅ | §6 symlink hash reuse | Symlinks always re-read the target. Same-size same-mtime reuse is files only. |
| ✅ | §11 inbound `Error` | Inbound `Error` is recorded on both roles and answered with no control reply (`Reply::Quiet` on master; empty `Send` on slave). Unmatched variants still reply `unsupported`. |
| ✅ | §11 `decode_control` consumes the frame | `decode_control` requires the length prefix to cover exactly the bincode payload. Trailing bytes inside the prefix are `FrameError::TrailingBytes`. Bytes after the frame stay for the next read. |
| ✅ | §9 / §11 `signature_request` reports a `copia` failure | A signature error is logged and the ask is `Whole`. Omitting a signature that would exceed 1 MiB is separate and still built. |
| ✅ | §12 `AttemptLimiter` drops idle addresses | `allow` and `limited` drop an address once every hit is outside the 60 s window. A zero cap records nothing. |
| ✅ | §14 config file watch stays up | `spawn_config_watch` retries setup with backoff until the watch is up. A later successful setup delivers config-change events. SIGHUP still reloads while the watch is down. |
| ✅ | §9 apply work is off the session mutex | Session `apply_bulk` prepares under the mutex, streams or patches and hashes off the mutex, then finishes durable index update and inflight arming under the mutex again. |
| ✅ | §9 a whole file is not copied into a second buffer | `encode_bulk_owned` moves the body into the frame. `encode_bulk` remains a slice wrapper. A whole-file apply writes each 16 MiB chunk to `.arborsync-tmp` and `hash_file`s that file. `try_read_file_or_link` still returns `Vec<u8>` for callers that ask for bytes. |
| ✅ | §5 a directory rename reindexes that subtree | `Master::reindex_descendants` walks only the renamed prefix via `walk_prefix`. `Slave::reindex_descendants` walks from the destination. |
| ✅ | §13 a directory cache loads direct children | `DirChildren::ensure_loaded` and reconcile child lists use `range_meta_children` (direct children only). On redb the scan seeks past a subtree only after the cursor is inside it, so a sibling that extends a shorter name (`pages` then `pages-v2`, `readme` then `readme.md`) is still returned. `range_meta` still ends at the exclusive descendant bound. |
| ✅ | §6 collection uses `symlink_metadata` | Collection uses `symlink_metadata`. `mtime_ns` is `st_mtime * 1e9 + st_mtime_nsec`, including negative stamps. Paths are not skipped when `Metadata::modified()` would fail. |
| ✅ | §13 `last_synced` value is 32 or 64 bytes | `last_synced` values are 32 bytes (`FileNode`) or 64 bytes (`FileNode` || `content_hash`). Both widths decode. |
| ✅ | §13 dirty root before network CAS | `Slave::open` rescans when `root_is_dirty` before accepting network CAS. `Master::open` always surveys the disk. A directory hash can match its index while the named files are gone, and that used to skip the survey. Slave `commit_rescan` runs `repair_dir_nodes`. Master `rescan` does too. |
| ✅ | §10 `SubscribeAck` repairs directory hashes before `RootReport` | A parent `DirNode` can still equal the master after a child was indexed. The listing then stops and a slave-only file is never announced. `on_subscribe_ack` runs `repair_dir_nodes` before the report, so that parent hash includes the child. |
| ✅ | §7 slave watcher death rescans | If `watch_checkout` returns `Err` or `WatchStop::Restart`, the slave logs (on `Err`), queues `Work::Rescan`, re-arms, and on `Err` sleeps 1s so a broken watch cannot spin. |
| ✅ | §3 path safety re-checks the joined path | `confine_host` canonicalizes each existing ancestor and returns `PathError::EscapesRoot` when that ancestor leaves the root. Apply, ancestor mkdir, and rename undo use it. `canonical_to_host` stays the lexical join for reads. |
| ✅ | §5 post-commit Merkle check | Debug builds panic when a directory `commit_leaves_with` just wrote does not match a recompute from its children. `arborsync recompute` rewrites the master index from `/`. |
| ✅ | §9 / item 5 whole-file RAM | A whole-file body is written to `.arborsync-tmp` one chunk at a time. `StagedContent::verify` and `BulkStage::finish` hash that file with `hash_file`. A delta snapshots the basis to tmp and patches onto another tmp file. `read_bulk` still concatenates for the in-memory transport. |
| ✅ | Reload path at the binary | `tests/cli.rs` sends SIGHUP after an ACL row is removed and waits for `acl reload closed` and `unknown static key from`. It rewrites the slave config and waits for `resubscribe after reload` from the config watch. |
| ✅ | §11 peer directory query | Slave `peer_socket` (default `peers.sock` beside `db_path`, mode `0660` or `peer_socket_mode`, restart-required) serves one `PeerView` per connection. The master publishes a directory on the control stream. Pace stays the last report. Fresh is three report periods. Failed health is `stuck` on the report and `failed` on the status line. No metrics port. |
| ✅ | `arborsync restore` | `arborsync restore --config PATH --source DIR [--prefix CANONICAL] [--pretend]` copies one prefix from a directory into the central tree while the master is stopped. `--prefix` defaults to `/`. The index commit is one batch, then `repair_dir_nodes` from `/`, then seals both `restore_epochs` and `recovery_epochs`. `--pretend` writes nothing and prints each path a slave holding `--source` would pull. See [`restoring.md`](restoring.md). |
| ✅ | `arborsync recover` | Online two-key authoritative slave recovery over QUIC + local Unix `control_socket` (`control.sock`, mode `0600`). Authoritative slave persists a push-only shield (`source_recovery`) that refuses all central mutations overlapping `prefix`, bypasses stale `last_synced`, pushes creates/replaces/recursive deletes under `TreeAuthority::PushSource`, and supports read-only `--dry-run` previews, `--hold` + `finish`, and clean/partial `abort`. Master rejects non-authoritative overlapping writes (`recovery_in_progress`), pauses central local watch/rescan on `prefix`, fans out live updates, auto-seals on 4-part Merkle convergence proof, and enforces server-side epoch fencing (`epoch_unapplied`) with dual verification (`slave_epochs` + `applied_recovery`) plus quarantine (`adopt-central`) for brand-new non-empty checkouts. See [`restoring.md`](restoring.md). |
| ✅ | A new file inside a new directory reaches the peer | A watcher `Create` can name only the directory when the file was written under freeze or before the recursive watch was armed. `note_changed` on a ready directory walks children already on disk into the same `HashPlan` (`plan_existing_children` on master and slave). Seed 8 (`--steps 16 --slaves 1`) and the shrunk seed 6 artifact (`nested/z`) exit 0. See [`fuzzing.md`](fuzzing.md). |

Review findings from tree `37f8671` are closed. |

Topic documents:

| File | Role |
|---|---|
| `overview.md` | Mental model. Not normative. |
| `subscriptions.md` | §3, §4, interest, Subscribe |
| `building-updating-merkle-trees.md` | §5, §10 |
| `collecting-metadata.md` | §6 |
| `indexing.md` | §13 |
| `filesystem-scanning-watching.md` | §7 |
| `applying-updates.md` | §8, §9 |
| `pushing-updates.md` | §8–§10 (master push + fan-out) |
| `quic-transport.md` | §11, §12 |
| `configuration.md` | §14 |
| `restoring.md` | Online recovery (`arborsync recover`) and offline directory restore (`arborsync restore`) |
