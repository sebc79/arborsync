# Recovery and Restore

There are two ways to replace a central prefix from an authoritative copy:

1. **Online recovery (`arborsync recover`)** — recommended when a slave already holds the authoritative checkout and central or other slaves have drifted. Runs over the live QUIC/TCP connection with no master downtime, no TOML edits, two-key mutual consent, automatic sealing on convergence, live propagation to followers, and server-side epoch fencing against stale or newly added slaves.
2. **Offline directory restore (`arborsync restore`)** — for cold restores from a local backup archive on the master host while the master is stopped. Seals the same monotonic epoch table so stale slaves are fenced on reconnect.

---

## Online recovery from an authoritative slave (`arborsync recover`)

### How it protects your data

- **Authoritative slave shield:** Once `arborsync recover push` runs on the authoritative slave, that checkout immediately refuses all central mutations (`FileAnnounce`, `Delete`, `Rename`, `TransferResult::Rejected`, and bulk apply) overlapping the prefix. The shield is persisted in `cache.redb` (`source_recovery`) and survives disconnects, reconnects, reloads, and restarts until recovery seals or you run `arborsync recover cancel`. `SourceState` (`core/src/slave/recovery.rs`) tracks the shield/phase without duplicating pending state; all in-flight recovery operations are owned by `Slave`'s unified `OperationRegistry` (`core/src/slave/operations.rs`).
- **Two-key consent (either order):** Neither side mutates anything until both the slave (`recover push`) and the master (`recover start`) agree on `(slave_id, checkout_id, prefix, token)`.
- **Exclusive writer on master:** While recovery is active on `prefix`, master rejects steady-state writes (`FileAnnounce`, `Delete`, `Rename`, and in-flight bulks) from every other slave/checkout overlapping `prefix` (`recovery_in_progress`), and pauses central's own local watcher/rescan index mutations on `prefix` while still advancing per-prefix `change_gen` on suppressed watcher events and tracking normalized per-prefix `last_observed` deltas in an ordered `ObservedTree` (`BTreeMap` ASCII prefix-range giving `O(log N)` leaf updates and `O(log N + K)` subtree pruning, compared via `recovery_meta_equivalent` ignoring POSIX directory mtime drift so stable periodic rescans never stall sealing while genuine new, modified, or deleted central entries invalidate in-flight seals). Steady-state and recovery writes share one unified `WriteAuthority` pipeline on master (`ValidatedMutation::commit_with` with pre-collected ancestor observations and infallible post-commit bookkeeping), and recovery no-op/meta-only fast paths verify live central disk state (`observe_path`) before accepting. Unrelated prefixes continue syncing normally.
- **Live propagation + off-actor two-phase disk-verified auto-seal & pre-seal barrier:** Accepted recovery pushes and deletes fan out to connected followers immediately. When the authoritative slave reports Merkle convergence (`RecoveryRootReport` with fresh rescan complete), master requires zero overlapping outstanding work (pending bulks, active bulk streams, or in-flight central hashes) and emits `MasterStep::VerifyRecoverySeal(SealVerifyJob)` to run two-phase uncached verification off-actor (`tokio::task::spawn_blocking`, bounded in `src/master.rs`) so unrelated prefixes never stall: Pass 1 hashes every file/symlink via `observe_path_once_stable_with_stat` while recording `DirSnapshot`s and `LeafSnapshot`s, and Pass 2 re-stats and re-enumerates every visited directory and re-stats every visited leaf via `recheck_seal_snapshots`. `Master::finish_verify_recovery_seal` settles the outcome on the actor, refuses to seal (without reconciling a torn manifest) if Pass 2 saw concurrent disk changes, per-prefix `change_gen` advanced, or overlapping work started, and executes a fast on-actor pre-seal `recheck_seal_snapshots` barrier immediately before reconciling and committing `Sealed` to `redb` (closing the off-actor return, watcher-debounce, and actor-queue window). Once verified and matching, master auto-seals the epoch and broadcasts `Sealed` on a priority lane never dropped by fan-out backpressure. *Operational caveat:* POSIX userspace verification cannot atomically lock an entire directory tree against external writers racing concurrently with or after the final pre-seal metadata barrier; **strict recovery isolation requires quiescing external writers to the central prefix during the final seal or using filesystem snapshot isolation**.
- **Server-enforced epoch fencing:** Every sealed epoch has a random 128-bit `epoch_id` and monotonic `seq`. Until a slave proves Merkle convergence on that epoch, master rejects its writes with `epoch_unapplied` — blocking offline stale slaves (including ABA CAS races), old binaries that do not send `EpochReport`, VM snapshot rollbacks, and copied `cache.redb` files via dual verification (`slave_epochs` on master + `applied_recovery` on slave).
- **Quarantine for brand-new non-empty checkouts:** A newly added checkout with no sync history under the recovered prefix behaves safely:
  - Empty local directory → automatically pulls central's recovered tree and unlocks.
  - Non-empty local directory → **quarantined** (neither central nor local disk is touched) until you run `arborsync recover adopt-central` (pull central, saving local files to `.arborsync-conflicts/` unless `--no-sidecar`) or `arborsync recover push` (declare it authoritative instead).

### Standard procedure

#### 1. Arm the authoritative slave (works live or while stopped)

```bash
arborsync recover push --checkout src
# Optional: restrict to a sub-prefix or pick an explicit token:
# arborsync recover push --checkout src --prefix /src/app --token rec-1234abcd
```

The command immediately shields the checkout against central changes and prints a confirmation token and the exact `recover start` command to run on the master.

#### 2. Start recovery on master (and wait for convergence)

```bash
arborsync recover start \
  --slave dev-alice --checkout src --prefix /src --token rec-xxxxxxxx \
  --wait --include-connected-slaves
```

- Omit `--wait` to return immediately and monitor with `arborsync recover status` or `arborsync recover wait --prefix /src --include-connected-slaves` (use `--timeout SECS` to bound waits; `0` waits forever).
- Pass `--replace` to replace an existing overlapping active recovery.
- Once the authoritative slave proves Merkle convergence, master auto-seals the epoch immediately.
- You may also run `recover start` on master **before** running `recover push` on the slave; master locks `prefix` against all other slaves and waits at `waiting-for-source` until the authoritative slave arms with the matching token.

#### 3. Monitor status and per-slave epochs

```bash
arborsync recover status                # auto-detects master.toml or slave.toml
arborsync recover epochs                # master: all active/sealed epochs and per-slave state
```

Both commands talk to the daemon's local Unix `control_socket` (`control.sock` beside `db_path`, mode `0600`) and fall back to opening `db_path` directly (`RedbStorage::open_existing`) when the daemon is stopped (returning an actionable error if the database is locked without an available control socket). Active recoveries, fences, and quarantines also appear as `recovery=...` on the periodic `status` log line.

#### 4. Resolve a quarantined brand-new checkout

If `arborsync recover status` shows a newly added checkout as `quarantined`:

```bash
# Discard/sidecar its local files and adopt central's recovered tree:
arborsync recover adopt-central --checkout src
# (Pass --no-sidecar to skip copying local conflicts to .arborsync-conflicts/)
```

#### 5. Abort or cancel

```bash
# On master:
arborsync recover abort --prefix /src                 # succeeds cleanly if 0 writes landed
arborsync recover abort --prefix /src --seal-partial  # seal central's current partial tree
arborsync recover abort --prefix /src --resume-steady # release lock and resume 3-way CAS

# On the authoritative slave (after abort, the slave stays shielded until explicitly cancelled):
arborsync recover cancel --checkout src
```

If an older offline `arborsync restore` was interrupted mid-copy, `arborsync recover abort --prefix /src` also clears the stuck `Replacing` mark while master is stopped.

---

## Offline restore from a directory (`arborsync restore`)

Use this when the master is stopped and you have a local directory or extracted backup archive on the master host. `arborsync restore` does not open tar files.

`--prefix /` is the whole central tree. Paths outside the prefix stay untouched on disk and in the index.

### Stop the master and run restore

```bash
arborsync restore --config /etc/arborsync/master.toml --source /tmp/good-src --prefix /src
```

- `--source` is the directory that becomes `--prefix` (`source/foo` → `{prefix}/foo`). Omit `--prefix` to restore `/`.
- **Central-anchored fail-closed complete manifests (`RestoreContext` / `RestoreSession`, `CompleteManifest`, typed `RestorePlan`, pre-materialization, & FD-backed `WidenGuard`):** `plan_prefix`, `pretend_lines`, and `restore_prefix` route through `RestoreContext` (also exposed via `RestoreSession` for deterministic testing), which owns the entire `plan` / `pretend_lines` / `execute` pipeline: it opens `meta::RootHandle` once at `source` and once at `central_root`, resolves every prefix component with `openat(..., O_NOFOLLOW | O_DIRECTORY)` (so escaping intermediate symlinks in central prefixes fail closed across `pretend_lines`, `plan_prefix`, widening, and `restore_prefix` / `apply_disk`), and builds private-constructor `CompleteManifest`s via `CompleteManifest::collect(fs: meta::RootedFs<'_>, prefix, ...)` (removing unconfined path observation) using `RootedFs::read_dir_names` (`DirectoryListing::{Entries(Vec<String>), Missing, Obstructed(CanonicalPath), Unreadable}`) and `RootedFs::observe_complete` (`CompleteObservation::{Present(VerifiedMetadata), Absent, Obstructed(CanonicalPath), Unreadable, Special}`), with `RootedFs::ensure_live_root()` verified at every observation and apply mutations anchored on `RootedTarget` / `RootHandle`. Any unreadable (e.g. `chmod 000`), obstructed, escaping-symlink, or vanished directory or file aborts with an error (such as `PermissionDenied` or `EscapesRoot`) rather than silently treating an unreadable subtree as empty and computing destructive `RestoreAction::Delete` plans; non-regular special files (FIFOs, sockets, devices) are explicitly classified as `CompleteObservation::Special` and skipped per `spec.md` §6. Before allocating `Replacing` or executing any central deletes, `RestoreContext::execute` pre-materializes and `BLAKE3`-verifies all required source files and symlinks into central's shared `.arborsync-tmp` via `VerifiedContent::stage_from_rooted_source` (retaining open verified descriptors up to `MAX_PINNED_PRESTAGE_FDS = 16` and calling `release_fd()` beyond that cap while re-verifying `(dev, ino)` + `BLAKE3` on install). Typed `RestorePlan` classifies `existing_dirs_to_widen` strictly from existing `FileMetadata::Dir` entries in `central_manifest` with `(mode & 0o700) != 0o700` (so replacing a central regular file with a nested source directory succeeds without false `NotADirectory` errors). Separate FD-backed `WidenGuard`s — `ancestor_widen_guard` for strict read-only ancestors strictly above `prefix` (restored via `fchmod_fd_or_proc` before `commit_manifest`) and `subtree_widen_guard` for existing read-only directories covered by `prefix` (disarmed once final source modes apply) — hold 0 FDs for already-writable directories. Post-apply live metadata refresh and `commit_manifest` ancestor stats run strictly through `RootedFs::refresh_disk_meta` and `RootedFs::inspect_target`.
- The command prints the prefix, generation, and copy/replace/delete counts, commits the index in one `commit_leaves_with_dirs` batch, and seals an epoch in `recovery_epochs` so reconnecting slaves are fenced server-side until they converge.
- If the master is still running, the command fails and tells you to stop the master.
- If interrupted mid-copy, re-run `arborsync restore` (keeps the same generation) or run `arborsync recover abort --prefix /src` to clear the interrupted mark.

### Preview what a slave would pull (`--pretend`)

```bash
arborsync restore --config /etc/arborsync/master.toml --source /tmp/good-src --prefix /src --pretend
```

`--pretend` writes nothing and does not require stopping the master. It lists paths a slave holding `--source` would pull (`replace` or `delete`) if connected without restoring. No output means that slave would only push.
