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
- **Central-anchored fail-closed complete manifests (`RestoreContext` / `RestoreSession`, `RestoreDestination`, `CompleteManifest`, `FileIdentity` / `ExpectedDirectory`, typed `RestorePlan`, `ExpectedEntry::DirExact` conditional mutations, `DescriptorBudget`, iterative traversal + upfront `validate_and_prepare_central_dir` + spillable `WidenStack`, & single-pass `VerifiedDestinationManifest`):** `plan_prefix`, `pretend_lines`, and `restore_prefix` route through `RestoreContext` (also exposed via `RestoreSession` for deterministic testing), which owns the entire `plan` / `pretend_lines` / `execute` pipeline: it opens `meta::RootHandle` once at `source` and captures the destination explicitly as `RestoreDestination::{Existing(RootHandle), Missing { parent, remaining, central_root }}` (resolving every prefix component with `openat(..., O_NOFOLLOW | O_DIRECTORY)` so escaping intermediate symlinks in central prefixes fail closed across `pretend_lines`, `plan_prefix`, widening, and `restore_prefix` / `apply_disk`), and builds private-constructor `CompleteManifest`s via `CompleteManifest::collect(fs: meta::RootedFs<'_>, prefix, ...)` (removing unconfined path observation) using `RootedFs::read_dir_names` (`DirectoryListing::{Entries(Vec<String>), Missing, Obstructed(CanonicalPath), Unreadable}`) and `RootedFs::observe_complete_with_identity` (`CompleteObservation::{Present(VerifiedMetadata), Absent, Obstructed(CanonicalPath), Unreadable, Special}` plus exact kernel `meta::FileIdentity { dev, ino }`, recorded into `CompleteManifest.dir_identities` and exposed as `ExpectedDirectory { identity, mode }`), with `RootedFs::ensure_live_root()` verified at every observation and apply mutations anchored on `RootedTarget` / `RootHandle`. Any unreadable (e.g. `chmod 000`), obstructed, escaping-symlink, or vanished directory or file aborts with an error (such as `PermissionDenied` or `EscapesRoot`) rather than silently treating an unreadable subtree as empty and computing destructive `RestoreAction::Delete` plans; non-regular special files (FIFOs, sockets, devices) are explicitly classified as `CompleteObservation::Special` and skipped per `spec.md` §6. When `central_root` does not yet exist, `RestoreDestination::materialize()` creates each missing component strictly via `mkdirat` (failing closed on `EEXIST`, e.g. post-collect symlink substitution) + `openat(O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` + `fsync`, wraps the final descriptor via `RootHandle::from_owned_fd`, verifies the live root, and prepares it via `apply::prepare_root_with_handle`. Single canonical equivalence `restore_entry_matches(actual, expected)` (`actual == expected`, covering all synchronized Merkle attributes: `kind`, `size`, `content_hash`, `mode`, `mtime_ns`) governs planning (`RestorePlan::build`), live destination verification (`VerifiedDestinationManifest::verify`), and `already_matched` checks. Before allocating `Replacing` or executing any central deletes, `RestoreContext::execute` pre-materializes and `BLAKE3`-verifies all required source files and symlinks into central's shared `.arborsync-tmp` via `VerifiedContent::stage_from_rooted_source` under the shared `DescriptorBudget::RESTORE_DEFAULT` (`max_prestage_fds = 4`, `max_sync_fds = 4`, `max_widen_fds = 4`; aggregate 12 FDs across pre-staging calling `release_fd()` while re-verifying `(dev, ino)` + `BLAKE3` on install, `DirSyncBatch`, and `WidenStack`, leaving generous headroom under a 64-FD soft `RLIMIT_NOFILE` limit). Typed `RestorePlan` explicitly models every entry via `PlannedLeaf::{Install, Retain, Delete}`. Disk application (`apply_disk`) runs an explicit iterative `Vec<TraversalFrame>` loop (zero call-stack recursion) paired with a spillable `WidenStack` (`WidenEntry::{Pinned, Spilled}` spilling oldest FDs under `max_widen_fds` and reopening descriptor-relatively beneath `central_handle` while verifying `(dev, ino)` before `fchmod_fd_or_proc` on unwind), holding 0 FDs for writable directories so both wide (110+ existing read-only sibling directories) and deep (68+ nested read-only directories) restores succeed under a 64-FD soft limit; before entering **any** existing central directory frame (even when already `0o700` or `!need_write`), `validate_and_prepare_central_dir` unconditionally validates live `is_dir()`, `(dev, ino)`, and `mode & 0o7777` against `ExpectedDirectory` before recursing or widening. Every restore filesystem write executes strictly conditional mutations (`Mutation::Create`, `Mutation::Replace { expected }`, `Mutation::Remove { expected }` via `execute_conditional`, with zero `ForceRemove`/`ForceInstall`, rejecting `TxOutcome::Diverged` as a hard error): conditional directory `Remove` and `Replace` mutations pass `ExpectedEntry::DirExact { mode, dev, ino }` (verified via `matches_with_identity` across `prepare`, `apply`, and `validate`, and failing closed in `matches()`) to reject substituted directories even with identical permission bits, and obsolete central directories or central directories scheduled for dir-to-file/symlink replacement are emptied deepest-first (`TraversalFrame::{EnterEmptyCentralDir, FinishEmptyCentralDir}` with `EmptyDirFinalAction::{RemoveDir, ReplaceWithLeaf}`) before conditionally removing or replacing the now-empty directory, so concurrently appearing entries can never be destroyed. Before `commit_manifest` and epoch sealing (and on the `already_matched` fast path), private-constructor `VerifiedDestinationManifest::verify` re-collects `live_dest` via `CompleteManifest::collect` and performs a single ordered lockstep comparison against `expected_source` using `restore_entry_matches`, rejecting unexpected extra entries, missing entries, or any metadata/content mismatch, and computing and storing `verified_root: DirNode` (required when sealing `SealedEpoch` and checked against `walk_node` on `already_matched`); `VerifiedDestinationManifest` is the sole manifest accepted by `commit_manifest` and epoch sealing, with ancestor stats checked strictly via `RootedFs::inspect_target`.
- The command prints the prefix, generation, and copy/replace/delete counts, commits the index in one `commit_leaves_with_dirs` batch, and seals an epoch in `recovery_epochs` so reconnecting slaves are fenced server-side until they converge.
- If the master is still running, the command fails and tells you to stop the master.
- If interrupted mid-copy, re-run `arborsync restore` (keeps the same generation) or run `arborsync recover abort --prefix /src` to clear the interrupted mark.

### Preview what a slave would pull (`--pretend`)

```bash
arborsync restore --config /etc/arborsync/master.toml --source /tmp/good-src --prefix /src --pretend
```

`--pretend` writes nothing and does not require stopping the master. It lists paths a slave holding `--source` would pull (`replace` or `delete`) if connected without restoring. No output means that slave would only push.
