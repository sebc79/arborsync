# Run a private sync campaign

`arborsync-fuzz` starts an `arborsync master` and one or two `arborsync slave` processes. Every config, key, and tree lives under a directory the fuzzer creates in the temp dir. The run does not open `/etc/arborsync/master.toml`, `~/.config/arborsync/slave.toml`, or `nix/test-master.toml`.

## Build the two binaries

From the repo root, build the daemon and the fuzzer.

```bash
cargo build -p arborsync -p arborsync-fuzz
```

The binaries are `target/debug/arborsync` and `target/debug/arborsync-fuzz`.

## Run one seed

Change to an empty directory first. A finding is written to `./findings` in the current directory.

```bash
cd "$(mktemp -d)"
/path/to/arborsync-fuzz run \
  --bin /path/to/arborsync \
  --seed 1 \
  --steps 16 \
  --slaves 1
```

`--steps` defaults to 32. `--slaves` defaults to 2 and accepts only 1 or 2. Omit `--seed` and the process prints the seed it drew.

Exit 0 means the campaign finished with no finding. The process prints `seed <n>` and writes nothing else.

Exit 1 means one finding. The process prints the kind and the artifact path. The artifact is `findings/<kind>-<seed>.json`.

Exit 2 means the fuzzer could not start. The temp dir was not writable, or `--bin` was missing.

## Replay a finding

```bash
/path/to/arborsync-fuzz replay --bin /path/to/arborsync findings/mismatch-1.json
```

Replay runs that artifact with shrink turned off. For a soak finding that contains `DiskFull` actions, pass an empty small filesystem via `--disk-full-dir DIR`:

```bash
/path/to/arborsync-fuzz replay \
  --bin /path/to/arborsync \
  --disk-full-dir /mnt/arborsync-small \
  /path/to/out/findings/diskfull-1.json
```

## Fault-injection soak (`arborsync-fuzz soak`)

`arborsync-fuzz soak` drives a live `arborsync master` and one or two `arborsync slave` processes over per-slave TCP forwarding proxies while injecting filesystem mutations and faults continuously.

```bash
/path/to/arborsync-fuzz soak \
  --bin /path/to/arborsync \
  --duration 10m \
  --seed 42 \
  --slaves 2 \
  --out /tmp/arborsync-soak-out \
  --disk-full-dir /mnt/arborsync-small
```

### Flags and duration format

- `--bin PATH`: path to the `arborsync` binary (defaults to `arborsync` on `PATH`).
- `--duration <Ns|Nm|Nh>`: total soak duration, e.g. `20s`, `10m`, `6h`, `72h` (must be `> 0`).
- `--seed N`: deterministic PRNG seed (drawn from clock + PID if omitted).
- `--slaves 1|2`: number of slave daemons (default `2`).
- `--out DIR`: output directory for `progress.log`, `summary.json`, and `findings/`.
- `--disk-full-dir DIR` (optional): empty directory on a separate small (`<= 2 GiB`) filesystem hosting slave 0's checkout root (including `.arborsync-tmp`) and database directory (`s0/db/index.redb`). Everything else stays on normal disk. Without `--disk-full-dir`, `DiskFull` faults are skipped and the harness writes `note DiskFull skipped: --disk-full-dir was not supplied` on the first line of `progress.log` and to stderr.

### Setting up `--disk-full-dir`

On **Linux** (256 MiB `tmpfs`):

```bash
sudo mkdir -p /mnt/arborsync-small
sudo mount -t tmpfs -o size=256M tmpfs /mnt/arborsync-small
# When finished:
sudo umount /mnt/arborsync-small
```

On **macOS** (256 MiB APFS RAM disk):

```bash
DEV=$(hdiutil attach -nomount ram://524288 | awk '{print $1}')
diskutil erasevolume APFS ArborsyncSmallFS "$DEV"
# macOS creates .fseventsd at the volume root, so use an empty subdirectory on it:
mkdir -p /Volumes/ArborsyncSmallFS/work
# Pass --disk-full-dir /Volumes/ArborsyncSmallFS/work
# When finished:
hdiutil detach "$DEV"
```

Before spawning any daemons, `arborsync-fuzz soak` validates `--disk-full-dir` and exits `2` if any check fails:
1. `DIR` exists and is a directory.
2. `DIR` is empty (`read_dir` has 0 entries).
3. `DIR` is on a different filesystem from `--out` (`st_dev` differs).
4. `DIR`'s filesystem total capacity (`f_blocks * unit`) is `<= 2 GiB`.

Slave 0's generated tree is capped at half of `DIR`'s filesystem capacity.

### Injected fault actions

All fault actions are serializable in finding artifacts so `arborsync-fuzz replay` can reproduce them:

- `KillMaster { restart_delay_ms }`: sends `SIGKILL` to master, sleeps `restart_delay_ms`, restarts master, and re-targets the per-slave TCP proxies.
- `KillSlave { slave, restart_delay_ms }`: sends `SIGKILL` to a slave, sleeps `restart_delay_ms`, and restarts it.
- `Pause { slave, secs }`: sends `SIGSTOP` to a slave for `secs` (`> 30s`, exceeding the 30 s idle timeout, `32..=45s`), then sends `SIGCONT`.
- `NetDrop { slave, secs }`: closes all active proxied TCP connections for `slave` with immediate TCP RST and refuses new connections for `secs`.
- `DiskFull { secs, mode }` (`Soft` / `Hard`, 50/50, requires `--disk-full-dir`): fills `DIR/filler` using 1 MiB zero writes (no `fallocate`) until `available_bytes(DIR) <= DISK_RESERVE / 2` (`Soft`) or `ENOSPC` (`Hard`) and calls `fsync`; holds for `secs` (`30..=300s`, or `30..=34s` on runs `<= 10m`) while other actors keep writing files slave 0 must download and harness writes into slave 0's checkout use temp file + `fsync` + atomic rename (entering the edit ledger only if rename succeeds); polls `arborsync status --json` on slave 0 and records a finding if neither `disk_full` nor `storage_failed` is reported; deletes `DIR/filler` and verifies slave 0 converges within `60s`.
- `IndexReset { target }` (`Master` | `Slave(usize)`): stops the process, deletes its `index.redb`, and restarts it.

### Checkpoints, oracle, outputs, and exit codes

Every 15 minutes and at the end of the run, the harness pauses injection, quiesces the cluster (`arborsync status --json` + `arborsync sync --wait`), and checks five invariants:
1. All replicas equal, excluding ignored paths and `.arborsync-conflicts/` folders.
2. Every latest edit in the edit ledger is present at its path on central or byte-identical in some machine's `.arborsync-conflicts/` folder.
3. `.arborsync-tmp` has `(0 bytes, 0 files)` on every machine.
4. Every database file is within `max(64 MiB, 8 * tree_bytes + 16 MiB)`.
5. No daemon exited unexpectedly (outside injected kills/stops).

Outputs written under `--out DIR`:
- `DIR/progress.log`: one structured line per checkpoint with `checkpoint`, `elapsed_s`, `oracle` (`PASS` or `FAIL(...)`), `file_ops`, `faults={...}` by kind, `max_tmp_bytes`, `db_bytes={...}`, `peak_fds={...}`, and `peak_rss_kib={...}` (sampled via `/proc/<pid>` on Linux and `proc_pidinfo` on macOS).
- `DIR/findings/<kind>-<n>.json`: on any oracle or fault-check failure, the soak keeps running, shrinks the failing schedule window, and saves a replayable JSON artifact here.
- `DIR/summary.json`: final JSON summary with totals, fault counts, peak metrics, finding list, and `"pass": true|false`.

Exit codes for `arborsync-fuzz soak`:
- `0`: completed with `"pass": true` and `0` findings.
- `1`: completed with one or more findings recorded in `DIR/findings/` and `DIR/summary.json`.
- `2`: startup or CLI validation failed (bad flags, invalid duration, missing binary, or `--disk-full-dir` failed a startup check).

### Recommended soak profiles

- **10-minute CI soak** (no mount required):
  ```bash
  arborsync-fuzz soak --bin target/release/arborsync --duration 10m --seed 1 --slaves 2 --out /tmp/soak-ci
  ```
- **6-hour / 72-hour full soak** (with `--disk-full-dir` mounted on a 256 MiB–1 GiB tmpfs or APFS RAM disk):
  ```bash
  arborsync-fuzz soak --bin target/release/arborsync --duration 72h --seed 1 --slaves 2 --out /tmp/soak-72h --disk-full-dir /mnt/arborsync-small
  ```

## Read a clean result

A clean exit does not mean every filesystem case ran. The seed draws freeze, thaw, disk, and settle steps. It does not draw grammar faults or a bad bulk body.

These commands exited 0 after the status check below was in place.

- `run --seed 3 --steps 12 --slaves 1`
- `run --seed 11 --steps 12 --slaves 1`
- `run --seed 13 --steps 12 --slaves 1`
- `run --seed 1 --steps 16 --slaves 2`
- `run --seed 5 --steps 16 --slaves 2`

`cargo test -p arborsync-fuzz` covers a live `hello.txt` copy and a same-length, same-mtime rewrite. The slave kept the previous bytes on that rewrite.

## Judge the master status line

With `rescan_interval_seconds` at 2 and `status_interval_seconds` at 1, a connected master's `status 1s` line stayed `health=busy` on every sampled second. The busy windows alternated between `rescan=1` and `root=2`. `pending=0` on those lines. The slave's own `status 1s` line did reach `health=idle` with every counter at 0.

The fuzzer treats a master line as drained when `pending=0` after a rescan bump. It still requires the slave line to be `health=idle` with `pending=0`. A 30 second wait with neither of those is a hang finding.

## Directory create with children already on disk

A `Create` can name only the new directory when the file was written while the daemon was stopped, or before the recursive watch was armed. `note_changed` walks children already on disk into the same `HashPlan`.

These commands exit 0 after that walk.

```bash
arborsync-fuzz run --bin /path/to/arborsync --seed 8 --steps 16 --slaves 1
arborsync-fuzz replay --bin /path/to/arborsync findings/mismatch-6.json
```

The second command is the shrunk seed 6 artifact (`nested/z` on a slave). A fresh `run --seed 6 --steps 16 --slaves 2` can still exit 1 on a struck-key restore parse (`duplicate key quic_idle_timeout_ms`). That is a harness stop, not a tree mismatch.

Seed 7 (`--steps 16`, either `--slaves 1` or `--slaves 2`) exits 1 with `path=dir unexpected` after a non-UTF-8 name under `dir`. The directory is on the master. The non-UTF-8 name stays on the slave. That matches the skip for those names.

Some seeds stop inside the fuzzer and do not judge the trees. Seed 1 with `--steps 32 --slaves 2` exits 2 with `File exists` on `mkdir` of a file. Seed 2 with `--steps 16 --slaves 2` exits 2 with `Is a directory` on a put. Seed 10 with `--steps 16 --slaves 2` does not return within 400s. The slave being mutated stops logging while that disk op is still running.

## Deterministic chaos proof suite (`chaos_proof`)

Alongside the multi-process `arborsync-fuzz` harness, `core/tests/chaos_proof.rs` runs an in-process adversarial chaos verifier driving the **real production** `Master` and `Slave` engines on real filesystems and real `redb` storage:

```bash
cargo test -p arborsync-core --test chaos_proof
```

It checks 5 formal properties across 30 deterministic adversarial schedules (plus crash-restart and recovery tests):
1. Strict ACL and prefix confinement on every outbound master frame and forged inbound request.
2. Merkle and disk consistency (live disk == `redb` `META`, `DIR_NODES` == recomputation, and every subscribed checkout matches master at quiescence).
3. Zero silent data loss (every unsynced local file/symlink survives live on disk or verbatim in `.arborsync-conflicts/` outside an authorized restore epoch).
4. Concurrent conflicts, type swaps, cross-checkout renames, and authoritative recovery epochs (including mid-recovery persisted-`redb` master crash-restart).
5. Bounded quiescent convergence.
