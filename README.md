# ArborSync

**Selective subtree, bidirectional file synchronization daemon written in Rust.**

> One central master owns a canonical filesystem hierarchy. Slaves check out arbitrary subtrees onto arbitrary local paths, authenticated with per-slave Ed25519 keys and enforced by prefix ACLs. Every change is decided by compare-and-swap on the master, propagated with `BLAKE3` path-Merkle reconciliation and `copia` block deltas over mutually authenticated TLS 1.3 (QUIC/UDP or multiplexed TCP) — and conflicting edits are preserved aside, never silently overwritten.

`Rust 1.85+ (Edition 2024)` · `QUIC/UDP & TCP` · `TLS 1.3 (mTLS / Ed25519)` · `BLAKE3` · `redb` · `MIT OR Apache-2.0`

---

## Why ArborSync

Most file sync tools force a choice between flat whole-folder peer-to-peer sync (with no central authority or subtree access control) and one-way batch tools like `rsync`.

ArborSync is built for a **star topology with selective checkouts**:

- **One tree, many partial views:** Keep a single canonical hierarchy on the master (`central_root`) while laptops, workstations, build hosts, and backup servers sync only the prefixes they need — mapped to whatever local paths fit each host.
- **Least-privilege prefix ACLs:** Every slave has its own persisted Ed25519 static keypair. There is no shared cluster secret; a compromised laptop with access to `/src` and `/docs` cannot read or mutate `/secrets` or `/`.
- **Same-host overlapping central checkouts:** A single slave (such as a backup host with ACL `/`) can check out both `/src -> /opt/src` and `/ -> /backup/central` simultaneously as independent replicas.
- **Deterministic conflict safety:** The master is the replica of record. Updates commit via compare-and-swap (CAS) on `FileNode` (content + metadata). Live paths everywhere converge to the CAS winner; losing file bytes are copied to `{checkout}/.arborsync-conflicts/` rather than overwritten.
- **Zero offline queues:** The master never buffers payloads for disconnected slaves. Reconnect triggers a path-Merkle walk whose cost scales with the symmetric difference, not the total tree size.

```mermaid
flowchart LR
    subgraph Master["Master (arborsync master)"]
        CR["central_root (/central)"]
        DB["redb global path-Merkle index"]
        NET["UDP/TCP :8443 (TLS 1.3 mTLS)"]
        CR --- DB --- NET
    end

    subgraph Alice["Slave: dev-alice (ACL: /src, /docs)"]
        A1["src: /src -> /opt/projects/src"]
        A2["docs: /docs -> /opt/projects/docs"]
    end

    subgraph Backup["Slave: backup-1 (ACL: /)"]
        B1["src: /src -> /opt/src"]
        B2["bak: / -> /backup/central"]
    end

    NET <-->|"QUIC / UDP"| Alice
    NET <-->|"QUIC / UDP or TCP"| Backup
```

---

## Key Features

- **Path-Merkle directory hash trees (`BLAKE3` + `redb`):** Files and symlinks hash into `FileNode` (kind, content hash, size, nanosecond mtime, Unix mode); directories hash into `DirNode` over UTF-8-sorted children. `FileMetadata` is a typed enum (`File | Dir | Symlink`, schema v2), and a parent-indexed `CHILDREN` table updates atomically with `META` and `DIR_NODES` inside a single `redb` ACID write batch (`commit_leaves` / `rename_subtree`).
- **Recipient-driven delta transfer (`copia`):** Changed files transfer via rolling block deltas against the recipient's live basis, falling back cleanly to whole-file streaming for new files, small files (`< 4 KiB`), symlinks, or oversized signatures. Senders stream regular files directly from open file descriptors in bounded chunks (`FulfillJob`), and receivers stream whole-file chunks (`<= 16 MiB`) directly to `.arborsync-tmp` with incremental `BLAKE3` verification (`BulkStage` → `VerifiedContent`), keeping peak memory bounded even on multi-gigabyte files.
- **Mixed QUIC/UDP & multiplexed TCP (`TLS 1.3 mTLS`):** Authenticated with mutual TLS 1.3 (`rustls` + `ring`) using deterministic self-signed X.509v3 Ed25519 certificates and strict leaf SPKI pinning (ephemeral forward secrecy, no session tickets/resumption, no shared PSK, no 0-RTT, ALPN domain separation `arborsync-quic-v2` vs `arborsync-tcp-v2`). By default (`transport = "both"`), one master accepts QUIC/UDP (`quinn`) and multiplexed TCP (`tokio-rustls` + `yamux`) slaves simultaneously on the same port.
- **Atomic writes & faithful Unix metadata:** Every apply stages into `{root}/.arborsync-tmp`, verifies `BLAKE3`, `fsync`s, and applies through conditional 4-stage transactions that retain displaced entries with durable crash-recovery manifests in `.arborsync-tmp/displaced/` until the index commits, then reclaim trash off-actor. Symlink-safe permission widening (`AT_SYMLINK_NOFOLLOW`, and Linux `O_PATH` + `/proc/self/fd`) handles read-only trees safely. Preserves Unix mode (`rwx` + setuid/setgid/sticky), nanosecond `mtime` (including negative timestamps), empty directories, and in-tree symlinks (stored as targets, never followed outside the checkout). Special files (devices, sockets, FIFOs) are skipped safely.
- **Single-owner actors, real-time watching & self-healing rescans:** `Actor<Master>` and `Actor<Slave>` serialize state transitions on dedicated OS threads with off-actor I/O (`MasterStep` / `SlaveStep`) and pure zero-I/O protocol rules (`core/src/rules.rs`). Recursive debounced watching (`notify-debouncer-full`) detects creates, writes, deletes, metadata edits, and same-window renames (`fs::rename` without transferring bytes). Periodic full-stat rescans catch missed events while reusing cached hashes whenever kind, size, and mtime match; write/create watcher events force a regular-file rehash. Idempotent full-state echo handling and per-path hash generations prevent sync loops.
- **Zero-downtime online recovery & epoch fencing:** `arborsync recover` repairs central (or a prefix) from an authoritative slave over the live connection — with two-key confirmation tokens, automatic push-only shielding, Merkle convergence proofs with immediate auto-sealing, server-side epoch fencing against stale slaves, and quarantine for brand-new non-empty checkouts. Cold offline restores from a local directory are supported via `arborsync restore`.
- **Live configuration reload & built-in observability:** `SIGHUP` and an automatic config-directory watcher reload ACLs, key pins, checkouts, intervals, log levels, and tuning knobs without restarting. Structured interval `status` logs report health (`idle`/`busy`/`stuck`/`failed`), counters, and queue depths; local Unix `control.sock` powers `arborsync recover` and `arborsync path`.

---

## Installation

### From source (Cargo)

Requires Rust `1.85+` (Edition 2024; the workspace pins `1.94.1` in `rust-toolchain.toml`).

```bash
git clone https://github.com/sebc79/arborsync.git
cd arborsync
cargo build --release
# Binary: target/release/arborsync
```

### With Nix

```bash
# Build directly from the flake
nix build github:sebc79/arborsync

# Or from a local checkout
nix build .
```

NixOS users can also import `nixosModules.default` directly — see [NixOS Deployment](#nixos-deployment).

---

## Quick Start

Run a local master and slave in a temporary directory in under two minutes.

> **Important:** ArborSync enforces mode `0600` (owner read/write only) on both key files and TOML config files. Starting with a looser mode fails fast with `InsecureMode`.

### 1. Create directories and generate static Ed25519 keys

```bash
mkdir -p /tmp/arbor/{central,slave-src,master-state,slave-state}

MASTER_PUB=$(arborsync keygen --out /tmp/arbor/master.key)
SLAVE_PUB=$(arborsync keygen --out /tmp/arbor/slave.key)

echo "Master public pin: $MASTER_PUB"
echo "Slave  public pin: $SLAVE_PUB"
```

### 2. Write `master.toml` and `slave.toml` with mode `0600`

```bash
cat > /tmp/arbor/master.toml <<EOF
central_root = "/tmp/arbor/central"
listen_addr = "127.0.0.1:8443"
transport = "both"
master_key_path = "/tmp/arbor/master.key"
db_path = "/tmp/arbor/master-state/index.redb"

[[slaves]]
id = "dev-alice"
public_keys = ["$SLAVE_PUB"]
allowed_prefixes = ["/src"]
EOF

cat > /tmp/arbor/slave.toml <<EOF
slave_id = "dev-alice"
master_addr = "127.0.0.1:8443"
transport = "quic"
slave_key_path = "/tmp/arbor/slave.key"
master_public_keys = ["$MASTER_PUB"]
db_path = "/tmp/arbor/slave-state/cache.redb"

checkouts = [
    { id = "src", central = "/src", local = "/tmp/arbor/slave-src" },
]
EOF

chmod 0600 /tmp/arbor/master.toml /tmp/arbor/slave.toml
```

### 3. Start master and slave (in two terminals)

```bash
# Terminal 1 — Master
arborsync master --config /tmp/arbor/master.toml

# Terminal 2 — Slave
arborsync slave --config /tmp/arbor/slave.toml
```

### 4. Sync a file in either direction

```bash
# Slave -> Master (synced after the 200 ms watcher debounce)
echo "hello from slave" > /tmp/arbor/slave-src/hello.txt
sleep 1 && cat /tmp/arbor/central/src/hello.txt

# Master -> Slave
echo "hello from master" > /tmp/arbor/central/src/from-master.txt
sleep 1 && cat /tmp/arbor/slave-src/from-master.txt
```

Inspect what disk and index know about any path at any time:

```bash
arborsync path --config /tmp/arbor/master.toml /src/hello.txt
arborsync path --config /tmp/arbor/slave.toml /tmp/arbor/slave-src/hello.txt
```

---

## How It Works

### Canonical paths & checkouts

Every index row, Merkle walk, and wire frame uses a **canonical path** rooted at `/` (never including `central_root`). A host file `/central/src/foo.rs` is `/src/foo.rs` everywhere in the protocol.

Each checkout on a slave is `{ id, central, local }`:
- Local checkout paths on one slave **must not overlap** (neither identical nor parent/child after symlink canonicalization).
- Central prefixes on one slave **may overlap** (e.g., `/src` and `/`), each acting as an independent replica with its own index and `last_synced` state.
- Local paths never leave the slave; `Subscribe` transmits only `{ id, central }`.
- Two reserved root directories — `.arborsync-tmp` and `.arborsync-conflicts` — are never indexed, watched, or synced.

### Change propagation & CAS conflicts

```mermaid
sequenceDiagram
    participant Disk as Slave Disk
    participant Slave as Origin Slave
    participant Master as Master
    participant Other as Other Interested Checkout

    Disk->>Slave: watcher event or periodic rescan
    Slave->>Master: FileAnnounce (transfer_id, metadata, basis FileNode)
    alt Master needs file bytes
        Master->>Slave: SignatureRequest (transfer_id, copia signature or Whole)
        Slave->>Master: Bulk stream (transfer_id, Whole or Delta, <=16 MiB chunks)
    end
    alt basis matches master's live FileNode
        Master->>Slave: TransferResult (Accepted)
        Master->>Other: FileAnnounce / Delete / Rename
    else concurrent edit won on master
        Master->>Slave: TransferResult (Rejected, current FileMetadata)
        Note over Slave: Copy losing bytes to .arborsync-conflicts/
        Slave->>Master: SignatureRequest (pull winner)
        Master->>Slave: Bulk stream (Whole or Delta)
    end
```

- **Winner vs. loser:** The master commits whichever change passes CAS on `FileNode`. On `TransferResult` (`Rejected`) (or conflicting incoming `FileAnnounce`/`Delete`), if the local file's `content_hash` differs, the slave preserves the losing bytes at:
  ```text
  {checkout_local}/.arborsync-conflicts/{canonical-relative}--{first-16-hex-of-content-hash}
  ```
  and adopts the master's live state. Metadata-only conflicts adopt the winner's metadata without creating a sidecar.
- **Reconciliation:** After `SubscribeAck`, on every rescan interval, and after reconnect, the slave sends `RootReport` for each checkout. If root hashes match, reconciliation finishes in one round trip. On mismatch, the slave walks `DirListRequest` / `DirListResponse` (paginated under the 1 MiB control frame cap) and runs a 3-way decision against `last_synced`.

### Transport & security

| Property | Behavior |
|---|---|
| Handshake | Mutual TLS 1.3 (`rustls` + `ring`) with deterministic self-signed X.509v3 Ed25519 certs, strict leaf SPKI pinning, no session tickets/resumption, ALPN `arborsync-quic-v2` (QUIC) / `arborsync-tcp-v2` (TCP) |
| Identity | Persisted 32-byte Ed25519 static key per node (`0600`), pinned as `hex:<64 hex chars>` |
| Transports | Master: `both` (default), `quic`, or `tcp` on `listen_addr` (default `0.0.0.0:8443`). Slave: `quic` (default, `quinn`) or `tcp` (`tokio-rustls` + `yamux`) |
| Streams | 1 long-lived bidirectional control stream + on-demand unidirectional bulk streams |
| Keep-alive & reconnect | 10 s keep-alive, 30 s idle timeout; exponential reconnect backoff (`1 s -> 60 s`) |
| Rate limiting | Unknown-key, failed handshake, and `slave_id`-mismatch disconnects rate-limited per source IP (`max_connection_attempts_per_minute`) |

> **Protocol v2 compatibility:** Wire protocol v2 (`Envelope.version = 2`) introduces per-transfer `TransferId`s and explicit `TransferResult` (`Accepted` / `Rejected` / `Failed`) outcomes over ALPNs `arborsync-quic-v2` and `arborsync-tcp-v2`. It is wire-incompatible with protocol v1 (`arborsync-quic-v1` / `arborsync-tcp-v1`), which is rejected during the TLS ALPN handshake; upgrade the master and all slaves together.

---

## CLI Reference

| Command | Description |
|---|---|
| `arborsync master [--config PATH]` | Run the master daemon (default config: `/etc/arborsync/master.toml`). |
| `arborsync slave [--config PATH]` | Run the slave daemon (default config: `~/.config/arborsync/slave.toml`). |
| `arborsync keygen --out PATH` | Generate a 32-byte Ed25519 secret key at `PATH` (mode `0600`) and print its `hex:...` public pin. |
| `arborsync recover <ACTION>` | Online recovery from an authoritative slave and epoch fencing management (`push`, `cancel`, `adopt-central`, `start`, `abort`, `status`, `wait`, `epochs`). |
| `arborsync restore [--config PATH] --source DIR [--prefix /] [--pretend]` | Cold offline restore of a local directory onto a central prefix while the master is stopped (`--pretend` previews without stopping the master). |
| `arborsync path [--config PATH] PATH` | Print disk state, index row, directory hash, and `last_synced` for a host or canonical path (auto-detects master or slave config; queries a running daemon via `control.sock` or reads the DB directly offline). |
| `arborsync recompute [--config PATH]` | Recompute mismatched master directory hashes from indexed children (while the master is stopped). |

Environment variables:
- `ARBORSYNC_CONFIG`: Default path for `--config` when omitted.
- `ARBORSYNC_LOG_LEVEL` (or `RUST_LOG`): Override `log_level` from TOML.
- Key material is **never** read from environment variables.

---

## Configuration & Live Reload

ArborSync uses strict TOML configuration (no includes, no templating). See [`doc/configuration.md`](doc/configuration.md) for the full reference.

### Key options & defaults

| Setting | Role | Default | Notes |
|---|---|---|---|
| `transport` | Master / Slave | `"both"` / `"quic"` | Master: `"both"`, `"quic"`, `"tcp"`. Slave: `"quic"`, `"tcp"`. |
| `log_level` | Both | `"info"` | `error`, `warn`, `info`, `debug`, `trace`. |
| `watcher_debounce_ms` | Both | `200` | Range `200..=500`. |
| `rescan_interval_seconds` | Both | `60` | Minimum `1`. Full metadata `stat` walk. |
| `status_interval_seconds` | Both | `5` | `0` disables; max `3600`. |
| `max_checkouts_per_slave` | Both | `100` | Enforced on both slave and master. |
| `max_connections` | Master | `100` | Maximum concurrent slave sessions. |
| `max_connection_attempts_per_minute` | Master | `60` | Per-IP rate limit for failed auth attempts. |
| `control_socket` / `control_socket_mode` | Both | `<db_dir>/control.sock` / `"600"` | Local Unix socket for `arborsync recover` and `arborsync path`. |
| `[tune.hashing].workers` | Both | `"nproc"` | `"nproc"` or `1..=256`. |
| `[tune.fulfill_parked].inflight` | Slave | `4` | `1..=64`. Concurrent small bulk fulfills. |

### Reload behavior (`SIGHUP` or watched config edit)

Both daemons watch their config file's parent directory and handle `SIGHUP`:

- **Applied live:** `log_level`, `[[slaves]]` (add/remove slaves, edit `allowed_prefixes`, add/remove rotation pins), `master_public_keys`, `checkouts` (add/remove/re-map), `max_connections` (new accepts), `max_checkouts_per_slave` (next `Subscribe`), `max_connection_attempts_per_minute`, `watcher_debounce_ms`, `rescan_interval_seconds`, `status_interval_seconds`, `[tune.hashing].workers`, and slave `[tune.fulfill_parked].inflight`.
- **Requires restart:** `listen_addr`, `transport`, `db_path`, `central_root`, `master_addr`, `*_key_path`, `slave_id`, and `control_socket*`.

### Zero-downtime key rotation

- **Rotate a slave key:** Add the new public pin to that slave's `public_keys` on the master → reload master → switch `slave_key_path` and restart the slave → remove the old pin from the master.
- **Rotate the master key:** Add the new public pin to every slave's `master_public_keys` (applied live) → switch `master_key_path` and restart the master → remove the old pin from slaves.

---

## Recovery & Restore

When central (or a subtree) drifts or is damaged and a slave holds the authoritative copy, you can repair the cluster **without stopping the master**:

```bash
# 1. On the authoritative slave: shield the checkout against central writes and get a token
arborsync recover push --checkout src

# 2. On the master: run recovery and wait until central + connected slaves converge
arborsync recover start \
  --slave dev-alice --checkout src --prefix /src --token <TOKEN> \
  --wait --include-connected-slaves
```

What happens behind the scenes:
- **Two-key consent:** Neither host mutates anything until both sides agree on `(slave_id, checkout_id, prefix, token)`.
- **Push-only shield:** Once armed, the authoritative slave persists a shield in `cache.redb` and rejects all central mutations overlapping `prefix` across disconnects and restarts until sealed or cancelled (`arborsync recover cancel`).
- **Server-enforced epoch fencing:** Upon Merkle convergence, the master immediately auto-seals a monotonic epoch with a 128-bit `EpochId`. Offline or lagging slaves are fenced server-side (`epoch_unapplied`) until they prove convergence against the sealed epoch.
- **Quarantine for brand-new non-empty checkouts:** A newly added checkout with existing local files under a recovered prefix is safely quarantined until an operator explicitly runs `arborsync recover adopt-central --checkout <ID>` (sidecaring local conflicts unless `--no-sidecar`) or declares it authoritative with `recover push`.
- **Inspect, wait, or abort:** Use `arborsync recover status`, `arborsync recover epochs`, `arborsync recover wait`, or `arborsync recover abort`.

For cold restores from a local directory on the master host while stopped, use `arborsync restore --source /path/to/backup --prefix /src` (which seals the same epoch table). See [`doc/restoring.md`](doc/restoring.md) for the complete runbook.

---

## NixOS Deployment

Import `nixosModules.default` (or `nixosModules.arborsync`) from `flake.nix` to run the master under systemd as `arborsync-master.service`:

```nix
{
  inputs.arborsync.url = "github:sebc79/arborsync";

  outputs = { nixpkgs, arborsync, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        arborsync.nixosModules.default
        {
          services.arborsync.master = {
            enable = true;
            configFile = ./master.toml;
          };
          # Open UDP and/or TCP matching your master `transport` setting:
          networking.firewall.allowedUDPPorts = [ 8443 ];
          networking.firewall.allowedTCPPorts = [ 8443 ];
        }
      ];
    };
  };
}
```

How the module handles permissions and reloads:
- Copies `configFile` from the Nix store (`0444`) to `/run/arborsync/master.toml` with mode `0600` before start and on `systemctl reload arborsync-master` (followed by `SIGHUP`).
- Provisions the `arborsync` system user/group and `/var/lib/arborsync` (`StateDirectory=arborsync`); point `central_root`, `master_key_path`, and `db_path` at paths writable by that user.
- Generate the static key directly on the host (never in the Nix store):
  ```bash
  sudo -u arborsync arborsync keygen --out /var/lib/arborsync/master.key
  ```

---

## Design Boundaries (Non-Goals)

ArborSync keeps its surface area small and predictable by deliberately excluding:

- **Multi-master / sharding:** Single central master only; no networked SQL backend and no alternate DB backend beyond `redb`.
- **Automatic QUIC-to-TCP fallback:** Each slave explicitly selects `"quic"` or `"tcp"` (the master accepts both concurrently by default).
- **OS-specific metadata:** No UID/GID ownership sync, xattrs, POSIX ACLs, BSD flags, or hardlink preservation (hardlinks sync as independent paths).
- **Shared PSKs or 0-RTT mutations:** Per-slave Ed25519 keys only; no shared PSK, no TLS session tickets or resumption, and no 0-RTT.
- **Wall-clock conflict arbitration:** `mtime` is preserved metadata, never a conflict arbiter; there is no `latest-wins` or `max_update_age_seconds` knob.
- **HTTP metrics endpoint:** Observability uses structured `status` logs and local Unix control sockets (`control.sock`).

---

## Workspace Layout & Testing

```text
arborsync/
├── src/            # `arborsync` CLI & daemon runtime (Actor, watchers, signals, control socket, subcommands)
├── core/           # `arborsync-core` library (path-Merkle, pure rules, redb storage, CAS, copia, TLS 1.3 QUIC/TCP)
├── fuzz/           # `arborsync-fuzz` live multi-process schedule fuzzer & replay/shrink runner
├── tests/          # End-to-end CLI, live QUIC/TCP sync, and online recovery integration tests
├── nix/            # NixOS module (`module.nix`) and unit eval script (`eval-unit.sh`)
├── doc/            # Normative specification (`spec.md`) and architecture/design guides
├── flake.nix       # Nix package, overlay, NixOS module, and flake checks
└── Cargo.toml      # Cargo workspace manifest
```

### Running tests

```bash
# Run all unit, integration, and live adversarial chaos proof tests across the workspace
cargo test --workspace

# Run the deterministic chaos proof suite (30 adversarial schedules on live Master/Slave + real FS + redb)
cargo test -p arborsync-core --test chaos_proof

# Check formatting and lints
cargo fmt --check
cargo clippy --workspace --all-targets

# Verify the NixOS systemd unit evaluation (requires nix or docker)
./nix/eval-unit.sh
```

### Live schedule fuzzing (`arborsync-fuzz`)

`arborsync-fuzz` spawns isolated `arborsync master` and `arborsync slave` processes in a temporary directory, runs seeded filesystem mutation + freeze/thaw schedules, verifies convergence against an oracle, and writes reproducible artifacts to `./findings`:

```bash
cargo build -p arborsync -p arborsync-fuzz

cd "$(mktemp -d)"
/path/to/arborsync/target/debug/arborsync-fuzz run \
  --bin /path/to/arborsync/target/debug/arborsync \
  --seed 1 --steps 16 --slaves 2

# Replay a saved finding artifact
/path/to/arborsync/target/debug/arborsync-fuzz replay \
  --bin /path/to/arborsync/target/debug/arborsync \
  findings/mismatch-1.json
```

See [`doc/fuzzing.md`](doc/fuzzing.md) for campaign options and oracle details.

---

## Documentation

Start with [`doc/overview.md`](doc/overview.md) for the mental model and [`doc/spec.md`](doc/spec.md) for the normative contract.

| Document | Topic |
|---|---|
| [`doc/overview.md`](doc/overview.md) | Architectural mental model and end-to-end walkthrough |
| [`doc/spec.md`](doc/spec.md) | Normative specification (v2.0) and implementation checklist |
| [`doc/configuration.md`](doc/configuration.md) | TOML schema, validation, tuning, reload rules, and NixOS setup |
| [`doc/subscriptions.md`](doc/subscriptions.md) | Checkouts, overlap rules, interest matching, and prefix ACLs |
| [`doc/quic-transport.md`](doc/quic-transport.md) | QUIC/UDP & TCP TLS 1.3 mTLS transport, framing, streams, and limits |
| [`doc/building-updating-merkle-trees.md`](doc/building-updating-merkle-trees.md) | `FileNode` / `DirNode` encodings and tree-walk reconciliation |
| [`doc/collecting-metadata.md`](doc/collecting-metadata.md) | `stat` collection, Unix modes, mtimes, symlinks, and skipped kinds |
| [`doc/indexing.md`](doc/indexing.md) | `redb` tables, schema versioning, and atomic write batches |
| [`doc/filesystem-scanning-watching.md`](doc/filesystem-scanning-watching.md) | Debounced watching, same-window renames, rescans, and echo handling |
| [`doc/applying-updates.md`](doc/applying-updates.md) | CAS rules, atomic apply, conflict sidecars, and `copia` deltas |
| [`doc/pushing-updates.md`](doc/pushing-updates.md) | Master fan-out, backpressure, and reconcile triggers |
| [`doc/restoring.md`](doc/restoring.md) | Online authoritative recovery (`recover`) and offline restore (`restore`) |
| [`doc/fuzzing.md`](doc/fuzzing.md) | Running and replaying live `arborsync-fuzz` campaigns |

---

## License

Dual-licensed under either of:

- **MIT License**
- **Apache License, Version 2.0**

at your option.
