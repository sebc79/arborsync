# Transport (QUIC / TCP)

Normative source: `spec.md` §11 and §12. Implementation lives in `core/src/transport/{mod,tls,tcp,framing}.rs`.

## Stack

- **QUIC (default on slave, `transport = "quic"`):** QUIC (RFC 9000) via `quinn` 0.11 (`runtime-tokio`, `rustls-ring`) over UDP.
- **TCP (`transport = "tcp"`):** TCP (`TCP_NODELAY`) encrypted with `tokio-rustls` 0.26 (`ring`) and multiplexed with `yamux` 0.13. Each `yamux` stream carries a 1-byte kind tag (`0x01` bidirectional control, `0x02` unidirectional bulk, `0x03` keep-alive ping), supporting up to 240 concurrent outbound unidirectional streams per side (`TCP_MAX_OUTBOUND_UNI = 240`, leaving headroom below `yamux`'s `MAX_ACK_BACKLOG = 256` for control and keep-alive pings; `YAMUX_MAX_STREAMS = 1024`, 32 KiB split send size, bounded connection receive window, `MAX_UNTAGGED_INBOUND = 64`).
- **Mutual TLS 1.3 (`core/src/transport/tls.rs`):** Both QUIC and TCP share the exact same `rustls` 0.23 (`ring`) TLS 1.3 security configuration:
  - Persisted 32-byte **Ed25519 static keys** on both sides (`arborsync keygen`, mode `0600`, pinned as `hex:<64 hex chars>`). Both transports use the exact same key files, pins, ACLs, and wire frames.
  - Deterministic self-signed X.509v3 Ed25519 leaf certificates (`CN=arborsync`) synthesized from the 32-byte seed. No intermediates are allowed.
  - Strict SPKI pinning: the slave verifies the master's leaf certificate SPKI against `master_public_keys` (`PinnedServerVerifier`); the master verifies the slave's leaf certificate SPKI against a live-reloadable `PeerAllowlist` (`AllowlistClientVerifier`).
  - TLS 1.3 only (TLS 1.2 is rejected), Ed25519 signatures only, session tickets and resumption disabled (`send_tls13_tickets = 0`, `NoServerSessionStorage`, `Resumption::disabled()`), no 0-RTT, no shared PSK.
  - **ALPN domain separation:** `arborsync-quic-v4` on QUIC and `arborsync-tcp-v4` on TCP. Cross-transport ALPN mismatches fail handshake verification.

## Endpoints

**Master:** `transport::listen_with` binds both UDP and TCP (`transport = "both"`, default) on `listen_addr` (default `0.0.0.0:8443`), or only one protocol when set to `"quic"` or `"tcp"`, using the master static key and live `PeerAllowlist`. A single master serves mixed QUIC/UDP and TCP slaves simultaneously on the same port. One task per accepted connection, bounded by `MAX_PREAUTH_ACCEPTS = 64` and `HANDSHAKE_TIMEOUT = 15 s`.

**Slave:** `transport::client_endpoint_with` and `transport::connect` dial `master_addr` over the slave's configured `transport` (`"quic"`, default, or `"tcp"`), presenting the slave's Ed25519 leaf certificate. Each slave chooses its transport independently when the master uses `"both"`.

During and immediately after the TLS 1.3 handshake:

- Slave rejects any server whose leaf SPKI key is not in `master_public_keys`.
- Master checks `AttemptLimiter::limited(ip)` before accepting the handshake. During TLS 1.3 verification, an unknown client key returns `TransportError::UnauthorizedPeer`; master records `AttemptLimiter::allow(ip)` and drops the connection. Failed or timed-out handshakes and `slave_id` mismatches on `Subscribe` also record `AttemptLimiter::allow(ip)` and hang up.
- Live config reload calls `allowlist.replace(...)` so added/rotated slave keys take effect immediately without restarting the listener.

## Streams and framing

| Stream | Use |
|---|---|
| Control (one bidirectional, slave-opened) | Framed `Envelope` messages (`ProtocolMessage`) |
| Bulk (on demand, unidirectional, one transfer each) | Framed `BulkHeader` + chunks of at most 16 MiB that concatenate to `size` |

Both QUIC and `yamux` provide byte streams (`core/src/transport/framing.rs`). Control frame layout:

```
u32be length || bincode(u16 version) || bincode(ProtocolMessage)
```

That is the field order of `Envelope`. Maximum control frame: 1 MiB (`MAX_CONTROL_FRAME`). Larger frames disconnect immediately (file bodies never go on the control stream). If `encode_control` of a `SignatureRequest` would overflow 1 MiB, the signature is omitted and the transfer falls back to `Whole` (`spec.md` §9). A `DirListResponse` is paged under `MAX_DIR_LIST_PAYLOAD` (`MAX_CONTROL_FRAME / 4`) with `more = true` when later entries remain; one child exceeding that budget still goes if `encode_control` succeeds, and the slave continues with `DirListRequest.after`.

Bulk header uses the same `u32be length || bincode(BulkHeader)` framing (rejecting trailing bytes inside the header payload). The body follows as `u32be chunk_len || bytes` chunks, each at most 16 MiB (`MAX_BULK_CHUNK`), concatenating to `header.size` followed by clean EOF (trailing bytes after the body are rejected with `FrameError::TrailingBytes`). Senders stream open regular files (`BulkSource::File`) in 256 KiB chunks (`STREAM_BULK_CHUNK`); receivers stream whole files directly into `.arborsync-tmp` with incremental `BLAKE3` (`BulkStage` → `VerifiedContent`), verify small symlinks (`<= 8 KiB`) inline in RAM, or stage deltas (`<= MAX_DELTA_BYTES = 16 MiB`) through `.arborsync-tmp`. One transfer per unidirectional bulk stream; close the stream after the body.

### Concurrency and cancel-safety

- **Cancel-safe reads:** `ControlReader` buffers partial reads in a cursor-based `ControlBuffer` (shrinking back to 64 KiB after large frames), so cancelling `read_frame` inside `tokio::select!` never discards already-read bytes or misaligns the next length prefix.
- **Bounded bulk admission:** `accept_bulk_with_permit` acquires an `OwnedSemaphorePermit` (`MAX_INBOUND_BULK = 16`) before `accept_uni`, and hands each accepted stream to a spawned task (`receive_bulk_stream`) so a tick or control event never drops a `RecvStream` mid-body.
- **Single-owner actors + off-actor I/O:** Both daemons run `Master` and `Slave` inside single-owner `Actor<S>` threads (`src/actor.rs`) and return explicit `MasterStep` / `SlaveStep` effects (`SignatureJob`, `FulfillJob`, `ReclaimTrash`) so Copia signatures, bulk streaming, and trash cleanup run off the actor and session loops (`src/daemon.rs`).
- **Dedicated control writers and priority lanes:** Both roles drain outbound control frames on dedicated writer tasks so `read_frame` and `accept_uni` never block on a full stream window. On the slave, `urgent_tx` (pulls after `TransferResult` (`Rejected`), `Subscribe`, `EpochReport`, recovery control) is prioritized ahead of bulk/walk announces. Outbound slave fulfills are admitted by `FulfillAdmission` (`[tune.fulfill_parked].inflight`, default 4 small + 1 large `>= 16 MiB`); outbound master fulfills are bounded by `MAX_OUTBOUND_BULK = 16`.
- **Protocol-driven liveness (`reask_idle`), RAII per-job accounting, & generation-scoped replay:** Each `PendingEntry` in `BulkApplyTracker` carries a monotonic non-zero `PendingGen` (separating reused `TransferId`s across disconnects, reconnects, or supersedes), and each prepared `ApplyBulkJob` owns an RAII `ActiveJobGuard` (pairing a unique non-zero `BulkJobId`, `PendingGen`, and `Arc<()>` liveness token whose `Weak<()>` lives inside `PendingEntry`) moved into `ApplyBulkOutcome`. Dropping a job or outcome on early `?` error, cancellation, or panic immediately releases its active registration; `receive_bulk_stream`, `Master::apply_bulk`, and `Slave::apply_bulk` also eagerly pass `job.job_id()` to `cancel_apply_job` on error (key-only cancellation is removed) so aborting one stream never disturbs overlapping concurrent jobs or superseded entries. Master's `plan_reask_idle` prunes dead entries and periodically re-sends `SignatureRequest`s for pending origin-bytes rows that have no live jobs in flight (`!pending.has_active_jobs(key)`) once they have waited at least one `reask_interval` (`status_interval_seconds`, or 5 s when status logging is disabled), keeping re-asks suppressed whenever any concurrent reconstruction job remains live. `BulkApplyTracker::finish` requires active `(entry_gen, job_id)` membership before branching on `Ready` vs `Failed`, removing only that outcome's `BulkJobId` on `Retry` and replaying the exact terminal outcome from `CompletedTransferCache::lookup_for_gen` for unmatched same-generation outcomes (while wire `BulkHeader` duplicates in `prepare_apply_bulk` use session-scoped `lookup`); stale older-generation, cancelled, unknown, or invalidated outcomes always reply `TransferResult` (`Failed(TransferFailure::UnknownTransfer)`).
- **Keep-alive:** Both QUIC (`TransportConfig`) and TCP (`run_driver` + `ActivityTrack`) use a 10 s keep-alive interval (`KEEP_ALIVE`) and a 30 s idle timeout (`MAX_IDLE_MS`). No application `Heartbeat` message.

## Control reader and wire encoding

`decode_control` reads `version` first, then `ProtocolMessage`, requiring exact consumption of the length-prefixed payload (`FrameError::TrailingBytes` on extra bytes). Any version other than `4` (`PROTOCOL_VERSION = 4`, protocol label `arborsync-v4`) is `FrameError::UnsupportedVersion`.

Wire frames (`Envelope` and `BulkHeader`) use `bincode::config::standard()`. On-disk `meta` rows carry an explicit `u16le META_SCHEMA_VERSION` prefix (`META_SCHEMA_VERSION = 3` for canonical POSIX modes + consistent derived Merkle rows, with atomic v2 -> v3 migration on `RedbStorage::open`; see `indexing.md`) so wire changes and storage schema stay decoupled.

## Message catalog

Exact types: `spec.md` §11 (`core/src/protocol.rs`).

| Message | Who sends |
|---|---|
| `Subscribe` | slave |
| `SubscribeAck` / `SubscribeReject` | master |
| `RootReport` | slave |
| `RootAck` | master |
| `DirListRequest` | slave (reconcile walk) |
| `DirListResponse` | master (directory listing from `CHILDREN` table; returns `FileAnnounce` if target is a file) |
| `FileAnnounce` / `Delete` / `Rename` | either side |
| `TransferResult` | master (`Accepted` / `Rejected` / `Failed` per `TransferId`) |
| `SignatureRequest` | recipient needing bytes (applying slave, or master pulling a slave write) |
| bulk `Whole` / `Delta` | sender holding `want_hash` |
| `RecoveryState` / `EpochCleared` | master (priority control lane) |
| `EpochReport` / `RecoveryPush` / `RecoveryDelete` / `RecoveryRootReport` | slave (online recovery & epoch fencing) |
| `OpWatermark` | slave (contiguous durably settled `(generation, settled_seq, legacy_ops_settled)` watermark for reclaiming `COMMITTED_OPERATIONS`) |
| `Error` / `Disconnect` | either |

`Rename` is handled on both sides. Same-window same-checkout rename applies `fs::rename` plus atomic `index::rename_subtree`; unpaired or cross-checkout rename stays Delete plus Create.

## Reconnect

Exponential backoff (1 s, 2 s, 4 s, cap 60 s). Full TLS 1.3 handshake (no session resumption, no 0-RTT). `Subscribe` plus `EpochReport` (if applicable) and reconcile. In-flight session state is cleared on disconnect (`Slave::reset_session_state`); announces are not replayed across connections.

A new authenticated session for an already-connected `slave_id` replaces the old one: master closes the previous `Connection` and signals the old session task; roster interest switches on the new `Subscribe`.

On `SubscribeReject`, the slave records `denied_centrals`, omits those prefixes from the next `subscribe()`, and stays on the connection when any checkout remains (all denied hangs up). Cleared on checkout or pin reload.

## Limits

```toml
max_connections = 100
max_connection_attempts_per_minute = 60
```

Idle timeout (30 s) and keep-alive (10 s) are built into both QUIC and TCP transports; reconnect backoff is hardcoded (1 s doubling to 60 s).

When a session exits (normal close or I/O error), `SessionGuard` drops its table entry and detaches the session on `Actor<Master>` so the slot does not leak against `max_connections` and fan-out stops. `AttemptLimiter` uses a 60 s sliding window with a bounded IP table (default cap 4096, evicting expired/oldest entries). Prefix deny stays `SubscribeReject` and does not count against the limiter.

## Security

- Mutual TLS 1.3 authentication (`rustls` + `ring`) with deterministic self-signed X.509v3 Ed25519 certificates and strict leaf SPKI pinning.
- ALPN domain separation (`arborsync-quic-v4` vs `arborsync-tcp-v4`).
- Forward secrecy via TLS 1.3 ephemeral key exchange; session tickets, resumption, and 0-RTT are disabled.
- Prefix ACL enforced on `Subscribe` and on every slave-originated mutation (`spec.md` §4).
- No shared cluster secret that makes slaves interchangeable.
- Key files require mode `0600` (enforced via `O_NOFOLLOW | O_NONBLOCK` on open), are never logged, and are never read from environment variables.

Rotation procedures: `spec.md` §4.

## Errors

- Handshake failure, SPKI pin mismatch, ALPN mismatch, or unknown client key: disconnect, log at `warn` without printing secret keys, and count against `AttemptLimiter`.
- Protocol version other than `4`, frame length over `MAX_CONTROL_FRAME`, bincode error, or trailing bytes inside a frame: disconnect (never attempt to resync a corrupted control stream).
- `TransferResult` (`Failed`) carries structured per-transfer terminal failures (`MissingHash`, `KeepLive`, `DirNotEmpty`, `RecoveryInProgress`, `EpochUnapplied`, etc.) so both sides settle the exact `TransferId` cleanly. `Error` on a still-valid session is recorded in `StatusLedger` and not echoed (`Reply::Quiet` on master, empty reply on slave).

## Implementation & test surface

`arborsync_core::transport` exposes concrete enum wrappers (`Listener`, `Incoming`, `ClientEndpoint`, `Connection`, `SendStream`, `RecvStream`) dispatching cleanly over QUIC (`quinn`) and TCP (`tokio-rustls` + `yamux`). Unit tests in `transport/tls.rs` verify deterministic X.509v3 Ed25519 cert generation, SPKI extraction, mutual auth, and cross-protocol ALPN rejection in memory; `transport/framing.rs` tests streaming bulk and cursor-based control framing; `core/tests/transport.rs` and `tests/sync.rs` verify end-to-end QUIC and TCP sessions.
