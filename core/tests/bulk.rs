//! Integration tests for content-addressed FastCDC chunked transfers,
//! `CONTENT_INDEX` zero-transfer dedup, resumable chunk transfers, and upload-then-commit.

use std::fs;
use std::path::Path;

use arborsync_core::cdc::{ChunkHash, FastCdc};
use arborsync_core::config::{CheckoutConfig, LoadedMaster, LoadedSlave};
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{Master, Reply as MasterReply};
use arborsync_core::meta::hash_bytes;
use arborsync_core::protocol::{
    ProtocolMessage, TransferFailure, TransferOutcome, TransferResult,
};
use arborsync_core::slave::{Reply as SlaveReply, Slave};
use arborsync_core::test_support::{
    self, ALICE, MASTER_PIN, MemoryContent, SyncSandbox, TestMaster, TestPair, TestSlave,
    bulk_chunks_for_bytes, changes_present, commit_create, file_meta, mem_store, p, slave_acl,
};
use arborsync_core::transfer::{BulkSource, FulfillJob, PreparedFulfill};
use arborsync_core::watch::LocalEvent;

fn tmp_du(root: &Path) -> (u64, usize) {
    fn walk(d: &Path) -> (u64, usize) {
        let mut s = (0, 0);
        if let Ok(rd) = fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    let (a, b) = walk(&p);
                    s.0 += a;
                    s.1 += b;
                } else {
                    s.0 += e.metadata().map(|m| m.len()).unwrap_or(0);
                    s.1 += 1;
                }
            }
        }
        s
    }
    walk(&root.join(".arborsync-tmp"))
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 33) as u8);
    }
    out
}

fn alice_master(sandbox: &SyncSandbox) -> TestMaster {
    let mut m = test_support::alice_master(sandbox, MemoryContent::new());
    m.sub_alice();
    m
}

fn alice_slave(sandbox: &SyncSandbox) -> TestSlave {
    test_support::alice_slave(sandbox, MemoryContent::new())
}

// ===========================================================================
// 1. FastCDC chunking & streaming delta transfer (multi-MB & >50 MiB)
// ===========================================================================

#[test]
fn fastcdc_delta_transfer_sends_only_changed_chunks_for_multi_mb_file() {
    let mut pair = TestPair::new();

    // 4 MiB pseudo-random file uploaded from slave to master.
    let v1 = pseudo_random_bytes(4 * 1024 * 1024, 0xA11CE);
    fs::write(pair.local.join("big.bin"), &v1).unwrap();
    let msgs = pair
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/big.bin")))
        .unwrap();
    pair.drive_ok(msgs, "upload v1");
    assert_eq!(pair.read_central("src/big.bin"), v1);

    // Modify 64 bytes in the middle of the 4 MiB file.
    let mut v2 = v1.clone();
    v2[2 * 1024 * 1024..2 * 1024 * 1024 + 64].fill(0xFF);
    fs::write(pair.local.join("big.bin"), &v2).unwrap();
    let offer_msgs = pair
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/big.bin")))
        .unwrap();
    let offer = offer_msgs
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::BlobOffer { .. }))
        .expect("slave must emit BlobOffer");

    // Master checks its existing basis file `/src/big.bin` and asks ONLY for changed chunks!
    let need_chunks = match pair.master.handle(ALICE, offer).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::NeedChunks { .. }) => msg,
        other => panic!("expected NeedChunks, got {other:?}"),
    };
    let ProtocolMessage::NeedChunks { ref missing, .. } = need_chunks else {
        unreachable!();
    };
    assert!(
        missing.len() <= 3,
        "expected <= 3 changed chunks for 64B edit in 4 MiB file, got {}",
        missing.len()
    );

    // Slave streams only the missing chunks; wire payload must be a tiny fraction of 4 MiB!
    let bulk_reply = pair.slave.handle(need_chunks).unwrap();
    let xfer = match bulk_reply {
        SlaveReply::Bulk(xfer) => *xfer,
        other => panic!("expected Bulk chunk stream, got {other:?}"),
    };
    assert!(
        xfer.body.len() < 512 * 1024,
        "delta wire bytes ({}) should be << 4 MiB",
        xfer.body.len()
    );

    // Master assembles & verifies the 4 MiB blob and replies BlobReady.
    let ready = match pair.master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::BlobReady { .. }) => msg,
        other => panic!("expected BlobReady, got {other:?}"),
    };
    // Slave now sends the tiny Commit; master commits atomically!
    let commits = match pair.slave.handle(ready).unwrap() {
        SlaveReply::Send(msgs) => msgs,
        other => panic!("expected Commit, got {other:?}"),
    };
    assert!(commits
        .iter()
        .any(|m| matches!(m, ProtocolMessage::Commit { .. })));
    pair.drive_ok(commits, "commit v2");
    assert_eq!(pair.read_central("src/big.bin"), v2);
    assert_eq!(tmp_du(&pair.sandbox.central_root()), (0, 0));
    assert_eq!(tmp_du(&pair.local), (0, 0));
}

#[test]
fn fastcdc_streaming_handles_over_50mib_without_full_file_buffer() {
    // Stream-chunk a 56 MiB synthetic reader (past the old ~50 MiB copia limit)
    // and verify that FulfillJob streams via `BulkSource::FileChunks`!
    struct SyntheticStream {
        remaining: usize,
        state: u64,
    }
    impl std::io::Read for SyntheticStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.remaining);
            for b in &mut buf[..n] {
                self.state = self
                    .state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.state >> 33) as u8;
            }
            self.remaining -= n;
            Ok(n)
        }
    }

    let size = 56 * 1024 * 1024;
    let manifest = FastCdc::default()
        .chunk_reader(SyntheticStream {
            remaining: size,
            state: 0x5041_5353,
        })
        .unwrap();
    assert_eq!(manifest.size, size as u64);
    assert!(
        manifest.chunks.len() > 200,
        "56 MiB file should produce hundreds of FastCDC chunks, got {}",
        manifest.chunks.len()
    );

    // Also verify FulfillJob uses BulkSource::FileChunks (streaming, not Bytes) for regular files.
    let dir = tempfile::tempdir().unwrap();
    let sample = pseudo_random_bytes(512 * 1024, 0xBEEF);
    let fpath = arborsync_core::HostPath::resolve(dir.path(), &p("/stream.bin")).unwrap();
    fs::write(&fpath, &sample).unwrap();
    let m = FastCdc::default().chunk_file(fpath.as_path()).unwrap();
    let job = FulfillJob {
        content_hash: m.content_hash,
        missing: vec![m.chunks[0].hash],
        sources: vec![fpath],
    };
    match job.prepare_stream().unwrap() {
        PreparedFulfill::Bulk(prep) => {
            assert!(matches!(prep.body, BulkSource::FileChunks { .. }));
            assert_eq!(prep.header.chunk_count, 1);
        }
        PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
    }
}

// ===========================================================================
// 2. Zero-transfer dedup (copy, rename, and cross-checkout move)
// ===========================================================================

#[test]
fn zero_transfer_dedup_on_copy_and_rename_upload() {
    let mut pair = TestPair::new();

    let payload = pseudo_random_bytes(200 * 1024, 0xDED0);
    fs::write(pair.local.join("orig.bin"), &payload).unwrap();
    let msgs = pair
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/orig.bin")))
        .unwrap();
    pair.drive_ok(msgs, "upload orig");
    assert_eq!(pair.read_central("src/orig.bin"), payload);

    // Now copy `orig.bin` to `copy.bin` on slave. Since master already has `payload` in
    // live `CONTENT_INDEX`, master MUST reply BlobReady immediately on BlobOffer with
    // ZERO bulk chunks transferred!
    fs::write(pair.local.join("copy.bin"), &payload).unwrap();
    let copy_msgs = pair
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/copy.bin")))
        .unwrap();
    // Even if we explicitly send a fresh BlobOffer (e.g. from another slave), master replies
    // BlobReady immediately with 0 chunks requested!
    let manifest = FastCdc::default().chunk_bytes(&payload);
    match pair
        .master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: manifest.content_hash,
                size: manifest.size,
                chunks: manifest.chunks,
                hint_path: Some(p("/src/copy.bin")),
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::BlobReady { content_hash }) => {
            assert_eq!(content_hash, manifest.content_hash);
        }
        other => panic!("expected immediate BlobReady (0 bytes transferred), got {other:?}"),
    }

    pair.drive_ok(copy_msgs, "commit copy");
    assert_eq!(pair.read_central("src/copy.bin"), payload);
}

#[test]
fn zero_transfer_dedup_across_two_checkouts_on_slave() {
    let sandbox = SyncSandbox::new();
    let local_a = sandbox.add_checkout("dev-alice", "ck_a");
    let local_b = sandbox.add_checkout("dev-alice", "ck_b");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "ck_a".into(),
                central: "/a".into(),
                local: local_a.to_string_lossy().into_owned(),
                ignore: Vec::new(),
            },
            CheckoutConfig {
                id: "ck_b".into(),
                central: "/b".into(),
                local: local_b.to_string_lossy().into_owned(),
                ignore: Vec::new(),
            },
        ],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();

    // Put a file in checkout `ck_a` and index it locally.
    let payload = pseudo_random_bytes(128 * 1024, 0xC055);
    fs::write(local_a.join("shared.bin"), &payload).unwrap();
    let _ = slave
        .note_local("ck_a", LocalEvent::Changed(p("/a/shared.bin")))
        .unwrap();

    // Now master announces the SAME content in checkout `ck_b` at `/b/moved.bin`.
    // Because `CONTENT_INDEX` already has `payload` in `ck_a`, slave MUST install it
    // immediately with ZERO `NeedBlob` messages!
    let meta = file_meta(&payload);
    let reply = slave
        .handle(changes_present("ck_b", "/b/moved.bin", 1, meta))
        .unwrap();
    match reply {
        SlaveReply::Send(msgs) => {
            assert!(
                !msgs
                    .iter()
                    .any(|m| matches!(m, ProtocolMessage::NeedBlob { .. })),
                "cross-checkout dedup must transfer 0 bytes, got {msgs:?}"
            );
        }
        other => panic!("expected Reply::Send, got {other:?}"),
    }
    assert_eq!(fs::read(local_b.join("moved.bin")).unwrap(), payload);
}

// ===========================================================================
// 3. Interrupted transfer cleanup, reconnect recovery, and startup tmp wipe
// ===========================================================================

#[test]
fn interrupted_transfer_unlinks_part_and_recovers_via_basis_on_reconnect() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let local = slave.local("src");

    // Seed an older basis version on disk so reconnect reuses matching basis chunks.
    let v1 = pseudo_random_bytes(512 * 1024, 0x8E50);
    fs::write(local.join("resume.bin"), &v1).unwrap();
    let mut v2 = v1.clone();
    v2[256 * 1024..256 * 1024 + 64].fill(0xAA);
    let manifest = FastCdc::default().chunk_bytes(&v2);
    assert!(manifest.chunks.len() >= 4, "need >= 4 chunks");

    // 1. Master delivers `/src/resume.bin` (v2) via ChangesResponse; slave sends NeedBlob.
    let out = slave.send(changes_present("src", "/src/resume.bin", 1, file_meta(&v2)));
    assert!(matches!(
        &out[..],
        [ProtocolMessage::NeedBlob { content_hash }] if *content_hash == manifest.content_hash
    ));

    // 2. Master sends BlobManifest; slave allocates one `.part`, fills basis chunks, and
    //    requests only the changed chunks (far fewer than the full manifest!).
    let need1 = slave.send(ProtocolMessage::BlobManifest {
        content_hash: manifest.content_hash,
        size: manifest.size,
        chunks: manifest.chunks.clone(),
    });
    let missing1 = match &need1[..] {
        [ProtocolMessage::NeedChunks { missing, .. }] => missing.clone(),
        other => panic!("expected NeedChunks, got {other:?}"),
    };
    assert!(!missing1.is_empty() && missing1.len() <= 3);
    assert_eq!(tmp_du(&local).1, 1, "exactly one active .part file while in flight");

    // 3. Simulate a disconnect (`reset_session_state`) before chunks arrive:
    //    the in-flight `.part` file MUST be unlinked immediately!
    slave.reset_session_state();
    assert_eq!(
        tmp_du(&local),
        (0, 0),
        "disconnect must unlink in-flight .part file"
    );
    assert_eq!(fs::read(local.join("resume.bin")).unwrap(), v1);

    // 4. Reconnect and re-deliver `/src/resume.bin` -> recovers cleanly via basis + missing chunks!
    let out2 = slave.send(changes_present("src", "/src/resume.bin", 1, file_meta(&v2)));
    assert!(matches!(&out2[..], [ProtocolMessage::NeedBlob { .. }]));
    let need2 = slave.send(ProtocolMessage::BlobManifest {
        content_hash: manifest.content_hash,
        size: manifest.size,
        chunks: manifest.chunks.clone(),
    });
    let missing2 = match &need2[..] {
        [ProtocolMessage::NeedChunks { missing, .. }] => missing.clone(),
        other => panic!("expected NeedChunks on reconnect, got {other:?}"),
    };
    assert_eq!(missing2, missing1);

    // 5. Deliver remaining chunks -> verifies once, fsyncs once, renames directly into place!
    let xfer =
        arborsync_core::transfer::fulfill_bytes(manifest.content_hash, &v2, &missing2).unwrap();
    slave.apply_bulk(xfer.header, &xfer.body).unwrap();
    assert_eq!(fs::read(local.join("resume.bin")).unwrap(), v2);
    assert_eq!(
        tmp_du(&local),
        (0, 0),
        ".arborsync-tmp must be empty after install"
    );
}

#[test]
fn startup_wipes_stale_tmp_files_on_master_and_slave() {
    let sandbox = SyncSandbox::new();
    let master_tmp = sandbox.central_root().join(".arborsync-tmp");
    fs::create_dir_all(master_tmp.join("nested")).unwrap();
    fs::write(master_tmp.join("stale.part"), b"leftover-master-part").unwrap();
    fs::write(master_tmp.join("nested/junk"), b"junk").unwrap();

    let local = sandbox.add_checkout("dev-alice", "src");
    let slave_tmp = local.join(".arborsync-tmp");
    fs::create_dir_all(slave_tmp.join("chunks")).unwrap();
    fs::write(slave_tmp.join("stale-download.part"), b"leftover-slave-part").unwrap();
    fs::write(slave_tmp.join("chunks/dead"), b"dead-chunk").unwrap();

    let m_cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let _master = Master::open(LoadedMaster::load(&m_cfg).unwrap(), mem_store()).unwrap();
    assert!(!master_tmp.exists(), "Master::open must wipe .arborsync-tmp");
    assert_eq!(tmp_du(&sandbox.central_root()), (0, 0));

    let s_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let _slave = Slave::open(LoadedSlave::load(&s_cfg).unwrap(), mem_store()).unwrap();
    assert!(!slave_tmp.exists(), "Slave::open must wipe .arborsync-tmp");
    assert_eq!(tmp_du(&local), (0, 0));
}

// ===========================================================================
// 4. Upload-then-commit: master never holds half-done CAS state
// ===========================================================================

#[test]
fn upload_then_commit_master_rejects_unbacked_announce_and_commits_atomically_once_staged() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);

    let body = b"atomic-upload-then-commit-payload";
    let meta = file_meta(body);

    // 1. Sending Commit WITHOUT uploading the blob first fails cleanly with MissingBlob
    //    and leaves zero half-done state on master.
    match master
        .handle(ALICE, commit_create("src", "/src/atomic.txt", meta.clone()))
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::MissingBlob),
            ..
        })) => {}
        other => panic!("expected Failed(MissingBlob), got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/atomic.txt").exists());
    assert_eq!(master.meta(&p("/src/atomic.txt")).unwrap(), None);

    // 2. Upload blob via BlobOffer -> NeedChunks -> apply_bulk -> BlobReady.
    let manifest = FastCdc::default().chunk_bytes(body);
    let need = master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: manifest.content_hash,
                size: manifest.size,
                chunks: manifest.chunks,
                hint_path: Some(p("/src/atomic.txt")),
            },
        )
        .unwrap();
    assert!(matches!(need, MasterReply::Send(ProtocolMessage::NeedChunks { .. })));

    let (hdr, wire) = bulk_chunks_for_bytes(body);
    match master.apply_bulk(ALICE, hdr, &wire).unwrap() {
        MasterReply::Send(ProtocolMessage::BlobReady { content_hash }) => {
            assert_eq!(content_hash, manifest.content_hash);
        }
        other => panic!("expected BlobReady, got {other:?}"),
    }
    // Blob is staged, NOT committed to live tree yet!
    assert!(!sandbox.central_root().join("src/atomic.txt").exists());

    // 3. Now send tiny Commit -> accepted atomically in one step!
    master.expect_cas_accept(ALICE, commit_create("src", "/src/atomic.txt", meta));
    assert_eq!(
        fs::read(sandbox.central_root().join("src/atomic.txt")).unwrap(),
        body
    );
    assert_eq!(tmp_du(&sandbox.central_root()), (0, 0));

    // 4. Staged `.part` files are immediately unlinked on CAS rejection and peer disconnect.
    let conflict_body = b"rejected-upload-bytes";
    let conflict_manifest = FastCdc::default().chunk_bytes(conflict_body);
    let _ = master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: conflict_manifest.content_hash,
                size: conflict_manifest.size,
                chunks: conflict_manifest.chunks,
                hint_path: Some(p("/src/atomic.txt")),
            },
        )
        .unwrap();
    let (chdr, cwire) = bulk_chunks_for_bytes(conflict_body);
    assert!(matches!(
        master.apply_bulk(ALICE, chdr, &cwire).unwrap(),
        MasterReply::Send(ProtocolMessage::BlobReady { .. })
    ));
    assert_eq!(tmp_du(&sandbox.central_root()).1, 1);
    // Reject via stale base_seq (None while /src/atomic.txt already exists).
    assert!(matches!(
        master
            .handle(ALICE, commit_create("src", "/src/atomic.txt", file_meta(conflict_body)))
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected(_),
            ..
        }))
    ));
    assert_eq!(
        tmp_du(&sandbox.central_root()),
        (0, 0),
        "rejected Commit must unlink staged .part immediately"
    );

    // Disconnecting with an unconsumed staged `.part` unlinks it immediately.
    let orphan_body = b"orphan-before-disconnect";
    let orphan_manifest = FastCdc::default().chunk_bytes(orphan_body);
    let _ = master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: orphan_manifest.content_hash,
                size: orphan_manifest.size,
                chunks: orphan_manifest.chunks,
                hint_path: Some(p("/src/orphan.txt")),
            },
        )
        .unwrap();
    let (ohdr, owire) = bulk_chunks_for_bytes(orphan_body);
    let _ = master.apply_bulk(ALICE, ohdr, &owire).unwrap();
    assert_eq!(tmp_du(&sandbox.central_root()).1, 1);
    master.disconnect(ALICE);
    assert_eq!(
        tmp_du(&sandbox.central_root()),
        (0, 0),
        "disconnect must unlink staged .part immediately"
    );
}

#[test]
fn corrupt_chunk_is_rejected_and_does_not_install() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);

    let body = b"authentic-payload";
    let manifest = FastCdc::default().chunk_bytes(body);
    let _ = master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: manifest.content_hash,
                size: manifest.size,
                chunks: manifest.chunks,
                hint_path: None,
            },
        )
        .unwrap();

    // Corrupt a byte inside the chunk body while keeping the declared ChunkHash.
    let (hdr, mut wire) = bulk_chunks_for_bytes(body);
    let last = wire.len() - 1;
    wire[last] ^= 0xFF;
    match master.apply_bulk(ALICE, hdr, &wire).unwrap() {
        MasterReply::Send(ProtocolMessage::BlobMissing { content_hash }) => {
            assert_eq!(content_hash, manifest.content_hash);
        }
        other => panic!("expected BlobMissing on corrupt chunk, got {other:?}"),
    }
    assert_eq!(
        tmp_du(&sandbox.central_root()),
        (0, 0),
        "corrupt chunk must unlink .part immediately"
    );
    let _ = ChunkHash::from_content_hash(hash_bytes(body));
}

#[test]
fn slave_caps_in_flight_uploads_and_downloads_at_64_and_clears_on_reset() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let local = slave.local("src");

    // 1. Uploads: creating 80 distinct files emits at most 64 BlobOffers immediately;
    //    settling each BlobReady releases one queued BlobOffer until all 80 commit.
    let mut events = Vec::new();
    for i in 0..80 {
        fs::write(local.join(format!("up_{i:02}.bin")), format!("upload-body-{i}")).unwrap();
        events.push(LocalEvent::Changed(p(&format!("/src/up_{i:02}.bin"))));
    }
    let initial = slave.note_local_batch("src", events).unwrap();
    let mut active_offers: std::collections::VecDeque<_> = initial
        .into_iter()
        .filter_map(|m| match m {
            ProtocolMessage::BlobOffer { content_hash, .. } => Some(content_hash),
            _ => None,
        })
        .collect();
    assert_eq!(active_offers.len(), 64, "in-flight BlobOffers must be capped at 64");

    let mut total_offers = active_offers.len();
    let mut total_commits = 0usize;
    while let Some(hash) = active_offers.pop_front() {
        let reply = slave.send(ProtocolMessage::BlobReady { content_hash: hash });
        for msg in reply {
            match msg {
                ProtocolMessage::BlobOffer { content_hash, .. } => {
                    total_offers += 1;
                    active_offers.push_back(content_hash);
                    assert!(active_offers.len() <= 64, "active BlobOffers exceeded 64");
                }
                ProtocolMessage::Commit { .. } => total_commits += 1,
                _ => {}
            }
        }
    }
    assert_eq!(total_offers, 80);
    assert_eq!(total_commits, 80);

    // 2. Downloads: receiving 80 distinct remote files emits at most 64 NeedBlobs at once;
    //    finishing each download releases one queued NeedBlob, and reset clears any remaining queue.
    let mut entries = Vec::new();
    let mut bodies = std::collections::HashMap::new();
    for i in 0..80u64 {
        let body = format!("download-body-{i}").into_bytes();
        let meta = file_meta(&body);
        bodies.insert(meta.content_hash(), body);
        entries.push(arborsync_core::protocol::ChangeEntry {
            path: p(&format!("/src/dl_{i:02}.bin")),
            seq: i + 1,
            kind: arborsync_core::protocol::ChangeKind::Present(meta),
        });
    }
    let dl_out = slave.send(ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries,
        next_seq: 80,
        next_after_path: None,
        master_seq: 80,
        truncated: false,
    });
    let mut active_needs: std::collections::VecDeque<_> = dl_out
        .into_iter()
        .filter_map(|m| match m {
            ProtocolMessage::NeedBlob { content_hash } => Some(content_hash),
            _ => None,
        })
        .collect();
    assert_eq!(active_needs.len(), 64, "in-flight NeedBlobs must be capped at 64");

    // Finish 20 downloads: 16 queued NeedBlobs must be pumped in; then reset clears everything cleanly.
    let mut total_needs = active_needs.len();
    for _ in 0..20 {
        let hash = active_needs.pop_front().unwrap();
        let body = &bodies[&hash];
        let manifest = FastCdc::default().chunk_bytes(body);
        let need_chunks = slave.send(ProtocolMessage::BlobManifest {
            content_hash: manifest.content_hash,
            size: manifest.size,
            chunks: manifest.chunks,
        });
        let missing = match &need_chunks[..] {
            [ProtocolMessage::NeedChunks { missing, .. }] => missing.clone(),
            other => panic!("expected NeedChunks, got {other:?}"),
        };
        let xfer = arborsync_core::transfer::fulfill_bytes(hash, body, &missing).unwrap();
        let SlaveReply::Send(more) = slave.apply_bulk(xfer.header, &xfer.body).unwrap() else {
            panic!("expected Reply::Send");
        };
        for msg in more {
            if let ProtocolMessage::NeedBlob { content_hash } = msg {
                total_needs += 1;
                active_needs.push_back(content_hash);
                assert!(active_needs.len() <= 64, "active NeedBlobs exceeded 64");
            }
        }
    }
    assert_eq!(total_needs, 80, "all 16 queued NeedBlobs must have been pumped");
    slave.reset_session_state();
    assert_eq!(
        slave
            .take_status(arborsync_core::slave::LinkState::offline(0))
            .queues
            .pending,
        0,
        "reset_session_state must clear all active and queued transfers"
    );
}
