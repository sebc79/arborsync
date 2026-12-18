//! Integration tests for content-addressed FastCDC chunked transfers,
//! `CONTENT_INDEX` zero-transfer dedup, resumable chunk transfers, and upload-then-commit.

use std::fs;

use arborsync_core::cdc::{self, ChunkHash, FastCdc};
use arborsync_core::config::{CheckoutConfig, LoadedSlave};
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::Reply as MasterReply;
use arborsync_core::meta::hash_bytes;
use arborsync_core::protocol::{
    ProtocolMessage, TransferFailure, TransferOutcome, TransferResult,
};
use arborsync_core::slave::{Reply as SlaveReply, Slave};
use arborsync_core::test_support::{
    self, ALICE, MASTER_PIN, MemoryContent, SyncSandbox, TestMaster, TestPair, TestSlave,
    announce, bulk_chunks_for_bytes, file_meta, mem_store, p,
};
use arborsync_core::transfer::{BulkSource, FulfillJob, PreparedFulfill};
use arborsync_core::watch::LocalEvent;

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
    // Slave now sends the tiny FileAnnounce commit; master commits atomically!
    let commits = match pair.slave.handle(ready).unwrap() {
        SlaveReply::Send(msgs) => msgs,
        other => panic!("expected FileAnnounce commit, got {other:?}"),
    };
    assert!(commits
        .iter()
        .any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })));
    pair.drive_ok(commits, "commit v2");
    assert_eq!(pair.read_central("src/big.bin"), v2);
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
    let fpath = dir.path().join("stream.bin");
    fs::write(&fpath, &sample).unwrap();
    let m = FastCdc::default().chunk_file(&fpath).unwrap();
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
    // CONTENT_INDEX, master MUST reply BlobReady immediately on BlobOffer (or slave already
    // cached master_has_blobs and commits directly) with ZERO bulk chunks transferred!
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
            },
            CheckoutConfig {
                id: "ck_b".into(),
                central: "/b".into(),
                local: local_b.to_string_lossy().into_owned(),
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
        .handle(announce("ck_b", "/b/moved.bin", meta, None))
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
// 3. Resumable chunked transfer across disconnect/reconnect
// ===========================================================================

#[test]
fn resumable_chunked_transfer_fetches_only_remaining_chunks_after_reconnect() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let local = slave.local("src");

    // Create a multi-chunk file (~512 KiB -> multiple FastCDC chunks).
    let payload = pseudo_random_bytes(512 * 1024, 0x8E50);
    let manifest = FastCdc::default().chunk_bytes(&payload);
    assert!(manifest.chunks.len() >= 4, "need >= 4 chunks for partial test");

    // 1. Master announces `/src/resume.bin`; slave sends NeedBlob.
    let out = slave.send(announce("src", "/src/resume.bin", file_meta(&payload), None));
    assert!(matches!(
        &out[..],
        [ProtocolMessage::NeedBlob { content_hash }] if *content_hash == manifest.content_hash
    ));

    // 2. Master sends BlobManifest; slave requests all chunks.
    let need1 = slave.send(ProtocolMessage::BlobManifest {
        content_hash: manifest.content_hash,
        size: manifest.size,
        chunks: manifest.chunks.clone(),
    });
    let all_missing = match &need1[..] {
        [ProtocolMessage::NeedChunks { missing, .. }] => missing.clone(),
        other => panic!("expected NeedChunks, got {other:?}"),
    };
    assert!(all_missing.len() >= 4);

    // 3. Deliver ONLY the first half of chunks, then simulate a disconnect (`reset_session_state`)!
    let split = all_missing.len() / 2;
    let first_half = &all_missing[..split];
    let partial_xfer =
        arborsync_core::transfer::fulfill_bytes(manifest.content_hash, &payload, first_half)
            .unwrap();
    let _ = slave
        .apply_bulk(partial_xfer.header, &partial_xfer.body)
        .unwrap();
    // File is not yet installed, but first-half chunks are persisted in `.arborsync-tmp/chunks/`.
    assert!(!local.join("resume.bin").exists());
    for h in first_half {
        assert!(cdc::has_chunk(&local, *h));
    }

    // Disconnect!
    slave.reset_session_state();

    // 4. Reconnect and re-announce `/src/resume.bin`.
    let out2 = slave.send(announce("src", "/src/resume.bin", file_meta(&payload), None));
    assert!(matches!(&out2[..], [ProtocolMessage::NeedBlob { .. }]));

    let need2 = slave.send(ProtocolMessage::BlobManifest {
        content_hash: manifest.content_hash,
        size: manifest.size,
        chunks: manifest.chunks.clone(),
    });
    let remaining = match &need2[..] {
        [ProtocolMessage::NeedChunks { missing, .. }] => missing.clone(),
        other => panic!("expected NeedChunks for remaining chunks, got {other:?}"),
    };
    assert_eq!(
        remaining.len(),
        all_missing.len() - split,
        "resumed transfer must ONLY request remaining {} chunks, got {}",
        all_missing.len() - split,
        remaining.len()
    );
    for h in first_half {
        assert!(
            !remaining.contains(h),
            "already-persisted chunk must not be re-requested"
        );
    }

    // 5. Deliver remaining chunks -> blob assembles & installs atomically!
    let rest_xfer =
        arborsync_core::transfer::fulfill_bytes(manifest.content_hash, &payload, &remaining)
            .unwrap();
    slave.apply_bulk(rest_xfer.header, &rest_xfer.body).unwrap();
    assert_eq!(fs::read(local.join("resume.bin")).unwrap(), payload);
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

    // 1. Sending FileAnnounce WITHOUT uploading the blob first fails cleanly with MissingBlob
    //    and leaves zero half-done state on master.
    match master
        .handle(ALICE, announce("src", "/src/atomic.txt", meta.clone(), None))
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

    // 3. Now send tiny FileAnnounce commit -> accepted atomically in one step!
    master.expect_cas_accept(ALICE, announce("src", "/src/atomic.txt", meta, None));
    assert_eq!(
        fs::read(sandbox.central_root().join("src/atomic.txt")).unwrap(),
        body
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
    assert!(!cdc::has_blob(&sandbox.central_root(), manifest.content_hash));
    let _ = ChunkHash::from_content_hash(hash_bytes(body));
}
