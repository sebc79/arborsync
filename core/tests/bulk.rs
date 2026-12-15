use arborsync_core::master::Reply;
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{EntryKind, FileMetadata, hash_bytes};
use arborsync_core::protocol::{BulkEncoding, ProtocolMessage};
use arborsync_core::test_support::{
    self, ALICE, MTIME, MemoryContent, SyncSandbox, TestMaster, TestSlave, p,
};
use arborsync_core::transfer::{
    MIN_DELTA_BASIS, ask_kind, delta_bytes, fulfill, patch_bytes, signature_bytes,
};

fn subscribe() -> ProtocolMessage {
    test_support::subscribe("dev-alice", &[("src", "/src")])
}

fn alice_master(sandbox: &SyncSandbox) -> TestMaster {
    test_support::alice_master(sandbox, MemoryContent::new())
}

fn alice_slave(sandbox: &SyncSandbox) -> TestSlave {
    test_support::alice_slave(sandbox, MemoryContent::new())
}

#[test]
fn ask_kind_is_whole_unless_the_live_file_is_at_least_4_kib() {
    assert_eq!(
        ask_kind(EntryKind::File, None),
        arborsync_core::transfer::AskKind::Whole
    );
    assert_eq!(
        ask_kind(EntryKind::File, Some(MIN_DELTA_BASIS - 1)),
        arborsync_core::transfer::AskKind::Whole
    );
    assert_eq!(
        ask_kind(EntryKind::File, Some(MIN_DELTA_BASIS)),
        arborsync_core::transfer::AskKind::Delta
    );
    assert_eq!(
        ask_kind(EntryKind::Symlink, Some(MIN_DELTA_BASIS)),
        arborsync_core::transfer::AskKind::Whole
    );
}

#[test]
fn copia_delta_reconstructs_the_source_bytes() {
    let basis = vec![b'a'; 8 * 1024];
    let mut source = basis.clone();
    source[100..120].copy_from_slice(&[b'z'; 20]);
    let signature = signature_bytes(&basis).unwrap();
    let delta = delta_bytes(&source, &signature).unwrap();
    assert_eq!(patch_bytes(&basis, &delta).unwrap(), source);
}

#[test]
fn fulfill_empty_signature_sends_whole_bytes() {
    let source = b"hello-world";
    let hash = hash_bytes(source);
    let xfer = fulfill("src", p("/src/hello.txt"), hash, source, &[]).unwrap();
    assert_eq!(xfer.header.encoding, BulkEncoding::Whole);
    assert_eq!(xfer.header.want_hash, hash);
    assert_eq!(xfer.header.size, source.len() as u64);
    assert_eq!(xfer.body, source);
}

#[test]
fn fulfill_with_a_signature_sends_a_delta_that_patches_back() {
    let basis = vec![b'a'; 8 * 1024];
    let mut source = basis.clone();
    source[0] = b'b';
    let hash = hash_bytes(&source);
    let signature = signature_bytes(&basis).unwrap();
    let xfer = fulfill("src", p("/src/hello.txt"), hash, &source, &signature).unwrap();
    assert_eq!(xfer.header.encoding, BulkEncoding::Delta);
    assert_eq!(patch_bytes(&basis, &xfer.body).unwrap(), source.as_slice());
}

#[test]
fn master_asks_then_applies_a_whole_bulk_stream() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest {
            checkout_id,
            path,
            want_hash,
            signature,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(want_hash, hash);
            assert!(signature.is_empty());
        }
        other => panic!("expected SignatureRequest, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/hello.txt").exists());

    let xfer = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    match master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap() {
        Reply::Send(ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: node,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        hello
    );
}

#[test]
fn second_announce_then_second_bulk_is_idempotent() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    let announce = ProtocolMessage::FileAnnounce {
        checkout_id: "src".into(),
        path: p("/src/hello.txt"),
        new: new.clone(),
        basis: None,
    };
    master.handle(ALICE, announce.clone()).unwrap();
    master.handle(ALICE, announce).unwrap();

    let first = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    match master
        .apply_bulk(ALICE, first.header.clone(), &first.body)
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { path, .. }) => {
            assert_eq!(path, p("/src/hello.txt"))
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    let second = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    match master
        .apply_bulk(ALICE, second.header, &second.body)
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            path,
            file_node: node,
            ..
        }) => {
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected idempotent CasAccept, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        hello
    );
}

#[test]
fn master_fulfills_a_signature_request_from_central_root() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    let xfer = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            },
        )
        .unwrap();
    master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::SignatureRequest {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                want_hash: hash,
                signature: Vec::new(),
            },
        )
        .unwrap()
    {
        Reply::Bulk(out) => {
            assert_eq!(out.header.encoding, BulkEncoding::Whole);
            assert_eq!(out.body, hello);
        }
        other => panic!("expected Bulk, got {other:?}"),
    }
}

#[test]
fn master_missing_want_hash_replies_error() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();
    match master
        .handle(
            ALICE,
            ProtocolMessage::SignatureRequest {
                checkout_id: "src".into(),
                path: p("/src/missing.txt"),
                want_hash: hash_bytes(b"nope"),
                signature: Vec::new(),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "missing_hash"),
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn corrupt_delta_retries_whole_then_keeps_the_live_file() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let basis = vec![b'a'; MIN_DELTA_BASIS as usize];
    let basis_hash = hash_bytes(&basis);
    let basis_meta = FileMetadata::file(basis.len() as u64, MTIME, 0o100644, basis_hash);
    let first = fulfill("src", p("/src/hello.txt"), basis_hash, &basis, &[]).unwrap();
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: basis_meta,
                basis: None,
            },
        )
        .unwrap();
    master.apply_bulk(ALICE, first.header, &first.body).unwrap();

    let mut source = basis.clone();
    source[0] = b'z';
    let want = hash_bytes(&source);
    let new = FileMetadata::file(source.len() as u64, MTIME, 0o100644, want);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: Some(file_node(&FileMetadata::file(
                    basis.len() as u64,
                    MTIME,
                    0o100644,
                    basis_hash,
                ))),
            },
        )
        .unwrap();

    let junk = delta_junk(&new, b"not-a-delta");
    match master.apply_bulk(ALICE, junk.0, &junk.1).unwrap() {
        Reply::Send(ProtocolMessage::SignatureRequest { signature, .. }) => {
            assert!(signature.is_empty());
        }
        other => panic!("expected whole-file retry, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        basis
    );

    let mut header = fulfill(
        "src",
        p("/src/hello.txt"),
        hash_bytes(b"wrong-bytes"),
        b"wrong-bytes",
        &[],
    )
    .unwrap()
    .header;
    header.want_hash = want;
    match master.apply_bulk(ALICE, header, b"wrong-bytes").unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "keep_live"),
        other => panic!("expected keep_live, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        basis
    );
    assert_eq!(
        master
            .meta(&p("/src/hello.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        basis_hash
    );
}

fn delta_junk(new: &FileMetadata, body: &[u8]) -> (arborsync_core::protocol::BulkHeader, Vec<u8>) {
    (
        arborsync_core::protocol::BulkHeader {
            path: p("/src/hello.txt"),
            checkout_id: "src".into(),
            want_hash: new.content_hash,
            encoding: BulkEncoding::Delta,
            size: body.len() as u64,
        },
        body.to_vec(),
    )
}

#[test]
fn slave_asks_then_applies_a_whole_bulk_stream() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    match slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: None,
        })
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs) => match &msgs[..] {
            [
                ProtocolMessage::SignatureRequest {
                    want_hash,
                    signature,
                    ..
                },
            ] => {
                assert_eq!(*want_hash, hash);
                assert!(signature.is_empty());
            }
            other => panic!("expected SignatureRequest, got {other:?}"),
        },
        other => panic!("expected Send, got {other:?}"),
    }

    let xfer = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    slave.apply_bulk(xfer.header, &xfer.body).unwrap();
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn slave_second_bulk_after_accept_is_idempotent() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: None,
        })
        .unwrap();
    let xfer = fulfill("src", p("/src/hello.txt"), hash, hello, &[]).unwrap();
    slave.apply_bulk(xfer.header.clone(), &xfer.body).unwrap();
    match slave.apply_bulk(xfer.header, &xfer.body).unwrap() {
        arborsync_core::slave::Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty Send, got {other:?}"),
    }
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
}

#[test]
fn slave_does_not_echo_unknown_transfer() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    match slave
        .handle(ProtocolMessage::Error {
            code: "unknown_transfer".into(),
            message: "/src/hello.txt".into(),
        })
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty Send, got {other:?}"),
    }
}

fn master_pending_count(master: &mut TestMaster, slave_id: &str) -> usize {
    master
        .take_status()
        .slaves
        .into_iter()
        .find(|peer| peer.slave_id == slave_id)
        .map_or(0, |peer| peer.queues.pending)
}

#[test]
fn master_prepare_apply_bulk_enforces_acl_before_pending_or_live_match() {
    use arborsync_core::master::ApplyBulkPlan;
    use arborsync_core::protocol::BulkHeader;
    use arborsync_core::test_support::{BACKUP, two_slave_master};

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, test_support::subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    // Put a real secret file outside Alice's /src prefix directly in central_root.
    let secret = b"top-secret-bytes";
    let secret_hash = hash_bytes(secret);
    let secret_path = sandbox.central_root().join("secret/key.txt");
    std::fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
    std::fs::write(&secret_path, secret).unwrap();
    master.rescan().unwrap();

    // Alice tries to probe /secret/key.txt via prepare_apply_bulk with the exact matching hash.
    // Must be rejected with outside_central BEFORE accept_if_live_matches!
    match master
        .prepare_apply_bulk(
            ALICE,
            BulkHeader {
                path: p("/secret/key.txt"),
                checkout_id: "src".into(),
                want_hash: secret_hash,
                encoding: BulkEncoding::Whole,
                size: secret.len() as u64,
            },
        )
        .unwrap()
    {
        ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::Error { code, .. })) => {
            assert_eq!(code, "outside_central");
        }
        ApplyBulkPlan::Done(other) => panic!("expected outside_central, got {other:?}"),
        ApplyBulkPlan::Reconstruct(_) => panic!("expected outside_central, got Reconstruct"),
    }

    // Unsubscribed peer (BACKUP) must be rejected with not_subscribed even when live matches.
    match master
        .prepare_apply_bulk(
            BACKUP,
            BulkHeader {
                path: p("/secret/key.txt"),
                checkout_id: "bak".into(),
                want_hash: secret_hash,
                encoding: BulkEncoding::Whole,
                size: secret.len() as u64,
            },
        )
        .unwrap()
    {
        ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::Error { code, .. })) => {
            assert_eq!(code, "not_subscribed");
        }
        ApplyBulkPlan::Done(other) => panic!("expected not_subscribed, got {other:?}"),
        ApplyBulkPlan::Reconstruct(_) => panic!("expected not_subscribed, got Reconstruct"),
    }

    // Reserved name under subscribed prefix must be rejected with reserved_name.
    match master
        .prepare_apply_bulk(
            ALICE,
            BulkHeader {
                path: p("/src/.arborsync-tmp/escape"),
                checkout_id: "src".into(),
                want_hash: secret_hash,
                encoding: BulkEncoding::Whole,
                size: secret.len() as u64,
            },
        )
        .unwrap()
    {
        ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::Error { code, .. })) => {
            assert_eq!(code, "reserved_name");
        }
        ApplyBulkPlan::Done(other) => panic!("expected reserved_name, got {other:?}"),
        ApplyBulkPlan::Reconstruct(_) => panic!("expected reserved_name, got Reconstruct"),
    }

    // Even after Backup deletes /secret/key.txt, Alice must still get outside_central.
    master
        .handle(BACKUP, test_support::subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let secret_meta = master.meta(&p("/secret/key.txt")).unwrap().unwrap();
    let arborsync_core::master::PreparedDelete::Reclaim { trash, .. } = master
        .prepare_delete(
            BACKUP,
            "bak".into(),
            p("/secret/key.txt"),
            file_node(&secret_meta),
        )
        .unwrap()
    else {
        panic!("expected Reclaim");
    };
    match master
        .prepare_apply_bulk(
            ALICE,
            BulkHeader {
                path: p("/secret/key.txt"),
                checkout_id: "src".into(),
                want_hash: secret_hash,
                encoding: BulkEncoding::Whole,
                size: secret.len() as u64,
            },
        )
        .unwrap()
    {
        ApplyBulkPlan::Done(Reply::Send(ProtocolMessage::Error { code, .. })) => {
            assert_eq!(code, "outside_central");
        }
        ApplyBulkPlan::Done(other) => {
            panic!("expected outside_central after foreign delete, got {other:?}")
        }
        ApplyBulkPlan::Reconstruct(_) => {
            panic!("expected outside_central after foreign delete, got Reconstruct")
        }
    }
    arborsync_core::master::reclaim_trash(&trash).unwrap();
}

#[test]
fn master_finish_apply_bulk_uses_want_hash_on_pending_mismatch() {
    use arborsync_core::master::ApplyBulkPlan;
    use std::io::Write;

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    // Case A: live matches want_hash (H1), while pending has newer H2.
    let v1 = b"version-1";
    let h1 = hash_bytes(v1);
    let m1 = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, h1);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: m1.clone(),
                basis: None,
            },
        )
        .unwrap();

    // Prepare a bulk job for v1 off-lock BEFORE committing v1.
    let xfer1 = fulfill("src", p("/src/doc.txt"), h1, v1, &[]).unwrap();
    let ApplyBulkPlan::Reconstruct(job1) = master
        .prepare_apply_bulk(ALICE, xfer1.header.clone())
        .unwrap()
    else {
        panic!("expected Reconstruct for v1");
    };
    let mut stage1 = job1.open_stage().unwrap();
    stage1.write_all(v1).unwrap();
    let outcome1 = job1.complete_whole(stage1);

    // Commit v1 so live file on disk has H1, then announce v2 so pending has H2.
    master
        .apply_bulk(ALICE, xfer1.header, &xfer1.body)
        .unwrap();
    let v2 = b"version-2-newer";
    let h2 = hash_bytes(v2);
    let m2 = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, h2);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: m2.clone(),
                basis: Some(file_node(&m1)),
            },
        )
        .unwrap();

    // Finishing stale outcome1 (want_hash = H1) while pending = H2 and live = H1
    // must check live against want_hash (H1), NOT pending.new.content_hash (H2),
    // so it returns idempotent CasAccept and keeps pending for v2 intact.
    match master.finish_apply_bulk(ALICE, outcome1).unwrap() {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => assert_eq!(node, Some(file_node(&m1))),
        other => panic!("expected idempotent CasAccept matching want_hash H1, got {other:?}"),
    }
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);

    // Case B: live matches pending.new.content_hash (H2), while stale outcome has want_hash = H3.
    let xfer2 = fulfill("src", p("/src/doc.txt"), h2, v2, &[]).unwrap();
    master
        .apply_bulk(ALICE, xfer2.header, &xfer2.body)
        .unwrap();

    let v3 = b"version-3-abandoned";
    let h3 = hash_bytes(v3);
    let m3 = FileMetadata::file(v3.len() as u64, MTIME + 2, 0o100644, h3);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: m3,
                basis: Some(file_node(&m2)),
            },
        )
        .unwrap();
    let xfer3 = fulfill("src", p("/src/doc.txt"), h3, v3, &[]).unwrap();
    let ApplyBulkPlan::Reconstruct(job3) = master
        .prepare_apply_bulk(ALICE, xfer3.header)
        .unwrap()
    else {
        panic!("expected Reconstruct for v3");
    };
    let mut stage3 = job3.open_stage().unwrap();
    stage3.write_all(v3).unwrap();
    let outcome3 = job3.complete_whole(stage3);

    // Overwrite pending with a metadata-only update whose content_hash is H2 (matching live!).
    let m2_chmod = FileMetadata::file(v2.len() as u64, MTIME + 3, 0o100755, h2);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: m2_chmod,
                basis: Some(file_node(&m2)),
            },
        )
        .unwrap();

    // Finishing stale outcome3 (want_hash = H3) while live = H2 and pending = H2
    // must check live against H3 (not H2) and return unknown_transfer!
    match master.finish_apply_bulk(ALICE, outcome3).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "unknown_transfer"),
        other => panic!("expected unknown_transfer for stale want_hash H3, got {other:?}"),
    }
}

#[test]
fn slave_finish_apply_bulk_uses_want_hash_on_pending_mismatch() {
    use arborsync_core::slave::{ApplyBulkPlan, Reply as SlaveReply};
    use std::io::Write;

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);

    // Case A: live matches want_hash (H1), while pending has newer H2.
    let v1 = b"slave-v1";
    let h1 = hash_bytes(v1);
    let m1 = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, h1);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: m1.clone(),
            basis: None,
        })
        .unwrap();

    let xfer1 = fulfill("src", p("/src/doc.txt"), h1, v1, &[]).unwrap();
    let ApplyBulkPlan::Reconstruct(job1) = slave.prepare_apply_bulk(xfer1.header.clone()).unwrap()
    else {
        panic!("expected Reconstruct for v1");
    };
    let mut stage1 = job1.open_stage().unwrap();
    stage1.write_all(v1).unwrap();
    let outcome1 = job1.complete_whole(stage1);

    // Commit v1 so live = H1, then announce v2 so pending = H2.
    slave.apply_bulk(xfer1.header, &xfer1.body).unwrap();
    let v2 = b"slave-v2-newer";
    let h2 = hash_bytes(v2);
    let m2 = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, h2);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: m2.clone(),
            basis: Some(file_node(&m1)),
        })
        .unwrap();

    // Finishing stale outcome1 (want_hash = H1) while live = H1 and pending = H2
    // must match live against H1 and return empty Send (idempotent accept).
    match slave.finish_apply_bulk(outcome1).unwrap() {
        SlaveReply::Send(msgs) => assert!(msgs.is_empty(), "expected empty Send, got {msgs:?}"),
        other => panic!("expected empty Send, got {other:?}"),
    }

    // Case B: live = H2, pending = H2 (metadata change with matching basis), stale outcome = H3.
    let xfer2 = fulfill("src", p("/src/doc.txt"), h2, v2, &[]).unwrap();
    slave.apply_bulk(xfer2.header, &xfer2.body).unwrap();

    let v3 = b"slave-v3-stale";
    let h3 = hash_bytes(v3);
    let m3 = FileMetadata::file(v3.len() as u64, MTIME + 2, 0o100644, h3);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: m3,
            basis: Some(file_node(&m2)),
        })
        .unwrap();
    let xfer3 = fulfill("src", p("/src/doc.txt"), h3, v3, &[]).unwrap();
    let ApplyBulkPlan::Reconstruct(job3) = slave.prepare_apply_bulk(xfer3.header).unwrap() else {
        panic!("expected Reconstruct for v3");
    };
    let mut stage3 = job3.open_stage().unwrap();
    stage3.write_all(v3).unwrap();
    let outcome3 = job3.complete_whole(stage3);

    // Park pending with content_hash = H2 (matching live on disk).
    let m2_touch = FileMetadata::file(v2.len() as u64, MTIME + 3, 0o100755, h2);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: m2_touch,
            basis: Some(file_node(&m2)),
        })
        .unwrap();

    // Stale outcome3 (want_hash = H3) must check live against H3 (not H2) -> unknown_transfer!
    match slave.finish_apply_bulk(outcome3).unwrap() {
        SlaveReply::Send(msgs) => match &msgs[..] {
            [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "unknown_transfer"),
            other => panic!("expected unknown_transfer, got {other:?}"),
        },
        other => panic!("expected Send(unknown_transfer), got {other:?}"),
    }
}

#[test]
fn bulk_verified_byte_length_mismatch_is_rejected_on_master_and_slave() {
    use arborsync_core::slave::{LinkState, Reply as SlaveReply};

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();
    let mut slave = alice_slave(&sandbox);

    // 1. Whole transfer where verified bytes hash to want_hash, but len != new.size.
    let body = b"five!";
    let hash = hash_bytes(body);
    let bogus_meta = FileMetadata::file(999, MTIME, 0o100644, hash);

    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/lied.txt"),
                new: bogus_meta.clone(),
                basis: None,
            },
        )
        .unwrap();
    let xfer = fulfill("src", p("/src/lied.txt"), hash, body, &[]).unwrap();
    match master
        .apply_bulk(ALICE, xfer.header.clone(), &xfer.body)
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "size_mismatch"),
        other => panic!("expected size_mismatch on master, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/lied.txt").exists());
    assert_eq!(master.meta(&p("/src/lied.txt")).unwrap(), None);
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/lied.txt"),
            new: bogus_meta,
            basis: None,
        })
        .unwrap();
    match slave.apply_bulk(xfer.header, &xfer.body).unwrap() {
        SlaveReply::Send(msgs) => match &msgs[..] {
            [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "size_mismatch"),
            other => panic!("expected size_mismatch on slave, got {other:?}"),
        },
        other => panic!("expected Send(size_mismatch) on slave, got {other:?}"),
    }
    assert!(
        !slave
            .checkout_local("src")
            .unwrap()
            .join("lied.txt")
            .exists()
    );
    assert_eq!(slave.meta("src", &p("/src/lied.txt")).unwrap(), None);
    assert_eq!(slave.take_status(LinkState::offline(0)).queues.pending, 0);

    // 2. Delta transfer whose patched bytes match want_hash, but len != new.size.
    let basis = vec![b'a'; MIN_DELTA_BASIS as usize];
    let basis_hash = hash_bytes(&basis);
    let basis_meta = FileMetadata::file(basis.len() as u64, MTIME, 0o100644, basis_hash);
    let xfer_basis = fulfill("src", p("/src/delta.txt"), basis_hash, &basis, &[]).unwrap();
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.txt"),
                new: basis_meta.clone(),
                basis: None,
            },
        )
        .unwrap();
    master
        .apply_bulk(ALICE, xfer_basis.header, &xfer_basis.body)
        .unwrap();

    let mut next = basis.clone();
    next[0] = b'z';
    let next_hash = hash_bytes(&next);
    let bogus_next = FileMetadata::file(next.len() as u64 + 7, MTIME + 1, 0o100644, next_hash);
    let sig = match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.txt"),
                new: bogus_next,
                basis: Some(file_node(&basis_meta)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { signature, .. }) => signature,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let delta_xfer = fulfill("src", p("/src/delta.txt"), next_hash, &next, &sig).unwrap();
    assert_eq!(delta_xfer.header.encoding, BulkEncoding::Delta);
    match master
        .apply_bulk(ALICE, delta_xfer.header, &delta_xfer.body)
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "size_mismatch"),
        other => panic!("expected size_mismatch on delta, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/delta.txt")).unwrap(),
        basis
    );
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
}

#[test]
fn malformed_dir_metadata_with_nonzero_size_or_hash_is_rejected() {
    use arborsync_core::hash::ContentHash;
    use arborsync_core::slave::Reply as SlaveReply;

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();
    let mut slave = alice_slave(&sandbox);

    let bad_dir_size = FileMetadata {
        kind: EntryKind::Dir,
        size: 42,
        mtime_ns: MTIME,
        mode: 0o40755,
        content_hash: ContentHash::ZERO,
    };
    let bad_dir_hash = FileMetadata {
        kind: EntryKind::Dir,
        size: 0,
        mtime_ns: MTIME,
        mode: 0o40755,
        content_hash: hash_bytes(b"not-zero"),
    };

    for bad in [&bad_dir_size, &bad_dir_hash] {
        // Master FileAnnounce
        match master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/bad_dir"),
                    new: bad.clone(),
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "invalid_metadata");
            }
            other => panic!("expected invalid_metadata on master announce, got {other:?}"),
        }
        assert!(!sandbox.central_root().join("src/bad_dir").exists());
        assert_eq!(master.meta(&p("/src/bad_dir")).unwrap(), None);

        // Slave FileAnnounce
        match slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/bad_dir"),
                new: bad.clone(),
                basis: None,
            })
            .unwrap()
        {
            SlaveReply::Send(msgs) => match &msgs[..] {
                [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "invalid_metadata"),
                other => panic!("expected invalid_metadata on slave announce, got {other:?}"),
            },
            other => panic!("expected Send(invalid_metadata) on slave announce, got {other:?}"),
        }
        assert!(
            !slave
                .checkout_local("src")
                .unwrap()
                .join("bad_dir")
                .exists()
        );

        // Slave CasReject with malformed dir winner
        match slave
            .handle(ProtocolMessage::CasReject {
                checkout_id: "src".into(),
                path: p("/src/bad_dir"),
                current: Some(bad.clone()),
            })
            .unwrap()
        {
            SlaveReply::Send(msgs) => match &msgs[..] {
                [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "invalid_metadata"),
                other => panic!("expected invalid_metadata on slave cas_reject, got {other:?}"),
            },
            other => panic!("expected Send(invalid_metadata) on slave cas_reject, got {other:?}"),
        }
    }

    // Create a valid directory, then attempt malformed Rename on both master and slave.
    let valid_dir = FileMetadata::directory(MTIME, 0o40755);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/good_dir"),
                new: valid_dir.clone(),
                basis: None,
            },
        )
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/good_dir"),
            new: valid_dir.clone(),
            basis: None,
        })
        .unwrap();

    for bad in [&bad_dir_size, &bad_dir_hash] {
        match master
            .handle(
                ALICE,
                ProtocolMessage::Rename {
                    checkout_id: "src".into(),
                    from: p("/src/good_dir"),
                    to: p("/src/moved_dir"),
                    from_basis: file_node(&valid_dir),
                    to_new: bad.clone(),
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "invalid_metadata");
            }
            other => panic!("expected invalid_metadata on master rename, got {other:?}"),
        }

        match slave
            .handle(ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/good_dir"),
                to: p("/src/moved_dir"),
                from_basis: file_node(&valid_dir),
                to_new: bad.clone(),
            })
            .unwrap()
        {
            SlaveReply::Send(msgs) => match &msgs[..] {
                [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "invalid_metadata"),
                other => panic!("expected invalid_metadata on slave rename, got {other:?}"),
            },
            other => panic!("expected Send(invalid_metadata) on slave rename, got {other:?}"),
        }
    }
}

#[test]
fn master_cleans_up_pending_on_error_delete_rename_reload_resubscribe_and_dir_announce() {
    use arborsync_core::config::LoadedMaster;
    use std::time::{Duration, Instant};

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let park = |master: &mut TestMaster, path: &str, bytes: &[u8]| {
        let meta = FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes));
        match master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p(path),
                    new: meta.clone(),
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => meta,
            other => panic!("expected SignatureRequest for {path}, got {other:?}"),
        }
    };

    let later = || Instant::now() + Duration::from_secs(60);

    // 1. Error("missing_hash", path) clears pending and stops reask_idle.
    park(&mut master, "/src/gone.txt", b"gone");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    master
        .handle(ALICE, ProtocolMessage::error("missing_hash", "/src/gone.txt"))
        .unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 2. Delete clears pending (even when the uncommitted file gets CasReject on delete).
    let pending_meta = park(&mut master, "/src/del.txt", b"delete-me");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: p("/src/del.txt"),
                basis: file_node(&pending_meta),
            },
        )
        .unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 3. Rename clears pending covering `from` or `to`.
    let ren_meta = park(&mut master, "/src/ren_from.txt", b"rename-me");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/ren_from.txt"),
                to: p("/src/ren_to.txt"),
                from_basis: file_node(&ren_meta),
                to_new: ren_meta,
            },
        )
        .unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    // 4. Dir announce replacing a pending file clears pending.
    park(&mut master, "/src/now_dir", b"was-file");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/now_dir"),
                new: FileMetadata::directory(MTIME, 0o40755),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept for dir, got {other:?}"),
    }
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 5. Resubscribe clears pending.
    park(&mut master, "/src/resub.txt", b"resub");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    master.handle(ALICE, subscribe()).unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    // 6. Reload tightening prefix drops that checkout's pending.
    park(&mut master, "/src/narrow.txt", b"narrow");
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);
    let narrowed_cfg = sandbox.write_master_config(vec![test_support::slave_acl(
        "dev-alice",
        ALICE,
        &["/src/sub"],
    )]);
    master
        .reload(LoadedMaster::load(&narrowed_cfg).unwrap())
        .unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
}

#[test]
fn slave_cleans_up_pending_and_pending_pulls_on_error_delete_rename_reload_resubscribe_and_announces()
{
    use arborsync_core::config::{CheckoutConfig, LoadedSlave};
    use arborsync_core::keys::format_hex_key;
    use arborsync_core::merkle::DirChild;
    use arborsync_core::slave::{LinkState, Reply as SlaveReply};
    use arborsync_core::test_support::{MASTER_PIN, name};

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);

    let queues = |slave: &mut TestSlave| slave.take_status(LinkState::offline(0)).queues;
    let park_pending = |slave: &mut TestSlave, path: &str, bytes: &[u8]| {
        let meta = FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes));
        match slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p(path),
                new: meta.clone(),
                basis: None,
            })
            .unwrap()
        {
            SlaveReply::Send(msgs) => assert!(matches!(
                &msgs[..],
                [ProtocolMessage::SignatureRequest { .. }]
            )),
            other => panic!("expected SignatureRequest for {path}, got {other:?}"),
        }
        meta
    };
    let park_pull = |slave: &mut TestSlave, entry: &str, bytes: &[u8]| {
        let meta = FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes));
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name(entry),
                    node: file_node(&meta),
                }],
                more: false,
            })
            .unwrap();
    };

    // 1. Error("missing_hash", path) clears both pending and pending_pulls.
    park_pending(&mut slave, "/src/missing.txt", b"missing");
    park_pull(&mut slave, "missing.txt", b"missing");
    assert_eq!(queues(&mut slave).pending, 1);
    assert_eq!(queues(&mut slave).pending_pulls, 1);
    slave
        .handle(ProtocolMessage::error("missing_hash", "/src/missing.txt"))
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    // 2. Delete clears both pending and pending_pulls (including descendants of deleted dir).
    let m_del = park_pending(&mut slave, "/src/dir/a.txt", b"del-a");
    park_pull(&mut slave, "dir_pull", b"del-p");
    assert_eq!(queues(&mut slave).pending, 1);
    assert_eq!(queues(&mut slave).pending_pulls, 1);
    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/dir"),
            basis: file_node(&FileMetadata::directory(MTIME, 0o40755)),
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/dir_pull"),
            basis: file_node(&m_del),
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    // 3. Rename clears both pending and pending_pulls for `from` and `to`.
    let m_ren = park_pending(&mut slave, "/src/from.txt", b"from-bytes");
    park_pull(&mut slave, "from.txt", b"from-bytes");
    assert_eq!(queues(&mut slave).pending, 1);
    assert_eq!(queues(&mut slave).pending_pulls, 1);
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/from.txt"),
            to: p("/src/to.txt"),
            from_basis: file_node(&m_ren),
            to_new: FileMetadata::directory(MTIME, 0o40755),
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    // 4. Dir announce clears pending.
    park_pending(&mut slave, "/src/becomes_dir", b"was-file");
    assert_eq!(queues(&mut slave).pending, 1);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/becomes_dir"),
            new: FileMetadata::directory(MTIME, 0o40755),
            basis: None,
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);

    // 5. NoopRefresh and ApplyMetaOnly announces clear pending.
    let live_bytes = b"live-content";
    let live_hash = hash_bytes(live_bytes);
    let live_meta = FileMetadata::file(live_bytes.len() as u64, MTIME, 0o100644, live_hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/meta.txt"),
            new: live_meta.clone(),
            basis: None,
        })
        .unwrap();
    let xfer = fulfill("src", p("/src/meta.txt"), live_hash, live_bytes, &[]).unwrap();
    slave.apply_bulk(xfer.header, &xfer.body).unwrap();

    // Park a pending announce for different bytes, then supersede with NoopRefresh.
    park_pending(&mut slave, "/src/meta.txt", b"different-bytes");
    assert_eq!(queues(&mut slave).pending, 1);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/meta.txt"),
            new: live_meta.clone(),
            basis: None,
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);

    // Park a pending announce, then supersede with ApplyMetaOnly (same hash, new mode, mismatched basis).
    park_pending(&mut slave, "/src/meta.txt", b"another-diff");
    assert_eq!(queues(&mut slave).pending, 1);
    let chmod_meta = FileMetadata::file(live_bytes.len() as u64, MTIME + 1, 0o100755, live_hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/meta.txt"),
            new: chmod_meta,
            basis: None,
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);

    // 6. DirListResponse for a pending pull path clears pending_pulls (e.g. file became dir or deleted).
    park_pull(&mut slave, "became_dir", b"pulled");
    assert_eq!(queues(&mut slave).pending_pulls, 1);
    slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src/became_dir"),
            after: None,
            entries: Vec::new(),
            more: false,
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    // 7. Disconnect, subscribe(), SubscribeAck, and reload clear pending & pending_pulls.
    park_pending(&mut slave, "/src/disc.txt", b"disc");
    park_pull(&mut slave, "disc.txt", b"disc");
    slave
        .handle(ProtocolMessage::Disconnect {
            reason: "bye".into(),
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    park_pending(&mut slave, "/src/sub.txt", b"sub");
    park_pull(&mut slave, "sub.txt", b"sub");
    let _ = slave.subscribe();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    park_pending(&mut slave, "/src/ack.txt", b"ack");
    park_pull(&mut slave, "ack.txt", b"ack");
    slave
        .handle(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        })
        .unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);

    park_pending(&mut slave, "/src/rel.txt", b"rel");
    park_pull(&mut slave, "rel.txt", b"rel");
    let extra_local = sandbox.add_checkout("dev-alice", "docs");
    let src_local = slave.checkout_local("src").unwrap().to_path_buf();
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_local.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "docs".into(),
                central: "/docs".into(),
                local: extra_local.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER_PIN)],
    );
    slave.reload(LoadedSlave::load(&cfg_path).unwrap()).unwrap();
    assert_eq!(queues(&mut slave).pending, 0);
    assert_eq!(queues(&mut slave).pending_pulls, 0);
}

#[test]
fn ask_kind_falls_back_to_whole_above_max_delta_basis() {
    use arborsync_core::transfer::{AskKind, MAX_DELTA_BASIS};

    assert_eq!(ask_kind(EntryKind::File, Some(MAX_DELTA_BASIS)), AskKind::Delta);
    assert_eq!(
        ask_kind(EntryKind::File, Some(MAX_DELTA_BASIS + 1)),
        AskKind::Whole
    );
}

#[test]
fn fulfill_falls_back_to_whole_when_delta_is_not_smaller_than_source() {
    use arborsync_core::transfer::{BulkSource, PreparedFulfill, prepare_fulfill_host};
    use std::io::Read;

    let basis = vec![b'a'; 8 * 1024];
    // Completely different source bytes so every block misses -> delta is larger than whole.
    let source: Vec<u8> = (0..(8 * 1024)).map(|i| ((i * 131 + 17) % 256) as u8).collect();
    let hash = hash_bytes(&source);
    let sig = signature_bytes(&basis).unwrap();
    let raw_delta = delta_bytes(&source, &sig).unwrap();
    assert!(
        raw_delta.len() >= source.len(),
        "test fixture delta must be at least as large as whole source"
    );

    let xfer = fulfill("src", p("/src/diff.bin"), hash, &source, &sig).unwrap();
    assert_eq!(xfer.header.encoding, BulkEncoding::Whole);
    assert_eq!(xfer.header.size, source.len() as u64);
    assert_eq!(xfer.body, source);

    // Same fallback on the streaming host path, producing BulkSource::File with identical bytes.
    let dir = tempfile::tempdir().unwrap();
    let host = dir.path().join("diff.bin");
    std::fs::write(&host, &source).unwrap();
    let prepared = match prepare_fulfill_host("src".into(), p("/src/diff.bin"), hash, &sig, &host)
        .unwrap()
    {
        PreparedFulfill::Bulk(prepared) => prepared,
        PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
    };
    assert_eq!(prepared.header.encoding, BulkEncoding::Whole);
    assert_eq!(prepared.header.size, source.len() as u64);
    match prepared.body {
        BulkSource::File(mut file) => {
            let mut got = Vec::new();
            file.read_to_end(&mut got).unwrap();
            assert_eq!(got, source);
            assert_eq!(hash_bytes(&got), hash);
        }
        BulkSource::Bytes(_) => panic!("expected streaming BulkSource::File for Whole"),
    }
}

#[test]
fn patch_into_rejects_delta_exceeding_max_delta_bytes() {
    use arborsync_core::transfer::{MAX_DELTA_BYTES, TransferError, patch_into};

    let oversized = vec![0u8; (MAX_DELTA_BYTES as usize) + 1];
    let mut out = Vec::new();
    let err = patch_into::<std::io::Cursor<&[u8]>, _>(None, &oversized, &mut out).unwrap_err();
    assert!(
        matches!(
            err,
            TransferError::DeltaTooLarge { got, max } if got == MAX_DELTA_BYTES + 1 && max == MAX_DELTA_BYTES
        ),
        "expected DeltaTooLarge, got {err:?}"
    );
}

#[test]
fn master_fulfill_metrics_are_recorded_and_reask_is_protocol_driven() {
    use std::time::{Duration, Instant};

    use arborsync_core::master::ApplyBulkPlan;
    use arborsync_core::protocol::BulkHeader;

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();
    let _ = master.take_status();

    let id = master.begin_fulfill(ALICE);
    master.note_bulk_out(ALICE, 4096);
    let status = master.take_status();
    assert_eq!(status.flow.bulk_out, 1);
    assert_eq!(status.flow.bytes_out, 4096);
    master.end_fulfill(id);

    // Protocol-driven reask: works with zero telemetry/gauges and skips active bulk streams.
    let body = b"reask-body";
    let meta = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body));
    let _ = master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/reask.txt"),
                new: meta.clone(),
                basis: None,
            },
        )
        .unwrap();
    let later = Instant::now() + Duration::from_secs(60);
    assert_eq!(master.reask_idle(ALICE, later).len(), 1);

    // While a bulk stream is actively being prepared/received, reask_idle skips it.
    let plan = master
        .prepare_apply_bulk(
            ALICE,
            BulkHeader {
                checkout_id: "src".into(),
                path: p("/src/reask.txt"),
                want_hash: meta.content_hash,
                encoding: BulkEncoding::Whole,
                size: body.len() as u64,
            },
        )
        .unwrap();
    assert!(matches!(plan, ApplyBulkPlan::Reconstruct(_)));
    let even_later = later + Duration::from_secs(60);
    assert!(
        master.reask_idle(ALICE, even_later).is_empty(),
        "must not re-ask while bulk stream is actively receiving"
    );

    // If the bulk stream aborts before finishing, canceling re-enables re-ask.
    master.cancel_apply_bulk(&(ALICE, "src".into(), p("/src/reask.txt")));
    assert_eq!(master.reask_idle(ALICE, even_later).len(), 1);
}
