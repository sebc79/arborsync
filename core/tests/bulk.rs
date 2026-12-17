use std::io::{Read, Write};
use std::time::{Duration, Instant};

use arborsync_core::config::{LoadedMaster, LoadedSlave};
use arborsync_core::hash::ContentHash;
use arborsync_core::master::{ApplyBulkPlan, MasterStep, Reply, reclaim_trash};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{EntryKind, FileMetadata, hash_bytes};
use arborsync_core::protocol::{
    BulkEncoding, ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult,
    decode_control, encode_control,
};
use arborsync_core::slave::{ApplyBulkPlan as SlaveApplyPlan, LinkState, Reply as SlaveReply};
use arborsync_core::test_support::{
    self, ALICE, BACKUP, MTIME, MemoryContent, SyncSandbox, TestMaster, TestSlave, announce,
    bulk_header_id, delete_msg, dir_file, dir_list_resp, dir_meta, expected_file_node, file_meta,
    file_meta_at, p, rename_msg, sig_req, slave_acl, transfer_failed, two_slave_master,
    whole_header, whole_header_id,
};
use arborsync_core::transfer::{
    AskKind, BulkSource, MAX_DELTA_BASIS, MAX_DELTA_BYTES, MIN_DELTA_BASIS, PreparedFulfill,
    TransferError, ask_kind, delta_bytes, fulfill, patch_bytes, patch_into, prepare_fulfill_host,
    signature_bytes,
};

fn alice_master(sandbox: &SyncSandbox) -> TestMaster {
    let mut m = test_support::alice_master(sandbox, MemoryContent::new());
    m.sub_alice();
    m
}

fn alice_slave(sandbox: &SyncSandbox) -> TestSlave {
    test_support::alice_slave(sandbox, MemoryContent::new())
}

fn master_pending_count(master: &mut TestMaster, slave_id: &str) -> usize {
    master
        .take_status()
        .slaves
        .into_iter()
        .find(|peer| peer.slave_id == slave_id)
        .map_or(0, |peer| peer.queues.pending)
}

fn expect_master_err(reply: Reply, expected: &str) {
    match reply {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(failure),
            ..
        })) => assert_eq!(failure.code(), expected),
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, expected),
        other => panic!("expected Failed/Error({expected}), got {other:?}"),
    }
}

fn expect_slave_err(reply: SlaveReply, expected: &str) {
    match reply {
        SlaveReply::Send(msgs) => match &msgs[..] {
            [
                ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Failed(failure),
                    ..
                }),
            ] => assert_eq!(failure.code(), expected),
            [ProtocolMessage::Error { code, .. }] => assert_eq!(code, expected),
            other => panic!("expected Failed/Error({expected}), got {other:?}"),
        },
        other => panic!("expected Send(Failed/Error({expected})), got {other:?}"),
    }
}

#[test]
fn ask_kind_is_whole_unless_the_live_file_is_at_least_4_kib() {
    assert_eq!(ask_kind(EntryKind::File, None), AskKind::Whole);
    assert_eq!(ask_kind(EntryKind::File, Some(MIN_DELTA_BASIS - 1)), AskKind::Whole);
    assert_eq!(ask_kind(EntryKind::File, Some(MIN_DELTA_BASIS)), AskKind::Delta);
    assert_eq!(ask_kind(EntryKind::Symlink, Some(MIN_DELTA_BASIS)), AskKind::Whole);
}

#[test]
fn ask_kind_falls_back_to_whole_above_max_delta_basis() {
    assert_eq!(ask_kind(EntryKind::File, Some(MAX_DELTA_BASIS)), AskKind::Delta);
    assert_eq!(ask_kind(EntryKind::File, Some(MAX_DELTA_BASIS + 1)), AskKind::Whole);
}

#[test]
fn copia_delta_reconstructs_the_source_bytes() {
    let basis = vec![b'a'; 8 * 1024];
    let mut source = basis.clone();
    source[100..120].copy_from_slice(&[b'z'; 20]);
    let delta = delta_bytes(&source, &signature_bytes(&basis).unwrap()).unwrap();
    assert_eq!(patch_bytes(&basis, &delta).unwrap(), source);
}

#[test]
fn fulfill_empty_signature_sends_whole_bytes() {
    let source = b"hello-world";
    let hash = hash_bytes(source);
    let xfer = fulfill(TransferId(1), "src", p("/src/hello.txt"), hash, source, &[]).unwrap();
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
    let sig = signature_bytes(&basis).unwrap();
    let xfer = fulfill(
        TransferId(1),
        "src",
        p("/src/hello.txt"),
        hash_bytes(&source),
        &source,
        &sig,
    )
    .unwrap();
    assert_eq!(xfer.header.encoding, BulkEncoding::Delta);
    assert_eq!(patch_bytes(&basis, &xfer.body).unwrap(), source.as_slice());
}

#[test]
fn master_asks_then_applies_a_whole_bulk_stream() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let hello = b"hello";
    let new = file_meta(hello);
    let (id, want, sig) =
        master.expect_sig_req(ALICE, announce("src", "/src/hello.txt", new.clone(), None));
    assert_eq!(want, hash_bytes(hello));
    assert!(sig.is_empty());
    assert!(!sandbox.central_exists("src/hello.txt"));

    let xfer = fulfill(id, "src", p("/src/hello.txt"), want, hello, &[]).unwrap();
    match master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap() {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            checkout_id,
            path,
            outcome: TransferOutcome::Accepted(node),
            ..
        })) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected TransferResult(Accepted), got {other:?}"),
    }
    assert_eq!(sandbox.read_central("src/hello.txt"), hello);
}

#[test]
fn second_announce_then_second_bulk_is_idempotent() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let hello = b"hello";
    let new = file_meta(hello);
    let msg = announce("src", "/src/hello.txt", new.clone(), None);
    master.handle(ALICE, msg.clone()).unwrap();
    let (id, _, _) = master.expect_sig_req(ALICE, msg);

    let xfer = fulfill(id, "src", p("/src/hello.txt"), hash_bytes(hello), hello, &[]).unwrap();
    assert!(matches!(
        master.apply_bulk(ALICE, xfer.header.clone(), &xfer.body).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Accepted(_),
            ..
        })) if path == p("/src/hello.txt")
    ));
    assert!(matches!(
        master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Accepted(node),
            ..
        })) if path == p("/src/hello.txt") && node == Some(file_node(&new))
    ));
    assert_eq!(sandbox.read_central("src/hello.txt"), hello);
}

#[test]
fn master_fulfills_a_signature_request_from_central_root() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let (id, _, _) =
        master.expect_sig_req(ALICE, announce("src", "/src/hello.txt", file_meta(hello), None));
    master
        .apply_bulk(ALICE, whole_header_id(id, "src", "/src/hello.txt", hello), hello)
        .unwrap();

    match master.handle(ALICE, sig_req("src", "/src/hello.txt", hash, Vec::new())).unwrap() {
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
    master.expect_error(ALICE, sig_req("src", "/src/missing.txt", hash_bytes(b"nope"), Vec::new()), "missing_hash");
}

#[test]
fn corrupt_delta_retries_whole_then_keeps_the_live_file() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);

    let basis = vec![b'a'; MIN_DELTA_BASIS as usize];
    let basis_meta = file_meta(&basis);
    let (id1, _, _) =
        master.expect_sig_req(ALICE, announce("src", "/src/hello.txt", basis_meta.clone(), None));
    master
        .apply_bulk(ALICE, whole_header_id(id1, "src", "/src/hello.txt", &basis), &basis)
        .unwrap();

    let mut source = basis.clone();
    source[0] = b'z';
    let want = hash_bytes(&source);
    let (id2, _, _) = master.expect_sig_req(
        ALICE,
        announce("src", "/src/hello.txt", file_meta(&source), Some(file_node(&basis_meta))),
    );

    let junk = b"not-a-delta";
    let junk_hdr = bulk_header_id(id2, "src", "/src/hello.txt", want, BulkEncoding::Delta, junk.len() as u64);
    match master.apply_bulk(ALICE, junk_hdr, junk).unwrap() {
        Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, signature, .. }) => {
            assert_eq!(transfer_id, id2);
            assert!(signature.is_empty());
        }
        other => panic!("expected whole-file retry, got {other:?}"),
    }
    assert_eq!(sandbox.read_central("src/hello.txt"), basis);

    let bad = b"wrong-bytes";
    let bad_hdr = bulk_header_id(id2, "src", "/src/hello.txt", want, BulkEncoding::Whole, bad.len() as u64);
    expect_master_err(master.apply_bulk(ALICE, bad_hdr, bad).unwrap(), "keep_live");
    assert_eq!(sandbox.read_central("src/hello.txt"), basis);
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap().unwrap().content_hash(), basis_meta.content_hash());
}

#[test]
fn slave_asks_then_applies_a_whole_bulk_stream() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let hello = b"hello";
    let new = file_meta(hello);
    let id = match &slave.send(announce("src", "/src/hello.txt", new.clone(), None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, want_hash, signature, .. }] => {
            assert_eq!(*want_hash, hash_bytes(hello));
            assert!(signature.is_empty());
            *transfer_id
        }
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    slave
        .apply_bulk(whole_header_id(id, "src", "/src/hello.txt", hello), hello)
        .unwrap();
    assert_eq!(std::fs::read(slave.local("src").join("hello.txt")).unwrap(), hello);
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn slave_second_bulk_after_accept_is_idempotent() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let hello = b"hello";
    let id = match &slave.send(announce("src", "/src/hello.txt", file_meta(hello), None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let hdr = whole_header_id(id, "src", "/src/hello.txt", hello);
    slave.apply_bulk(hdr.clone(), hello).unwrap();
    assert!(matches!(slave.apply_bulk(hdr, hello).unwrap(), SlaveReply::Send(m) if m.is_empty()));
    assert_eq!(std::fs::read(slave.local("src").join("hello.txt")).unwrap(), hello);
}

#[test]
fn slave_does_not_echo_unknown_transfer() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    assert!(slave.send(ProtocolMessage::error("unknown_transfer", "/src/hello.txt")).is_empty());
    assert!(
        slave
            .send(transfer_failed(
                TransferId(99),
                "src",
                "/src/hello.txt",
                TransferFailure::UnknownTransfer,
            ))
            .is_empty()
    );
}

#[test]
fn master_prepare_apply_bulk_enforces_acl_before_pending_or_live_match() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    let secret = b"top-secret-bytes";
    sandbox.tree(&sandbox.central_root()).file("secret/key.txt", secret);
    master.rescan().unwrap();

    let check_err = |master: &mut TestMaster, peer: [u8; 32], ck: &str, path: &str, expected: &str| {
        match master.prepare_apply_bulk(peer, whole_header(ck, path, secret)).unwrap() {
            ApplyBulkPlan::Done(reply) => expect_master_err(reply, expected),
            ApplyBulkPlan::Reconstruct(_) => panic!("expected {expected}, got Reconstruct"),
        }
    };
    check_err(&mut master, ALICE, "src", "/secret/key.txt", "outside_central");
    check_err(&mut master, BACKUP, "bak", "/secret/key.txt", "not_subscribed");
    check_err(&mut master, ALICE, "src", "/src/.arborsync-tmp/escape", "reserved_name");

    master.sub_backup(&[("bak", "/")]);
    let secret_meta = master.meta(&p("/secret/key.txt")).unwrap().unwrap();
    let MasterStep::ReclaimTrash { trash, .. } = master
        .step_session(None, BACKUP, delete_msg("bak", "/secret/key.txt", file_node(&secret_meta)))
        .unwrap()
    else {
        panic!("expected ReclaimTrash");
    };
    check_err(&mut master, ALICE, "src", "/secret/key.txt", "outside_central");
    reclaim_trash(&trash).unwrap();
}

#[test]
fn master_finish_apply_bulk_uses_want_hash_on_pending_mismatch() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);

    let stage_master = |master: &mut TestMaster, id: TransferId, body: &[u8]| {
        let ApplyBulkPlan::Reconstruct(job) =
            master.prepare_apply_bulk(ALICE, whole_header_id(id, "src", "/src/doc.txt", body)).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let mut s = job.open_stage().unwrap();
        s.write_all(body).unwrap();
        job.complete_whole(s)
    };

    // Case A: live matches want_hash (H1), while pending has newer H2.
    let (v1, v2, v3) = (b"version-1", b"version-2-newer", b"version-3-abandoned");
    let (m1, m2, m3) = (file_meta(v1), file_meta_at(v2, MTIME + 1, 0o100644), file_meta_at(v3, MTIME + 2, 0o100644));
    let (id1, _, _) = master.expect_sig_req(ALICE, announce("src", "/src/doc.txt", m1.clone(), None));
    let outcome1 = stage_master(&mut master, id1, v1);

    master.apply_bulk(ALICE, whole_header_id(id1, "src", "/src/doc.txt", v1), v1).unwrap();
    let (id2, _, _) = master.expect_sig_req(ALICE, announce("src", "/src/doc.txt", m2.clone(), Some(file_node(&m1))));
    assert!(matches!(
        master.finish_apply_bulk(ALICE, outcome1).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(node),
            ..
        })) if node == Some(file_node(&m1))
    ));
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 1);

    // Case B: live matches pending (H2), while stale outcome has want_hash = H3.
    master.apply_bulk(ALICE, whole_header_id(id2, "src", "/src/doc.txt", v2), v2).unwrap();
    let (id3, _, _) = master.expect_sig_req(ALICE, announce("src", "/src/doc.txt", m3, Some(file_node(&m2))));
    let outcome3 = stage_master(&mut master, id3, v3);
    master
        .handle(ALICE, announce("src", "/src/doc.txt", file_meta_at(v2, MTIME + 3, 0o100755), Some(file_node(&m2))))
        .unwrap();
    expect_master_err(master.finish_apply_bulk(ALICE, outcome3).unwrap(), "unknown_transfer");
}

#[test]
fn slave_finish_apply_bulk_uses_want_hash_on_pending_mismatch() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);

    let ask = |slave: &mut TestSlave, meta: FileMetadata, basis: Option<arborsync_core::hash::FileNode>| {
        match &slave.send(announce("src", "/src/doc.txt", meta, basis))[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        }
    };
    let stage_slave = |slave: &mut TestSlave, id: TransferId, body: &[u8]| {
        let SlaveApplyPlan::Reconstruct(job) =
            slave.prepare_apply_bulk(whole_header_id(id, "src", "/src/doc.txt", body)).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let mut s = job.open_stage().unwrap();
        s.write_all(body).unwrap();
        job.complete_whole(s)
    };

    // Case A: live = H1, pending = H2, stale outcome = H1 -> idempotent empty Send.
    let (v1, v2, v3) = (b"slave-v1", b"slave-v2-newer", b"slave-v3-stale");
    let (m1, m2, m3) = (file_meta(v1), file_meta_at(v2, MTIME + 1, 0o100644), file_meta_at(v3, MTIME + 2, 0o100644));
    let id1 = ask(&mut slave, m1.clone(), None);
    let outcome1 = stage_slave(&mut slave, id1, v1);

    slave.apply_bulk(whole_header_id(id1, "src", "/src/doc.txt", v1), v1).unwrap();
    let id2 = ask(&mut slave, m2.clone(), Some(file_node(&m1)));
    assert!(matches!(slave.finish_apply_bulk(outcome1).unwrap(), SlaveReply::Send(m) if m.is_empty()));

    // Case B: live = H2, pending = H2, stale outcome = H3 -> unknown_transfer.
    slave.apply_bulk(whole_header_id(id2, "src", "/src/doc.txt", v2), v2).unwrap();
    let id3 = ask(&mut slave, m3, Some(file_node(&m2)));
    let outcome3 = stage_slave(&mut slave, id3, v3);
    slave.send(announce("src", "/src/doc.txt", file_meta_at(v2, MTIME + 3, 0o100755), Some(file_node(&m2))));
    expect_slave_err(slave.finish_apply_bulk(outcome3).unwrap(), "unknown_transfer");
}

#[test]
fn bulk_verified_byte_length_mismatch_is_rejected_on_master_and_slave() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let mut slave = alice_slave(&sandbox);

    // 1. Whole transfer where hash matches want_hash, but len != new.size.
    let body = b"five!";
    let bogus = FileMetadata::file(999, MTIME, 0o100644, hash_bytes(body));

    let (id_m, _, _) =
        master.expect_sig_req(ALICE, announce("src", "/src/lied.txt", bogus.clone(), None));
    expect_master_err(
        master
            .apply_bulk(ALICE, whole_header_id(id_m, "src", "/src/lied.txt", body), body)
            .unwrap(),
        "size_mismatch",
    );
    assert!(!sandbox.central_exists("src/lied.txt"));
    assert_eq!(master.meta(&p("/src/lied.txt")).unwrap(), None);
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    let id_s = match &slave.send(announce("src", "/src/lied.txt", bogus, None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    expect_slave_err(
        slave
            .apply_bulk(whole_header_id(id_s, "src", "/src/lied.txt", body), body)
            .unwrap(),
        "size_mismatch",
    );
    assert!(!slave.local("src").join("lied.txt").exists());
    assert_eq!(slave.meta("src", &p("/src/lied.txt")).unwrap(), None);
    assert_eq!(slave.take_status(LinkState::offline(0)).queues.pending, 0);

    // 2. Delta transfer whose patched bytes match want_hash, but len != new.size.
    let basis = vec![b'a'; MIN_DELTA_BASIS as usize];
    let basis_meta = file_meta(&basis);
    let (id_b, _, _) =
        master.expect_sig_req(ALICE, announce("src", "/src/delta.txt", basis_meta.clone(), None));
    master
        .apply_bulk(ALICE, whole_header_id(id_b, "src", "/src/delta.txt", &basis), &basis)
        .unwrap();

    let mut next = basis.clone();
    next[0] = b'z';
    let next_hash = hash_bytes(&next);
    let bogus_next = FileMetadata::file(next.len() as u64 + 7, MTIME + 1, 0o100644, next_hash);
    let (id_d, _, sig) = master.expect_sig_req(
        ALICE,
        announce("src", "/src/delta.txt", bogus_next, Some(file_node(&basis_meta))),
    );
    let delta_xfer = fulfill(id_d, "src", p("/src/delta.txt"), next_hash, &next, &sig).unwrap();
    assert_eq!(delta_xfer.header.encoding, BulkEncoding::Delta);
    expect_master_err(master.apply_bulk(ALICE, delta_xfer.header, &delta_xfer.body).unwrap(), "size_mismatch");
    assert_eq!(sandbox.read_central("src/delta.txt"), basis);
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
}

#[test]
fn malformed_dir_metadata_with_nonzero_size_or_hash_is_rejected() {
    let dir = dir_meta();
    assert!(dir.is_dir());
    assert_eq!(dir.kind(), EntryKind::Dir);
    assert_eq!(dir.size(), 0);
    assert_eq!(dir.content_hash(), ContentHash::ZERO);
    assert_eq!(dir.content(), None);
    assert_eq!(file_node(&dir), expected_file_node(&dir));

    let valid_msg = announce("src", "/src/dir", dir.clone(), None);
    let encoded = encode_control(&valid_msg).unwrap();
    assert_eq!(decode_control(&encoded).unwrap().0, valid_msg);

    let mut with_trailing = encoded;
    with_trailing.extend_from_slice(&[42u8; 40]);
    assert!(decode_control(&with_trailing).unwrap().1 < with_trailing.len());

    let dir_bytes = bincode::serde::encode_to_vec(&dir, bincode::config::standard()).unwrap();
    let mut bad_variant = dir_bytes.clone();
    bad_variant[0] = 3;
    assert!(bincode::serde::decode_from_slice::<FileMetadata, _>(&bad_variant, bincode::config::standard()).is_err());
    assert!(bincode::serde::decode_from_slice::<FileMetadata, _>(&dir_bytes[..dir_bytes.len() - 1], bincode::config::standard()).is_err());
}

#[test]
fn master_cleans_up_pending_on_error_delete_rename_reload_resubscribe_and_dir_announce() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let park = |master: &mut TestMaster, path: &str, bytes: &[u8]| {
        let meta = file_meta(bytes);
        let (id, _, _) = master.expect_sig_req(ALICE, announce("src", path, meta.clone(), None));
        assert_eq!(master_pending_count(master, "dev-alice"), 1);
        (id, meta)
    };
    let later = || Instant::now() + Duration::from_secs(60);

    // 1. TransferResult(Failed(MissingHash))
    let (id, _) = park(&mut master, "/src/gone.txt", b"gone");
    master
        .handle(ALICE, transfer_failed(id, "src", "/src/gone.txt", TransferFailure::MissingHash))
        .unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 2. Delete
    let (_, m) = park(&mut master, "/src/del.txt", b"delete-me");
    master.handle(ALICE, delete_msg("src", "/src/del.txt", file_node(&m))).unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 3. Rename
    let (_, m) = park(&mut master, "/src/ren_from.txt", b"rename-me");
    master.handle(ALICE, rename_msg("src", "/src/ren_from.txt", "/src/ren_to.txt", file_node(&m), m)).unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    // 4. Dir announce
    park(&mut master, "/src/now_dir", b"was-file");
    master.expect_cas_accept(ALICE, announce("src", "/src/now_dir", dir_meta(), None));
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
    assert!(master.reask_idle(ALICE, later()).is_empty());

    // 5. Resubscribe
    park(&mut master, "/src/resub.txt", b"resub");
    master.sub_alice();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);

    // 6. Reload tightening prefix
    park(&mut master, "/src/narrow.txt", b"narrow");
    let cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src/sub"])]);
    master.reload(LoadedMaster::load(&cfg).unwrap()).unwrap();
    assert_eq!(master_pending_count(&mut master, "dev-alice"), 0);
}

#[test]
fn slave_cleans_up_pending_and_pending_pulls_on_error_delete_rename_reload_resubscribe_and_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox);
    let assert_queues = |slave: &mut TestSlave, pending: usize, pulls: usize| {
        let q = slave.take_status(LinkState::offline(0)).queues;
        assert_eq!((q.pending, q.pending_pulls), (pending, pulls));
    };
    let park_pending = |slave: &mut TestSlave, path: &str, bytes: &[u8]| {
        let meta = file_meta(bytes);
        let msgs = slave.send(announce("src", path, meta.clone(), None));
        let id = match &msgs[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        (id, meta)
    };
    let park_pull = |slave: &mut TestSlave, entry: &str, bytes: &[u8]| {
        slave.send(dir_list_resp("src", "/src", None, vec![dir_file(entry, &file_meta(bytes))], false));
    };

    // 1. TransferResult(Failed(MissingHash))
    let (id, _) = park_pending(&mut slave, "/src/missing.txt", b"missing");
    park_pull(&mut slave, "missing.txt", b"missing-v2");
    assert_queues(&mut slave, 1, 1);
    slave.send(transfer_failed(id, "src", "/src/missing.txt", TransferFailure::MissingHash));
    assert_queues(&mut slave, 0, 0);

    // 2. Delete (including descendants of deleted dir)
    let (_, m_del) = park_pending(&mut slave, "/src/dir/a.txt", b"del-a");
    park_pull(&mut slave, "dir_pull", b"del-p");
    assert_queues(&mut slave, 1, 1);
    slave.send(delete_msg("src", "/src/dir", file_node(&dir_meta())));
    slave.send(delete_msg("src", "/src/dir_pull", file_node(&m_del)));
    assert_queues(&mut slave, 0, 0);

    // 3. Rename
    let (_, m_ren) = park_pending(&mut slave, "/src/from.txt", b"from-bytes");
    park_pull(&mut slave, "from.txt", b"from-bytes-v2");
    assert_queues(&mut slave, 1, 1);
    slave.send(rename_msg("src", "/src/from.txt", "/src/to.txt", file_node(&m_ren), dir_meta()));
    assert_queues(&mut slave, 0, 0);

    // 4. Dir announce
    park_pending(&mut slave, "/src/becomes_dir", b"was-file");
    assert_queues(&mut slave, 1, 0);
    slave.send(announce("src", "/src/becomes_dir", dir_meta(), None));
    assert_queues(&mut slave, 0, 0);

    // 5. NoopRefresh and ApplyMetaOnly announces
    let live = b"live-content";
    let live_meta = file_meta(live);
    let live_id = match &slave.send(announce("src", "/src/meta.txt", live_meta.clone(), None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    slave
        .apply_bulk(whole_header_id(live_id, "src", "/src/meta.txt", live), live)
        .unwrap();

    park_pending(&mut slave, "/src/meta.txt", b"different-bytes");
    assert_queues(&mut slave, 1, 0);
    slave.send(announce("src", "/src/meta.txt", live_meta, None));
    assert_queues(&mut slave, 0, 0);

    park_pending(&mut slave, "/src/meta.txt", b"another-diff");
    assert_queues(&mut slave, 1, 0);
    slave.send(announce("src", "/src/meta.txt", file_meta_at(live, MTIME + 1, 0o100755), None));
    assert_queues(&mut slave, 0, 0);

    // 6. DirListResponse for a pending pull path
    park_pull(&mut slave, "became_dir", b"pulled");
    assert_queues(&mut slave, 0, 1);
    slave.send(dir_list_resp("src", "/src/became_dir", None, vec![], false));
    assert_queues(&mut slave, 0, 0);

    // 7. Disconnect, subscribe(), SubscribeAck, and reload
    for action in ["disc", "sub", "ack", "rel"] {
        park_pending(&mut slave, &format!("/src/{action}.txt"), action.as_bytes());
        park_pull(&mut slave, &format!("{action}.txt"), action.as_bytes());
        match action {
            "disc" => { slave.handle(ProtocolMessage::Disconnect { reason: "bye".into() }).unwrap(); }
            "sub" => { let _ = slave.subscribe(); }
            "ack" => { slave.send(ProtocolMessage::SubscribeAck { checkouts: Vec::new() }); }
            _ => {
                let extra = sandbox.add_checkout("dev-alice", "docs");
                let src = slave.local("src");
                let cfg = sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &src), ("docs", "/docs", &extra)]);
                slave.reload(LoadedSlave::load(&cfg).unwrap()).unwrap();
            }
        }
        assert_queues(&mut slave, 0, 0);
    }
}

#[test]
fn fulfill_falls_back_to_whole_when_delta_is_not_smaller_than_source() {
    let basis = vec![b'a'; 8 * 1024];
    let source: Vec<u8> = (0..(8 * 1024)).map(|i| ((i * 131 + 17) % 256) as u8).collect();
    let hash = hash_bytes(&source);
    let sig = signature_bytes(&basis).unwrap();
    assert!(delta_bytes(&source, &sig).unwrap().len() >= source.len());

    let xfer = fulfill(TransferId(1), "src", p("/src/diff.bin"), hash, &source, &sig).unwrap();
    assert_eq!(xfer.header.encoding, BulkEncoding::Whole);
    assert_eq!(xfer.header.size, source.len() as u64);
    assert_eq!(xfer.body, source);

    let dir = tempfile::tempdir().unwrap();
    let host = dir.path().join("diff.bin");
    std::fs::write(&host, &source).unwrap();
    let PreparedFulfill::Bulk(prepared) =
        prepare_fulfill_host(TransferId(1), "src".into(), p("/src/diff.bin"), hash, &sig, &host).unwrap()
    else {
        panic!("expected Bulk");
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
    let oversized = vec![0u8; (MAX_DELTA_BYTES as usize) + 1];
    let mut out = Vec::new();
    let err = patch_into::<std::io::Cursor<&[u8]>, _>(None, &oversized, &mut out).unwrap_err();
    assert!(matches!(
        err,
        TransferError::DeltaTooLarge { got, max } if got == MAX_DELTA_BYTES + 1 && max == MAX_DELTA_BYTES
    ));
}

#[test]
fn master_fulfill_metrics_are_recorded_and_reask_is_protocol_driven() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    let _ = master.take_status();

    let id = master.begin_fulfill(ALICE);
    master.note_bulk_out(ALICE, 4096);
    let status = master.take_status();
    assert_eq!((status.flow.bulk_out, status.flow.bytes_out), (1, 4096));
    master.end_fulfill(id);

    let body = b"reask-body";
    let (tid, _, _) =
        master.expect_sig_req(ALICE, announce("src", "/src/reask.txt", file_meta(body), None));
    let later = Instant::now() + Duration::from_secs(60);
    assert_eq!(master.reask_idle(ALICE, later).len(), 1);

    let ApplyBulkPlan::Reconstruct(job) = master
        .prepare_apply_bulk(ALICE, whole_header_id(tid, "src", "/src/reask.txt", body))
        .unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let job_id = job.job_id();
    let even_later = later + Duration::from_secs(60);
    assert!(master.reask_idle(ALICE, even_later).is_empty());

    drop(job);
    master.cancel_apply_job(&(ALICE, tid), job_id);
    assert_eq!(master.reask_idle(ALICE, even_later).len(), 1);
}

#[test]
fn cold_start_cas_reject_of_identical_bytes_updates_meta_in_place_without_bulk_download() {
    let sandbox = SyncSandbox::new();
    let payload = vec![0x42u8; (MIN_DELTA_BASIS as usize) * 4];
    let central_mtime = MTIME;
    let local_mtime = MTIME + 3 * 86_400 * 1_000_000_000;

    // Seed identical content on central (central_mtime) and slave (local_mtime), both with clean DBs.
    let central_root = sandbox.central_root();
    let central_tree = sandbox.tree(&central_root);
    central_tree.file("src/big.bin", &payload);
    central_tree.set_mtime_ns("src/big.bin", central_mtime);
    central_tree.set_mode("src/big.bin", 0o644);
    central_tree.file("src/exact.bin", b"exact-match");
    central_tree.set_mtime_ns("src/exact.bin", central_mtime);
    central_tree.set_mode("src/exact.bin", 0o644);
    let mut master = alice_master(&sandbox);

    let local = sandbox.add_checkout("dev-alice", "src");
    let local_tree = sandbox.tree(&local);
    local_tree.file("big.bin", &payload);
    local_tree.set_mtime_ns("big.bin", local_mtime);
    local_tree.set_mode("big.bin", 0o600);
    local_tree.file("exact.bin", b"exact-match");
    local_tree.set_mtime_ns("exact.bin", central_mtime);
    local_tree.set_mode("exact.bin", 0o644);
    let mut slave = sandbox.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        test_support::mem_store(),
        MemoryContent::new(),
    );

    // Cold-start subscribe + reconcile walk.
    let sub_ack = match master.handle(ALICE, slave.subscribe()).unwrap() {
        Reply::Send(msg) => msg,
        other => panic!("expected SubscribeAck, got {other:?}"),
    };
    let mut to_master = slave.send_and_drain(sub_ack);
    let mut sig_reqs = 0usize;
    let mut rounds = 0usize;
    while !to_master.is_empty() {
        rounds += 1;
        assert!(rounds < 32, "cold-start reconcile did not settle");
        let mut to_slave = Vec::new();
        for msg in to_master.drain(..) {
            if matches!(msg, ProtocolMessage::SignatureRequest { .. }) {
                sig_reqs += 1;
            }
            match master.handle(ALICE, msg).unwrap() {
                Reply::Send(m) => to_slave.push(m),
                Reply::SendMany(ms) => to_slave.extend(ms),
                Reply::Quiet => {}
                other => panic!("unexpected master reply during identical cold start: {other:?}"),
            }
        }
        for msg in to_slave {
            to_master.extend(slave.send_and_drain(msg));
        }
    }

    assert_eq!(
        sig_reqs, 0,
        "byte-identical cold-start files must update metadata in place without SignatureRequest / bulk download"
    );
    let status = slave.take_status(LinkState {
        connected: true,
        parked: 0,
        sending: 0,
        work_depth: 0,
    });
    assert_eq!(status.queues.pending, 0);
    let big_meta = slave.meta("src", &p("/src/big.bin")).unwrap().unwrap();
    assert_eq!(big_meta.mtime_ns(), central_mtime);
    assert_eq!(big_meta.mode() & 0o777, 0o644);
    assert_eq!(
        slave.last_synced("src", &p("/src/big.bin")).unwrap(),
        Some(file_node(&big_meta))
    );
    assert_eq!(std::fs::read(local.join("big.bin")).unwrap(), payload);
}

#[test]
fn periodic_rescan_dir_list_does_not_evict_or_duplicate_inflight_inbound_transfer() {
    let sandbox = SyncSandbox::new();
    let master_diff = vec![0xAAu8; 32 * 1024];
    let local_diff = vec![0xBBu8; 32 * 1024];
    let master_only = vec![0xCCu8; 32 * 1024];

    let mut slave = alice_slave(&sandbox);
    let local = slave.local("src");
    sandbox.tree(&local).file("diff.bin", &local_diff);
    let _ = slave.rescan("src").unwrap();
    let _ = slave.subscribe();
    let _ = slave.send_and_drain(test_support::subscribe_ack_empty("src", "/src"));

    let diff_meta = file_meta_at(&master_diff, MTIME + 10, 0o100644);
    let only_meta = file_meta_at(&master_only, MTIME + 10, 0o100644);

    // First DirListResponse starts AnnounceCas for diff.bin and Pull for only.bin.
    let first_msgs = slave.send_and_drain(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_file("diff.bin", &diff_meta), dir_file("only.bin", &only_meta)],
        false,
    ));
    let announce_id = first_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::FileAnnounce { transfer_id, path, .. } if path == &p("/src/diff.bin") => Some(*transfer_id),
            _ => None,
        })
        .expect("expected FileAnnounce for diff.bin");
    assert!(
        first_msgs.iter().any(|m| matches!(
            m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/only.bin")
        )),
        "expected DirListRequest pull for only.bin"
    );

    // Master rejects diff.bin with winner -> slave opens InboundTransfer(tid_diff).
    let rej_out = slave.send_and_drain(ProtocolMessage::transfer_rejected(
        announce_id,
        "src",
        p("/src/diff.bin"),
        Some(diff_meta.clone()),
    ));
    let tid_diff = rej_out
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::SignatureRequest { transfer_id, path, .. } if path == &p("/src/diff.bin") => Some(*transfer_id),
            _ => None,
        })
        .expect("expected SignatureRequest for diff.bin");

    // Master answers pull for only.bin with FileAnnounce -> slave opens InboundTransfer(tid_only).
    let pull_out = slave.send_and_drain(announce("src", "/src/only.bin", only_meta.clone(), None));
    let tid_only = pull_out
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::SignatureRequest { transfer_id, path, .. } if path == &p("/src/only.bin") => Some(*transfer_id),
            _ => None,
        })
        .expect("expected SignatureRequest for only.bin");

    // Start streaming both bulk transfers (holding ApplyBulkJob active like a slow download).
    let SlaveApplyPlan::Reconstruct(job_diff) = slave
        .prepare_apply_bulk(whole_header_id(tid_diff, "src", "/src/diff.bin", &master_diff))
        .unwrap()
    else {
        panic!("expected Reconstruct for diff.bin");
    };
    let SlaveApplyPlan::Reconstruct(job_only) = slave
        .prepare_apply_bulk(whole_header_id(tid_only, "src", "/src/only.bin", &master_only))
        .unwrap()
    else {
        panic!("expected Reconstruct for only.bin");
    };

    // Simulate a periodic 60s rescan + RootReport -> RootAck(false) -> DirListResponse while both downloads are in flight.
    let rescan_msgs = slave.rescan("src").unwrap();
    assert!(
        !rescan_msgs.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })),
        "rescan must not re-announce files with active inbound transfers: {rescan_msgs:?}"
    );
    let second_walk = slave.send_and_drain(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_file("diff.bin", &diff_meta), dir_file("only.bin", &only_meta)],
        false,
    ));
    assert!(
        second_walk.is_empty(),
        "overlapping DirListResponse must not re-announce or re-pull active inbound transfers: {second_walk:?}"
    );

    // Even a duplicate FileAnnounce for the exact same content must NOT evict the active transfer.
    let dup_ann = slave.send_and_drain(announce("src", "/src/only.bin", only_meta.clone(), None));
    assert!(
        !dup_ann.iter().any(|m| matches!(m, ProtocolMessage::SignatureRequest { .. })),
        "duplicate FileAnnounce for identical content must not start a duplicate download: {dup_ann:?}"
    );

    // Now finish both originally started bulk jobs: neither may return UnknownTransfer!
    let mut stage_diff = job_diff.open_stage().unwrap();
    stage_diff.write_all(&master_diff).unwrap();
    let out_diff = job_diff.complete_whole(stage_diff);
    let reply_diff = slave.finish_apply_bulk(out_diff).unwrap();
    assert!(
        matches!(&reply_diff, SlaveReply::Send(msgs) if msgs.is_empty()),
        "original diff.bin transfer was evicted or failed: {reply_diff:?}"
    );

    let mut stage_only = job_only.open_stage().unwrap();
    stage_only.write_all(&master_only).unwrap();
    let out_only = job_only.complete_whole(stage_only);
    let reply_only = slave.finish_apply_bulk(out_only).unwrap();
    assert!(
        matches!(&reply_only, SlaveReply::Send(msgs) if msgs.is_empty()),
        "original only.bin transfer was evicted or failed: {reply_only:?}"
    );

    assert_eq!(std::fs::read(local.join("diff.bin")).unwrap(), master_diff);
    assert_eq!(std::fs::read(local.join("only.bin")).unwrap(), master_only);
}
