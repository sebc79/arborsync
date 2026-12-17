use std::fs;
use std::os::unix::fs::PermissionsExt;

use arborsync_core::LocalEvent;
use arborsync_core::config::{CheckoutConfig, LoadedMaster, LoadedSlave, SlaveAcl, SlaveConfig};
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{
    Master, RecoveryControlError, Reply as MasterReply, StartRecoveryRequest,
};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{
    BulkEncoding, BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome,
    TransferResult,
};
use arborsync_core::recovery::{AbortPolicy, RecoveryPhaseView};
use arborsync_core::slave::{Reply as SlaveReply, Slave};
use arborsync_core::storage::RedbStorage;
use arborsync_core::test_support::{
    ALICE, BACKUP, MTIME, MemoryContent, SyncSandbox, alice_slave, p, two_slave_master,
};
use arborsync_core::tune::TuneSpec;

const STALE: [u8; 32] = [0xC3; 32];
const FRESH_EMPTY: [u8; 32] = [0xD4; 32];
const FRESH_DIRTY: [u8; 32] = [0xE5; 32];

fn file_meta(bytes: &[u8]) -> FileMetadata {
    FileMetadata::file(bytes.len() as u64, MTIME, 0o100644, hash_bytes(bytes))
}

struct Peer {
    key: [u8; 32],
    slave: Slave,
}

fn pump_cluster(master: &mut Master, peers: &mut [Peer]) {
    pump_with_seed(master, peers, Vec::new());
}

fn send_and_pump(
    master: &mut Master,
    peers: &mut [Peer],
    idx: usize,
    msgs: Vec<ProtocolMessage>,
) {
    let seed = msgs.into_iter().map(|m| (idx, m)).collect();
    pump_with_seed(master, peers, seed);
}

fn pump_with_seed(
    master: &mut Master,
    peers: &mut [Peer],
    mut to_master: Vec<(usize, ProtocolMessage)>,
) {
    let mut to_slave: Vec<(usize, ProtocolMessage)> = Vec::new();

    for round in 0..200 {
        let mut progressed = false;

        for (idx, peer) in peers.iter_mut().enumerate() {
            let crawl_msgs = peer.slave.finish_crawl().unwrap();
            if !crawl_msgs.is_empty() {
                progressed = true;
                for m in crawl_msgs {
                    to_master.push((idx, m));
                }
            }
            let hash_msgs = peer.slave.drain_hashes().unwrap();
            if !hash_msgs.is_empty() {
                progressed = true;
                for m in hash_msgs {
                    to_master.push((idx, m));
                }
            }
            let conv_msgs = peer.slave.poll_convergence_reports().unwrap();
            if !conv_msgs.is_empty() {
                progressed = true;
                for m in conv_msgs {
                    to_master.push((idx, m));
                }
            }
        }

        for (idx, peer) in peers.iter().enumerate() {
            let out = master.poll(peer.key);
            if !out.is_empty() {
                progressed = true;
                for m in out {
                    to_slave.push((idx, m));
                }
            }
        }

        for (idx, msg) in std::mem::take(&mut to_master) {
            progressed = true;
            let key = peers[idx].key;
            match master.handle(key, msg).unwrap() {
                MasterReply::Send(m) => to_slave.push((idx, m)),
                MasterReply::SendMany(ms) => {
                    for m in ms {
                        to_slave.push((idx, m));
                    }
                }
                MasterReply::Bulk(xfer) => {
                    let reply = peers[idx].slave.apply_bulk(xfer.header, &xfer.body).unwrap();
                    if let SlaveReply::Send(ms) = reply {
                        for m in ms {
                            to_master.push((idx, m));
                        }
                    }
                }
                MasterReply::Quiet => {}
                MasterReply::Hangup { reason, .. } => panic!("unexpected master hangup: {reason}"),
            }
        }

        for (idx, msg) in std::mem::take(&mut to_slave) {
            progressed = true;
            match peers[idx].slave.handle(msg).unwrap() {
                SlaveReply::Send(ms) => {
                    for m in ms {
                        to_master.push((idx, m));
                    }
                }
                SlaveReply::Bulk(xfer) => {
                    let key = peers[idx].key;
                    match master.apply_bulk(key, xfer.header, &xfer.body).unwrap() {
                        MasterReply::Send(m) => to_slave.push((idx, m)),
                        MasterReply::SendMany(ms) => {
                            for m in ms {
                                to_slave.push((idx, m));
                            }
                        }
                        MasterReply::Quiet => {}
                        other => panic!("unexpected master bulk reply: {other:?}"),
                    }
                }
                SlaveReply::Hangup { reason } => panic!("unexpected slave hangup: {reason}"),
            }
        }

        if !progressed {
            return;
        }
        assert!(round < 199, "cluster did not quiesce within 200 rounds");
    }
}

fn connect_peer(master: &mut Master, peer: &mut Peer) {
    let sub = peer.slave.subscribe();
    let report = peer.slave.epoch_report();
    send_and_pump(master, std::slice::from_mut(peer), 0, vec![sub, report]);
}

fn make_cluster(
    sandbox: &SyncSandbox,
    extra_slaves: &[(&str, [u8; 32], &[&str])],
) -> Master {
    let mut acls = vec![
        SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/".into()],
        },
        SlaveAcl {
            id: "backup-1".into(),
            public_keys: vec![format_hex_key(&BACKUP)],
            allowed_prefixes: vec!["/".into()],
        },
    ];
    for (id, key, prefixes) in extra_slaves {
        acls.push(SlaveAcl {
            id: (*id).into(),
            public_keys: vec![format_hex_key(key)],
            allowed_prefixes: prefixes.iter().map(|s| (*s).into()).collect(),
        });
    }
    let cfg_path = sandbox.write_master_config(acls);
    let store = RedbStorage::open(&sandbox.master_db()).unwrap();
    Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap()
}

fn open_custom_slave(
    sandbox: &SyncSandbox,
    slave_id: &str,
    checkouts: &[(&str, &str)],
) -> Slave {
    let mut cfgs = Vec::new();
    for (ck_id, central) in checkouts {
        let local = sandbox.add_checkout(slave_id, ck_id);
        cfgs.push(CheckoutConfig {
            id: (*ck_id).into(),
            central: (*central).into(),
            local: local.to_string_lossy().into_owned(),
        });
    }
    let cfg_path = sandbox.slave_root(slave_id).join("slave.toml");
    let slave_cfg = SlaveConfig {
        slave_id: slave_id.into(),
        master_addr: "127.0.0.1:4433".into(),
        transport: arborsync_core::TransportKind::Quic,
        master_public_keys: vec![format_hex_key(&[0x01; 32])],
        slave_key_path: sandbox
            .slave_root(slave_id)
            .join("slave.key")
            .to_string_lossy()
            .into_owned(),
        db_path: sandbox.slave_db(slave_id).to_string_lossy().into_owned(),
        log_level: "info".into(),
        watcher_debounce_ms: 200,
        rescan_interval_seconds: 3600,
        status_interval_seconds: 0,
        max_checkouts_per_slave: 100,
        control_socket: None,
        control_socket_mode: None,
        checkouts: cfgs,
        tune: TuneSpec::default(),
    };
    fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    fs::write(&cfg_path, slave_cfg.to_toml().unwrap()).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    let store = RedbStorage::open(&sandbox.slave_db(slave_id)).unwrap();
    Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store).unwrap()
}

#[test]
fn authoritative_slave_refuses_all_central_mutations_when_armed_and_active() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("keep.txt", b"authoritative");
    slave.rescan("src").unwrap();

    let (sr, _) = slave
        .arm_source_recovery("src", Some(p("/src")), Some("rec-11112222".into()))
        .unwrap();
    assert_eq!(sr.prefix, p("/src"));

    let sub = slave.subscribe();
    let _ = master.handle(ALICE, sub).unwrap();
    let _ = slave
        .handle(ProtocolMessage::SubscribeAck { checkouts: vec![] })
        .unwrap();

    let evil = b"evil-from-central";
    let evil_meta = file_meta(evil);

    let reply = slave
        .handle(ProtocolMessage::FileAnnounce {
            transfer_id: TransferId::NONE,
            checkout_id: "src".into(),
            path: p("/src/keep.txt"),
            new: evil_meta.clone(),
            basis: None,
        })
        .unwrap();
    assert!(matches!(reply, SlaveReply::Send(ref ms) if ms.is_empty()));
    assert_eq!(fs::read(local.join("keep.txt")).unwrap(), b"authoritative");
    assert_eq!(
        fs::read_dir(local.join(".arborsync-conflicts"))
            .unwrap()
            .count(),
        0
    );

    let keep_meta = slave.meta("src", &p("/src/keep.txt")).unwrap().unwrap();
    let reply = slave
        .handle(ProtocolMessage::Delete {
            transfer_id: TransferId::NONE,
            op_id: arborsync_core::OperationId::NONE,
            checkout_id: "src".into(),
            path: p("/src/keep.txt"),
            basis: file_node(&keep_meta),
        })
        .unwrap();
    assert!(matches!(reply, SlaveReply::Send(ref ms) if ms.is_empty()));
    assert_eq!(fs::read(local.join("keep.txt")).unwrap(), b"authoritative");

    let reply = slave
        .handle(ProtocolMessage::Rename {
            transfer_id: TransferId::NONE,
            op_id: arborsync_core::OperationId::NONE,
            checkout_id: "src".into(),
            from: p("/src/keep.txt"),
            to: p("/src/renamed.txt"),
            from_basis: file_node(&keep_meta),
            to_new: keep_meta.clone(),
        })
        .unwrap();
    assert!(matches!(reply, SlaveReply::Send(ref ms) if ms.is_empty()));
    assert!(local.join("keep.txt").exists());
    assert!(!local.join("renamed.txt").exists());

    let reply = slave
        .handle(ProtocolMessage::TransferResult(TransferResult {
            id: TransferId::NONE,
            checkout_id: "src".into(),
            path: p("/src/keep.txt"),
            outcome: TransferOutcome::Rejected(Some(evil_meta.clone())),
        }))
        .unwrap();
    assert!(matches!(reply, SlaveReply::Send(ref ms) if ms.is_empty()));
    assert_eq!(fs::read(local.join("keep.txt")).unwrap(), b"authoritative");

    let _ = slave
        .handle(ProtocolMessage::RecoveryState {
            entries: vec![arborsync_core::recovery::RecoveryEntry {
                prefix: p("/src"),
                epoch_id: arborsync_core::recovery::EpochId::random(),
                seq: 99,
                kind: arborsync_core::recovery::WireRecoveryKind::Sealed { sealed_root: None },
            }],
        })
        .unwrap();
    assert_eq!(fs::read(local.join("keep.txt")).unwrap(), b"authoritative");

    let reply = slave
        .apply_bulk(
            BulkHeader {
                transfer_id: TransferId::NONE,
                path: p("/src/keep.txt"),
                checkout_id: "src".into(),
                want_hash: hash_bytes(evil),
                encoding: BulkEncoding::Whole,
                size: evil.len() as u64,
            },
            evil,
        )
        .unwrap();
    assert!(matches!(reply, SlaveReply::Send(ref ms) if ms.is_empty()));
    assert_eq!(fs::read(local.join("keep.txt")).unwrap(), b"authoritative");

    sandbox.tree(&local).file("new.txt", b"local-while-armed");
    let out = slave
        .note_local("src", LocalEvent::Changed(p("/src/new.txt")))
        .unwrap();
    assert!(out.is_empty(), "armed source must not push before master start");
}

#[test]
fn full_online_recovery_handles_stale_last_synced_deletes_kind_changes_0555_and_propagates() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("src", "/src")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("bak", "/")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let central = master.central_root().to_path_buf();
    let alice_local = peers[0].slave.checkout_local("src").unwrap().to_path_buf();
    let backup_local = peers[1].slave.checkout_local("bak").unwrap().to_path_buf();

    sandbox.tree(&alice_local).file("same_ls.txt", b"v1-good");
    sandbox.tree(&alice_local).file("dir_to_file", b"now-file");
    sandbox
        .tree(&alice_local)
        .file("file_to_dir/child.txt", b"inside-dir");
    sandbox.tree(&alice_local).file("ro_dir/keep.txt", b"ro-good");
    let mut seed = Vec::new();
    for ev in [
        LocalEvent::Changed(p("/src/same_ls.txt")),
        LocalEvent::Changed(p("/src/dir_to_file")),
        LocalEvent::Changed(p("/src/file_to_dir")),
        LocalEvent::Changed(p("/src/ro_dir")),
    ] {
        seed.extend(peers[0].slave.note_local("src", ev).unwrap());
    }
    send_and_pump(&mut master, &mut peers, 0, seed);
    assert_eq!(fs::read(central.join("src/same_ls.txt")).unwrap(), b"v1-good");
    assert_eq!(
        fs::read(backup_local.join("src/same_ls.txt")).unwrap(),
        b"v1-good"
    );

    let (sr, arm_msgs) = peers[0]
        .slave
        .arm_source_recovery("src", Some(p("/src")), Some("rec-aabbccdd".into()))
        .unwrap();
    send_and_pump(&mut master, &mut peers, 0, arm_msgs);

    fs::write(central.join("src/same_ls.txt"), b"v2-corrupt").unwrap();
    fs::write(central.join("src/extra_file.txt"), b"must-be-deleted").unwrap();
    fs::create_dir_all(central.join("src/extra_dir/nested")).unwrap();
    fs::write(central.join("src/extra_dir/nested/junk.txt"), b"junk").unwrap();
    fs::remove_file(central.join("src/dir_to_file")).unwrap();
    fs::create_dir_all(central.join("src/dir_to_file")).unwrap();
    fs::write(central.join("src/dir_to_file/stale.txt"), b"stale").unwrap();
    fs::remove_dir_all(central.join("src/file_to_dir")).unwrap();
    fs::write(central.join("src/file_to_dir"), b"wrong-kind").unwrap();
    fs::write(central.join("src/ro_dir/keep.txt"), b"ro-corrupt").unwrap();
    fs::write(central.join("src/ro_dir/extra.txt"), b"ro-extra").unwrap();
    fs::set_permissions(central.join("src/ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();
    master.rescan().unwrap();
    pump_cluster(&mut master, &mut peers);

    assert_eq!(
        fs::read(alice_local.join("same_ls.txt")).unwrap(),
        b"v1-good"
    );
    assert!(!alice_local.join("extra_file.txt").exists());
    assert_eq!(
        fs::read(backup_local.join("src/same_ls.txt")).unwrap(),
        b"v2-corrupt"
    );
    assert!(backup_local.join("src/extra_dir/nested/junk.txt").exists());

    sandbox.tree(&alice_local).file("only_alice.txt", b"fresh");
    let _ = peers[0]
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/only_alice.txt")))
        .unwrap();

    let outcome = master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(sr.token.clone()),
            replace: false,
        })
        .unwrap();
    assert!(outcome.source_already_armed);

    pump_cluster(&mut master, &mut peers);

    for root in [central.join("src"), backup_local.join("src")] {
        assert_eq!(fs::read(root.join("same_ls.txt")).unwrap(), b"v1-good");
        assert_eq!(fs::read(root.join("only_alice.txt")).unwrap(), b"fresh");
        assert_eq!(fs::read(root.join("dir_to_file")).unwrap(), b"now-file");
        assert_eq!(
            fs::read(root.join("file_to_dir/child.txt")).unwrap(),
            b"inside-dir"
        );
        assert_eq!(fs::read(root.join("ro_dir/keep.txt")).unwrap(), b"ro-good");
        assert!(!root.join("ro_dir/extra.txt").exists());
        assert!(!root.join("extra_file.txt").exists());
        assert!(!root.join("extra_dir").exists());
    }

    let status = master.recovery_status();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].phase, RecoveryPhaseView::Sealed);
    assert!(status[0].slaves.iter().all(|s| s.state == "converged"));
    assert!(peers[0].slave.recovery_status()[0].source.is_none());

    fs::set_permissions(central.join("src/ro_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        backup_local.join("src/ro_dir"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    sandbox.tree(&backup_local).file("src/post_seal.txt", b"from-backup");
    let msgs = peers[1]
        .slave
        .note_local("bak", LocalEvent::Changed(p("/src/post_seal.txt")))
        .unwrap();
    send_and_pump(&mut master, &mut peers, 1, msgs);
    assert_eq!(
        fs::read(alice_local.join("post_seal.txt")).unwrap(),
        b"from-backup"
    );
}

#[test]
fn two_key_master_first_token_mismatch_and_non_authoritative_fencing() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("src", "/src")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("bak", "/")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let central = master.central_root().to_path_buf();
    let alice_local = peers[0].slave.checkout_local("src").unwrap().to_path_buf();
    let backup_local = peers[1].slave.checkout_local("bak").unwrap().to_path_buf();
    sandbox.tree(&central).file("src/sub/a.txt", b"old-central");
    master.rescan().unwrap();
    pump_cluster(&mut master, &mut peers);
    sandbox.tree(&alice_local).file("sub/a.txt", b"alice-good");

    let started = master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src/sub"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some("rec-deadbeef".into()),
            replace: false,
        })
        .unwrap();
    assert!(!started.source_already_armed);
    assert_eq!(started.view.phase, RecoveryPhaseView::WaitingForSource);

    for bad_msg in [
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId::NONE,
            checkout_id: "bak".into(),
            path: p("/src/sub/x.txt"),
            new: file_meta(b"nope"),
            basis: None,
        },
        ProtocolMessage::Delete {
            transfer_id: TransferId::NONE,
            op_id: arborsync_core::OperationId::NONE,
            checkout_id: "bak".into(),
            path: p("/src"),
            basis: file_node(&FileMetadata::directory(MTIME, 0o040755)),
        },
        ProtocolMessage::Rename {
            transfer_id: TransferId::NONE,
            op_id: arborsync_core::OperationId::NONE,
            checkout_id: "bak".into(),
            from: p("/src/sub/a.txt"),
            to: p("/docs/stolen.txt"),
            from_basis: file_node(&file_meta(b"old-central")),
            to_new: file_meta(b"old-central"),
        },
    ] {
        match master.handle(BACKUP, bad_msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::RecoveryInProgress),
                ..
            })) => {}
            other => panic!("expected recovery_in_progress, got {other:?}"),
        }
    }

    sandbox.tree(&backup_local).file("docs/ok.txt", b"unrelated");
    let msgs = peers[1]
        .slave
        .note_local("bak", LocalEvent::Changed(p("/docs/ok.txt")))
        .unwrap();
    assert!(!msgs.is_empty());
    send_and_pump(&mut master, &mut peers, 1, msgs);
    assert_eq!(fs::read(central.join("docs/ok.txt")).unwrap(), b"unrelated");

    let (_, bad_arm) = peers[0]
        .slave
        .arm_source_recovery("src", Some(p("/src/sub")), Some("rec-00000000".into()))
        .unwrap();
    send_and_pump(&mut master, &mut peers, 0, bad_arm);
    assert_eq!(
        master.recovery_status()[0].phase,
        RecoveryPhaseView::WaitingForSource
    );
    assert_eq!(
        fs::read(central.join("src/sub/a.txt")).unwrap(),
        b"old-central"
    );

    let (_, good_arm) = peers[0]
        .slave
        .arm_source_recovery("src", Some(p("/src/sub")), Some("rec-deadbeef".into()))
        .unwrap();
    send_and_pump(&mut master, &mut peers, 0, good_arm);
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(
        fs::read(central.join("src/sub/a.txt")).unwrap(),
        b"alice-good"
    );
}

#[test]
fn server_fencing_blocks_aba_stale_slave_vm_rollback_copied_db_and_old_binary() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[("stale-1", STALE, &["/src"])]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("src", "/src")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("src", "/src")]),
        },
        Peer {
            key: STALE,
            slave: open_custom_slave(&sandbox, "stale-1", &[("src", "/src")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let central = master.central_root().to_path_buf();
    let alice_local = peers[0].slave.checkout_local("src").unwrap().to_path_buf();
    let stale_local = peers[2].slave.checkout_local("src").unwrap().to_path_buf();

    sandbox.tree(&alice_local).file("doc.txt", b"V1");
    let msgs = peers[0]
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/doc.txt")))
        .unwrap();
    send_and_pump(&mut master, &mut peers, 0, msgs);
    let v1_meta = master.meta(&p("/src/doc.txt")).unwrap().unwrap();
    let v1_node = file_node(&v1_meta);

    master.disconnect(STALE);
    peers[2].slave.reset_session_state();

    let (sr, arm_msgs) = peers[0]
        .slave
        .arm_source_recovery("src", Some(p("/src")), None)
        .unwrap();
    send_and_pump(&mut master, &mut peers[..2], 0, arm_msgs);
    fs::write(central.join("src/doc.txt"), b"V2-bad").unwrap();
    master.rescan().unwrap();
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    pump_cluster(&mut master, &mut peers[..2]);
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(fs::read(central.join("src/doc.txt")).unwrap(), b"V1");

    let sub = peers[2].slave.subscribe();
    let _ = master.handle(STALE, sub).unwrap();
    match master
        .handle(
            STALE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: file_meta(b"V3-stale-aba"),
                basis: Some(v1_node),
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::EpochUnapplied),
            ..
        })) => {}
        other => panic!("expected epoch_unapplied against ABA/old binary, got {other:?}"),
    }

    let backup_report = peers[1].slave.epoch_report();
    let _ = master.handle(STALE, backup_report).unwrap();
    match master
        .handle(
            STALE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: file_meta(b"V3-copied-db"),
                basis: Some(v1_node),
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::EpochUnapplied),
            ..
        })) => {}
        other => panic!("expected epoch_unapplied against copied cache.redb, got {other:?}"),
    }

    master.disconnect(BACKUP);
    let _ = master
        .handle(
            BACKUP,
            ProtocolMessage::Subscribe {
                slave_id: "backup-1".into(),
                checkouts: vec![arborsync_core::protocol::CheckoutRef {
                    id: "src".into(),
                    central: p("/src"),
                    op_generation: 0,
                    settled_op_seq: 0,
                }],
            },
        )
        .unwrap();
    let _ = master
        .handle(
            BACKUP,
            ProtocolMessage::EpochReport {
                checkouts: vec![arborsync_core::recovery::CheckoutEpochReport {
                    checkout_id: "src".into(),
                    applied: vec![],
                    quarantined_prefixes: vec![],
                }],
                claims: vec![],
            },
        )
        .unwrap();
    match master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: file_meta(b"rolled-back-vm"),
                basis: Some(v1_node),
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::EpochUnapplied),
            ..
        })) => {}
        other => panic!("expected epoch_unapplied after VM rollback, got {other:?}"),
    }

    sandbox.tree(&stale_local).file("doc.txt", b"V3-offline");
    connect_peer(&mut master, &mut peers[2]);
    pump_cluster(&mut master, &mut peers[2..3]);
    assert_eq!(fs::read(central.join("src/doc.txt")).unwrap(), b"V1");
    assert_eq!(fs::read(stale_local.join("doc.txt")).unwrap(), b"V1");
    assert!(
        fs::read_dir(stale_local.join(".arborsync-conflicts"))
            .unwrap()
            .count()
            > 0,
        "stale offline edit should be preserved as conflict sidecar"
    );
    sandbox.tree(&stale_local).file("doc.txt", b"V4-post-clear");
    let msgs = peers[2]
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/doc.txt")))
        .unwrap();
    send_and_pump(&mut master, &mut peers[2..3], 0, msgs);
    assert_eq!(
        fs::read(central.join("src/doc.txt")).unwrap(),
        b"V4-post-clear"
    );
}

#[test]
fn fresh_checkout_quarantines_non_empty_and_auto_pulls_empty() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(
        &sandbox,
        &[
            ("fresh-empty", FRESH_EMPTY, &["/src"]),
            ("fresh-dirty", FRESH_DIRTY, &["/src"]),
        ],
    );
    let mut alice = Peer {
        key: ALICE,
        slave: open_custom_slave(&sandbox, "dev-alice", &[("src", "/src")]),
    };
    connect_peer(&mut master, &mut alice);
    pump_cluster(&mut master, std::slice::from_mut(&mut alice));

    let central = master.central_root().to_path_buf();
    let alice_local = alice.slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&alice_local).file("good.txt", b"authoritative");
    let _ = alice
        .slave
        .note_local("src", LocalEvent::Changed(p("/src/good.txt")))
        .unwrap();
    let (sr, arm_msgs) = alice
        .slave
        .arm_source_recovery("src", Some(p("/src")), None)
        .unwrap();
    send_and_pump(&mut master, std::slice::from_mut(&mut alice), 0, arm_msgs);
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    pump_cluster(&mut master, std::slice::from_mut(&mut alice));
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);

    let mut fresh_empty = Peer {
        key: FRESH_EMPTY,
        slave: open_custom_slave(&sandbox, "fresh-empty", &[("src", "/src")]),
    };
    connect_peer(&mut master, &mut fresh_empty);
    pump_cluster(&mut master, std::slice::from_mut(&mut fresh_empty));
    let empty_local = fresh_empty.slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(
        fs::read(empty_local.join("good.txt")).unwrap(),
        b"authoritative"
    );
    assert!(fresh_empty.slave.recovery_status()[0]
        .quarantined_prefixes
        .is_empty());

    let dirty_local = sandbox.add_checkout("fresh-dirty", "src");
    sandbox.tree(&dirty_local).file("good.txt", b"old-stale");
    sandbox.tree(&dirty_local).file("local_only.txt", b"secret");
    let mut fresh_dirty = Peer {
        key: FRESH_DIRTY,
        slave: open_custom_slave(&sandbox, "fresh-dirty", &[("src", "/src")]),
    };
    connect_peer(&mut master, &mut fresh_dirty);
    pump_cluster(&mut master, std::slice::from_mut(&mut fresh_dirty));

    assert_eq!(
        fs::read(central.join("src/good.txt")).unwrap(),
        b"authoritative"
    );
    assert!(!central.join("src/local_only.txt").exists());
    assert_eq!(fs::read(dirty_local.join("good.txt")).unwrap(), b"old-stale");
    assert_eq!(
        fs::read(dirty_local.join("local_only.txt")).unwrap(),
        b"secret"
    );
    assert_eq!(
        fresh_dirty.slave.recovery_status()[0].quarantined_prefixes,
        vec![p("/src")]
    );
    assert!(
        master.recovery_status()[0]
            .slaves
            .iter()
            .any(|s| s.slave_id == "fresh-dirty" && s.quarantined)
    );

    let (released, adopt_msgs) = fresh_dirty.slave.adopt_central("src", None, true).unwrap();
    assert_eq!(released, 1);
    send_and_pump(
        &mut master,
        std::slice::from_mut(&mut fresh_dirty),
        0,
        adopt_msgs,
    );
    assert_eq!(
        fs::read(dirty_local.join("good.txt")).unwrap(),
        b"authoritative"
    );
    assert!(!dirty_local.join("local_only.txt").exists());
    assert!(
        fs::read_dir(dirty_local.join(".arborsync-conflicts"))
            .unwrap()
            .count()
            > 0
    );
    assert!(fresh_dirty.slave.recovery_status()[0]
        .quarantined_prefixes
        .is_empty());
    assert!(
        master.recovery_status()[0]
            .slaves
            .iter()
            .any(|s| s.slave_id == "fresh-dirty" && !s.quarantined && s.state == "converged")
    );
}

#[test]
fn empty_dir_and_absent_prefix_converge_across_central_and_follower() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("all", "/")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("all", "/")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let central = master.central_root().to_path_buf();
    let alice_local = peers[0].slave.checkout_local("all").unwrap().to_path_buf();
    let backup_local = peers[1].slave.checkout_local("all").unwrap().to_path_buf();

    fs::create_dir_all(alice_local.join("empty_sub")).unwrap();
    let (sr, arm_msgs) = peers[0]
        .slave
        .arm_source_recovery("all", Some(p("/empty_sub")), None)
        .unwrap();
    for m in arm_msgs {
        let _ = master.handle(ALICE, m).unwrap();
    }
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/empty_sub"),
            source_slave: "dev-alice".into(),
            source_checkout: "all".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    pump_cluster(&mut master, &mut peers);
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert!(central.join("empty_sub").is_dir());
    assert!(backup_local.join("empty_sub").is_dir());
    assert!(
        master.recovery_status()[0]
            .slaves
            .iter()
            .all(|s| s.state == "converged")
    );

    fs::remove_dir_all(alice_local.join("empty_sub")).unwrap();
    sandbox.tree(&central).file("empty_sub/junk.txt", b"junk");
    master.rescan().unwrap();
    pump_cluster(&mut master, &mut peers[1..2]);
    assert!(backup_local.join("empty_sub/junk.txt").exists());

    let (sr2, arm_msgs2) = peers[0]
        .slave
        .arm_source_recovery("all", Some(p("/empty_sub")), None)
        .unwrap();
    for m in arm_msgs2 {
        let _ = master.handle(ALICE, m).unwrap();
    }
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/empty_sub"),
            source_slave: "dev-alice".into(),
            source_checkout: "all".into(),
            token: Some(sr2.token),
            replace: false,
        })
        .unwrap();
    pump_cluster(&mut master, &mut peers);
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert!(!central.join("empty_sub").exists());
    assert!(!backup_local.join("empty_sub").exists());
    assert!(
        master.recovery_status()[0]
            .slaves
            .iter()
            .all(|s| s.state == "converged")
    );
}

#[test]
fn recovery_abort_policies_and_partial_seal() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("src", "/src")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("src", "/src")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let central = master.central_root().to_path_buf();
    let alice_local = peers[0].slave.checkout_local("src").unwrap().to_path_buf();
    let backup_local = peers[1].slave.checkout_local("src").unwrap().to_path_buf();

    sandbox.tree(&central).file("src/replace.txt", b"old");
    sandbox.tree(&central).file("src/delete.txt", b"gone");
    master.rescan().unwrap();
    pump_cluster(&mut master, &mut peers[1..2]);

    let (sr, arm_msgs) = peers[0]
        .slave
        .arm_source_recovery("src", Some(p("/src")), None)
        .unwrap();
    for m in arm_msgs {
        let _ = master.handle(ALICE, m).unwrap();
    }
    sandbox.tree(&alice_local).file("create.txt", b"new");
    sandbox.tree(&alice_local).file("replace.txt", b"good");

    // Clean abort before any writes land succeeds and leaves source shield intact.
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some("rec-ffffffff".into()),
            replace: false,
        })
        .unwrap();
    master
        .abort_recovery(&p("/src"), AbortPolicy::CleanOnly)
        .unwrap();
    assert!(master.recovery_status().is_empty());
    assert!(peers[0].slave.recovery_status()[0].source.is_some());

    // Once a write lands during recovery, CleanOnly refuses; ResumeSteady releases the lock.
    let started = master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(sr.token.clone()),
            replace: false,
        })
        .unwrap();
    let dir_meta = arborsync_core::meta::FileMetadata::directory(1_700_000_000_000, 0o040755);
    let reply = master
        .handle(
            ALICE,
            ProtocolMessage::RecoveryPush {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                epoch_id: started.view.epoch_id,
                path: p("/src/partial_dir"),
                new: dir_meta.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        reply,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    assert!(matches!(
        master.abort_recovery(&p("/src"), AbortPolicy::CleanOnly),
        Err(RecoveryControlError::PartialAbortNeedsPolicy { writes: 1, .. })
    ));
    master
        .abort_recovery(&p("/src"), AbortPolicy::ResumeSteady)
        .unwrap();
    assert!(master.recovery_status().is_empty());

    // SealPartial seals the partial state as a new epoch and leaves source shield until cancelled.
    let started2 = master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    let reply = master
        .handle(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                epoch_id: started2.view.epoch_id,
                path: p("/src/delete.txt"),
                recursive: false,
            },
        )
        .unwrap();
    assert!(matches!(
        reply,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(None),
            ..
        }))
    ));
    master
        .abort_recovery(&p("/src"), AbortPolicy::SealPartial)
        .unwrap();
    pump_cluster(&mut master, &mut peers);
    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert!(!backup_local.join("delete.txt").exists());
    assert!(peers[0].slave.recovery_status()[0].source.is_some());
    let (had, _) = peers[0].slave.cancel_source_recovery("src").unwrap();
    assert!(had);
    assert!(peers[0].slave.recovery_status()[0].source.is_none());
}

#[test]
fn master_restart_mid_recovery_subsumption_and_backpressure_catchup() {
    let sandbox = SyncSandbox::new();
    let mut master = make_cluster(&sandbox, &[]);
    let mut peers = vec![
        Peer {
            key: ALICE,
            slave: open_custom_slave(&sandbox, "dev-alice", &[("all", "/")]),
        },
        Peer {
            key: BACKUP,
            slave: open_custom_slave(&sandbox, "backup-1", &[("all", "/")]),
        },
    ];
    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    pump_cluster(&mut master, &mut peers);

    let alice_local = peers[0].slave.checkout_local("all").unwrap().to_path_buf();
    let backup_local = peers[1].slave.checkout_local("all").unwrap().to_path_buf();
    sandbox.tree(&alice_local).file("src/a.txt", b"sub-recovered");

    let (sr, _) = peers[0]
        .slave
        .arm_source_recovery("all", Some(p("/src")), None)
        .unwrap();
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "all".into(),
            token: Some(sr.token),
            replace: false,
        })
        .unwrap();
    drop(master);

    let mut master = Master::open(
        LoadedMaster::load(sandbox.master_config_path()).unwrap(),
        RedbStorage::open(&sandbox.master_db()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        master.recovery_status()[0].phase,
        RecoveryPhaseView::WaitingForSource
    );

    for peer in &mut peers {
        connect_peer(&mut master, peer);
    }
    master.set_writable(BACKUP, false);
    pump_cluster(&mut master, &mut peers);

    assert_eq!(master.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(
        fs::read(backup_local.join("src/a.txt")).unwrap(),
        b"sub-recovered"
    );

    sandbox.tree(&alice_local).file("top.txt", b"root-recovered");
    let (sr_root, arm_msgs) = peers[0]
        .slave
        .arm_source_recovery("all", Some(p("/")), None)
        .unwrap();
    for m in arm_msgs {
        let _ = master.handle(ALICE, m).unwrap();
    }
    master
        .start_recovery(StartRecoveryRequest {
            prefix: p("/"),
            source_slave: "dev-alice".into(),
            source_checkout: "all".into(),
            token: Some(sr_root.token),
            replace: false,
        })
        .unwrap();
    pump_cluster(&mut master, &mut peers);

    let status = master.recovery_status();
    assert_eq!(status.len(), 1, "broader / must subsume older /src epoch");
    assert_eq!(status[0].prefix, p("/"));
    assert_eq!(status[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(
        fs::read(backup_local.join("top.txt")).unwrap(),
        b"root-recovered"
    );
}
