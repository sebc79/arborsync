use arborsync_core::LocalEvent;
use arborsync_core::hash::{ContentHash, SubtreeRoot};
use arborsync_core::master::Reply;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{
    CheckoutRef, ProtocolMessage, TransferId, TransferOutcome, TransferResult,
};
use arborsync_core::slave::LinkState;
use arborsync_core::status::{Flow, Health, Queues, classify};
use arborsync_core::test_support::{
    ALICE, MTIME, MemoryContent, SyncSandbox, alice_slave, changes_present, file_meta, p, subscribe,
    two_slave_master,
};

fn online() -> LinkState {
    LinkState {
        connected: true,
        parked: 0,
        sending: 0,
        work_depth: 0,
    }
}

#[test]
fn reject_only_window_is_failed_not_busy() {
    let flow = Flow {
        in_msgs: 1,
        out_msgs: 1,
        cas_reject: 1,
        ..Default::default()
    };
    assert_eq!(classify(&flow, &Queues::default(), 1), Health::Failed);
}

#[test]
fn fresh_take_after_subscribe_and_idle_is_idle() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _handshake = master.take_status();
    let status = master.take_status();
    assert_eq!(status.health, Health::Idle);
    assert!(status.last_error.is_none());
    assert_eq!(status.connected, 1);
    assert_eq!(status.slaves[0].slave_id, "dev-alice");
    assert!(status.slaves[0].connected);
    let expected_seq = master.master_seq().unwrap();
    assert_ne!(status.master_epoch, 0);
    assert_eq!(status.master_seq, expected_seq);
    assert_eq!(status.slaves[0].checkouts.len(), 1);
    assert_eq!(status.slaves[0].checkouts[0].id, "src");
    assert_eq!(status.slaves[0].checkouts[0].synced_seq, 0);
    assert_eq!(status.slaves[0].checkouts[0].lag, expected_seq);
    let epoch = status.master_epoch;
    assert_eq!(
        status.lines(5)[0],
        format!("status 5s health=idle connected=1 master_seq={expected_seq} master_epoch={epoch:#x} in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-")
    );
    assert_eq!(
        status.lines(5)[1],
        "status slave=dev-alice health=idle connected=true checkouts=1 in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-"
    );
    assert_eq!(
        status.lines(5)[2],
        format!("status slave=dev-alice checkout=src synced_seq=0 lag={expected_seq}")
    );
}

#[test]
fn file_announce_cas_accept_is_busy_then_idle() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _handshake = master.take_status();

    match master
        .handle(
            ALICE,
            ProtocolMessage::commit_put(
                TransferId::NONE,
                "src",
                p("/src/hello.txt"),
                None,
                None,
                FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash),
            ),
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        })) => {}
        other => panic!("expected TransferResult(Accepted), got {other:?}"),
    }

    let snap = master.status_snapshot();
    assert_eq!(snap.health, Health::Busy);
    let status = master.take_status();
    assert_eq!(status, snap, "status_snapshot must not reset periodic counters");
    assert_eq!(status.health, Health::Busy);
    assert!(status.flow.cas_accept >= 1);
    let (seq, epoch) = (status.master_seq, status.master_epoch);
    assert_eq!(
        status.lines(5)[0],
        format!("status 5s health=busy connected=1 master_seq={seq} master_epoch={epoch:#x} in=2 out=3 cas_ok=1 cas_rej=0 apply_ok=1 apply_fail=0 bulk_in=1 bulk_out=0 bytes_in=41 bytes_out=0 changes=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-")
    );

    let idle = master.take_status();
    assert_eq!(idle.health, Health::Idle);
}

#[test]
fn stale_basis_file_announce_records_cas_reject() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::commit_put(
                TransferId::NONE,
                "src",
                p("/src/hello.txt"),
                None,
                None,
                previous,
            ),
        )
        .unwrap();
    let _setup = master.take_status();

    match master
        .handle(
            ALICE,
            ProtocolMessage::commit_put(
                TransferId::NONE,
                "src",
                p("/src/hello.txt"),
                Some(999),
                Some(FileMetadata::file(
                    3,
                    MTIME,
                    0o100644,
                    ContentHash::from_bytes([2; 32]),
                )),
                FileMetadata::file(3, MTIME, 0o100644, ContentHash::from_bytes([9; 32])),
            ),
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected(_),
            ..
        })) => {}
        other => panic!("expected TransferResult(Rejected), got {other:?}"),
    }

    let status = master.take_status();
    assert_eq!(status.health, Health::Failed);
    let error = status.last_error.as_ref().expect("last_error");
    assert!(error.reason.starts_with("cas_reject:"), "{}", error.reason);
    let (seq, epoch) = (status.master_seq, status.master_epoch);
    assert_eq!(
        status.lines(5)[0],
        format!("status 5s health=failed connected=1 master_seq={seq} master_epoch={epoch:#x} in=1 out=1 cas_ok=0 cas_rej=1 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=cas_reject:/src/hello.txt")
    );
}

#[test]
fn unflushed_fanout_is_stuck() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _handshake = master.take_status();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"typed");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();

    let status = master.take_status();
    assert_eq!(status.health, Health::Stuck);
    assert!(status.queues.outbox > 0);
    let (seq, epoch) = (status.master_seq, status.master_epoch);
    assert_eq!(
        status.lines(5)[0],
        format!("status 5s health=stuck connected=1 master_seq={seq} master_epoch={epoch:#x} in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=0 root=0 local=1 rescan=0 flushed=0 pending=0 outbox=1 writable=true fanout_dropped=0 last_error=-")
    );
}

#[test]
fn coalesced_change_notification_reports_single_outbox_entry() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _handshake = master.take_status();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"typed");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();

    let status = master.take_status();
    assert_eq!(status.queues.outbox, 1);
    assert_eq!(status.queues.fanout_dropped, 0);
    let line = status.lines(5)[0].clone();
    assert!(line.contains("outbox=1"), "{line}");
    assert!(line.contains("health=stuck"), "{line}");
}

#[test]
fn slave_changes_and_root_report_increment_counters() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let _ = slave.take_status(online());

    match slave
        .handle(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: false,
            seq: 0,
        })
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs) => {
            assert!(
                msgs.iter()
                    .any(|msg| matches!(msg, ProtocolMessage::GetChanges { since_seq: 0, .. }))
            );
        }
        other => panic!("expected GetChanges, got {other:?}"),
    }

    slave
        .handle(ProtocolMessage::ChangesResponse {
            checkout_id: "src".into(),
            entries: Vec::new(),
            next_seq: 0,
            next_after_path: None,
            master_seq: 0,
            truncated: false,
        })
        .unwrap();

    let snap = slave.status_snapshot(online());
    let status = slave.take_status(online());
    assert_eq!(status, snap, "slave status_snapshot must not reset periodic counters");
    assert!(status.flow.root >= 1);
    assert!(status.flow.changes >= 2);
    assert_eq!(
        status.line(5),
        "status 5s health=busy link=connected in=2 out=2 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=2 root=2 local=0 rescan=0 flushed=0 pending=0 parked=0 sending=0 work=0 last_error=-"
    );
}

#[test]
fn slave_waiting_on_master_bytes_reports_pending_and_stuck() {
    let sandbox = SyncSandbox::new();
    let body = b"bytes the slave does not hold";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let _ = slave.take_status(online());

    match slave
        .handle(changes_present(
            "src",
            "/src/big.bin",
            1,
            FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body)),
        ))
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs)
            if matches!(msgs.as_slice(), [ProtocolMessage::NeedBlob { .. }]) => {}
        other => panic!("expected NeedBlob, got {other:?}"),
    }

    let status = slave.take_status(online());
    assert_eq!(
        status.line(5),
        "status 5s health=stuck link=connected in=1 out=1 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 changes=1 root=0 local=0 rescan=0 flushed=0 pending=1 parked=0 sending=0 work=0 last_error=-"
    );
}

#[test]
fn conflicts_reported_in_subscribe_and_root_report_surface_in_status() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(
            ALICE,
            ProtocolMessage::Subscribe {
                slave_id: "dev-alice".into(),
                checkouts: vec![CheckoutRef {
                    id: "src".into(),
                    central: p("/src"),
                    case_insensitive: false,
                    conflicts: 2,
                }],
            },
        )
        .unwrap();
    let st = master.take_status();
    assert_eq!(st.slaves[0].checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 2);
    assert!(st.lines(5)[0].contains("conflicts=2"), "{}", st.lines(5)[0]);
    assert!(st.lines(5)[1].contains("conflicts=2 checkout_conflicts=src:2"), "{}", st.lines(5)[1]);

    // RootReport updates conflict count and clears it when zero.
    let seq = master.master_seq().unwrap();
    master
        .handle(
            ALICE,
            ProtocolMessage::RootReport {
                checkout_id: "src".into(),
                path: p("/src"),
                root: SubtreeRoot::ZERO,
                seq,
                conflicts: 3,
            },
        )
        .unwrap();
    let st = master.take_status();
    assert_eq!(st.slaves[0].checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 3);
    assert!(st.lines(5)[1].contains("conflicts=3 checkout_conflicts=src:3"), "{}", st.lines(5)[1]);

    master
        .handle(
            ALICE,
            ProtocolMessage::RootReport {
                checkout_id: "src".into(),
                path: p("/src"),
                root: SubtreeRoot::ZERO,
                seq,
                conflicts: 0,
            },
        )
        .unwrap();
    let st = master.take_status();
    assert_eq!(st.slaves[0].checkouts.iter().find(|c| c.id == "src").unwrap().conflicts, 0);
    assert!(!st.lines(5)[0].contains("conflicts="));
    assert!(!st.lines(5)[1].contains("conflicts="));

    // Slave runtime conflict increments count and records path in status line.
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[b"remote"]));
    sandbox.tree(&slave.local("src")).file("hello.txt", b"local");
    slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    slave.send(changes_present("src", "/src/hello.txt", 1, file_meta(b"remote")));
    let slave_st = slave.take_status(online());
    assert_eq!(slave_st.conflicts, 1);
    assert_eq!(slave_st.recent_conflicts, vec!["/src/hello.txt"]);
    assert!(slave_st.line(5).contains("conflicts=1 recent_conflicts=/src/hello.txt"), "{}", slave_st.line(5));
}
