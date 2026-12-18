use std::time::{Duration, Instant};

use arborsync_core::LocalEvent;
use arborsync_core::hash::{ContentHash, SubtreeRoot};
use arborsync_core::master::Reply;
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{ProtocolMessage, TransferId, TransferOutcome, TransferResult};
use arborsync_core::slave::LinkState;
use arborsync_core::status::{Flow, Health, Queues, classify};
use arborsync_core::test_support::{
    ALICE, MTIME, MemoryContent, SyncSandbox, TestMaster, alice_slave, p, subscribe,
    two_slave_master,
};

fn ask_alice_for_bytes(master: &mut TestMaster) {
    let body = b"bytes the master does not hold";
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/big.bin"),
                new: FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body)),
                basis: None,
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
        other => panic!("expected SignatureRequest, got {other:?}"),
    }
}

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
    assert_eq!(
        status.lines(5)[0],
        "status 5s health=idle connected=1 in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-"
    );
    assert_eq!(
        status.lines(5)[1],
        "status slave=dev-alice health=idle connected=true checkouts=1 in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-"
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
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash),
                basis: None,
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        })) => {}
        other => panic!("expected TransferResult(Accepted), got {other:?}"),
    }

    let status = master.take_status();
    assert_eq!(status.health, Health::Busy);
    assert!(status.flow.cas_accept >= 1);
    assert_eq!(
        status.lines(5)[0],
        "status 5s health=busy connected=1 in=1 out=2 cas_ok=1 cas_rej=0 apply_ok=1 apply_fail=0 bulk_in=1 bulk_out=0 bytes_in=5 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=-"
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
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: previous,
                basis: None,
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap();
    let _setup = master.take_status();

    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: FileMetadata::file(3, MTIME, 0o100644, ContentHash::from_bytes([9; 32])),
                basis: Some(file_node(&FileMetadata::file(
                    3,
                    MTIME,
                    0o100644,
                    ContentHash::from_bytes([2; 32]),
                ))),
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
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
    assert_eq!(
        status.lines(5)[0],
        "status 5s health=failed connected=1 in=1 out=1 cas_ok=0 cas_rej=1 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=0 outbox=0 writable=true fanout_dropped=0 last_error=cas_reject:/src/hello.txt"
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
    assert_eq!(
        status.lines(5)[0],
        "status 5s health=stuck connected=1 in=0 out=0 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=1 rescan=0 flushed=0 pending=0 outbox=1 writable=true fanout_dropped=0 last_error=-"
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
fn master_waiting_on_slave_bytes_is_stuck_and_reasks_after_interval() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _handshake = master.take_status();
    ask_alice_for_bytes(&mut master);

    let status = master.take_status();
    assert_eq!(
        status.lines(5)[0],
        "status 5s health=stuck connected=1 in=1 out=1 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=1 outbox=0 writable=true fanout_dropped=0 last_error=-"
    );
    assert_eq!(
        status.lines(5)[1],
        "status slave=dev-alice health=stuck connected=true checkouts=1 in=1 out=1 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=1 outbox=0 writable=true fanout_dropped=0 last_error=-"
    );

    assert!(
        master.reask_idle(ALICE, Instant::now()).is_empty(),
        "the first ask is still inside one reask interval"
    );
    let later = Instant::now() + Duration::from_secs(6);
    let asks = master.reask_idle(ALICE, later);
    assert!(
        matches!(
            asks.as_slice(),
            [ProtocolMessage::SignatureRequest { path, .. }] if path == &p("/src/big.bin")
        ),
        "old pending origin_bytes row with no active bulk must reask, got {asks:?}"
    );
    assert!(
        master.reask_idle(ALICE, later).is_empty(),
        "the same instant must not ask twice"
    );
}

#[test]
fn slave_dir_list_and_root_report_increment_counters() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let _ = slave.take_status(online());

    match slave
        .handle(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: false,
            master_root: SubtreeRoot::ZERO,
        })
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs) => {
            assert!(
                msgs.iter()
                    .any(|msg| matches!(msg, ProtocolMessage::DirListRequest { .. }))
            );
        }
        other => panic!("expected DirListRequest, got {other:?}"),
    }

    slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: Vec::new(),
            more: false,
        })
        .unwrap();

    let status = slave.take_status(online());
    assert!(status.flow.root >= 1);
    assert!(status.flow.dir_list >= 1);
    assert_eq!(
        status.line(5),
        "status 5s health=busy connected=true in=2 out=1 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=2 root=1 local=0 rescan=0 flushed=0 pending=0 pending_pulls=0 pending_renames=0 parked=0 sending=0 work=0 last_error=-"
    );
}

#[test]
fn slave_waiting_on_master_bytes_reports_pending_and_stuck() {
    let sandbox = SyncSandbox::new();
    let body = b"bytes the slave does not hold";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let _ = slave.take_status(online());

    match slave
        .handle(ProtocolMessage::FileAnnounce {
            transfer_id: TransferId::NONE,
            checkout_id: "src".into(),
            path: p("/src/big.bin"),
            new: FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body)),
            basis: None,
            basis_meta: None,
            base_seq: None,
            authoritative: false,
        })
        .unwrap()
    {
        arborsync_core::slave::Reply::Send(msgs)
            if matches!(msgs.as_slice(), [ProtocolMessage::SignatureRequest { .. }]) => {}
        other => panic!("expected SignatureRequest, got {other:?}"),
    }

    let status = slave.take_status(online());
    assert_eq!(
        status.line(5),
        "status 5s health=stuck connected=true in=1 out=1 cas_ok=0 cas_rej=0 apply_ok=0 apply_fail=0 bulk_in=0 bulk_out=0 bytes_in=0 bytes_out=0 dir_list=0 root=0 local=0 rescan=0 flushed=0 pending=1 pending_pulls=0 pending_renames=0 parked=0 sending=0 work=0 last_error=-"
    );
}
