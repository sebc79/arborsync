use arborsync_core::LocalEvent;
use arborsync_core::master::Reply;
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::test_support::{
    self, ALICE, MemoryContent, SyncSandbox, TestMaster, master_send as send, name, p,
};

fn alice_master(sandbox: &SyncSandbox) -> TestMaster {
    test_support::alice_master(sandbox, MemoryContent::new())
}

fn subscribe() -> ProtocolMessage {
    test_support::subscribe("dev-alice", &[("src", "/src")])
}

#[test]
fn root_report_matching_empty_src_at_current_seq_is_acked() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());
    let seq = master.master_seq().unwrap();

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                    seq,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            seq: ack_seq,
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src"));
            assert!(matched);
            assert_eq!(ack_seq, seq);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }
}

#[test]
fn root_report_with_lagging_seq_is_unmatched_even_when_root_matches() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());
    let seq = master.master_seq().unwrap();
    assert!(seq >= 1);

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                    seq: seq - 1,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            matched,
            seq: ack_seq,
            ..
        } => {
            assert!(!matched, "lagging seq must not report matched=true");
            assert_eq!(ack_seq, seq);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }
}

#[test]
fn root_report_wrong_root_after_file_is_unmatched() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"hello");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let live = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    let subtree = dir_node(&[DirChild::File {
        name: name("hello.txt"),
        node: file_node(&live),
    }]);
    let seq = master.master_seq().unwrap();

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                    seq,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            matched,
            seq: ack_seq,
            ..
        } => {
            assert!(!matched);
            assert_eq!(ack_seq, seq);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: subtree.into(),
                    seq,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            matched,
            seq: ack_seq,
            ..
        } => {
            assert!(matched);
            assert_eq!(ack_seq, seq);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }
}

#[test]
fn subscribe_without_an_epoch_returns_only_subscribe_ack() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    match master.handle(ALICE, subscribe()).unwrap() {
        Reply::Send(ProtocolMessage::SubscribeAck { .. }) => {}
        other => panic!("expected only SubscribeAck, got {other:?}"),
    }
}

#[test]
fn root_report_under_the_checkout_is_acked_and_a_sibling_is_rejected() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());
    let seq = master.master_seq().unwrap();

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src/nested"),
                    root: empty_dir_node().into(),
                    seq,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            seq: ack_seq,
            ..
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/nested"));
            assert!(matched);
            assert_eq!(ack_seq, seq);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/other"),
                    root: empty_dir_node().into(),
                    seq,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "outside_central"),
        other => panic!("expected outside_central, got {other:?}"),
    }
}

#[test]
fn root_report_without_subscribe_is_an_error() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                    seq: 0,
                    conflicts: 0,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "not_subscribed"),
        other => panic!("expected not_subscribed, got {other:?}"),
    }
}
