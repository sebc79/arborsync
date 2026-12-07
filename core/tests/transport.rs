use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use arborsync_core::LoadedMaster;
use arborsync_core::bottleneck::{Gauge, Stage};
use arborsync_core::config::SlaveAcl;
use arborsync_core::hash::ContentHash;
use arborsync_core::keys::{format_hex_key, public_from_secret, write_static_key};
use arborsync_core::master::{Master, MemoryContent, Reply};
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage, encode_control};
use arborsync_core::slave::Slave;
use arborsync_core::test_support::{SyncSandbox, mem_store, p};
use arborsync_core::transfer::BulkTransfer;
use arborsync_core::transport::{
    self, AttemptLimiter, SessionFrame, client_endpoint, connect, listen,
};

fn write_key(dir: &std::path::Path, name: &str) -> [u8; 32] {
    write_static_key(dir.join(name)).unwrap()
}

fn gauge() -> Gauge {
    Gauge {
        seq: 7,
        stage: Some(Stage::FulfillParked),
        age_ms: 41_000,
        depth: 3,
        parked: 3,
        sending: 1,
        pending: 118,
    }
}

async fn read_file(recv: &mut transport::ControlReader) -> ProtocolMessage {
    match transport::read_frame(recv).await.unwrap() {
        SessionFrame::File(msg) => msg,
        other => panic!("expected File frame, got {other:?}"),
    }
}

#[test]
fn attempt_limiter_caps_one_ip_inside_the_window() {
    let mut limiter = AttemptLimiter::new(2);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let t0 = Instant::now();
    assert!(limiter.allow(ip, t0));
    assert!(limiter.allow(ip, t0));
    assert!(limiter.limited(ip, t0));
    assert!(!limiter.allow(ip, t0));
    assert!(limiter.allow(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), t0));
}

#[test]
fn attempt_limiter_set_max_applies_to_the_next_allow() {
    let mut limiter = AttemptLimiter::new(2);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let t0 = Instant::now();
    assert!(limiter.allow(ip, t0));
    limiter.set_max(1);
    assert!(!limiter.allow(ip, t0));
}

#[tokio::test]
async fn xx_accept_exposes_the_peer_static_key() {
    let dir = tempfile::tempdir().unwrap();
    let master_pub = write_key(dir.path(), "master.key");
    let slave_pub = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();
    assert_eq!(public_from_secret(&master_secret), master_pub);
    assert_eq!(public_from_secret(&slave_secret), slave_pub);

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = incoming.await.unwrap();

    assert_eq!(transport::peer_static_key(&server_conn).unwrap(), slave_pub);
    assert_eq!(transport::peer_static_key(&client_conn).unwrap(), master_pub);
}

#[tokio::test]
async fn subscribe_over_xx_acks_a_pinned_slave() {
    let sandbox = SyncSandbox::new();
    let dir = sandbox.path();
    let master_pub = write_key(dir, "master.key");
    let slave_pub = write_key(dir, "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.join("slave.key")).unwrap();

    sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&slave_pub)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let master_cfg = LoadedMaster::load(sandbox.master_config_path()).unwrap();
    let mut master = Master::open(master_cfg, mem_store(), MemoryContent::new()).unwrap();

    let local = sandbox.add_checkout("dev-alice", "src");
    let slave_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![arborsync_core::config::CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&master_pub)],
    );
    let mut slave = Slave::open(
        arborsync_core::LoadedSlave::load(&slave_cfg).unwrap(),
        mem_store(),
        MemoryContent::new(),
    )
    .unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let peer = transport::peer_static_key(&conn).unwrap();
        let (send, mut recv) = transport::accept_control(&conn).await.unwrap();
        let msg = read_file(&mut recv).await;
        (peer, msg, send, recv, conn)
    });

    let conn = connect(&client, addr).await.unwrap();
    slave.pin_check(transport::peer_static_key(&conn).unwrap()).unwrap();
    let (mut send, mut recv) = transport::open_control(&conn).await.unwrap();
    transport::write_frame(&mut send, &SessionFrame::File(slave.subscribe()))
        .await
        .unwrap();

    let (peer, incoming, mut server_send, _server_recv, _server_conn) = server_task.await.unwrap();
    match master.handle(peer, incoming).unwrap() {
        Reply::Send(ProtocolMessage::SubscribeAck { checkouts }) => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].id, "src");
            transport::write_frame(
                &mut server_send,
                &SessionFrame::File(ProtocolMessage::SubscribeAck { checkouts }),
            )
            .await
            .unwrap();
        }
        other => panic!("expected SubscribeAck, got {other:?}"),
    }

    match read_file(&mut recv).await {
        ProtocolMessage::SubscribeAck { checkouts } => assert_eq!(checkouts[0].id, "src"),
        other => panic!("expected SubscribeAck, got {other:?}"),
    }
}

#[tokio::test]
async fn quic_bulk_roundtrip_two_megabytes() {
    let dir = tempfile::tempdir().unwrap();
    let _master_pub = write_key(dir.path(), "master.key");
    let _slave_pub = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        transport::accept_bulk(&conn).await.expect("accept bulk")
    });

    let conn = connect(&client, addr).await.unwrap();
    let body = vec![0x5a; 2 << 20];
    let want_hash = hash_bytes(&body);
    let xfer = BulkTransfer {
        header: BulkHeader {
            path: p("/src/two.bin"),
            checkout_id: "src".into(),
            want_hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        },
        body,
    };
    transport::write_bulk(&conn, &xfer).await.expect("write bulk");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.size, 2 << 20);
    assert_eq!(got.len(), 2 << 20);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn quic_bulk_two_megabytes_after_control_open() {
    let dir = tempfile::tempdir().unwrap();
    let _ = write_key(dir.path(), "master.key");
    let _ = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let (mut send, mut recv) = transport::accept_control(&conn).await.unwrap();
        let _ = read_file(&mut recv).await;
        transport::write_frame(
            &mut send,
            &SessionFrame::File(ProtocolMessage::Disconnect {
                reason: "ack".into(),
            }),
        )
        .await
        .unwrap();
        transport::accept_bulk(&conn).await.expect("accept bulk")
    });

    let conn = connect(&client, addr).await.unwrap();
    let (mut send, mut recv) = transport::open_control(&conn).await.unwrap();
    transport::write_frame(
        &mut send,
        &SessionFrame::File(ProtocolMessage::Disconnect {
            reason: "hi".into(),
        }),
    )
    .await
    .unwrap();
    let _ = read_file(&mut recv).await;
    let body = vec![0x5a; 2 << 20];
    let want_hash = hash_bytes(&body);
    let xfer = BulkTransfer {
        header: BulkHeader {
            path: p("/src/two.bin"),
            checkout_id: "src".into(),
            want_hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        },
        body,
    };
    transport::write_bulk(&conn, &xfer)
        .await
        .expect("write bulk after control");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.size, 2 << 20);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn quic_bulk_survives_a_50ms_select_tick() {
    let dir = tempfile::tempdir().unwrap();
    let _ = write_key(dir.path(), "master.key");
    let _ = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                incoming = conn.accept_uni() => {
                    let mut recv = incoming.expect("uni");
                    return transport::read_bulk(&mut recv).await.expect("read bulk");
                }
                _ = tick.tick() => {}
            }
        }
    });

    let conn = connect(&client, addr).await.unwrap();
    let body = vec![0x5a; 2 << 20];
    let want_hash = hash_bytes(&body);
    transport::write_bulk(
        &conn,
        &BulkTransfer {
            header: BulkHeader {
                path: p("/src/two.bin"),
                checkout_id: "src".into(),
                want_hash,
                encoding: BulkEncoding::Whole,
                size: body.len() as u64,
            },
            body,
        },
    )
    .await
    .expect("write bulk under tick");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.size, 2 << 20);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn quic_control_survives_select_cancel_mid_frame() {
    let dir = tempfile::tempdir().unwrap();
    let _ = write_key(dir.path(), "master.key");
    let _ = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let msg = ProtocolMessage::FileAnnounce {
        checkout_id: "src".into(),
        path: p("/src/pico/obj/c/err.txt"),
        new: FileMetadata::file(3, 0, 0o100644, ContentHash::from_bytes([9; 32])),
        basis: None,
    };
    let frame = encode_control(&msg).unwrap();
    let pico = b"pico";
    let at = frame
        .windows(4)
        .position(|window| window == pico)
        .expect("path bytes land in the frame");
    assert!(at > 4, "pico must sit in the payload, not the length");

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let (_send, mut recv) = transport::accept_control(&conn).await.unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            tokio::select! {
                result = transport::read_frame(&mut recv) => return result,
                incoming = conn.accept_uni() => {
                    let mut bulk = incoming.expect("uni");
                    let _ = transport::read_bulk(&mut bulk).await;
                }
                _ = tick.tick() => {}
            }
        }
    });

    let conn = connect(&client, addr).await.unwrap();
    let (mut send, _recv) = transport::open_control(&conn).await.unwrap();
    send.write_all(&frame[..at]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    transport::write_bulk(
        &conn,
        &BulkTransfer {
            header: BulkHeader {
                path: p("/src/pico/obj/c/err.txt"),
                checkout_id: "src".into(),
                want_hash: ContentHash::from_bytes([1; 32]),
                encoding: BulkEncoding::Whole,
                size: 1,
            },
            body: vec![0x5a],
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    send.write_all(&frame[at..]).await.unwrap();

    let got = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("control read timed out")
        .unwrap()
        .unwrap();
    assert_eq!(got, SessionFrame::File(msg));
}

#[tokio::test]
async fn quic_datagram_roundtrip_carries_a_gauge() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();
    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = incoming.await.unwrap();

    assert!(transport::send_datagram(&client_conn, &gauge().encode()));
    let frame = tokio::time::timeout(Duration::from_secs(5), transport::recv_datagram(&server_conn))
        .await
        .expect("datagram");
    assert_eq!(Gauge::decode(&frame), Some(gauge()));
}

#[tokio::test]
async fn a_frame_too_large_for_the_path_is_refused_without_an_error() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(&slave_secret).unwrap();
    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let _server_conn = incoming.await.unwrap();

    let oversized = vec![0u8; 64 * 1024];
    assert!(!transport::send_datagram(&client_conn, &oversized));
}
