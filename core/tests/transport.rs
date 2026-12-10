use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use arborsync_core::LoadedMaster;
use arborsync_core::bottleneck::{Gauge, Stage};
use arborsync_core::config::{MasterTransport, SlaveAcl, TransportKind};
use arborsync_core::hash::ContentHash;
use arborsync_core::keys::{format_hex_key, public_from_secret, write_static_key};
use arborsync_core::master::{Master, MemoryContent, Reply};
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage, encode_control};
use arborsync_core::slave::Slave;
use arborsync_core::test_support::{SyncSandbox, mem_store, p};
use arborsync_core::transfer::BulkTransfer;
use arborsync_core::transport::{
    self, AttemptLimiter, SessionFrame, client_endpoint, client_endpoint_with, connect, listen,
    listen_with,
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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();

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
    let client = client_endpoint(addr, &slave_secret).unwrap();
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
    let client = client_endpoint(addr, &slave_secret).unwrap();
    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let _server_conn = incoming.await.unwrap();

    let oversized = vec![0u8; 64 * 1024];
    assert!(!transport::send_datagram(&client_conn, &oversized));
}

#[tokio::test]
async fn quic_bulk_rejects_trailing_bytes_in_header_and_after_body() {
    use arborsync_core::protocol::FrameError;
    use arborsync_core::transport::TransportError;

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let r1 = transport::accept_bulk(&conn).await;
        let r2 = transport::accept_bulk(&conn).await;
        (r1, r2)
    });

    let conn = connect(&client, addr).await.unwrap();
    let header = BulkHeader {
        path: p("/src/trail.txt"),
        checkout_id: "src".into(),
        want_hash: hash_bytes(b"hello"),
        encoding: BulkEncoding::Whole,
        size: 5,
    };

    // Stream 1: trailing bytes inside the bulk header length prefix.
    {
        let mut payload =
            bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        payload.push(0x99);
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }

    // Stream 2: valid header + exact 5-byte chunk + unexpected trailing byte before FIN.
    {
        let payload = bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.write_all(&5u32.to_be_bytes()).await.unwrap();
        send.write_all(b"hello").await.unwrap();
        send.write_all(&[0xFF]).await.unwrap();
        send.finish().unwrap();
    }

    let (r1, r2) = server_task.await.unwrap();
    assert!(
        matches!(r1, Err(TransportError::Frame(FrameError::TrailingBytes))),
        "expected TrailingBytes for header, got {r1:?}"
    );
    assert!(
        matches!(r2, Err(TransportError::Frame(FrameError::TrailingBytes))),
        "expected TrailingBytes after body, got {r2:?}"
    );
}

#[tokio::test]
async fn quic_write_bulk_stream_from_file_matches_original_bytes_and_hash() {
    use arborsync_core::transfer::{BulkSource, PreparedFulfill, prepare_fulfill_host};

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    // Multi-chunk regular file (> 256 KiB streaming chunk size).
    let file_path = dir.path().join("stream.bin");
    let body: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file_path, &body).unwrap();
    let want_hash = hash_bytes(&body);

    let prepared = match prepare_fulfill_host(
        "src".into(),
        p("/src/stream.bin"),
        want_hash,
        &[],
        &file_path,
    )
    .unwrap()
    {
        PreparedFulfill::Bulk(prepared) => prepared,
        PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
    };
    assert_eq!(prepared.header.encoding, BulkEncoding::Whole);
    assert!(matches!(prepared.body, BulkSource::File(_)));

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        transport::accept_bulk(&conn).await.expect("accept bulk")
    });

    let conn = connect(&client, addr).await.unwrap();
    transport::write_bulk_stream(&conn, prepared)
        .await
        .expect("write_bulk_stream");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.encoding, BulkEncoding::Whole);
    assert_eq!(header.size, body.len() as u64);
    assert_eq!(got, body);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn quic_receive_bulk_outcome_rejects_oversized_delta_and_stages_valid_delta() {
    use arborsync_core::master::ApplyBulkPlan;
    use arborsync_core::protocol::FrameError;
    use arborsync_core::test_support::{ALICE, MTIME, alice_master, subscribe};
    use arborsync_core::transfer::{MAX_DELTA_BYTES, MIN_DELTA_BASIS, fulfill};
    use arborsync_core::transport::TransportError;

    let sandbox = SyncSandbox::new();
    let dir = sandbox.path();
    write_key(dir, "master.key");
    write_key(dir, "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.join("slave.key")).unwrap();

    let mut master = alice_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    // Commit a basis file first.
    let basis = vec![b'a'; (MIN_DELTA_BASIS as usize) * 2];
    let basis_hash = hash_bytes(&basis);
    let basis_meta = FileMetadata::file(basis.len() as u64, MTIME, 0o100644, basis_hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: basis_meta.clone(),
                basis: None,
            },
        )
        .unwrap();
    let basis_xfer = fulfill("src", p("/src/delta.bin"), basis_hash, &basis, &[]).unwrap();
    master
        .apply_bulk(ALICE, basis_xfer.header, &basis_xfer.body)
        .unwrap();

    // Announce modified file so master asks with a signature.
    let mut next = basis.clone();
    next[16] = b'Z';
    let next_hash = hash_bytes(&next);
    let next_meta = FileMetadata::file(next.len() as u64, MTIME + 1, 0o100644, next_hash);
    let sig = match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: next_meta,
                basis: Some(arborsync_core::merkle::file_node(&basis_meta)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { signature, .. }) => signature,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let valid_delta = fulfill("src", p("/src/delta.bin"), next_hash, &next, &sig).unwrap();
    assert_eq!(valid_delta.header.encoding, BulkEncoding::Delta);

    // Oversized delta header must be rejected before allocating/reading body.
    let huge_header = BulkHeader {
        path: p("/src/delta.bin"),
        checkout_id: "src".into(),
        want_hash: next_hash,
        encoding: BulkEncoding::Delta,
        size: MAX_DELTA_BYTES + 1,
    };
    let ApplyBulkPlan::Reconstruct(huge_job) = master
        .prepare_apply_bulk(ALICE, huge_header.clone())
        .unwrap()
    else {
        panic!("expected Reconstruct for oversized delta");
    };
    let ApplyBulkPlan::Reconstruct(valid_job) = master
        .prepare_apply_bulk(ALICE, valid_delta.header.clone())
        .unwrap()
    else {
        panic!("expected Reconstruct for valid delta");
    };

    let server = listen(SocketAddr::from(([127, 0, 0, 1], 0)), &master_secret).unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint(addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let mut r1 = conn.accept_uni().await.unwrap();
        let h1 = transport::read_bulk_header(&mut r1).await.unwrap();
        let res1 = transport::receive_bulk_outcome(&mut r1, h1.size, huge_job).await;

        let mut r2 = conn.accept_uni().await.unwrap();
        let h2 = transport::read_bulk_header(&mut r2).await.unwrap();
        let res2 = transport::receive_bulk_outcome(&mut r2, h2.size, valid_job).await;
        (res1, res2)
    });

    let conn = connect(&client, addr).await.unwrap();
    // Send only the oversized header (receiver rejects immediately without reading body).
    {
        let payload =
            bincode::serde::encode_to_vec(&huge_header, bincode::config::standard()).unwrap();
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }
    // Send valid delta.
    transport::write_bulk(&conn, &valid_delta).await.unwrap();

    let (res1, res2) = server_task.await.unwrap();
    assert!(
        matches!(res1, Err(TransportError::Frame(FrameError::BulkTooLarge))),
        "oversized delta must be rejected with BulkTooLarge"
    );
    let outcome = res2.expect("valid delta staged and patched cleanly");
    match master.finish_apply_bulk(ALICE, outcome).unwrap() {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/delta.bin")).unwrap(),
        next
    );
}

#[tokio::test]
async fn tcp_xx_accept_exposes_the_peer_static_key() {
    let dir = tempfile::tempdir().unwrap();
    let master_pub = write_key(dir.path(), "master.key");
    let slave_pub = write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();
    assert_eq!(public_from_secret(&master_secret), master_pub);
    assert_eq!(public_from_secret(&slave_secret), slave_pub);

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = incoming.await.unwrap();

    assert_eq!(transport::peer_static_key(&server_conn).unwrap(), slave_pub);
    assert_eq!(transport::peer_static_key(&client_conn).unwrap(), master_pub);
    assert_ne!(server_conn.stable_id(), client_conn.stable_id());
}

#[tokio::test]
async fn tcp_subscribe_over_xx_acks_a_pinned_slave() {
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

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let peer = transport::peer_static_key(&conn).unwrap();
        let (send, mut recv) = transport::accept_control(&conn).await.unwrap();
        let msg = read_file(&mut recv).await;
        (peer, msg, send, recv, conn)
    });

    let conn = connect(&client, addr).await.unwrap();
    slave
        .pin_check(transport::peer_static_key(&conn).unwrap())
        .unwrap();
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
async fn tcp_bulk_roundtrip_two_megabytes_and_zero_bytes() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let first = transport::accept_bulk(&conn).await.expect("accept 2MiB");
        let second = transport::accept_bulk(&conn).await.expect("accept 0B");
        (first, second)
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
    transport::write_bulk(&conn, &xfer)
        .await
        .expect("write 2MiB bulk");

    let empty = BulkTransfer {
        header: BulkHeader {
            path: p("/src/empty.bin"),
            checkout_id: "src".into(),
            want_hash: hash_bytes(&[]),
            encoding: BulkEncoding::Whole,
            size: 0,
        },
        body: Vec::new(),
    };
    transport::write_bulk(&conn, &empty)
        .await
        .expect("write 0B bulk");

    let ((h1, got1), (h2, got2)) = server_task.await.unwrap();
    assert_eq!(h1.size, 2 << 20);
    assert_eq!(got1.len(), 2 << 20);
    assert_eq!(hash_bytes(&got1), want_hash);
    assert_eq!(h2.size, 0);
    assert!(got2.is_empty());
}

#[tokio::test]
async fn tcp_bulk_survives_a_50ms_select_tick() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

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
async fn tcp_control_survives_select_cancel_mid_frame() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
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

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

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
async fn tcp_datagram_roundtrip_and_oversized_refusal() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();
    let incoming = tokio::spawn(async move {
        let connecting = server.accept().await.expect("accept");
        connecting.await.expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = incoming.await.unwrap();

    assert!(transport::send_datagram(&client_conn, &gauge().encode()));
    let frame = tokio::time::timeout(
        Duration::from_secs(5),
        transport::recv_datagram(&server_conn),
    )
    .await
    .expect("datagram");
    assert_eq!(Gauge::decode(&frame), Some(gauge()));

    let oversized = vec![0u8; 64 * 1024];
    assert!(!transport::send_datagram(&client_conn, &oversized));
}

#[tokio::test]
async fn tcp_bulk_rejects_trailing_bytes_in_header_and_after_body() {
    use arborsync_core::protocol::FrameError;
    use arborsync_core::transport::TransportError;

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let r1 = transport::accept_bulk(&conn).await;
        let r2 = transport::accept_bulk(&conn).await;
        (r1, r2)
    });

    let conn = connect(&client, addr).await.unwrap();
    let header = BulkHeader {
        path: p("/src/trail.txt"),
        checkout_id: "src".into(),
        want_hash: hash_bytes(b"hello"),
        encoding: BulkEncoding::Whole,
        size: 5,
    };

    {
        let mut payload =
            bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        payload.push(0x99);
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }
    {
        let payload = bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.write_all(&5u32.to_be_bytes()).await.unwrap();
        send.write_all(b"hello").await.unwrap();
        send.write_all(&[0xFF]).await.unwrap();
        send.finish().unwrap();
    }

    let (r1, r2) = server_task.await.unwrap();
    assert!(
        matches!(r1, Err(TransportError::Frame(FrameError::TrailingBytes))),
        "expected TrailingBytes for header, got {r1:?}"
    );
    assert!(
        matches!(r2, Err(TransportError::Frame(FrameError::TrailingBytes))),
        "expected TrailingBytes after body, got {r2:?}"
    );
}

#[tokio::test]
async fn tcp_write_bulk_stream_from_file_matches_original_bytes_and_hash() {
    use arborsync_core::transfer::{BulkSource, PreparedFulfill, prepare_fulfill_host};

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let file_path = dir.path().join("stream.bin");
    let body: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file_path, &body).unwrap();
    let want_hash = hash_bytes(&body);

    let prepared = match prepare_fulfill_host(
        "src".into(),
        p("/src/stream.bin"),
        want_hash,
        &[],
        &file_path,
    )
    .unwrap()
    {
        PreparedFulfill::Bulk(prepared) => prepared,
        PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
    };
    assert_eq!(prepared.header.encoding, BulkEncoding::Whole);
    assert!(matches!(prepared.body, BulkSource::File(_)));

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        transport::accept_bulk(&conn).await.expect("accept bulk")
    });

    let conn = connect(&client, addr).await.unwrap();
    transport::write_bulk_stream(&conn, prepared)
        .await
        .expect("write_bulk_stream");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.encoding, BulkEncoding::Whole);
    assert_eq!(header.size, body.len() as u64);
    assert_eq!(got, body);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn tcp_receive_bulk_outcome_rejects_oversized_delta_and_stages_valid_delta() {
    use arborsync_core::master::ApplyBulkPlan;
    use arborsync_core::protocol::FrameError;
    use arborsync_core::test_support::{ALICE, MTIME, alice_master, subscribe};
    use arborsync_core::transfer::{MAX_DELTA_BYTES, MIN_DELTA_BASIS, fulfill};
    use arborsync_core::transport::TransportError;

    let sandbox = SyncSandbox::new();
    let dir = sandbox.path();
    write_key(dir, "master.key");
    write_key(dir, "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.join("slave.key")).unwrap();

    let mut master = alice_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let basis = vec![b'a'; (MIN_DELTA_BASIS as usize) * 2];
    let basis_hash = hash_bytes(&basis);
    let basis_meta = FileMetadata::file(basis.len() as u64, MTIME, 0o100644, basis_hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: basis_meta.clone(),
                basis: None,
            },
        )
        .unwrap();
    let basis_xfer = fulfill("src", p("/src/delta.bin"), basis_hash, &basis, &[]).unwrap();
    master
        .apply_bulk(ALICE, basis_xfer.header, &basis_xfer.body)
        .unwrap();

    let mut next = basis.clone();
    next[16] = b'Z';
    let next_hash = hash_bytes(&next);
    let next_meta = FileMetadata::file(next.len() as u64, MTIME + 1, 0o100644, next_hash);
    let sig = match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: next_meta,
                basis: Some(arborsync_core::merkle::file_node(&basis_meta)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { signature, .. }) => signature,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let valid_delta = fulfill("src", p("/src/delta.bin"), next_hash, &next, &sig).unwrap();
    assert_eq!(valid_delta.header.encoding, BulkEncoding::Delta);

    let huge_header = BulkHeader {
        path: p("/src/delta.bin"),
        checkout_id: "src".into(),
        want_hash: next_hash,
        encoding: BulkEncoding::Delta,
        size: MAX_DELTA_BYTES + 1,
    };
    let ApplyBulkPlan::Reconstruct(huge_job) = master
        .prepare_apply_bulk(ALICE, huge_header.clone())
        .unwrap()
    else {
        panic!("expected Reconstruct for oversized delta");
    };
    let ApplyBulkPlan::Reconstruct(valid_job) = master
        .prepare_apply_bulk(ALICE, valid_delta.header.clone())
        .unwrap()
    else {
        panic!("expected Reconstruct for valid delta");
    };

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let mut r1 = conn.accept_uni().await.unwrap();
        let h1 = transport::read_bulk_header(&mut r1).await.unwrap();
        let res1 = transport::receive_bulk_outcome(&mut r1, h1.size, huge_job).await;
        drop(r1);

        let mut r2 = conn.accept_uni().await.unwrap();
        let h2 = transport::read_bulk_header(&mut r2).await.unwrap();
        let res2 = transport::receive_bulk_outcome(&mut r2, h2.size, valid_job).await;
        (res1, res2)
    });

    let conn = connect(&client, addr).await.unwrap();
    {
        let payload =
            bincode::serde::encode_to_vec(&huge_header, bincode::config::standard()).unwrap();
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }
    transport::write_bulk(&conn, &valid_delta).await.unwrap();

    let (res1, res2) = server_task.await.unwrap();
    assert!(
        matches!(res1, Err(TransportError::Frame(FrameError::BulkTooLarge))),
        "oversized delta must be rejected with BulkTooLarge"
    );
    let outcome = res2.expect("valid delta staged and patched cleanly");
    match master.finish_apply_bulk(ALICE, outcome).unwrap() {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/delta.bin")).unwrap(),
        next
    );
}

#[tokio::test]
async fn tcp_concurrent_bidirectional_bulk_and_control_never_deadlocks() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_accept = tokio::spawn(async move {
        server.accept().await.expect("accept").await.expect("hs")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = server_accept.await.unwrap();

    let (mut client_ctrl_tx, mut client_ctrl_rx) =
        transport::open_control(&client_conn).await.unwrap();
    let (mut server_ctrl_tx, mut server_ctrl_rx) =
        transport::accept_control(&server_conn).await.unwrap();

    let streams = 6usize;
    let payload_size = 1_500_000usize; // > 1 MiB stream window so WindowUpdate is required!

    let run = async {
        // Send `streams` bulk transfers from BOTH sides concurrently while exchanging 20 control messages each way.
        let c_conn = client_conn.clone();
        let c_send_bulks = tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..streams {
                let conn = c_conn.clone();
                set.spawn(async move {
                    let body = vec![(i as u8).wrapping_add(1); payload_size];
                    let xfer = BulkTransfer {
                        header: BulkHeader {
                            path: p(&format!("/src/c{i}.bin")),
                            checkout_id: "src".into(),
                            want_hash: hash_bytes(&body),
                            encoding: BulkEncoding::Whole,
                            size: body.len() as u64,
                        },
                        body,
                    };
                    transport::write_bulk(&conn, &xfer).await.unwrap();
                });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap();
            }
        });

        let s_conn = server_conn.clone();
        let s_send_bulks = tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..streams {
                let conn = s_conn.clone();
                set.spawn(async move {
                    let body = vec![(i as u8).wrapping_add(100); payload_size];
                    let xfer = BulkTransfer {
                        header: BulkHeader {
                            path: p(&format!("/src/s{i}.bin")),
                            checkout_id: "src".into(),
                            want_hash: hash_bytes(&body),
                            encoding: BulkEncoding::Whole,
                            size: body.len() as u64,
                        },
                        body,
                    };
                    transport::write_bulk(&conn, &xfer).await.unwrap();
                });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap();
            }
        });

        let s_recv_conn = server_conn.clone();
        let s_recv_bulks = tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..streams {
                let mut stream = s_recv_conn.accept_uni().await.unwrap();
                set.spawn(async move {
                    let (hdr, body) = transport::read_bulk(&mut stream).await.unwrap();
                    assert_eq!(body.len(), payload_size);
                    assert_eq!(hash_bytes(&body), hdr.want_hash);
                });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap();
            }
        });

        let c_recv_conn = client_conn.clone();
        let c_recv_bulks = tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..streams {
                let mut stream = c_recv_conn.accept_uni().await.unwrap();
                set.spawn(async move {
                    let (hdr, body) = transport::read_bulk(&mut stream).await.unwrap();
                    assert_eq!(body.len(), payload_size);
                    assert_eq!(hash_bytes(&body), hdr.want_hash);
                });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap();
            }
        });

        let c_ctrl = tokio::spawn(async move {
            for i in 0..20 {
                transport::write_frame(
                    &mut client_ctrl_tx,
                    &SessionFrame::File(ProtocolMessage::Disconnect {
                        reason: format!("c-{i}"),
                    }),
                )
                .await
                .unwrap();
                let got = read_file(&mut client_ctrl_rx).await;
                assert_eq!(
                    got,
                    ProtocolMessage::Disconnect {
                        reason: format!("s-{i}")
                    }
                );
            }
        });

        let s_ctrl = tokio::spawn(async move {
            for i in 0..20 {
                let got = read_file(&mut server_ctrl_rx).await;
                assert_eq!(
                    got,
                    ProtocolMessage::Disconnect {
                        reason: format!("c-{i}")
                    }
                );
                transport::write_frame(
                    &mut server_ctrl_tx,
                    &SessionFrame::File(ProtocolMessage::Disconnect {
                        reason: format!("s-{i}"),
                    }),
                )
                .await
                .unwrap();
            }
        });

        tokio::try_join!(
            c_send_bulks,
            s_send_bulks,
            s_recv_bulks,
            c_recv_bulks,
            c_ctrl,
            s_ctrl
        )
        .unwrap();
    };

    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("bidirectional multiplexed TCP transfer timed out (possible deadlock)");
}

#[tokio::test]
async fn tcp_handshake_rejects_non_noise_bytes_and_close_unblocks_waiters() {
    use tokio::io::AsyncWriteExt;

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();

    // 1. Plain HTTP / garbage bytes must fail the Noise XX handshake cleanly.
    let bad_client = tokio::spawn(async move {
        let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        raw.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
    });
    let incoming = server.accept().await.expect("accept raw");
    let hs_res = tokio::time::timeout(Duration::from_secs(5), incoming)
        .await
        .expect("handshake should fail promptly");
    assert!(hs_res.is_err(), "expected non-Noise bytes to fail handshake");
    bad_client.await.unwrap();

    // 2. Valid connection followed by `close()` immediately unblocks pending readers & accept_uni.
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();
    let accept_task = tokio::spawn(async move {
        server.accept().await.expect("accept").await.expect("hs")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = accept_task.await.unwrap();
    let (_csend, mut crecv) = transport::open_control(&client_conn).await.unwrap();
    let (_ssend, _srecv) = transport::accept_control(&server_conn).await.unwrap();

    let waiter_ctrl = tokio::spawn(async move { transport::read_frame(&mut crecv).await });
    let waiter_uni_conn = client_conn.clone();
    let waiter_uni = tokio::spawn(async move { waiter_uni_conn.accept_uni().await });

    tokio::time::sleep(Duration::from_millis(30)).await;
    server_conn.close(b"shutdown");

    let ctrl_res = tokio::time::timeout(Duration::from_secs(5), waiter_ctrl)
        .await
        .expect("control reader did not unblock on close")
        .unwrap();
    assert!(ctrl_res.is_err());
    let uni_res = tokio::time::timeout(Duration::from_secs(5), waiter_uni)
        .await
        .expect("accept_uni did not unblock on close")
        .unwrap();
    assert!(uni_res.is_err());
}

#[tokio::test]
async fn dual_listener_accepts_both_quic_and_tcp_clients_concurrently() {
    let dir = tempfile::tempdir().unwrap();
    let master_pub = write_key(dir.path(), "master.key");
    let quic_pub = write_key(dir.path(), "quic.key");
    let tcp_pub = write_key(dir.path(), "tcp.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let quic_secret = arborsync_core::read_static_key(dir.path().join("quic.key")).unwrap();
    let tcp_secret = arborsync_core::read_static_key(dir.path().join("tcp.key")).unwrap();

    let server = listen_with(
        MasterTransport::Both,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    assert_eq!(server.mode(), MasterTransport::Both);
    let addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let incoming = server.accept().await.expect("accept");
            set.spawn(async move {
                let conn = incoming.await.expect("handshake");
                let kind = conn.kind();
                let peer = transport::peer_static_key(&conn).unwrap();
                let (mut send, mut recv) = transport::accept_control(&conn).await.unwrap();
                let msg = read_file(&mut recv).await;
                transport::write_frame(
                    &mut send,
                    &SessionFrame::File(ProtocolMessage::Disconnect {
                        reason: format!("ack-{kind}"),
                    }),
                )
                .await
                .unwrap();
                let (hdr, body) = transport::accept_bulk(&conn).await.unwrap();
                (kind, peer, msg, hdr, body, conn)
            });
        }
        let mut results = Vec::new();
        while let Some(res) = set.join_next().await {
            results.push(res.unwrap());
        }
        server.close(b"done");
        for (_, _, _, _, _, conn) in &results {
            conn.close(b"done");
        }
        tokio::time::timeout(Duration::from_secs(5), server.wait_idle())
            .await
            .expect("dual wait_idle timed out");
        results
    });

    let quic_ep = client_endpoint_with(TransportKind::Quic, addr, &quic_secret).unwrap();
    let tcp_ep = client_endpoint_with(TransportKind::Tcp, addr, &tcp_secret).unwrap();

    let (quic_conn, tcp_conn) = tokio::try_join!(connect(&quic_ep, addr), connect(&tcp_ep, addr))
        .expect("both quic and tcp connect to dual listener");
    assert_eq!(transport::peer_static_key(&quic_conn).unwrap(), master_pub);
    assert_eq!(transport::peer_static_key(&tcp_conn).unwrap(), master_pub);
    assert_ne!(quic_conn.stable_id(), tcp_conn.stable_id());

    let drive_client = |conn: transport::Connection, label: &'static str, payload: Vec<u8>| async move {
        let (mut send, mut recv) = transport::open_control(&conn).await.unwrap();
        transport::write_frame(
            &mut send,
            &SessionFrame::File(ProtocolMessage::Disconnect {
                reason: label.into(),
            }),
        )
        .await
        .unwrap();
        let ack = read_file(&mut recv).await;
        let xfer = BulkTransfer {
            header: BulkHeader {
                path: p(&format!("/src/{label}.bin")),
                checkout_id: "src".into(),
                want_hash: hash_bytes(&payload),
                encoding: BulkEncoding::Whole,
                size: payload.len() as u64,
            },
            body: payload,
        };
        transport::write_bulk(&conn, &xfer).await.unwrap();
        ack
    };

    let quic_body = vec![0x11; 512 * 1024];
    let tcp_body = vec![0x22; 512 * 1024];
    let (quic_ack, tcp_ack) = tokio::join!(
        drive_client(quic_conn.clone(), "quic-client", quic_body.clone()),
        drive_client(tcp_conn.clone(), "tcp-client", tcp_body.clone()),
    );
    assert_eq!(
        quic_ack,
        ProtocolMessage::Disconnect {
            reason: "ack-quic".into()
        }
    );
    assert_eq!(
        tcp_ack,
        ProtocolMessage::Disconnect {
            reason: "ack-tcp".into()
        }
    );

    let results = server_task.await.unwrap();
    assert_eq!(results.len(), 2);
    let mut saw_quic = false;
    let mut saw_tcp = false;
    for (kind, peer, msg, hdr, body, _) in results {
        match kind {
            TransportKind::Quic => {
                saw_quic = true;
                assert_eq!(peer, quic_pub);
                assert_eq!(
                    msg,
                    ProtocolMessage::Disconnect {
                        reason: "quic-client".into()
                    }
                );
                assert_eq!(hdr.size, quic_body.len() as u64);
                assert_eq!(body, quic_body);
            }
            TransportKind::Tcp => {
                saw_tcp = true;
                assert_eq!(peer, tcp_pub);
                assert_eq!(
                    msg,
                    ProtocolMessage::Disconnect {
                        reason: "tcp-client".into()
                    }
                );
                assert_eq!(hdr.size, tcp_body.len() as u64);
                assert_eq!(body, tcp_body);
            }
        }
    }
    assert!(saw_quic && saw_tcp);
}

#[tokio::test]
async fn tcp_burst_over_256_small_bulks_with_slow_receiver_and_large_stream_never_disconnects() {
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_accept =
        tokio::spawn(async move { server.accept().await.expect("accept").await.expect("hs") });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = server_accept.await.unwrap();

    let small_count = 600usize;
    let total_streams = small_count + 1;
    let large_body = vec![0xab; 2 << 20];
    let large_hash = hash_bytes(&large_body);

    // Slow receiver with bounded concurrency (like master's MAX_INBOUND_BULK = 16 + disk fsync).
    let s_conn = server_conn.clone();
    let recv_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(16));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..total_streams {
            let (mut recv, permit) = transport::accept_bulk_with_permit(&s_conn, &sem)
                .await
                .expect("accept_bulk_with_permit must not fail under small-file burst");
            set.spawn(async move {
                let _permit = permit;
                let (hdr, body) = transport::read_bulk(&mut recv)
                    .await
                    .expect("read_bulk must succeed");
                assert_eq!(hash_bytes(&body), hdr.want_hash);
                if hdr.size < 4096 {
                    // Simulate disk fsync latency so sender outpaces receiver past 256 streams.
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                (hdr.path, hdr.size)
            });
        }
        let mut received = 0usize;
        let mut saw_large = false;
        while let Some(res) = set.join_next().await {
            let (path, size) = res.unwrap();
            received += 1;
            if path == p("/src/large.sqlite") {
                assert_eq!(size, 2 << 20);
                saw_large = true;
            }
        }
        assert_eq!(received, total_streams);
        assert!(saw_large);
    });

    // Large stream running concurrently with a 600-file burst (4 concurrent senders, like slave's default inflight = 4).
    let c_large = client_conn.clone();
    let large_task = tokio::spawn(async move {
        let xfer = BulkTransfer {
            header: BulkHeader {
                path: p("/src/large.sqlite"),
                checkout_id: "src".into(),
                want_hash: large_hash,
                encoding: BulkEncoding::Whole,
                size: large_body.len() as u64,
            },
            body: large_body,
        };
        transport::write_bulk(&c_large, &xfer)
            .await
            .expect("large bulk must finish without disconnect");
    });

    let c_small = client_conn.clone();
    let small_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(4));
        let mut set = tokio::task::JoinSet::new();
        for i in 0..small_count {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let conn = c_small.clone();
            set.spawn(async move {
                let _permit = permit;
                let body = format!("tiny-file-{i:04}").into_bytes();
                let xfer = BulkTransfer {
                    header: BulkHeader {
                        path: p(&format!("/src/f{i:04}.txt")),
                        checkout_id: "src".into(),
                        want_hash: hash_bytes(&body),
                        encoding: BulkEncoding::Whole,
                        size: body.len() as u64,
                    },
                    body,
                };
                transport::write_bulk(&conn, &xfer)
                    .await
                    .unwrap_or_else(|err| panic!("small bulk {i} failed: {err}"));
            });
        }
        while let Some(res) = set.join_next().await {
            res.unwrap();
        }
    });

    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(recv_task, large_task, small_task).unwrap();
    })
    .await
    .expect("burst of 600 small files + 2 MiB file timed out");
}

#[tokio::test]
async fn tcp_open_uni_backpressure_is_cancel_safe_and_unblocks_on_close() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), "master.key");
    write_key(dir.path(), "slave.key");
    let master_secret = arborsync_core::read_static_key(dir.path().join("master.key")).unwrap();
    let slave_secret = arborsync_core::read_static_key(dir.path().join("slave.key")).unwrap();

    let server = listen_with(
        TransportKind::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(TransportKind::Tcp, addr, &slave_secret).unwrap();

    let server_accept =
        tokio::spawn(async move { server.accept().await.expect("accept").await.expect("hs") });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = server_accept.await.unwrap();

    // Exhaust all 256 initial stream credits without the receiver draining any streams.
    let mut held_sends = Vec::with_capacity(256);
    for _ in 0..256 {
        let mut s = client_conn.open_uni().await.unwrap();
        s.finish().unwrap();
        held_sends.push(s);
    }

    // Stream #257 must block (backpressure) rather than causing the server to kill the connection.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client_conn.open_uni())
            .await
            .is_err(),
        "open_uni #257 should wait for receiver stream credits"
    );

    // Accepting and dropping ONE stream on the server must replenish 1 credit and allow #257!
    let one = server_conn.accept_uni().await.unwrap();
    drop(one);

    let mut s257 = tokio::time::timeout(Duration::from_secs(5), client_conn.open_uni())
        .await
        .expect("open_uni #257 should wake after server drops 1 stream")
        .expect("open_uni #257 should succeed");
    s257.finish().unwrap();

    // Now credits are 0 again: a waiting open_uni must unblock promptly when connection closes.
    let c_wait = client_conn.clone();
    let waiter = tokio::spawn(async move { c_wait.open_uni().await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    server_conn.close(b"shutdown");

    let wait_res = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("waiting open_uni did not unblock on close")
        .unwrap();
    assert!(wait_res.is_err());
}
