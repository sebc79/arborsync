use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arborsync_core::LoadedMaster;
use arborsync_core::config::{MasterTransport, SlaveAcl, TransportKind};
use arborsync_core::hash::ContentHash;
use arborsync_core::keys::{format_hex_key, public_from_secret, write_static_key};
use arborsync_core::master::{ApplyBulkPlan, Master, Reply};
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::protocol::{
    BulkEncoding, BulkHeader, FrameError, ProtocolMessage, TransferId, TransferOutcome,
    TransferResult, encode_control,
};
use arborsync_core::slave::Slave;
use arborsync_core::test_support::{ALICE, MTIME, MemoryContent, SyncSandbox, alice_master, mem_store, p, subscribe};
use arborsync_core::transfer::{
    BulkSource, BulkTransfer, MAX_DELTA_BYTES, MIN_DELTA_BASIS, PreparedFulfill, fulfill,
    prepare_fulfill_host,
};
use arborsync_core::transport::{
    self, AttemptLimiter, ClientEndpoint, Connection, Listener, PeerAllowlist, TransportError,
    client_endpoint_with, connect, listen_with,
};
use tokio::sync::Semaphore;

fn keypair(dir: &std::path::Path, name: &str) -> ([u8; 32], [u8; 32]) {
    let path = dir.join(name);
    let pub_key = write_static_key(&path).unwrap();
    let secret = arborsync_core::read_static_key(&path).unwrap();
    assert_eq!(public_from_secret(&secret), pub_key);
    (secret, pub_key)
}

fn setup_pair(
    dir: &std::path::Path,
    kind: TransportKind,
) -> (Listener, SocketAddr, ClientEndpoint, [u8; 32], [u8; 32]) {
    let (master_secret, master_pub) = keypair(dir, "master.key");
    let (slave_secret, slave_pub) = keypair(dir, "slave.key");
    let server = listen_with(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
        PeerAllowlist::new([slave_pub]),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(kind, addr, &slave_secret, &[master_pub]).unwrap();
    (server, addr, client, master_pub, slave_pub)
}

async fn connect_pair(
    dir: &std::path::Path,
    kind: TransportKind,
) -> (Connection, Connection, [u8; 32], [u8; 32]) {
    let (server, addr, client, master_pub, slave_pub) = setup_pair(dir, kind);
    let server_task = tokio::spawn(async move {
        server
            .accept()
            .await
            .expect("accept")
            .await
            .expect("handshake")
    });
    let client_conn = connect(&client, addr).await.unwrap();
    let server_conn = server_task.await.unwrap();
    (client_conn, server_conn, master_pub, slave_pub)
}

async fn read_ctrl(recv: &mut transport::ControlReader) -> ProtocolMessage {
    transport::read_frame(recv).await.unwrap()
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

async fn mutual_auth_and_pinning(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (master_secret, master_pub) = keypair(dir.path(), "master.key");
    let (slave_secret, slave_pub) = keypair(dir.path(), "slave.key");
    let (rogue_secret, rogue_pub) = keypair(dir.path(), "rogue.key");

    let allowlist = PeerAllowlist::new([slave_pub]);
    let server = listen_with(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
        allowlist.clone(),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();

    // 1. Authorized slave with matching master pin succeeds and exposes both Ed25519 keys.
    let good_client = client_endpoint_with(kind, addr, &slave_secret, &[master_pub]).unwrap();
    let (client_conn, server_conn) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(connect(&good_client, addr), async {
            server.accept().await.expect("accept").await
        })
    })
    .await
    .expect("good handshake timed out")
    .unwrap();
    assert_eq!(server_conn.peer_public_key().unwrap(), slave_pub);
    assert_eq!(client_conn.peer_public_key().unwrap(), master_pub);
    assert_ne!(server_conn.stable_id(), client_conn.stable_id());
    client_conn.close(b"done");
    server_conn.close(b"done");

    // 2. Client pinning the WRONG master key fails during TLS 1.3 handshake.
    let bad_pin_client = client_endpoint_with(kind, addr, &slave_secret, &[rogue_pub]).unwrap();
    let (pin_err, _) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), connect(&bad_pin_client, addr)),
        async {
            if let Ok(Some(inc)) =
                tokio::time::timeout(Duration::from_secs(5), server.accept()).await
            {
                let _ = tokio::time::timeout(Duration::from_secs(5), inc).await;
            }
        }
    );
    let pin_err = pin_err.expect("wrong master pin should fail promptly");
    assert!(pin_err.is_err(), "expected wrong master pin to be rejected");

    // 3. Unauthorized slave key is rejected by server during TLS 1.3 handshake as UnauthorizedPeer.
    let rogue_client = client_endpoint_with(kind, addr, &rogue_secret, &[master_pub]).unwrap();
    let client_rogue_task = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(5), connect(&rogue_client, addr)).await;
    });
    let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("accept rogue timed out")
        .expect("accept rogue");
    let rogue_res = tokio::time::timeout(Duration::from_secs(5), incoming)
        .await
        .expect("rogue handshake should fail promptly");
    assert!(
        matches!(rogue_res, Err(TransportError::UnauthorizedPeer)),
        "expected UnauthorizedPeer on {kind}, got {:?}",
        rogue_res.err()
    );
    client_rogue_task.await.unwrap();

    // 4. Revoking the slave via PeerAllowlist::replace immediately rejects subsequent handshakes.
    allowlist.replace([]);
    let revoked_client = client_endpoint_with(kind, addr, &slave_secret, &[master_pub]).unwrap();
    let client_revoked_task = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(5), connect(&revoked_client, addr)).await;
    });
    let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("accept revoked timed out")
        .expect("accept revoked");
    let revoked_res = tokio::time::timeout(Duration::from_secs(5), incoming)
        .await
        .expect("revoked handshake should fail promptly");
    assert!(
        matches!(revoked_res, Err(TransportError::UnauthorizedPeer)),
        "expected UnauthorizedPeer after revocation on {kind}, got {:?}",
        revoked_res.err()
    );
    client_revoked_task.await.unwrap();
}

#[tokio::test]
async fn quic_mutual_auth_pinning_and_allowlist_revocation() {
    mutual_auth_and_pinning(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_mutual_auth_pinning_and_allowlist_revocation() {
    mutual_auth_and_pinning(TransportKind::Tcp).await;
}

async fn subscribe_over_tls_acks_pinned_slave(kind: TransportKind) {
    let sandbox = SyncSandbox::new();
    let dir = sandbox.path();
    let (master_secret, master_pub) = keypair(dir, "master.key");
    let (slave_secret, slave_pub) = keypair(dir, "slave.key");

    sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&slave_pub)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let master_cfg = LoadedMaster::load(sandbox.master_config_path()).unwrap();
    let mut master = Master::open(master_cfg, mem_store()).unwrap();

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
    )
    .unwrap();

    let server = listen_with(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
        PeerAllowlist::new([slave_pub]),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let client = client_endpoint_with(kind, addr, &slave_secret, &[master_pub]).unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept").await.expect("hs");
        let peer = conn.peer_public_key().unwrap();
        let (send, mut recv) = transport::accept_control(&conn).await.unwrap();
        let msg = read_ctrl(&mut recv).await;
        (peer, msg, send, recv, conn)
    });

    let conn = connect(&client, addr).await.unwrap();
    slave.pin_check(conn.peer_public_key().unwrap()).unwrap();
    let (mut send, mut recv) = transport::open_control(&conn).await.unwrap();
    transport::write_frame(&mut send, &slave.subscribe())
        .await
        .unwrap();

    let (peer, incoming, mut server_send, _server_recv, _server_conn) = server_task.await.unwrap();
    match master.handle(peer, incoming).unwrap() {
        Reply::Send(ProtocolMessage::SubscribeAck {
            checkouts,
            master_seq,
        }) => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].id, "src");
            transport::write_frame(
                &mut server_send,
                &ProtocolMessage::SubscribeAck {
                    checkouts,
                    master_seq,
                },
            )
            .await
            .unwrap();
        }
        other => panic!("expected SubscribeAck, got {other:?}"),
    }

    match read_ctrl(&mut recv).await {
        ProtocolMessage::SubscribeAck { checkouts, .. } => assert_eq!(checkouts[0].id, "src"),
        other => panic!("expected SubscribeAck, got {other:?}"),
    }
}

#[tokio::test]
async fn quic_subscribe_acks_pinned_slave() {
    subscribe_over_tls_acks_pinned_slave(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_subscribe_acks_pinned_slave() {
    subscribe_over_tls_acks_pinned_slave(TransportKind::Tcp).await;
}

async fn bulk_roundtrip_two_megabytes_and_zero_bytes(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;

    let server_task = tokio::spawn(async move {
        let first = transport::accept_bulk(&server_conn)
            .await
            .expect("accept 2MiB");
        let second = transport::accept_bulk(&server_conn)
            .await
            .expect("accept 0B");
        (first, second)
    });

    let body = vec![0x5a; 2 << 20];
    let want_hash = hash_bytes(&body);
    let xfer = BulkTransfer {
        header: BulkHeader {
            transfer_id: TransferId(1),
            path: p("/src/two.bin"),
            checkout_id: "src".into(),
            want_hash,
            encoding: BulkEncoding::Whole,
            size: body.len() as u64,
        },
        body,
    };
    transport::write_bulk(&client_conn, &xfer)
        .await
        .expect("write 2MiB bulk");

    let empty = BulkTransfer {
        header: BulkHeader {
            transfer_id: TransferId(2),
            path: p("/src/empty.bin"),
            checkout_id: "src".into(),
            want_hash: hash_bytes(&[]),
            encoding: BulkEncoding::Whole,
            size: 0,
        },
        body: Vec::new(),
    };
    transport::write_bulk(&client_conn, &empty)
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
async fn quic_bulk_roundtrip_two_megabytes_and_zero_bytes() {
    bulk_roundtrip_two_megabytes_and_zero_bytes(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_bulk_roundtrip_two_megabytes_and_zero_bytes() {
    bulk_roundtrip_two_megabytes_and_zero_bytes(TransportKind::Tcp).await;
}

async fn bulk_survives_select_tick_and_control_survives_cancel(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;

    let msg = ProtocolMessage::FileAnnounce {
        transfer_id: TransferId(1),
        checkout_id: "src".into(),
        path: p("/src/pico/obj/c/err.txt"),
        new: FileMetadata::file(3, 0, 0o100644, ContentHash::from_bytes([9; 32])),
        basis: None,
        basis_meta: None,
        base_seq: None,
        authoritative: false,
    };
    let frame = encode_control(&msg).unwrap();
    let at = frame
        .windows(4)
        .position(|w| w == b"pico")
        .expect("path bytes in frame");
    assert!(at > 4);

    let server_task = tokio::spawn(async move {
        let (_send, mut recv) = transport::accept_control(&server_conn).await.unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        let mut got_bulk = false;
        loop {
            tokio::select! {
                result = transport::read_frame(&mut recv) => return (result, got_bulk),
                incoming = server_conn.accept_uni() => {
                    let mut bulk = incoming.expect("uni");
                    let (hdr, body) = transport::read_bulk(&mut bulk).await.expect("bulk");
                    assert_eq!(hash_bytes(&body), hdr.want_hash);
                    got_bulk = true;
                }
                _ = tick.tick() => {}
            }
        }
    });

    let (mut send, _recv) = transport::open_control(&client_conn).await.unwrap();
    send.write_all(&frame[..at]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let body = vec![0x5a; 512 * 1024];
    transport::write_bulk(
        &client_conn,
        &BulkTransfer {
            header: BulkHeader {
                transfer_id: TransferId(1),
                path: p("/src/pico/obj/c/err.txt"),
                checkout_id: "src".into(),
                want_hash: hash_bytes(&body),
                encoding: BulkEncoding::Whole,
                size: body.len() as u64,
            },
            body,
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    send.write_all(&frame[at..]).await.unwrap();

    let (got, got_bulk) = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("control read timed out")
        .unwrap();
    assert_eq!(got.unwrap(), msg);
    assert!(got_bulk);
}

#[tokio::test]
async fn quic_bulk_and_control_survive_select_cancel() {
    bulk_survives_select_tick_and_control_survives_cancel(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_bulk_and_control_survive_select_cancel() {
    bulk_survives_select_tick_and_control_survives_cancel(TransportKind::Tcp).await;
}

async fn bulk_rejects_trailing_bytes(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;

    let server_task = tokio::spawn(async move {
        let r1 = transport::accept_bulk(&server_conn).await;
        let r2 = transport::accept_bulk(&server_conn).await;
        (r1, r2)
    });

    let header = BulkHeader {
        transfer_id: TransferId(1),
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
        let mut send = client_conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }
    {
        let payload = bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        let mut send = client_conn.open_uni().await.unwrap();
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
    assert!(matches!(
        r1,
        Err(TransportError::Frame(FrameError::TrailingBytes))
    ));
    assert!(matches!(
        r2,
        Err(TransportError::Frame(FrameError::TrailingBytes))
    ));
}

#[tokio::test]
async fn quic_bulk_rejects_trailing_bytes() {
    bulk_rejects_trailing_bytes(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_bulk_rejects_trailing_bytes() {
    bulk_rejects_trailing_bytes(TransportKind::Tcp).await;
}

async fn write_bulk_stream_from_file(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("stream.bin");
    let body: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file_path, &body).unwrap();
    let want_hash = hash_bytes(&body);

    let prepared = match prepare_fulfill_host(
        TransferId(1),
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

    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;
    let server_task = tokio::spawn(async move {
        transport::accept_bulk(&server_conn)
            .await
            .expect("accept bulk")
    });

    transport::write_bulk_stream(&client_conn, prepared)
        .await
        .expect("write_bulk_stream");
    let (header, got) = server_task.await.unwrap();
    assert_eq!(header.encoding, BulkEncoding::Whole);
    assert_eq!(header.size, body.len() as u64);
    assert_eq!(got, body);
    assert_eq!(hash_bytes(&got), want_hash);
}

#[tokio::test]
async fn quic_write_bulk_stream_from_file() {
    write_bulk_stream_from_file(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_write_bulk_stream_from_file() {
    write_bulk_stream_from_file(TransportKind::Tcp).await;
}

async fn receive_bulk_outcome_oversized_and_valid_delta(kind: TransportKind) {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let basis = vec![b'a'; (MIN_DELTA_BASIS as usize) * 2];
    let basis_hash = hash_bytes(&basis);
    let basis_meta = FileMetadata::file(basis.len() as u64, MTIME, 0o100644, basis_hash);
    let basis_id = match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: basis_meta.clone(),
                basis: None,
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let basis_xfer = fulfill(basis_id, "src", p("/src/delta.bin"), basis_hash, &basis, &[]).unwrap();
    master
        .apply_bulk(ALICE, basis_xfer.header, &basis_xfer.body)
        .unwrap();

    let mut next = basis.clone();
    next[16] = b'Z';
    let next_hash = hash_bytes(&next);
    let next_meta = FileMetadata::file(next.len() as u64, MTIME + 1, 0o100644, next_hash);
    let (next_id, sig) = match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path: p("/src/delta.bin"),
                new: next_meta,
                basis: Some(arborsync_core::merkle::file_node(&basis_meta)),
                basis_meta: Some(basis_meta.clone()),
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest {
            transfer_id,
            signature,
            ..
        }) => (transfer_id, signature),
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let valid_delta = fulfill(next_id, "src", p("/src/delta.bin"), next_hash, &next, &sig).unwrap();
    assert_eq!(valid_delta.header.encoding, BulkEncoding::Delta);

    let huge_header = BulkHeader {
        transfer_id: next_id,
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

    let (client_conn, server_conn, _, _) = connect_pair(sandbox.path(), kind).await;
    let server_task = tokio::spawn(async move {
        let mut r1 = server_conn.accept_uni().await.unwrap();
        let h1 = transport::read_bulk_header(&mut r1).await.unwrap();
        let res1 = transport::receive_bulk_outcome(&mut r1, h1.size, huge_job).await;
        r1.stop(0);
        drop(r1);

        let mut r2 = server_conn.accept_uni().await.unwrap();
        let h2 = transport::read_bulk_header(&mut r2).await.unwrap();
        let res2 = transport::receive_bulk_outcome(&mut r2, h2.size, valid_job).await;
        (res1, res2)
    });

    {
        let payload =
            bincode::serde::encode_to_vec(&huge_header, bincode::config::standard()).unwrap();
        let mut send = client_conn.open_uni().await.unwrap();
        send.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }
    transport::write_bulk(&client_conn, &valid_delta)
        .await
        .unwrap();

    let (res1, res2) = server_task.await.unwrap();
    assert!(matches!(
        res1,
        Err(TransportError::Frame(FrameError::BulkTooLarge))
    ));
    let outcome = res2.expect("valid delta staged cleanly");
    match master.finish_apply_bulk(ALICE, outcome).unwrap() {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        })) => {}
        other => panic!("expected TransferResult(Accepted), got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/delta.bin")).unwrap(),
        next
    );
}

#[tokio::test]
async fn quic_receive_bulk_outcome_delta() {
    receive_bulk_outcome_oversized_and_valid_delta(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_receive_bulk_outcome_delta() {
    receive_bulk_outcome_oversized_and_valid_delta(TransportKind::Tcp).await;
}

async fn concurrent_bidirectional_bulk_and_control(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;

    let (mut client_ctrl_tx, mut client_ctrl_rx) =
        transport::open_control(&client_conn).await.unwrap();

    let streams = 6usize;
    let payload_size = 1_500_000usize;

    let run = async {
        let c_send_bulks = {
            let conn = client_conn.clone();
            tokio::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for i in 0..streams {
                    let conn = conn.clone();
                    set.spawn(async move {
                        let body = vec![(i as u8).wrapping_add(1); payload_size];
                        let xfer = BulkTransfer {
                            header: BulkHeader {
                                transfer_id: TransferId(i as u64 + 1),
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
            })
        };

        let s_send_bulks = {
            let conn = server_conn.clone();
            tokio::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for i in 0..streams {
                    let conn = conn.clone();
                    set.spawn(async move {
                        let body = vec![(i as u8).wrapping_add(100); payload_size];
                        let xfer = BulkTransfer {
                            header: BulkHeader {
                                transfer_id: TransferId(i as u64 + 100),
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
            })
        };

        let s_recv_bulks = {
            let conn = server_conn.clone();
            tokio::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for _ in 0..streams {
                    let mut stream = conn.accept_uni().await.unwrap();
                    set.spawn(async move {
                        let (hdr, body) = transport::read_bulk(&mut stream).await.unwrap();
                        assert_eq!(body.len(), payload_size);
                        assert_eq!(hash_bytes(&body), hdr.want_hash);
                    });
                }
                while let Some(res) = set.join_next().await {
                    res.unwrap();
                }
            })
        };

        let c_recv_bulks = {
            let conn = client_conn.clone();
            tokio::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for _ in 0..streams {
                    let mut stream = conn.accept_uni().await.unwrap();
                    set.spawn(async move {
                        let (hdr, body) = transport::read_bulk(&mut stream).await.unwrap();
                        assert_eq!(body.len(), payload_size);
                        assert_eq!(hash_bytes(&body), hdr.want_hash);
                    });
                }
                while let Some(res) = set.join_next().await {
                    res.unwrap();
                }
            })
        };

        let c_ctrl = tokio::spawn(async move {
            for i in 0..20 {
                transport::write_frame(
                    &mut client_ctrl_tx,
                    &ProtocolMessage::Disconnect {
                        reason: format!("c-{i}"),
                    },
                )
                .await
                .unwrap();
                assert_eq!(
                    read_ctrl(&mut client_ctrl_rx).await,
                    ProtocolMessage::Disconnect {
                        reason: format!("s-{i}")
                    }
                );
            }
        });

        let s_ctrl_conn = server_conn.clone();
        let s_ctrl = tokio::spawn(async move {
            let (mut server_ctrl_tx, mut server_ctrl_rx) =
                transport::accept_control(&s_ctrl_conn).await.unwrap();
            for i in 0..20 {
                assert_eq!(
                    read_ctrl(&mut server_ctrl_rx).await,
                    ProtocolMessage::Disconnect {
                        reason: format!("c-{i}")
                    }
                );
                transport::write_frame(
                    &mut server_ctrl_tx,
                    &ProtocolMessage::Disconnect {
                        reason: format!("s-{i}"),
                    },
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
        .expect("bidirectional transfer timed out");
}

#[tokio::test]
async fn quic_concurrent_bidirectional_bulk_and_control() {
    concurrent_bidirectional_bulk_and_control(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_concurrent_bidirectional_bulk_and_control() {
    concurrent_bidirectional_bulk_and_control(TransportKind::Tcp).await;
}

async fn send_reset_aborts_incomplete_bulk(kind: TransportKind) {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), kind).await;

    let server_task = tokio::spawn(async move { transport::accept_bulk(&server_conn).await });

    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/aborted.bin"),
        checkout_id: "src".into(),
        want_hash: hash_bytes(b"expected-body"),
        encoding: BulkEncoding::Whole,
        size: 1024,
    };
    let payload = bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
    let mut send = client_conn.open_uni().await.unwrap();
    send.write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&payload).await.unwrap();
    send.write_all(&10u32.to_be_bytes()).await.unwrap();
    send.write_all(b"partial").await.unwrap();
    send.reset(0).unwrap();

    let res = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("reset should unblock receiver promptly")
        .unwrap();
    assert!(res.is_err(), "aborted bulk must error, got {res:?}");
}

#[tokio::test]
async fn quic_send_reset_aborts_incomplete_bulk() {
    send_reset_aborts_incomplete_bulk(TransportKind::Quic).await;
}

#[tokio::test]
async fn tcp_send_reset_aborts_incomplete_bulk() {
    send_reset_aborts_incomplete_bulk(TransportKind::Tcp).await;
}

#[tokio::test]
async fn tcp_handshake_rejects_non_tls_bytes_and_close_unblocks_waiters() {
    use tokio::io::AsyncWriteExt;

    let dir = tempfile::tempdir().unwrap();
    let (server, addr, client, _, _) = setup_pair(dir.path(), TransportKind::Tcp);

    // 1. Plain HTTP / garbage bytes must fail the TLS 1.3 handshake cleanly.
    let bad_client = tokio::spawn(async move {
        let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = raw
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
    });
    let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("accept raw timed out")
        .expect("accept raw");
    let hs_res = tokio::time::timeout(Duration::from_secs(5), incoming)
        .await
        .expect("handshake should fail promptly");
    assert!(hs_res.is_err(), "expected non-TLS bytes to fail handshake");
    bad_client.await.unwrap();

    // 2. Valid connection followed by `close()` immediately unblocks pending readers & accept_uni.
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
    let (master_secret, master_pub) = keypair(dir.path(), "master.key");
    let (quic_secret, quic_pub) = keypair(dir.path(), "quic.key");
    let (tcp_secret, tcp_pub) = keypair(dir.path(), "tcp.key");

    let server = listen_with(
        MasterTransport::Both,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &master_secret,
        PeerAllowlist::new([quic_pub, tcp_pub]),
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
                let peer = conn.peer_public_key().unwrap();
                let (mut send, mut recv) = transport::accept_control(&conn).await.unwrap();
                let msg = read_ctrl(&mut recv).await;
                transport::write_frame(
                    &mut send,
                    &ProtocolMessage::Disconnect {
                        reason: format!("ack-{kind}"),
                    },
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

    let quic_ep =
        client_endpoint_with(TransportKind::Quic, addr, &quic_secret, &[master_pub]).unwrap();
    let tcp_ep =
        client_endpoint_with(TransportKind::Tcp, addr, &tcp_secret, &[master_pub]).unwrap();

    let (quic_conn, tcp_conn) = tokio::try_join!(connect(&quic_ep, addr), connect(&tcp_ep, addr))
        .expect("both quic and tcp connect to dual listener");
    assert_eq!(quic_conn.peer_public_key().unwrap(), master_pub);
    assert_eq!(tcp_conn.peer_public_key().unwrap(), master_pub);
    assert_ne!(quic_conn.stable_id(), tcp_conn.stable_id());

    let drive_client = |conn: Connection, label: &'static str, payload: Vec<u8>| async move {
        let (mut send, mut recv) = transport::open_control(&conn).await.unwrap();
        transport::write_frame(
            &mut send,
            &ProtocolMessage::Disconnect {
                reason: label.into(),
            },
        )
        .await
        .unwrap();
        let ack = read_ctrl(&mut recv).await;
        let xfer = BulkTransfer {
            header: BulkHeader {
                transfer_id: TransferId(1),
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
    let (mut saw_quic, mut saw_tcp) = (false, false);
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
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), TransportKind::Tcp).await;

    let small_count = 600usize;
    let total_streams = small_count + 1;
    let large_body = vec![0xab; 2 << 20];
    let large_hash = hash_bytes(&large_body);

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

    let c_large = client_conn.clone();
    let large_task = tokio::spawn(async move {
        let xfer = BulkTransfer {
            header: BulkHeader {
                transfer_id: TransferId(1),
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
                        transfer_id: TransferId(i as u64 + 2),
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
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), TransportKind::Tcp).await;

    let limit = transport::TCP_MAX_OUTBOUND_UNI;
    let mut held_sends = Vec::with_capacity(limit);
    for _ in 0..limit {
        let mut s = client_conn.open_uni().await.unwrap();
        s.finish().unwrap();
        held_sends.push(s);
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(80), client_conn.open_uni())
            .await
            .is_err(),
        "open_uni beyond TCP_MAX_OUTBOUND_UNI should wait for receiver stream credits"
    );

    // Even with all outbound uni credits saturated and unaccepted by the peer,
    // priority stream opens (control / keepalive ping) must still succeed
    // without blocking on yamux's internal MAX_ACK_BACKLOG = 256 limit.
    let (_ctrl_tx, _ctrl_rx) = tokio::time::timeout(
        Duration::from_secs(2),
        transport::open_control(&client_conn),
    )
    .await
    .expect("priority open_control must not stall behind saturated uni streams")
    .expect("priority open_control should succeed");

    let one = server_conn.accept_uni().await.unwrap();
    drop(one);

    let mut s_next = tokio::time::timeout(Duration::from_secs(5), client_conn.open_uni())
        .await
        .expect("next open_uni should wake after server drops 1 stream")
        .expect("next open_uni should succeed");
    s_next.finish().unwrap();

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

#[tokio::test]
async fn tcp_concurrent_control_flood_across_split_tasks_never_stalls() {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), TransportKind::Tcp).await;
    let (mut c_tx, mut c_rx) = transport::open_control(&client_conn).await.unwrap();
    let (mut s_tx, mut s_rx) = transport::accept_control(&server_conn).await.unwrap();

    // Blast 1,000 control frames each way concurrently across independent reader/writer tasks
    // to saturate yamux's internal per-stream command channel while polling reads concurrently.
    let count = 1_000usize;
    let run = async {
        let cw = tokio::spawn(async move {
            for i in 0..count {
                transport::write_frame(
                    &mut c_tx,
                    &ProtocolMessage::Disconnect {
                        reason: format!("c-{i:04}-{}", "x".repeat(256)),
                    },
                )
                .await
                .unwrap();
            }
        });
        let sw = tokio::spawn(async move {
            for i in 0..count {
                transport::write_frame(
                    &mut s_tx,
                    &ProtocolMessage::Disconnect {
                        reason: format!("s-{i:04}-{}", "y".repeat(256)),
                    },
                )
                .await
                .unwrap();
            }
        });
        let cr = tokio::spawn(async move {
            for i in 0..count {
                let got = read_ctrl(&mut c_rx).await;
                assert_eq!(
                    got,
                    ProtocolMessage::Disconnect {
                        reason: format!("s-{i:04}-{}", "y".repeat(256)),
                    }
                );
            }
        });
        let sr = tokio::spawn(async move {
            for i in 0..count {
                let got = read_ctrl(&mut s_rx).await;
                assert_eq!(
                    got,
                    ProtocolMessage::Disconnect {
                        reason: format!("c-{i:04}-{}", "x".repeat(256)),
                    }
                );
            }
        });
        tokio::try_join!(cw, sw, cr, sr).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(15), run)
        .await
        .expect("concurrent split-task TCP control flood stalled");
}

#[tokio::test]
async fn tcp_control_reader_surfaces_driver_close_reason_instead_of_generic_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), TransportKind::Tcp).await;
    let (_c_tx, mut c_rx) = transport::open_control(&client_conn).await.unwrap();
    let (_s_tx, _s_rx) = transport::accept_control(&server_conn).await.unwrap();

    let waiter = tokio::spawn(async move { transport::read_frame(&mut c_rx).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    client_conn.close(b"idle timeout");

    let err = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("control reader did not unblock on close")
        .unwrap()
        .expect_err("expected error on closed control stream");
    let text = err.to_string();
    assert!(
        text.contains("idle timeout"),
        "expected TCP control reader to surface close reason, got: {text:?}"
    );
}

#[tokio::test]
async fn tcp_bidirectional_high_churn_uni_burst_never_hits_too_many_streams() {
    let dir = tempfile::tempdir().unwrap();
    let (client_conn, server_conn, _, _) = connect_pair(dir.path(), TransportKind::Tcp).await;

    let per_side = 600usize;
    let payload = b"small-churn-payload";
    let want_hash = hash_bytes(payload);

    let send_side = |conn: transport::Connection, tag: &'static str| async move {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..per_side {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let c = conn.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let xfer = BulkTransfer {
                    header: BulkHeader {
                        transfer_id: TransferId(i as u64 + 1),
                        path: p(&format!("/{tag}/f{i}.bin")),
                        checkout_id: tag.into(),
                        want_hash,
                        encoding: BulkEncoding::Whole,
                        size: payload.len() as u64,
                    },
                    body: payload.to_vec(),
                };
                transport::write_bulk(&c, &xfer).await.unwrap();
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
    };

    let recv_side = |conn: transport::Connection| async move {
        for _ in 0..per_side {
            let (hdr, body) = transport::accept_bulk(&conn).await.unwrap();
            assert_eq!(body.len() as u64, hdr.size);
        }
    };

    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            send_side(client_conn.clone(), "c"),
            send_side(server_conn.clone(), "s"),
            recv_side(server_conn.clone()),
            recv_side(client_conn.clone()),
        );
    })
    .await
    .expect("bidirectional high-churn uni burst must not stall or hit TooManyStreams");
}
