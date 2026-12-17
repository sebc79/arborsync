use arborsync_core::hash::{ContentHash, DirNode, FileNode};
use arborsync_core::meta::FileMetadata;
use arborsync_core::path::{CanonicalPath, EntryName};
use arborsync_core::protocol::{
    BulkEncoding, BulkHeader, CheckoutRef, DirEntry, Envelope, FrameError, JournalPosition,
    LegacyOperationId, MAX_CONTROL_FRAME, OperationId, PROTOCOL_PREAMBLE, PROTOCOL_VERSION,
    ProtocolMessage, TransferFailure, TransferId, TransferOutcome, TransferResult, decode_bulk,
    decode_bulk_header, decode_control, encode_bulk, encode_bulk_chunks, encode_bulk_owned,
    encode_control, page_dir_list,
};
use arborsync_core::test_support::{name, p};

#[test]
fn preamble_is_ascii_arborsync_v4() {
    assert_eq!(PROTOCOL_PREAMBLE, b"arborsync-v4");
}

#[test]
fn encode_is_length_prefixed_envelope_version_4() {
    let msg = ProtocolMessage::Disconnect {
        reason: "bye".into(),
    };
    let frame = encode_control(&msg).unwrap();
    assert!(frame.len() >= 4);
    let len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    assert_eq!(len, frame.len() - 4);
    assert!(len <= MAX_CONTROL_FRAME);

    let (decoded, consumed) = decode_control(&frame).unwrap();
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded, msg);
}

#[test]
fn decode_rejects_truncated_and_oversized_frames() {
    assert!(decode_control(&[0, 0]).is_err());
    let mut huge = (MAX_CONTROL_FRAME as u32 + 1).to_be_bytes().to_vec();
    huge.extend(std::iter::repeat_n(0, 8));
    assert!(decode_control(&huge).is_err());
}

#[test]
fn file_announce_round_trips_through_the_frame() {
    let msg = ProtocolMessage::FileAnnounce {
        transfer_id: TransferId(7),
        checkout_id: "src".into(),
        path: p("/src/foo.rs"),
        new: FileMetadata::file(3, 0, 0o100644, ContentHash::from_bytes([9; 32])),
        basis: None,
    };
    let frame = encode_control(&msg).unwrap();
    let (decoded, _) = decode_control(&frame).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn transfer_result_variants_round_trip_through_the_frame() {
    let cases = [
        ProtocolMessage::TransferResult(TransferResult {
            id: TransferId(1),
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            outcome: TransferOutcome::Accepted(Some(FileNode::from_bytes([4; 32]))),
        }),
        ProtocolMessage::TransferResult(TransferResult {
            id: TransferId(2),
            checkout_id: "src".into(),
            path: p("/src/b.txt"),
            outcome: TransferOutcome::Rejected(Some(FileMetadata::file(
                5,
                10,
                0o100644,
                ContentHash::from_bytes([5; 32]),
            ))),
        }),
        ProtocolMessage::TransferResult(TransferResult {
            id: TransferId(3),
            checkout_id: "src".into(),
            path: p("/src/c.txt"),
            outcome: TransferOutcome::Failed(TransferFailure::SizeMismatch { got: 4, want: 8 }),
        }),
    ];
    for msg in cases {
        let frame = encode_control(&msg).unwrap();
        let (decoded, consumed) = decode_control(&frame).unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded, msg);
    }
}

fn wide_dir_entries(n: usize) -> Vec<DirEntry> {
    (0..n)
        .map(|i| DirEntry::File {
            name: name(&format!("f{i:05}")),
            node: FileNode::from_bytes([1; 32]),
        })
        .collect()
}

fn wide_dir_list(n: usize) -> ProtocolMessage {
    ProtocolMessage::DirListResponse {
        checkout_id: "src".into(),
        path: p("/src"),
        after: None,
        entries: wide_dir_entries(n),
        more: false,
    }
}

#[test]
fn dir_list_response_for_long_names_fits_a_control_frame() {
    let pad = "x".repeat(236);
    let all: Vec<DirEntry> = (0..4000)
        .map(|i| DirEntry::File {
            name: name(&format!("f{i:04}{pad}")),
            node: FileNode::from_bytes([1; 32]),
        })
        .collect();
    assert_eq!(
        encode_control(&ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: all.clone(),
            more: false,
        })
        .unwrap_err(),
        FrameError::TooLarge
    );
    let page = page_dir_list("src".into(), p("/src"), None, all);
    encode_control(&page).expect("first long-name page must fit");
    match page {
        ProtocolMessage::DirListResponse { more, entries, .. } => {
            assert!(more, "4000 long names must need another page");
            assert!(!entries.is_empty());
        }
        other => panic!("expected DirListResponse, got {other:?}"),
    }
}

#[test]
fn dir_list_response_for_a_wide_directory_fits_a_control_frame() {
    assert_eq!(
        encode_control(&wide_dir_list(50_000)).unwrap_err(),
        FrameError::TooLarge
    );

    let mut after = None;
    let mut seen = Vec::new();
    let all = wide_dir_entries(50_000);
    loop {
        let page = page_dir_list("src".into(), p("/src"), after.clone(), all.clone());
        let ProtocolMessage::DirListResponse {
            entries,
            more,
            after: echoed,
            ..
        } = page
        else {
            panic!("expected DirListResponse, got {page:?}");
        };
        assert_eq!(echoed, after);
        encode_control(&ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: echoed.clone(),
            entries: entries.clone(),
            more,
        })
        .expect("each DirList page must fit a control frame");
        assert!(!entries.is_empty());
        seen.extend(
            entries
                .iter()
                .map(|entry| entry.name().as_str().to_string()),
        );
        if !more {
            break;
        }
        after = Some(entries.last().unwrap().name().clone());
    }
    let expected: Vec<String> = all
        .iter()
        .map(|entry| entry.name().as_str().to_string())
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn dir_list_response_round_trips_each_child_brand() {
    let msg = ProtocolMessage::DirListResponse {
        checkout_id: "src".into(),
        path: p("/src"),
        after: None,
        entries: vec![
            DirEntry::File {
                name: name("foo.rs"),
                node: FileNode::from_bytes([1; 32]),
            },
            DirEntry::Directory {
                name: name("nested"),
                node: DirNode::from_bytes([2; 32]),
            },
            DirEntry::Symlink {
                name: name("link"),
                node: FileNode::from_bytes([3; 32]),
            },
        ],
        more: false,
    };
    let frame = encode_control(&msg).unwrap();
    let (decoded, _) = decode_control(&frame).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn wire_paths_and_names_are_parsed_not_trusted() {
    let bytes = bincode::serde::encode_to_vec("/src", bincode::config::standard()).unwrap();
    let (path, _): (CanonicalPath, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
    assert_eq!(path, p("/src"));

    for bad in ["//src", "/src/", "src", "/src/../etc"] {
        let bytes = bincode::serde::encode_to_vec(bad, bincode::config::standard()).unwrap();
        let decoded: Result<(CanonicalPath, usize), _> =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard());
        assert!(decoded.is_err(), "{bad}");
    }

    for bad in ["a/b", "", ".."] {
        let bytes = bincode::serde::encode_to_vec(bad, bincode::config::standard()).unwrap();
        let decoded: Result<(EntryName, usize), _> =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard());
        assert!(decoded.is_err(), "{bad}");
    }
}

#[test]
fn envelope_version_constant_is_four() {
    let env = Envelope {
        version: PROTOCOL_VERSION,
        msg: ProtocolMessage::Error {
            code: "x".into(),
            message: "y".into(),
        },
    };
    assert_eq!(env.version, 4);
}

#[test]
fn decode_reports_consumed_and_leaves_trailing_bytes() {
    let msg = ProtocolMessage::Disconnect { reason: "x".into() };
    let mut buf = encode_control(&msg).unwrap();
    buf.extend_from_slice(&[1, 2, 3]);
    let (decoded, consumed) = decode_control(&buf).unwrap();
    assert_eq!(decoded, msg);
    assert_eq!(consumed, buf.len() - 3);
}

#[test]
fn decode_rejects_trailing_bytes_inside_the_length_prefix() {
    let msg = ProtocolMessage::Disconnect { reason: "x".into() };
    let mut frame = encode_control(&msg).unwrap();
    let len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    frame.extend_from_slice(&[0xAA, 0xBB]);
    frame[0..4].copy_from_slice(&((len + 2) as u32).to_be_bytes());
    assert_eq!(
        decode_control(&frame).unwrap_err(),
        FrameError::TrailingBytes
    );
}

#[test]
fn decode_accepts_a_tight_control_frame() {
    let msg = ProtocolMessage::Error {
        code: "ok".into(),
        message: "tight".into(),
    };
    let frame = encode_control(&msg).unwrap();
    let (decoded, consumed) = decode_control(&frame).unwrap();
    assert_eq!(decoded, msg);
    assert_eq!(consumed, frame.len());
}

#[test]
fn decode_rejects_unsupported_envelope_version() {
    let env = Envelope {
        version: 5,
        msg: ProtocolMessage::Disconnect { reason: "x".into() },
    };
    let payload = bincode::serde::encode_to_vec(&env, bincode::config::standard()).unwrap();
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    assert_eq!(
        decode_control(&frame).unwrap_err(),
        FrameError::UnsupportedVersion(5)
    );
}

#[test]
fn decode_rejects_unknown_v5_variant_as_unsupported_version() {
    let mut payload = bincode::serde::encode_to_vec(5u16, bincode::config::standard()).unwrap();
    payload.extend(bincode::serde::encode_to_vec(25u32, bincode::config::standard()).unwrap());
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);

    assert_eq!(
        decode_control(&frame).unwrap_err(),
        FrameError::UnsupportedVersion(5)
    );
}

#[test]
fn v4_golden_frames_and_v2_v3_rejection() {
    // 1. Subscribe with CheckoutRef { id, central, op_generation, settled_op_seq, legacy_ops_settled }.
    let subscribe = ProtocolMessage::Subscribe {
        slave_id: "s1".into(),
        checkouts: vec![CheckoutRef {
            id: "c1".into(),
            central: p("/src"),
            op_generation: 7,
            settled_op_seq: 42,
            legacy_ops_settled: true,
        }],
    };
    let golden_subscribe: &[u8] = &[
        0, 0, 0, 17, // payload_len = 17
        4,  // PROTOCOL_VERSION = 4
        0,  // ProtocolMessage::Subscribe
        2, b's', b'1', // slave_id
        1,  // checkouts.len() = 1
        2, b'c', b'1', // checkout.id
        4, b'/', b's', b'r', b'c', // checkout.central
        7,  // op_generation = 7
        42, // settled_op_seq = 42
        1,  // legacy_ops_settled = true
    ];
    assert_eq!(encode_control(&subscribe).unwrap(), golden_subscribe);
    assert_eq!(
        decode_control(golden_subscribe).unwrap(),
        (subscribe, golden_subscribe.len())
    );

    // 2a. Delete with Option::Some(OperationId::Positioned(JournalPosition(7, 9))).
    let delete_pos = ProtocolMessage::Delete {
        transfer_id: TransferId(11),
        op_id: Some(OperationId::from_position(
            JournalPosition::new(7, 9).unwrap(),
        )),
        checkout_id: "c1".into(),
        path: p("/src/a"),
        basis: FileNode::from_bytes([0x11; 32]),
    };
    let mut golden_delete_pos = vec![
        0, 0, 0, 49, // payload_len = 49
        4,  // PROTOCOL_VERSION = 4
        8,  // ProtocolMessage::Delete
        11, // transfer_id = 11
        1,  // Option::Some
        0,  // OperationId::Positioned
        7, 9, // JournalPosition { generation: 7, seq: 9 }
        2, b'c', b'1', // checkout_id
        6, b'/', b's', b'r', b'c', b'/', b'a', // path
    ];
    golden_delete_pos.extend_from_slice(&[0x11; 32]);
    assert_eq!(encode_control(&delete_pos).unwrap(), golden_delete_pos);
    assert_eq!(
        decode_control(&golden_delete_pos).unwrap(),
        (delete_pos, golden_delete_pos.len())
    );

    // 2b. Delete with Option::Some(OperationId::Legacy([0xAB; 16])).
    let delete_legacy = ProtocolMessage::Delete {
        transfer_id: TransferId(11),
        op_id: Some(OperationId::legacy([0xAB; 16]).unwrap()),
        checkout_id: "c1".into(),
        path: p("/src/a"),
        basis: FileNode::from_bytes([0x11; 32]),
    };
    let mut golden_delete_legacy = vec![
        0, 0, 0, 63, // payload_len = 63
        4,  // PROTOCOL_VERSION = 4
        8,  // ProtocolMessage::Delete
        11, // transfer_id = 11
        1,  // Option::Some
        1,  // OperationId::Legacy
    ];
    golden_delete_legacy.extend_from_slice(&[0xAB; 16]);
    golden_delete_legacy.extend_from_slice(&[
        2, b'c', b'1', // checkout_id
        6, b'/', b's', b'r', b'c', b'/', b'a', // path
    ]);
    golden_delete_legacy.extend_from_slice(&[0x11; 32]);
    assert_eq!(
        encode_control(&delete_legacy).unwrap(),
        golden_delete_legacy
    );
    assert_eq!(
        decode_control(&golden_delete_legacy).unwrap(),
        (delete_legacy, golden_delete_legacy.len())
    );

    // 3. Rename with Option::Some(OperationId::Positioned(JournalPosition(7, 10))).
    let rename = ProtocolMessage::Rename {
        transfer_id: TransferId(12),
        op_id: Some(OperationId::from_position(
            JournalPosition::new(7, 10).unwrap(),
        )),
        checkout_id: "c1".into(),
        from: p("/src/a"),
        to: p("/src/b"),
        from_basis: FileNode::from_bytes([0x22; 32]),
        to_new: FileMetadata::directory(100, 0o040755),
    };
    let mut golden_rename = vec![
        0, 0, 0, 61, // payload_len = 61
        4,  // PROTOCOL_VERSION = 4
        9,  // ProtocolMessage::Rename
        12, // transfer_id = 12
        1,  // Option::Some
        0,  // OperationId::Positioned
        7, 10, // JournalPosition { generation: 7, seq: 10 }
        2, b'c', b'1', // checkout_id
        6, b'/', b's', b'r', b'c', b'/', b'a', // from
        6, b'/', b's', b'r', b'c', b'/', b'b', // to
    ];
    golden_rename.extend_from_slice(&[0x22; 32]);
    golden_rename.extend_from_slice(&[
        1,   // WireFileMetadata::Dir
        200, // zigzag(100i64) = 200
        251, 0xED, 0x41, // varint(0o040755u32 = 16877 = 0x41ED)
    ]);
    assert_eq!(encode_control(&rename).unwrap(), golden_rename);
    assert_eq!(
        decode_control(&golden_rename).unwrap(),
        (rename, golden_rename.len())
    );

    // 4. OpWatermark with legacy_ops_settled.
    let watermark = ProtocolMessage::OpWatermark {
        checkout_id: "c1".into(),
        generation: 7,
        settled_seq: 42,
        legacy_ops_settled: true,
    };
    let golden_watermark: &[u8] = &[
        0, 0, 0, 8, // payload_len = 8
        4, // PROTOCOL_VERSION = 4
        20, // ProtocolMessage::OpWatermark
        2, b'c', b'1', // checkout_id
        7,  // generation = 7
        42, // settled_seq = 42
        1,  // legacy_ops_settled = true
    ];
    assert_eq!(encode_control(&watermark).unwrap(), golden_watermark);
    assert_eq!(
        decode_control(golden_watermark).unwrap(),
        (watermark, golden_watermark.len())
    );

    // 5. Protocol v2 and v3 frames are rejected explicitly as UnsupportedVersion.
    let v2_subscribe_frame: &[u8] = &[
        0, 0, 0, 14, // payload_len = 14
        2,  // legacy PROTOCOL_VERSION = 2
        0,  // ProtocolMessage::Subscribe
        2, b's', b'1', // slave_id
        1,  // checkouts.len() = 1
        2, b'c', b'1', // checkout.id
        4, b'/', b's', b'r', b'c',
    ];
    assert_eq!(
        decode_control(v2_subscribe_frame).unwrap_err(),
        FrameError::UnsupportedVersion(2)
    );
    let v3_subscribe_frame: &[u8] = &[
        0, 0, 0, 16, // payload_len = 16
        3,  // legacy PROTOCOL_VERSION = 3
        0,  // ProtocolMessage::Subscribe
        2, b's', b'1', // slave_id
        1,  // checkouts.len() = 1
        2, b'c', b'1', // checkout.id
        4, b'/', b's', b'r', b'c', // checkout.central
        7,  // op_generation
        42, // settled_op_seq (v3 had no legacy_ops_settled)
    ];
    assert_eq!(
        decode_control(v3_subscribe_frame).unwrap_err(),
        FrameError::UnsupportedVersion(3)
    );

    // 6. Malformed zero JournalPosition or all-zero OperationId::Legacy MUST fail deserialization.
    let mut bad_zero_gen = golden_delete_pos.clone();
    bad_zero_gen[9] = 0; // generation = 0
    assert!(
        matches!(decode_control(&bad_zero_gen), Err(FrameError::Bincode(_))),
        "zero JournalPosition generation must fail wire deserialization"
    );

    let mut bad_zero_seq = golden_delete_pos.clone();
    bad_zero_seq[10] = 0; // seq = 0
    assert!(
        matches!(decode_control(&bad_zero_seq), Err(FrameError::Bincode(_))),
        "zero JournalPosition seq must fail wire deserialization"
    );

    let mut bad_zero_legacy = golden_delete_legacy.clone();
    bad_zero_legacy[9..25].fill(0); // Legacy([0; 16])
    assert!(
        matches!(decode_control(&bad_zero_legacy), Err(FrameError::Bincode(_))),
        "all-zero OperationId::Legacy must fail wire deserialization"
    );
}

#[test]
fn legacy_operation_id_rejects_zero_and_roundtrips_bytes() {
    assert_eq!(LegacyOperationId::from_bytes([0u8; 16]), None);
    assert_eq!(OperationId::legacy([0u8; 16]), None);

    // Direct bincode deserialization of all-zero [u8; 16] into LegacyOperationId MUST fail.
    let zero_encoded =
        bincode::serde::encode_to_vec([0u8; 16], bincode::config::standard()).unwrap();
    let zero_decoded: Result<(LegacyOperationId, usize), _> =
        bincode::serde::decode_from_slice(&zero_encoded, bincode::config::standard());
    assert!(zero_decoded.is_err());

    // Non-zero bytes round-trip verbatim (including endianness & single-bit patterns).
    for sample in [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ],
    ] {
        let id = LegacyOperationId::from_bytes(sample).expect("non-zero bytes must succeed");
        assert_eq!(id.to_bytes(), sample);

        let op_id = OperationId::legacy(sample).expect("OperationId::legacy must succeed");
        assert_eq!(op_id, OperationId::Legacy(id));
        assert_eq!(op_id.legacy_bytes(), Some(sample));
        assert_eq!(op_id.position(), None);

        let wire = bincode::serde::encode_to_vec(id, bincode::config::standard()).unwrap();
        assert_eq!(wire, sample);
        let (decoded, consumed): (LegacyOperationId, usize) =
            bincode::serde::decode_from_slice(&wire, bincode::config::standard()).unwrap();
        assert_eq!(consumed, 16);
        assert_eq!(decoded, id);
        assert_eq!(decoded.to_bytes(), sample);
    }
}

#[test]
fn bulk_frame_is_header_then_exact_size_bytes() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 5,
    };
    let frame = encode_bulk(&header, b"hello").unwrap();
    let (decoded, body, consumed) = decode_bulk(&frame).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(body, b"hello");
    assert_eq!(consumed, frame.len());
}

#[test]
fn encode_bulk_owned_matches_encode_bulk_bytes() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 5,
    };
    let from_slice = encode_bulk(&header, b"hello").unwrap();
    let from_owned = encode_bulk_owned(&header, b"hello".to_vec()).unwrap();
    assert_eq!(from_owned, from_slice);
}

#[test]
fn encode_bulk_rejects_a_body_that_does_not_match_size() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 5,
    };
    assert_eq!(
        encode_bulk(&header, b"hi").unwrap_err(),
        FrameError::BodySize { got: 2, want: 5 }
    );
}

#[test]
fn signature_request_for_an_80mib_basis_fits_a_control_frame() {
    use arborsync_core::meta::EntryKind;
    use arborsync_core::transfer::signature_request;

    let bytes = vec![b'B'; 80 << 20];
    let msg = signature_request(
        TransferId(1),
        "src",
        p("/src/big.bin"),
        ContentHash::from_bytes([2; 32]),
        EntryKind::File,
        Some(&bytes),
    );
    let frame = encode_control(&msg).expect("80 MiB basis must still yield a sendable frame");
    assert!(
        frame.len() - 4 <= MAX_CONTROL_FRAME,
        "frame {} exceeds cap",
        frame.len()
    );
}

#[test]
fn signature_request_for_a_10mib_basis_still_asks_for_a_delta() {
    use arborsync_core::meta::EntryKind;
    use arborsync_core::transfer::signature_request;

    let bytes = vec![0u8; 10 << 20];
    let msg = signature_request(
        TransferId(1),
        "src",
        p("/src/mid.bin"),
        ContentHash::from_bytes([3; 32]),
        EntryKind::File,
        Some(&bytes),
    );
    match &msg {
        ProtocolMessage::SignatureRequest { signature, .. } => {
            assert!(
                !signature.is_empty(),
                "a 10 MiB basis must keep a copia signature"
            );
        }
        other => panic!("expected SignatureRequest, got {other:?}"),
    }
    encode_control(&msg).expect("10 MiB signature must fit");
}

#[test]
fn decode_bulk_rejects_a_truncated_body() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 5,
    };
    let mut frame = encode_bulk(&header, b"hello").unwrap();
    frame.pop();
    assert_eq!(decode_bulk(&frame).unwrap_err(), FrameError::Truncated);
}

#[test]
fn decode_bulk_rejects_a_chunk_larger_than_the_cap() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 4,
    };
    let payload =
        bincode::serde::encode_to_vec(&header, bincode::config::standard()).expect("header");
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame.extend_from_slice(&((16 * 1024 * 1024 + 1) as u32).to_be_bytes());
    assert_eq!(decode_bulk(&frame).unwrap_err(), FrameError::BulkTooLarge);
}

#[test]
fn decode_bulk_accepts_a_logical_body_past_1_gib_when_the_chunk_is_short() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: (1024 * 1024 * 1024) + 1,
    };
    let payload =
        bincode::serde::encode_to_vec(&header, bincode::config::standard()).expect("header");
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame.extend_from_slice(&4u32.to_be_bytes());
    frame.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(decode_bulk(&frame).unwrap_err(), FrameError::Truncated);
}

#[test]
fn bulk_chunks_reassemble_to_the_original_bytes() {
    let body = b"abcdefghij";
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: body.len() as u64,
    };
    let frame = encode_bulk_chunks(&header, body, 4).unwrap();
    let (decoded, got, consumed) = decode_bulk(&frame).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(got, body);
    assert_eq!(consumed, frame.len());
    assert!(frame.len() > 4 + body.len());
}

#[test]
fn decode_bulk_header_rejects_trailing_bytes_inside_length_prefix() {
    let header = BulkHeader {
        transfer_id: TransferId(1),
        path: p("/src/hello.txt"),
        checkout_id: "src".into(),
        want_hash: ContentHash::from_bytes([7; 32]),
        encoding: BulkEncoding::Whole,
        size: 5,
    };
    let mut payload =
        bincode::serde::encode_to_vec(&header, bincode::config::standard()).expect("header");
    payload.extend_from_slice(&[0xDE, 0xAD]);
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    assert_eq!(
        decode_bulk_header(&frame).unwrap_err(),
        FrameError::TrailingBytes
    );
    assert_eq!(decode_bulk(&frame).unwrap_err(), FrameError::TrailingBytes);
}
