use std::time::Instant;

use arborsync_core::cdc::FastCdc;
use arborsync_core::hash::ContentHash;
use arborsync_core::master::{Master, Reply};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::path::CanonicalPath;
use arborsync_core::protocol::{ProtocolMessage, TransferId, TransferOutcome, TransferResult};
use arborsync_core::storage::CheckoutId;
use arborsync_core::test_support::{self, ALICE, MTIME, SyncSandbox, slave_acl};
use arborsync_core::transfer::fulfill_bytes;
use arborsync_core::{LoadedMaster, RedbStorage};

fn sizes() -> Vec<usize> {
    match std::env::var("ARBORSYNC_APPLY_NS") {
        Ok(raw) => raw
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .collect(),
        Err(_) => vec![100, 250, 500],
    }
}

fn subscribe() -> ProtocolMessage {
    test_support::subscribe("dev-alice", &[("src", "/src")])
}

fn open_master(sandbox: &SyncSandbox) -> Master {
    let cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let store = RedbStorage::open(&sandbox.master_db()).unwrap();
    Master::open(cfg, store).unwrap()
}

fn apply_one(master: &mut Master, path: CanonicalPath, body: &[u8]) {
    let hash = hash_bytes(body);
    let manifest = FastCdc::default().chunk_bytes(body);
    let offer_reply = master
        .handle(
            ALICE,
            ProtocolMessage::BlobOffer {
                content_hash: manifest.content_hash,
                size: manifest.size,
                chunks: manifest.chunks,
                hint_path: Some(path.clone()),
            },
        )
        .unwrap();
    if let Reply::Send(ProtocolMessage::NeedChunks {
        content_hash,
        missing,
    }) = offer_reply
    {
        let xfer = fulfill_bytes(content_hash, body, &missing).unwrap();
        let ready = master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap();
        assert!(matches!(ready, Reply::Send(ProtocolMessage::BlobReady { .. })));
    }
    let new = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                transfer_id: TransferId::NONE,
                checkout_id: "src".into(),
                path,
                new: new.clone(),
                basis: None,
                basis_meta: None,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(node),
            ..
        })) => {
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected TransferResult(Accepted), got {other:?}"),
    }
}

fn measure_shape(shape: &str, n: usize, path_at: impl Fn(usize) -> CanonicalPath) {
    let sandbox = SyncSandbox::new();
    let mut master = open_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();

    let body = b"x";
    let mid = n / 2;
    let first = Instant::now();
    for i in 0..mid {
        apply_one(&mut master, path_at(i), body);
    }
    let first_ms = first.elapsed().as_millis();
    let second = Instant::now();
    for i in mid..n {
        apply_one(&mut master, path_at(i), body);
    }
    let second_ms = second.elapsed().as_millis();
    let apply_ms = first_ms + second_ms;
    println!(
        "shape={shape} n={n} apply_ms={apply_ms} first_half_ms={first_ms} second_half_ms={second_ms} us_per_file={} second_us_per_file={}",
        (apply_ms * 1000) / n.max(1) as u128,
        (second_ms * 1000) / (n - mid).max(1) as u128
    );
}

fn measure_range_scan(n: usize) {
    let sandbox = SyncSandbox::new();
    let store = RedbStorage::open(&sandbox.master_db()).unwrap();
    let ck = CheckoutId::master();
    let meta = FileMetadata::file(1, MTIME, 0o100644, ContentHash::from_bytes([1; 32]));
    store
        .write_batch(|batch| {
            for i in 0..n {
                let path = CanonicalPath::parse(&format!("/src/f{i:05}")).unwrap();
                batch.put_meta(&ck, &path, &meta)?;
            }
            Ok(())
        })
        .unwrap();

    let once = Instant::now();
    let under_src = store
        .range_meta(&ck, &CanonicalPath::parse("/src").unwrap())
        .unwrap();
    let src_ms = once.elapsed().as_millis();
    let root = Instant::now();
    let under_root = store
        .range_meta(&ck, &CanonicalPath::parse("/").unwrap())
        .unwrap();
    let root_ms = root.elapsed().as_millis();
    assert_eq!(under_src.len(), n);
    assert_eq!(under_root.len(), n);
    println!("shape=range_meta n={n} src_ms={src_ms} root_ms={root_ms}");
}

fn measure_early_prefix_vs_later_siblings(later: usize) {
    let sandbox = SyncSandbox::new();
    let store = RedbStorage::open(&sandbox.master_db()).unwrap();
    let ck = CheckoutId::master();
    let meta = FileMetadata::file(1, MTIME, 0o100644, ContentHash::from_bytes([1; 32]));
    let early_a = CanonicalPath::parse("/aaa/d00/f00.txt").unwrap();
    let early_b = CanonicalPath::parse("/aaa/d00/f01.txt").unwrap();
    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &early_a, &meta)?;
            batch.put_meta(&ck, &early_b, &meta)?;
            for i in 0..later {
                let path = CanonicalPath::parse(&format!("/zzz/f{i:05}")).unwrap();
                batch.put_meta(&ck, &path, &meta)?;
            }
            Ok(())
        })
        .unwrap();

    let prefix = CanonicalPath::parse("/aaa/d00").unwrap();
    let started = Instant::now();
    let under = store.range_meta(&ck, &prefix).unwrap();
    let ms = started.elapsed().as_millis();
    assert_eq!(
        under
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["/aaa/d00/f00.txt", "/aaa/d00/f01.txt"]
    );
    println!(
        "shape=early_prefix later={later} ms={ms} hits={}",
        under.len()
    );
}

#[test]
#[ignore]
fn apply_scale_slave_to_master() {
    for n in sizes() {
        measure_shape("flat", n, |i| {
            CanonicalPath::parse(&format!("/src/f{i:05}")).unwrap()
        });
        measure_shape("nested50", n, |i| {
            let dir = i / 50;
            CanonicalPath::parse(&format!("/src/d{dir:03}/f{i:05}")).unwrap()
        });
        measure_range_scan(n);
    }
    measure_after_seed(2000, 200);
    measure_early_prefix_vs_later_siblings(20_000);
}

#[test]
#[ignore]
fn range_meta_early_prefix_scale() {
    measure_early_prefix_vs_later_siblings(20_000);
}

fn measure_after_seed(seed: usize, n: usize) {
    let sandbox = SyncSandbox::new();
    let mut master = open_master(&sandbox);
    master.handle(ALICE, subscribe()).unwrap();
    let body = b"x";
    for i in 0..seed {
        apply_one(
            &mut master,
            CanonicalPath::parse(&format!("/src/s{i:05}")).unwrap(),
            body,
        );
    }
    let started = Instant::now();
    for i in 0..n {
        apply_one(
            &mut master,
            CanonicalPath::parse(&format!("/src/n{i:05}")).unwrap(),
            body,
        );
    }
    let apply_ms = started.elapsed().as_millis();
    println!(
        "shape=after_seed seed={seed} n={n} apply_ms={apply_ms} us_per_file={}",
        (apply_ms * 1000) / n.max(1) as u128
    );
}
