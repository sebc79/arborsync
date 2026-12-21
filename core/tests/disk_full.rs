use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use arborsync_core::cdc::{FastCdc, PartBuilder, encode_chunk_record};
use arborsync_core::config::{LoadedMaster, LoadedSlave};
use arborsync_core::control::SyncWaitResult;
use arborsync_core::disk::{DISK_RESERVE, available_bytes, is_out_of_space};
use arborsync_core::master::{Master, MasterError, Reply as MasterReply};
use arborsync_core::meta::hash_bytes;
use arborsync_core::path::RESERVED_TMP;
use arborsync_core::protocol::{
    BulkHeader, CommitOp, ProtocolMessage, TransferFailure, TransferId, TransferOutcome,
    TransferResult,
};
use arborsync_core::slave::{LinkState, Reply as SlaveReply, Slave, SlaveError, SlaveStep};
use arborsync_core::storage::RedbStorage;
use arborsync_core::test_support::io_faults::{FaultingBackend, IoFaults};
use arborsync_core::test_support::{
    ALICE, SyncSandbox, file_meta, p, slave_acl,
};
use arborsync_core::watch::LocalEvent;

const BOB: [u8; 32] = [0xB2; 32];

fn tmp_usage(root: &Path) -> (u64, usize) {
    let mut out = (0u64, 0usize);
    let mut stack = vec![root.join(RESERVED_TMP)];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if let Ok(md) = fs::symlink_metadata(&path) {
                if md.file_type().is_dir() {
                    stack.push(path);
                } else {
                    out.0 += md.len();
                    out.1 += 1;
                }
            }
        }
    }
    out
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = (seed as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for chunk in out.chunks_mut(8) {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

enum Packet {
    ToMaster([u8; 32], ProtocolMessage),
    ToSlave([u8; 32], ProtocolMessage),
    BulkToMaster([u8; 32], BulkHeader, Vec<u8>),
    BulkToSlave([u8; 32], BulkHeader, Vec<u8>),
}

type SlaveSlot = ([u8; 32], Slave, Vec<(String, PathBuf)>);
type SlaveSpec<'a> = (&'a str, [u8; 32], &'a [&'a str], &'a [(&'a str, &'a str)]);

struct MiniCluster {
    _sandbox: SyncSandbox,
    central_root: PathBuf,
    master: Master,
    slaves: Vec<SlaveSlot>,
    queue: VecDeque<Packet>,
    need_chunks_from_slave: usize,
    need_chunks_from_master: usize,
    no_space_to_slave: usize,
    hangups: usize,
}

impl MiniCluster {
    fn new(specs: &[SlaveSpec<'_>]) -> Self {
        let sandbox = SyncSandbox::new();
        let central_root = fs::canonicalize(sandbox.central_root()).unwrap();
        let acls = specs.iter().map(|(id, key, prefs, _)| slave_acl(id, *key, prefs)).collect();
        let m_cfg = sandbox.write_master_config(acls);
        let master = Master::open(LoadedMaster::load(&m_cfg).unwrap(), RedbStorage::in_memory().unwrap()).unwrap();
        let mut slaves = Vec::new();
        for (id, key, _, checkouts) in specs {
            let rows: Vec<_> = checkouts.iter().map(|(cid, central)| {
                let local = fs::canonicalize(sandbox.add_checkout(id, cid)).unwrap();
                ((*cid).to_string(), *central, local)
            }).collect();
            let refs: Vec<_> = rows.iter().map(|(cid, c, l)| (cid.as_str(), *c, l.as_path())).collect();
            let s_cfg = sandbox.write_slave_checkouts(id, &refs);
            let slave = Slave::open(LoadedSlave::load(&s_cfg).unwrap(), RedbStorage::in_memory().unwrap()).unwrap();
            let locals = rows.into_iter().map(|(cid, _, l)| (cid, l)).collect();
            slaves.push((*key, slave, locals));
        }
        Self {
            _sandbox: sandbox, central_root, master, slaves,
            queue: VecDeque::new(), need_chunks_from_slave: 0, need_chunks_from_master: 0,
            no_space_to_slave: 0, hangups: 0,
        }
    }

    fn connect_all(&mut self) {
        for (peer, slave, _) in &mut self.slaves {
            let sub = slave.subscribe();
            self.queue.push_back(Packet::ToMaster(*peer, sub));
        }
        self.pump();
    }

    fn slave(&self, peer: [u8; 32]) -> &Slave {
        &self.slaves.iter().find(|(p, _, _)| *p == peer).unwrap().1
    }

    fn slave_mut(&mut self, peer: [u8; 32]) -> &mut Slave {
        &mut self.slaves.iter_mut().find(|(p, _, _)| *p == peer).unwrap().1
    }

    fn local(&self, peer: [u8; 32], ck: &str) -> PathBuf {
        self.slaves.iter().find(|(p, _, _)| *p == peer).unwrap().2.iter().find(|(c, _)| c == ck).unwrap().1.clone()
    }

    fn write_central(&mut self, rel: &str, bytes: &[u8]) {
        let host = self.central_root.join(rel);
        if let Some(parent) = host.parent() { fs::create_dir_all(parent).unwrap(); }
        fs::write(&host, bytes).unwrap();
        let canon = p(&format!("/{rel}"));
        self.master.note_local(LocalEvent::Changed(canon)).unwrap();
        self.drain_master_outboxes();
    }

    fn write_slave(&mut self, peer: [u8; 32], ck: &str, rel: &str, bytes: &[u8]) {
        let local = self.local(peer, ck);
        let host = local.join(rel);
        if let Some(parent) = host.parent() { fs::create_dir_all(parent).unwrap(); }
        fs::write(&host, bytes).unwrap();
        let canon = p(&format!("/{ck}/{rel}"));
        let msgs = self.slave_mut(peer).note_local(ck, LocalEvent::Changed(canon)).unwrap();
        for m in msgs { self.queue.push_back(Packet::ToMaster(peer, m)); }
    }

    fn delete_slave(&mut self, peer: [u8; 32], ck: &str, rel: &str) {
        let host = self.local(peer, ck).join(rel);
        let _ = fs::remove_file(&host);
        let canon = p(&format!("/{ck}/{rel}"));
        let msgs = self.slave_mut(peer).note_local(ck, LocalEvent::Removed(canon)).unwrap();
        for m in msgs { self.queue.push_back(Packet::ToMaster(peer, m)); }
    }

    fn drain_master_outboxes(&mut self) {
        let peers: Vec<_> = self.slaves.iter().map(|(p, _, _)| *p).collect();
        for peer in peers {
            for msg in self.master.poll(peer) {
                self.queue.push_back(Packet::ToSlave(peer, msg));
            }
        }
    }

    fn poll_slave_disk_full(&mut self, peer: [u8; 32], at: Instant) {
        let steps = self.slave_mut(peer).poll_disk_full_at_for_test(at);
        for step in steps {
            if let SlaveStep::Reply(SlaveReply::Send(msgs)) = step {
                for m in msgs { self.queue.push_back(Packet::ToMaster(peer, m)); }
            }
        }
    }

    fn pump(&mut self) {
        let mut guard = 0usize;
        while let Some(pkt) = self.queue.pop_front() {
            guard += 1;
            assert!(guard < 50_000, "cluster pump did not settle");
            match pkt {
                Packet::ToMaster(peer, msg) => {
                    if matches!(msg, ProtocolMessage::NeedChunks { .. }) { self.need_chunks_from_slave += 1; }
                    match self.master.handle(peer, msg).unwrap() {
                        MasterReply::Send(out) => self.queue.push_back(Packet::ToSlave(peer, out)),
                        MasterReply::Bulk(xfer) => self.queue.push_back(Packet::BulkToSlave(peer, xfer.header, xfer.body)),
                        MasterReply::Quiet => {}
                        MasterReply::Hangup { .. } => self.hangups += 1,
                    }
                    self.drain_master_outboxes();
                }
                Packet::ToSlave(peer, msg) => {
                    if matches!(msg, ProtocolMessage::NeedChunks { .. }) { self.need_chunks_from_master += 1; }
                    if matches!(&msg, ProtocolMessage::TransferResult(TransferResult { outcome: TransferOutcome::Failed(TransferFailure::NoSpace), .. })) {
                        self.no_space_to_slave += 1;
                    }
                    let reply = self.slave_mut(peer).handle(msg).unwrap();
                    match reply {
                        SlaveReply::Send(msgs) => {
                            for m in msgs { self.queue.push_back(Packet::ToMaster(peer, m)); }
                        }
                        SlaveReply::Bulk(xfer) => self.queue.push_back(Packet::BulkToMaster(peer, xfer.header, xfer.body)),
                        SlaveReply::Hangup { .. } => self.hangups += 1,
                    }
                    let extra = self.slave_mut(peer).finish_crawl().unwrap();
                    for m in extra { self.queue.push_back(Packet::ToMaster(peer, m)); }
                }
                Packet::BulkToMaster(peer, hdr, body) => {
                    match self.master.apply_bulk(peer, hdr, &body).unwrap() {
                        MasterReply::Send(out) => self.queue.push_back(Packet::ToSlave(peer, out)),
                        MasterReply::Bulk(xfer) => self.queue.push_back(Packet::BulkToSlave(peer, xfer.header, xfer.body)),
                        MasterReply::Quiet => {}
                        MasterReply::Hangup { .. } => self.hangups += 1,
                    }
                    self.drain_master_outboxes();
                }
                Packet::BulkToSlave(peer, hdr, body) => {
                    match self.slave_mut(peer).apply_bulk(hdr, &body).unwrap() {
                        SlaveReply::Send(msgs) => {
                            for m in msgs { self.queue.push_back(Packet::ToMaster(peer, m)); }
                        }
                        SlaveReply::Bulk(xfer) => self.queue.push_back(Packet::BulkToMaster(peer, xfer.header, xfer.body)),
                        SlaveReply::Hangup { .. } => self.hangups += 1,
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: is_out_of_space classification
// ---------------------------------------------------------------------------
#[test]
fn test_1_is_out_of_space_classifies_enospc_edquot_and_rejects_other_io() {
    assert!(is_out_of_space(&io::Error::from_raw_os_error(libc::ENOSPC)));
    assert!(is_out_of_space(&io::Error::from_raw_os_error(libc::EDQUOT)));
    assert!(is_out_of_space(&io::Error::from(io::ErrorKind::StorageFull)));
    assert!(is_out_of_space(&io::Error::from(io::ErrorKind::QuotaExceeded)));
    assert!(!is_out_of_space(&io::Error::from_raw_os_error(libc::EIO)));
    assert!(!is_out_of_space(&io::Error::from_raw_os_error(libc::EACCES)));
    assert!(!is_out_of_space(&io::Error::from(io::ErrorKind::PermissionDenied)));
}

// ---------------------------------------------------------------------------
// Test 2: PartBuilder write / finalize ENOSPC leaves (0, 0) in .arborsync-tmp
// ---------------------------------------------------------------------------
#[test]
fn test_2_part_builder_enospc_on_write_and_finalize_leaves_tmp_empty() {
    let dir = tempfile::tempdir().unwrap();
    let faults = IoFaults::new();
    let data = pattern_bytes(256 * 1024, 7);
    let manifest = FastCdc::default().chunk_bytes(&data);

    // 2a. ENOSPC during write_chunk_records
    faults.fail_part_write_after(dir.path(), 32 * 1024);
    let mut part = PartBuilder::create(dir.path(), &manifest).unwrap().unwrap();
    let mut wire = Vec::new();
    let mut off = 0usize;
    for c in &manifest.chunks {
        encode_chunk_record(&mut wire, c.hash, &data[off..off + c.len as usize]);
        off += c.len as usize;
    }
    let err = part.write_chunk_records(&wire).unwrap_err();
    assert!(is_out_of_space(&err));
    drop(part);
    assert_eq!(tmp_usage(dir.path()), (0, 0), "tmp must be empty after write ENOSPC");

    // 2b. ENOSPC during finalize
    faults.clear_part_write(dir.path());
    faults.fail_part_finalize(dir.path(), true);
    let mut part = PartBuilder::create(dir.path(), &manifest).unwrap().unwrap();
    assert!(part.write_chunk_records(&wire).unwrap());
    let err = part.finalize().unwrap_err();
    assert!(is_out_of_space(&err));
    assert_eq!(tmp_usage(dir.path()), (0, 0), "tmp must be empty after finalize ENOSPC");
}

// ---------------------------------------------------------------------------
// Test 3: Slave disk fills during 50 MB download -> pauses, preserves live,
//         empty tmp, synced_seq held back, status shows disk_full, resumes cleanly
// ---------------------------------------------------------------------------
#[test]
fn test_3_slave_disk_fills_during_50mb_download_and_recovers() {
    let faults = IoFaults::new();
    let mut cluster = MiniCluster::new(&[(
        "dev-alice", ALICE, &["/src", "/docs"], &[("src", "/src"), ("docs", "/docs")],
    )]);
    cluster.connect_all();

    // Seed initial live version of big.bin so we prove live file stays unchanged.
    cluster.write_central("src/big.bin", b"original-live-content");
    cluster.pump();
    let alice_src = cluster.local(ALICE, "src");
    let alice_docs = cluster.local(ALICE, "docs");
    assert_eq!(fs::read(alice_src.join("big.bin")).unwrap(), b"original-live-content");
    let seq_before = cluster.slave(ALICE).synced_seq("src").unwrap();

    // Arm ENOSPC after 4 MiB written to alice/src/.arborsync-tmp/*.part and report low free bytes.
    let big_50mb = pattern_bytes(50 * 1024 * 1024, 42);
    faults.fail_part_write_after(&alice_src, 4 * 1024 * 1024);

    // Master commits 50 MB big.bin AND a file in /docs (different checkout).
    cluster.write_central("src/big.bin", &big_50mb);
    let seq_big = cluster.master.master_seq().unwrap();
    cluster.write_central("docs/other.txt", b"other-checkout-ok");
    cluster.pump();

    // Session stayed open; other checkout (/docs) carried on!
    assert_eq!(cluster.hangups, 0, "session must stay open on slave disk_full");
    assert_eq!(fs::read(alice_docs.join("other.txt")).unwrap(), b"other-checkout-ok");

    // Live file at big.bin is untouched, .arborsync-tmp is (0, 0), synced_seq didn't pass entry!
    assert_eq!(fs::read(alice_src.join("big.bin")).unwrap(), b"original-live-content");
    assert_eq!(tmp_usage(&alice_src), (0, 0), ".arborsync-tmp must be empty after failed download");
    assert!(
        cluster.slave(ALICE).synced_seq("src").unwrap() < seq_big,
        "synced_seq ({}) must not pass unapplied big.bin ({seq_big})",
        cluster.slave(ALICE).synced_seq("src").unwrap()
    );
    assert_eq!(cluster.slave(ALICE).synced_seq("src").unwrap(), seq_before);

    // Status reports disk_full and is_disk_full (SyncWaitResult::DiskFull -> exit 5).
    assert!(cluster.slave(ALICE).is_disk_full("src"));
    assert_eq!(SyncWaitResult::DiskFull.exit_code(), 5);
    let st = cluster.slave(ALICE).status_snapshot(LinkState { connected: true, parked: 0, sending: 0, work_depth: 0 });
    let src_st = st.checkouts.iter().find(|c| c.id == "src").unwrap();
    let df = src_st.disk_full.as_ref().expect("status must report disk_full");
    assert_eq!(df.needed_bytes, big_50mb.len() as u64);
    assert!(st.lines(5).iter().any(|l| l.contains("disk_full=")));

    // Uploads from /src STILL carry on while downloads on /src are paused!
    cluster.write_slave(ALICE, "src", "up.txt", b"upload-while-dl-paused");
    cluster.pump();
    assert_eq!(fs::read(cluster.central_root.join("src/up.txt")).unwrap(), b"upload-while-dl-paused");

    // Clear fault & poll_disk_full -> 50 MB download resumes and completes!
    faults.clear_part_write(&alice_src);
    cluster.poll_slave_disk_full(ALICE, Instant::now());
    cluster.pump();

    assert!(!cluster.slave(ALICE).is_disk_full("src"));
    assert_eq!(fs::read(alice_src.join("big.bin")).unwrap(), big_50mb);
    assert_eq!(tmp_usage(&alice_src), (0, 0));
    assert!(cluster.slave(ALICE).synced_seq("src").unwrap() >= seq_big);
}

// ---------------------------------------------------------------------------
// Test 4: Free space below size + DISK_RESERVE -> no .part and no NeedChunks
// ---------------------------------------------------------------------------
#[test]
fn test_4_below_disk_reserve_skips_part_creation_and_need_chunks() {
    let faults = IoFaults::new();
    let mut cluster = MiniCluster::new(&[("dev-alice", ALICE, &["/src"], &[("src", "/src")])]);
    cluster.connect_all();
    let alice_src = cluster.local(ALICE, "src");

    let payload = pattern_bytes(1024 * 1024, 9);
    // Free space = DISK_RESERVE + 512 KiB < payload (1 MiB) + DISK_RESERVE.
    faults.set_free_bytes(&alice_src, DISK_RESERVE + 512 * 1024);
    cluster.need_chunks_from_slave = 0;

    cluster.write_central("src/need_space.bin", &payload);
    cluster.pump();

    assert_eq!(cluster.need_chunks_from_slave, 0, "must not send NeedChunks when below reserve");
    assert_eq!(tmp_usage(&alice_src), (0, 0), "must not create .part when below reserve");
    assert!(cluster.slave(ALICE).is_disk_full("src"));
    assert!(!alice_src.join("need_space.bin").exists());

    // Also test central side: free space below size + DISK_RESERVE rejects BlobOffer with no NeedChunks.
    faults.clear_free_bytes(&alice_src);
    cluster.poll_slave_disk_full(ALICE, Instant::now());
    cluster.pump();
    assert_eq!(fs::read(alice_src.join("need_space.bin")).unwrap(), payload);

    faults.set_free_bytes(&cluster.central_root, DISK_RESERVE + 512 * 1024);
    cluster.need_chunks_from_master = 0;
    cluster.no_space_to_slave = 0;
    cluster.write_slave(ALICE, "src", "up_big.bin", &pattern_bytes(1024 * 1024, 11));
    cluster.pump();

    assert_eq!(cluster.need_chunks_from_master, 0, "master must not send NeedChunks below reserve");
    assert_eq!(cluster.no_space_to_slave, 1, "master must reply TransferFailure::NoSpace");
    assert_eq!(tmp_usage(&cluster.central_root), (0, 0), "master must not create .part below reserve");
    assert!(cluster.master.status_snapshot().disk_full.is_some());
}

// ---------------------------------------------------------------------------
// Test 5: Central disk fills during upload from Alice -> NoSpace, path stays dirty,
//         central index & tmp unchanged, Bob receives other changes, resumes cleanly
// ---------------------------------------------------------------------------
#[test]
fn test_5_central_disk_fills_during_upload_bob_continues_and_alice_recovers() {
    let faults = IoFaults::new();
    let mut cluster = MiniCluster::new(&[
        ("dev-alice", ALICE, &["/src"], &[("src", "/src")]),
        ("dev-bob", BOB, &["/src"], &[("src", "/src")]),
    ]);
    cluster.connect_all();

    // Seed baseline file so Bob can delete it while central is disk_full.
    cluster.write_slave(BOB, "src", "doomed.txt", b"delete-me-while-full");
    cluster.pump();
    assert_eq!(fs::read(cluster.local(ALICE, "src").join("doomed.txt")).unwrap(), b"delete-me-while-full");

    // Central fills mid-upload of Alice's 512 KiB file!
    let upload = pattern_bytes(512 * 1024, 55);
    faults.fail_part_write_after(&cluster.central_root, 64 * 1024);
    faults.set_free_bytes(&cluster.central_root, DISK_RESERVE / 2);

    cluster.write_slave(ALICE, "src", "alice_big.bin", &upload);
    cluster.pump();

    assert_eq!(cluster.hangups, 0, "no session may close when central is full");
    assert!(cluster.no_space_to_slave >= 1, "Alice must receive TransferFailure::NoSpace");
    assert_eq!(tmp_usage(&cluster.central_root), (0, 0), "central .arborsync-tmp must be empty");
    assert!(cluster.master.meta(&p("/src/alice_big.bin")).unwrap().is_none(), "central index must not record failed upload");
    assert!(cluster.master.status_snapshot().disk_full.is_some());

    // Alice's checkout is in central_disk_full and keeps path dirty!
    let alice_st = cluster.slave(ALICE).status_snapshot(LinkState { connected: true, parked: 0, sending: 0, work_depth: 0 });
    assert!(alice_st.checkouts[0].central_disk_full.is_some());
    assert!(alice_st.checkouts[0].dirty >= 1, "failed upload path must remain dirty");

    // While central is disk_full, Bob deletes doomed.txt AND creates an empty file (needs no new content) -> accepted!
    cluster.delete_slave(BOB, "src", "doomed.txt");
    cluster.write_slave(BOB, "src", "empty.txt", b"");
    cluster.pump();
    assert!(!cluster.central_root.join("src/doomed.txt").exists());
    assert!(cluster.central_root.join("src/empty.txt").exists());
    assert!(!cluster.local(ALICE, "src").join("doomed.txt").exists());
    assert!(cluster.local(ALICE, "src").join("empty.txt").exists());

    // Free space on central; master poll clears disk_full; Alice backoff retry lands upload on central & Bob!
    faults.clear_part_write(&cluster.central_root);
    faults.clear_free_bytes(&cluster.central_root);
    cluster.master.poll_disk_full();
    assert!(cluster.master.status_snapshot().disk_full.is_none());

    // Advance virtual clock by 6s (past initial 5s backoff) and poll Alice.
    cluster.poll_slave_disk_full(ALICE, Instant::now() + Duration::from_secs(6));
    cluster.pump();

    assert_eq!(fs::read(cluster.central_root.join("src/alice_big.bin")).unwrap(), upload);
    assert_eq!(fs::read(cluster.local(BOB, "src").join("alice_big.bin")).unwrap(), upload);
    assert_eq!(tmp_usage(&cluster.central_root), (0, 0));
    assert!(!cluster.slave(ALICE).is_disk_full("src"));
}

// ---------------------------------------------------------------------------
// Test 6: Central disk fills in the middle of a 5-op commit -> rolls back,
//         writes no index rows / seq, then all 5 ops land on central and Bob!
// ---------------------------------------------------------------------------
#[test]
fn test_6_central_disk_fills_mid_5_op_commit_and_all_5_land_after_recovery() {
    let faults = IoFaults::new();
    let mut cluster = MiniCluster::new(&[
        ("dev-alice", ALICE, &["/src"], &[("src", "/src")]),
        ("dev-bob", BOB, &["/src"], &[("src", "/src")]),
    ]);
    cluster.connect_all();

    let seq_before = cluster.master.master_seq().unwrap();
    // Prepare 5 files (empty or staged via BlobOffer) and commit all 5 in ONE multi-op Commit.
    let files: Vec<(String, Vec<u8>)> = (1..=5)
        .map(|i| (format!("/src/op{i}.txt"), format!("payload-op-{i}").into_bytes()))
        .collect();
    // Stage all 5 blobs on master first via normal BlobOffer + bulk.
    for (path_s, bytes) in &files {
        let m = FastCdc::default().chunk_bytes(bytes);
        let offer = ProtocolMessage::BlobOffer {
            content_hash: m.content_hash, size: m.size, chunks: m.chunks, hint_path: Some(p(path_s)),
        };
        let reply = cluster.master.handle(ALICE, offer).unwrap();
        if let MasterReply::Send(ProtocolMessage::NeedChunks { content_hash, missing }) = reply {
            let xfer = arborsync_core::transfer::fulfill_bytes(content_hash, bytes, &missing).unwrap();
            assert!(matches!(
                cluster.master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap(),
                MasterReply::Send(ProtocolMessage::BlobReady { .. })
            ));
        }
    }

    // Also place the 5 files locally on Alice so after NoSpace re-marks them dirty, Alice uploads them!
    let alice_src = cluster.local(ALICE, "src");
    for i in 1..=5 {
        fs::write(alice_src.join(format!("op{i}.txt")), format!("payload-op-{i}")).unwrap();
    }

    // Fail apply::mutate on the 3rd op of the 5-op commit!
    faults.fail_apply_after_ops(&cluster.central_root, 2);
    faults.set_free_bytes(&cluster.central_root, DISK_RESERVE / 2);

    let ops: Vec<CommitOp> = files.iter().map(|(path_s, bytes)| CommitOp {
        path: p(path_s), base_seq: None, base: None, new: Some(file_meta(bytes)),
    }).collect();
    let commit = ProtocolMessage::Commit { transfer_id: TransferId(99), checkout_id: "src".into(), ops: ops.clone() };
    let reply = cluster.master.handle(ALICE, commit).unwrap();
    assert!(matches!(
        reply,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::NoSpace), ..
        }))
    ), "expected NoSpace reply, got {reply:?}");

    // Central wrote NO index rows, consumed NO seq, rolled back partial disk ops, and left tmp empty!
    assert_eq!(cluster.master.master_seq().unwrap(), seq_before, "master_seq must not advance");
    assert_eq!(tmp_usage(&cluster.central_root), (0, 0));
    for (path_s, _) in &files {
        assert!(cluster.master.meta(&p(path_s)).unwrap().is_none(), "{path_s} must not be indexed");
        assert!(!cluster.central_root.join(path_s.trim_start_matches('/')).exists(), "partial op {path_s} must be rolled back");
    }

    // Clear fault -> master recovers -> re-send the 5-op commit (and/or let Alice upload) -> all 5 land on central & Bob!
    faults.clear_apply(&cluster.central_root);
    faults.clear_free_bytes(&cluster.central_root);
    cluster.master.poll_disk_full();
    assert!(cluster.master.status_snapshot().disk_full.is_none());

    // Deliver the 5 files via Alice's local observation (simulating retry after dirty re-mark) and verify all 5 land on central + Bob.
    for i in 1..=5 {
        let msgs = cluster.slave_mut(ALICE).note_local("src", LocalEvent::Changed(p(&format!("/src/op{i}.txt")))).unwrap();
        for m in msgs { cluster.queue.push_back(Packet::ToMaster(ALICE, m)); }
    }
    cluster.pump();

    for i in 1..=5 {
        let expected = format!("payload-op-{i}").into_bytes();
        assert_eq!(fs::read(cluster.central_root.join(format!("src/op{i}.txt"))).unwrap(), expected);
        assert_eq!(fs::read(cluster.local(BOB, "src").join(format!("op{i}.txt"))).unwrap(), expected);
    }
    assert_eq!(tmp_usage(&cluster.central_root), (0, 0));
}

// ---------------------------------------------------------------------------
// Test 7 (Core): FaultingBackend triggers StorageFailed on redb writes for
//                both Slave and Master, and reopening recovers cleanly
// ---------------------------------------------------------------------------
#[test]
fn test_7_core_redb_io_failure_bubbles_storage_failed_on_slave_and_master() {
    let sandbox = SyncSandbox::new();
    let local = fs::canonicalize(sandbox.add_checkout("dev-alice", "src")).unwrap();
    let s_cfg = sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &local)]);
    let (backend, fail_flag) = FaultingBackend::in_memory();
    let store = RedbStorage::open_with_backend(backend).unwrap();
    let mut slave = Slave::open(LoadedSlave::load(&s_cfg).unwrap(), store).unwrap();

    fs::write(local.join("important.txt"), b"must-not-lose").unwrap();
    fail_flag.store(true, Ordering::SeqCst);
    let err = slave.note_local("src", LocalEvent::Changed(p("/src/important.txt"))).unwrap_err();
    assert!(
        matches!(err, SlaveError::StorageFailed(_)),
        "expected SlaveError::StorageFailed, got {err:?}"
    );
    drop(slave);

    // Master with FaultingBackend
    let m_cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let (m_backend, m_fail) = FaultingBackend::in_memory();
    let m_store = RedbStorage::open_with_backend(m_backend).unwrap();
    let mut master = Master::open(LoadedMaster::load(&m_cfg).unwrap(), m_store).unwrap();
    fs::create_dir_all(sandbox.central_root().join("src")).unwrap();
    fs::write(sandbox.central_root().join("src/m.txt"), b"master-edit").unwrap();
    m_fail.store(true, Ordering::SeqCst);
    let err = master.note_local(LocalEvent::Changed(p("/src/m.txt"))).unwrap_err();
    assert!(
        matches!(err, MasterError::StorageFailed(_)),
        "expected MasterError::StorageFailed, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Extra invariant check: conflict sidecar ENOSPC preserves local live edit!
// ---------------------------------------------------------------------------
#[test]
fn conflict_sidecar_enospc_preserves_live_edit_and_pauses_checkout() {
    let faults = IoFaults::new();
    let mut cluster = MiniCluster::new(&[("dev-alice", ALICE, &["/src"], &[("src", "/src")])]);
    cluster.connect_all();
    let alice_src = cluster.local(ALICE, "src");

    cluster.write_central("src/doc.txt", b"v1-base");
    cluster.pump();

    // Edit locally WITHOUT notifying slave yet, while master writes conflicting v2 (empty -> no download needed).
    fs::write(alice_src.join("doc.txt"), b"precious-local-edit").unwrap();
    faults.set_free_bytes(&alice_src, DISK_RESERVE / 2);

    cluster.write_central("src/doc.txt", b"");
    cluster.pump();

    // Live edit MUST be preserved untouched!
    assert_eq!(fs::read(alice_src.join("doc.txt")).unwrap(), b"precious-local-edit");
    assert!(cluster.slave(ALICE).is_disk_full("src"));
    assert_eq!(tmp_usage(&alice_src), (0, 0));

    // Free space -> recovery applies master v2 AND saves local edit to .arborsync-conflicts/!
    faults.clear_free_bytes(&alice_src);
    cluster.poll_slave_disk_full(ALICE, Instant::now());
    cluster.pump();

    assert_eq!(fs::read(alice_src.join("doc.txt")).unwrap(), b"");
    assert_eq!(cluster.slave(ALICE).checkout_conflicts("src"), 1);
    let sidecar = arborsync_core::path::conflict_sidecar_path(
        &alice_src, &p("/src/doc.txt"), &hash_bytes(b"precious-local-edit"),
    );
    assert_eq!(fs::read(&sidecar).unwrap(), b"precious-local-edit");
}

// ---------------------------------------------------------------------------
// Test 8: Real small filesystem test (opt-in via ARBORSYNC_TEST_SMALL_FS)
// ---------------------------------------------------------------------------
#[test]
#[ignore = "requires ARBORSYNC_TEST_SMALL_FS pointing to a mounted, small, empty directory"]
fn test_8_real_small_filesystem_slave_download() {
    let small_root = PathBuf::from(
        std::env::var("ARBORSYNC_TEST_SMALL_FS")
            .expect("set ARBORSYNC_TEST_SMALL_FS to a mounted, small, empty directory"),
    );
    assert!(small_root.is_dir(), "{} is not a directory", small_root.display());
    assert!(fs::read_dir(&small_root).unwrap().next().is_none(), "{} must be empty", small_root.display());

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(rd) = fs::read_dir(&self.0) {
                for e in rd.flatten() {
                    let p = e.path();
                    let _ = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
                }
            }
        }
    }
    let _cleanup = Cleanup(small_root.clone());

    let ck_dir = small_root.join("checkout");
    let filler = small_root.join("filler.bin");
    fs::create_dir_all(&ck_dir).unwrap();

    // Fill the small mount until available space is < DISK_RESERVE + 1 MiB.
    let avail = available_bytes(&small_root).unwrap();
    let payload = pattern_bytes(2 * 1024 * 1024, 88);
    let target_free = DISK_RESERVE.saturating_sub(4 * 1024 * 1024);
    if avail > target_free {
        let fill_len = avail - target_free;
        let f = fs::File::create(&filler).unwrap();
        let block = vec![0xAAu8; 1024 * 1024];
        let mut written = 0u64;
        use std::io::Write;
        let mut w = io::BufWriter::new(f);
        while written < fill_len {
            let take = ((fill_len - written) as usize).min(block.len());
            if w.write_all(&block[..take]).is_err() { break; }
            written += take as u64;
        }
        let _ = w.flush();
    }

    let sandbox = SyncSandbox::new();
    let central_root = fs::canonicalize(sandbox.central_root()).unwrap();
    let m_cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let mut master = Master::open(LoadedMaster::load(&m_cfg).unwrap(), RedbStorage::in_memory().unwrap()).unwrap();
    let s_cfg = sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &ck_dir)]);
    let mut slave = Slave::open(LoadedSlave::load(&s_cfg).unwrap(), RedbStorage::in_memory().unwrap()).unwrap();

    let pump = |master: &mut Master, slave: &mut Slave, mut to_slave: Vec<ProtocolMessage>| {
        let mut to_master = Vec::new();
        for _ in 0..1000 {
            if to_slave.is_empty() && to_master.is_empty() { break; }
            while let Some(msg) = to_slave.pop() {
                match slave.handle(msg).unwrap() {
                    SlaveReply::Send(ms) => to_master.extend(ms),
                    SlaveReply::Bulk(b) => {
                        if let MasterReply::Send(m) = master.apply_bulk(ALICE, b.header, &b.body).unwrap() { to_slave.push(m); }
                    }
                    SlaveReply::Hangup { reason } => panic!("unexpected slave hangup: {reason}"),
                }
            }
            while let Some(msg) = to_master.pop() {
                match master.handle(ALICE, msg).unwrap() {
                    MasterReply::Send(m) => to_slave.push(m),
                    MasterReply::Bulk(b) => {
                        if let SlaveReply::Send(ms) = slave.apply_bulk(b.header, &b.body).unwrap() { to_master.extend(ms); }
                    }
                    MasterReply::Quiet => {}
                    MasterReply::Hangup { reason, .. } => panic!("unexpected master hangup: {reason}"),
                }
                to_slave.extend(master.poll(ALICE));
            }
        }
    };

    // Subscribe and complete initial catchup
    let sub = slave.subscribe();
    let MasterReply::Send(ack) = master.handle(ALICE, sub).unwrap() else { panic!("expected SubscribeAck") };
    pump(&mut master, &mut slave, vec![ack]);

    // Seed payload on master & push ChangesAvailable
    fs::create_dir_all(central_root.join("src")).unwrap();
    fs::write(central_root.join("src/real_big.bin"), &payload).unwrap();
    master.note_local(LocalEvent::Changed(p("/src/real_big.bin"))).unwrap();
    let seq_big = master.master_seq().unwrap();

    let init = master.poll(ALICE);
    pump(&mut master, &mut slave, init);

    assert!(slave.is_disk_full("src"), "real small FS must trigger disk_full");
    assert_eq!(tmp_usage(&ck_dir), (0, 0), "real small FS .arborsync-tmp must be empty");
    assert!(!ck_dir.join("real_big.bin").exists());
    assert!(slave.synced_seq("src").unwrap() < seq_big);

    // Remove filler if we created one and verify recovery when enough free space exists!
    let _ = fs::remove_file(&filler);
    if available_bytes(&ck_dir).unwrap() >= payload.len() as u64 + DISK_RESERVE {
        let mut resume_msgs = Vec::new();
        for step in slave.poll_disk_full() {
            if let SlaveStep::Reply(SlaveReply::Send(ms)) = step { resume_msgs.extend(ms); }
        }
        for m in resume_msgs {
            if let MasterReply::Send(r) = master.handle(ALICE, m).unwrap() {
                pump(&mut master, &mut slave, vec![r]);
            }
        }
        assert!(!slave.is_disk_full("src"));
        assert_eq!(fs::read(ck_dir.join("real_big.bin")).unwrap(), payload);
        assert_eq!(tmp_usage(&ck_dir), (0, 0));
    }
}
