//! Dedicated integration tests for master seq monotonicity, tombstones,
//! seq-only CAS and three-way merge, `CHANGE_LOG` prefix pagination,
//! tombstone GC horizon truncation, and `--safe` preview/plan mode.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use arborsync_core::LoadedSlave;
use arborsync_core::config::CheckoutConfig;
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{Master, Reply as MasterReply};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::path::CanonicalPath;
use arborsync_core::plan::PlanAction;
use arborsync_core::protocol::{
    CHANGES_PAGE_MAX_BYTES, ChangeEntry, ChangeKind, CommitOp, ProtocolMessage, TransferFailure,
    TransferId, TransferOutcome, TransferResult,
};
use arborsync_core::slave::Slave;
use arborsync_core::storage::{CheckoutId, LastSyncedRow, RedbStorage, TOMBSTONE_MAX_AGE_SECS};
use arborsync_core::test_support::{
    ALICE, BACKUP, MASTER_PIN, MemoryContent, SyncSandbox, TestMaster, TestSlave, commit_delete,
    file_meta, p, slave_acl, two_slave_master,
};
use arborsync_core::LoadedMaster;
use redb::{Database, ReadableTableMetadata, TableDefinition};

const TOMBSTONES_TBL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones");
const TOMBSTONES_BY_SEQ_TBL: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("tombstones_by_seq");
const CHANGE_LOG_TBL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("change_log");
const META_TBL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const SLAVE_SYNCED_SEQ_TBL: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("slave_synced_seq");

#[allow(clippy::too_many_arguments)]
fn commit_file_with(
    master: &mut TestMaster,
    peer: [u8; 32],
    checkout_id: &str,
    path: &str,
    bytes: &[u8],
    base: Option<FileMetadata>,
    base_seq: Option<u64>,
) -> (TransferOutcome, u64) {
    master.offer(bytes);
    let msg = ProtocolMessage::commit_put(
        TransferId(1),
        checkout_id,
        p(path),
        base_seq,
        base,
        file_meta(bytes),
    );
    match master.handle(peer, msg).unwrap() {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome,
            master_seq,
            ..
        })) => (outcome, master_seq),
        other => panic!("expected TransferResult, got {other:?}"),
    }
}

fn get_changes(
    master: &mut TestMaster,
    peer: [u8; 32],
    checkout_id: &str,
    since_seq: u64,
    max_bytes: u32,
) -> (Vec<ChangeEntry>, u64, u64, bool) {
    match master
        .handle(
            peer,
            ProtocolMessage::GetChanges {
                checkout_id: checkout_id.into(),
                since_seq,
                after_path: None,
                max_bytes,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::ChangesResponse {
            entries,
            next_seq,
            master_seq,
            truncated,
            ..
        }) => (entries, next_seq, master_seq, truncated),
        other => panic!("expected ChangesResponse, got {other:?}"),
    }
}

fn disk_file_meta(host: &Path) -> FileMetadata {
    let bytes = fs::read(host).unwrap();
    let st = fs::symlink_metadata(host).unwrap();
    let mtime_ns = st
        .mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(st.mtime_nsec());
    FileMetadata::file(bytes.len() as u64, mtime_ns, st.mode() & 0o177_777, hash_bytes(&bytes))
}

/// Pump protocol messages between `master` and `slave` until quiescent, returning all
/// messages sent by the slave.
fn pump_pair(
    _sandbox: &SyncSandbox,
    master: &mut TestMaster,
    peer: [u8; 32],
    slave: &mut TestSlave,
    initial: Vec<ProtocolMessage>,
) -> Vec<ProtocolMessage> {
    use arborsync_core::slave::Reply as SlaveReply;
    use std::collections::VecDeque;

    let mut sent_by_slave = Vec::new();
    let mut to_master: VecDeque<ProtocolMessage> = initial.into();
    let mut to_slave: VecDeque<ProtocolMessage> = VecDeque::new();

    let handle_slave_reply = |reply: SlaveReply,
                                  master: &mut TestMaster,
                                  to_master: &mut VecDeque<ProtocolMessage>,
                                  to_slave: &mut VecDeque<ProtocolMessage>| {
        match reply {
            SlaveReply::Send(ms) => to_master.extend(ms),
            SlaveReply::Bulk(b) => {
                match master.apply_bulk(peer, b.header, &b.body).unwrap() {
                    MasterReply::Send(m) => to_slave.push_back(m),
                    MasterReply::Quiet | MasterReply::Hangup { .. } | MasterReply::Bulk(_) => {}
                }
            }
            SlaveReply::Hangup { .. } => {}
        }
    };

    for _ in 0..10_000 {
        if let Some(m) = to_slave.pop_front() {
            let reply = slave.handle(m).unwrap();
            handle_slave_reply(reply, master, &mut to_master, &mut to_slave);
            continue;
        }
        if let Some(msg) = to_master.pop_front() {
            sent_by_slave.push(msg.clone());
            match master.handle(peer, msg).unwrap() {
                MasterReply::Send(m) => to_slave.push_back(m),
                MasterReply::Bulk(b) => {
                    let reply = slave.apply_bulk(b.header, &b.body).unwrap();
                    handle_slave_reply(reply, master, &mut to_master, &mut to_slave);
                }
                MasterReply::Quiet | MasterReply::Hangup { .. } => {}
            }
            continue;
        }
        let from_master = master.poll(peer);
        if from_master.is_empty() {
            break;
        }
        to_slave.extend(from_master);
    }
    sent_by_slave
}

// =========================================================================
// Test 1: Master seq monotonicity, tombstones, prefix pagination, idempotent replay
// =========================================================================

#[test]
fn master_seq_monotonicity_tombstones_prefix_pagination_and_idempotent_replay() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("root", "/")]);
    let seq0 = master.master_seq().unwrap();
    assert!(seq0 >= 1, "initial open indexes root / at seq >= 1");
    master.sub_alice();

    // 1. Create files across two prefixes; verify strictly monotonic seqs.
    let (o1, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/a.txt", b"a-v1", None, None);
    assert!(matches!(o1, TransferOutcome::Accepted(_)));
    assert!(s1 > seq0);

    let (o2, s2) = commit_file_with(&mut master, BACKUP, "root", "/docs/readme.md", b"doc-v1", None, None);
    assert!(matches!(o2, TransferOutcome::Accepted(_)));
    assert!(s2 > s1);

    let (o3, s3) = commit_file_with(&mut master, BACKUP, "root", "/src/b.txt", b"b-v1", None, None);
    assert!(matches!(o3, TransferOutcome::Accepted(_)));
    assert!(s3 > s2);

    // Update /src/a.txt using base_seq = Some(s1); old seq for /src/a.txt is superseded.
    let base_a1 = file_meta(b"a-v1");
    let (o4, s4) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/a.txt",
        b"a-v2",
        Some(base_a1.clone()),
        Some(s1),
    );
    assert!(matches!(o4, TransferOutcome::Accepted(_)));
    assert!(s4 > s3);

    // Delete /src/b.txt; creates a tombstone at s5.
    let del_reply = master
        .handle(BACKUP, commit_delete("root", "/src/b.txt", Some(s3)))
        .unwrap();
    let s5 = match del_reply {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(None),
            master_seq,
            ..
        })) => master_seq,
        other => panic!("expected delete accept, got {other:?}"),
    };
    assert!(s5 > s4);

    // 2. Idempotent replay of /src/a.txt (same bytes + metadata) MUST NOT bump master_seq
    //    and MUST return live entry_seq (s4).
    let seq_before_replay = master.master_seq().unwrap();
    let (o_replay, s_replay) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/a.txt",
        b"a-v2",
        Some(base_a1),
        Some(s1),
    );
    assert!(matches!(o_replay, TransferOutcome::Accepted(_)));
    assert_eq!(s_replay, s4, "idempotent replay must return the existing entry_seq");
    assert_eq!(
        master.master_seq().unwrap(),
        seq_before_replay,
        "idempotent replay must not advance master_seq"
    );

    // 3. Prefix-filtered incremental pagination for Alice's "/src" checkout with limit = 1.
    let mut collected: Vec<ChangeEntry> = Vec::new();
    let mut cursor = seq0;
    let mut pages = 0usize;
    loop {
        let (entries, next_seq, mseq, truncated) = get_changes(&mut master, ALICE, "src", cursor, 1);
        assert!(!truncated);
        assert_eq!(mseq, s5);
        pages += 1;
        for e in entries {
            assert!(
                p("/src").covers(&e.path),
                "change {} outside /src prefix",
                e.path.as_str()
            );
            collected.push(e);
        }
        assert!(next_seq >= cursor);
        cursor = next_seq;
        if cursor >= mseq {
            break;
        }
        assert!(pages < 20, "pagination loop did not terminate");
    }
    assert!(pages >= 2, "limit=1 should require multiple pages");
    // /src/a.txt appears once (at s4, Present) and /src/b.txt appears once (at s5, Deleted).
    let a_entries: Vec<_> = collected.iter().filter(|e| e.path == p("/src/a.txt")).collect();
    assert_eq!(a_entries.len(), 1, "superseded seq for /src/a.txt must be skipped");
    assert_eq!(a_entries[0].seq, s4);
    assert!(matches!(a_entries[0].kind, ChangeKind::Present(_)));

    let b_entries: Vec<_> = collected.iter().filter(|e| e.path == p("/src/b.txt")).collect();
    assert_eq!(b_entries.len(), 1);
    assert_eq!(b_entries[0].seq, s5);
    assert_eq!(b_entries[0].kind, ChangeKind::Deleted);

    // 4. Snapshot (since_seq = 0) returns ONLY live /src entries in path order (no tombstones).
    let (snap_entries, snap_next, snap_mseq, snap_trunc) =
        get_changes(&mut master, ALICE, "src", 0, CHANGES_PAGE_MAX_BYTES);
    assert!(!snap_trunc);
    assert_eq!(snap_next, s5);
    assert_eq!(snap_mseq, s5);
    assert!(snap_entries.iter().any(|e| e.path == p("/src/a.txt") && e.seq == s4));
    assert!(!snap_entries.iter().any(|e| e.path == p("/src/b.txt")));
}

// =========================================================================
// Test 2: Tombstone GC horizon truncation -> Merkle fallback without resurrection
// =========================================================================

#[test]
fn tombstone_gc_truncation_falls_back_to_merkle_without_resurrecting_delete() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice.redb");
    let mut alice = TestSlave::new(
        Slave::open(LoadedSlave::load(&cfg_alice).unwrap(), RedbStorage::open(&alice_db).unwrap()).unwrap(),
        MemoryContent::new(),
    );

    master.sub_backup(&[("root", "/")]);
    let sub_msg = alice.subscribe();
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub_msg]);

    // Seed two files from Backup and let Alice pull them via change feed.
    let (_, s_keep) = commit_file_with(&mut master, BACKUP, "root", "/src/keep.txt", b"keep-v1", None, None);
    let (_, s_doomed) = commit_file_with(&mut master, BACKUP, "root", "/src/doomed.txt", b"goodbye", None, None);
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
    assert_eq!(fs::read(local_alice.join("keep.txt")).unwrap(), b"keep-v1");
    assert_eq!(fs::read(local_alice.join("doomed.txt")).unwrap(), b"goodbye");
    let ck_src = CheckoutId::new("src");
    let alice_synced_before = alice.storage().synced_state(&ck_src).unwrap().1;
    assert!(alice_synced_before >= s_doomed);

    // Disconnect Alice.
    master.disconnect(ALICE);
    alice.reset_session_state();

    // While Alice is offline, Backup deletes /src/doomed.txt and updates /src/keep.txt.
    let _ = master
        .handle(BACKUP, commit_delete("root", "/src/doomed.txt", Some(s_doomed)))
        .unwrap();
    let _ = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/keep.txt",
        b"keep-v2",
        Some(file_meta(b"keep-v1")),
        Some(s_keep),
    );
    assert!(!sandbox.central_exists("src/doomed.txt"));

    // Master runs tombstone GC past Alice's old synced_seq!
    let seq_now = master.master_seq().unwrap();
    assert!(seq_now > alice_synced_before);
    master
        .storage_handle()
        .gc_tombstones(seq_now, TOMBSTONE_MAX_AGE_SECS, 0)
        .unwrap();
    // Live entry /src/keep.txt must still be returned by a full snapshot from seq 0 after GC!
    let snap = master
        .storage_handle()
        .read_changes_since(
            &p("/src"),
            0,
            None,
            arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
        )
        .unwrap();
    assert!(!snap.truncated);
    assert!(
        snap.entries
            .iter()
            .any(|e| e.path == p("/src/keep.txt") && matches!(e.kind, ChangeKind::Present(_))),
        "live entry /src/keep.txt must survive tombstone GC in CHANGE_LOG"
    );

    // Reconnect Alice: SubscribeAck -> GetChanges -> truncated: true -> feed snapshot from seq=0!
    let sub_again = alice.subscribe();
    let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub_again]);
    assert!(
        sent.iter().any(|m| matches!(m, ProtocolMessage::GetChanges { since_seq: 0, .. })),
        "truncated GetChanges must trigger a feed snapshot from seq=0: {sent:?}"
    );

    assert!(
        !sandbox.central_exists("src/doomed.txt"),
        "deleted file must NOT be resurrected on master after tombstone GC"
    );
    assert!(
        !local_alice.join("doomed.txt").exists(),
        "Alice must drop /src/doomed.txt via Merkle fallback"
    );
    assert_eq!(fs::read(local_alice.join("keep.txt")).unwrap(), b"keep-v2");
    assert_eq!(
        alice.storage().synced_state(&ck_src).unwrap(),
        (
            master.storage_handle().master_epoch().unwrap(),
            master.master_seq().unwrap(),
        ),
        "Alice's synced_state must advance to (master_epoch, master_seq) after Merkle convergence"
    );
}

// =========================================================================
// Test 3: Seq-only CAS merges reverted live == base, rejects stale delete,
//         concurrent content divergence, and malformed Commit ops
// =========================================================================

#[test]
fn seq_only_cas_merges_reverted_live_eq_base_and_rejects_stale_delete_or_divergence() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    // 1. Seed /src/aba.txt at content "A" (seq = s1); slave records (base_seq = s1, base = A).
    let meta_a = file_meta(b"A");
    let (o1, s1) = commit_file_with(&mut master, ALICE, "src", "/src/aba.txt", b"A", None, None);
    assert!(matches!(o1, TransferOutcome::Accepted(_)));

    // 2. Master advances /src/aba.txt to "X" (seq = s2), then reverts back to "A"
    //    (seq = s3, identical content & metadata to s1!).
    let (o2, s2) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/aba.txt",
        b"X",
        Some(meta_a.clone()),
        Some(s1),
    );
    assert!(matches!(o2, TransferOutcome::Accepted(_)));
    assert!(s2 > s1);

    let (o3, s3) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/aba.txt",
        b"A",
        Some(file_meta(b"X")),
        Some(s2),
    );
    assert!(matches!(o3, TransferOutcome::Accepted(_)));
    assert!(s3 > s2);
    assert_eq!(master.meta(&p("/src/aba.txt")).unwrap(), Some(meta_a.clone()));
    assert_eq!(master.entry_seq("/src/aba.txt"), Some(s3));

    // 3. Stale delete with base_seq = s1 MUST still be rejected!
    assert!(matches!(
        master.handle(ALICE, commit_delete("src", "/src/aba.txt", Some(s1))).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected(Some(cur)),
            master_seq,
            ..
        })) if cur == meta_a && master_seq == s3
    ));
    assert_eq!(sandbox.read_central("src/aba.txt"), b"A");
    assert_eq!(master.master_seq().unwrap(), s3);

    // 4. Stale slave commit with base_seq = s1 and base = A when live == base
    //    merges cleanly via 3-way merge to yield slave's "B"!
    let (o_merged, s4) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/aba.txt",
        b"B",
        Some(meta_a.clone()),
        Some(s1),
    );
    assert!(
        matches!(o_merged, TransferOutcome::Accepted(_)),
        "live == base 3-way merge must accept slave's new value: {o_merged:?}"
    );
    assert!(s4 > s3);
    assert_eq!(sandbox.read_central("src/aba.txt"), b"B");
    assert_eq!(master.entry_seq("/src/aba.txt"), Some(s4));

    // 5. Concurrent content divergence (base = A at s1, live = B at s4, new = C) MUST be rejected!
    let meta_b = file_meta(b"B");
    let (o_conflict, rej_seq) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/aba.txt",
        b"C",
        Some(meta_a),
        Some(s1),
    );
    assert_eq!(
        o_conflict,
        TransferOutcome::Rejected(Some(meta_b)),
        "concurrent content divergence must reject with current live metadata"
    );
    assert_eq!(rej_seq, s4, "CAS reject must report live_seq");
    assert_eq!(sandbox.read_central("src/aba.txt"), b"B");
    assert_eq!(master.master_seq().unwrap(), s4);

    // 6. Malformed Commit ops (empty or duplicate paths) fail cleanly with InvalidCommit.
    for ops in [
        Vec::new(),
        vec![
            CommitOp { path: p("/src/a"), base_seq: None, base: None, new: None },
            CommitOp { path: p("/src/a"), base_seq: None, base: None, new: None },
        ],
    ] {
        assert!(matches!(
            master
                .handle(
                    ALICE,
                    ProtocolMessage::Commit {
                        transfer_id: TransferId(99),
                        checkout_id: "src".into(),
                        ops,
                    },
                )
                .unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::InvalidCommit),
                ..
            }))
        ));
    }
}

// =========================================================================
// Test 4: `--safe` preview/plan mode (no mutations, save, match-and-run, hold-on-drift)
// =========================================================================

#[test]
fn safe_mode_previews_without_mutating_executes_when_unchanged_and_holds_on_drift() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("root", "/")]);

    // Seed /src/to_delete.txt and /src/remote_new.txt on master, then delete /src/to_delete.txt.
    let (_, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/to_delete.txt", b"old", None, None);
    let (_, s_remote) = commit_file_with(&mut master, BACKUP, "root", "/src/remote_new.txt", b"new-from-master", None, None);

    // Prepare Alice's checkout & persistent redb database.
    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-safe.redb");

    // Put /src/to_delete.txt (matching last_synced) and /src/local_edit.txt (new local file) on disk.
    fs::write(local_alice.join("to_delete.txt"), b"old").unwrap();
    fs::write(local_alice.join("local_edit.txt"), b"edited-locally").unwrap();

    // Delete /src/to_delete.txt on master so master has a tombstone for it.
    let _ = master
        .handle(BACKUP, commit_delete("root", "/src/to_delete.txt", Some(s1)))
        .unwrap();

    // Seed Alice's redb with last_synced for /src/to_delete.txt so she knows it was previously synced.
    let ck_src = CheckoutId::new("src");
    {
        let st = RedbStorage::open(&alice_db).unwrap();
        let disk_meta = disk_file_meta(&local_alice.join("to_delete.txt"));
        st.write_batch(|batch| {
            batch.put_meta(&ck_src, &p("/src/to_delete.txt"), &disk_meta)?;
            batch.put_last_synced_row(
                &ck_src,
                &p("/src/to_delete.txt"),
                &LastSyncedRow {
                    node: file_node(&disk_meta),
                    content_hash: Some(disk_meta.content_hash()),
                    meta: Some(disk_meta),
                    base_seq: Some(s1),
                },
            )?;
            Ok(())
        })
        .unwrap();
        st.set_synced_state(
            &ck_src,
            master.storage_handle().master_epoch().unwrap(),
            s1,
        )
        .unwrap();
    }

    let mseq_preview = master.master_seq().unwrap();

    // 1. Open Alice in --safe mode.
    let saved_hash = {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                true,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

        assert!(alice.safe_plans_ready(), "safe mode must finish computing plan");
        assert!(
            !sent.iter().any(|msg| matches!(msg, ProtocolMessage::Commit { .. })),
            "safe mode must never send commits to master"
        );
        assert!(local_alice.join("to_delete.txt").exists(), "safe mode must not delete local files");
        assert!(!local_alice.join("remote_new.txt").exists(), "safe mode must not write pulled files");

        let plans = alice.plans(None);
        let plan = plans
            .iter()
            .find(|pl| pl.checkout_id == "src")
            .expect("plan for src");
        let actions: BTreeMap<CanonicalPath, (PlanAction, Option<u64>)> = plan
            .entries
            .iter()
            .map(|e| (e.path.clone(), (e.action, e.seq)))
            .collect();
        assert_eq!(actions.get(&p("/src/remote_new.txt")), Some(&(PlanAction::Pull, Some(s_remote))));
        assert_eq!(actions.get(&p("/src/to_delete.txt")), Some(&(PlanAction::DeleteLocal, Some(mseq_preview))));
        assert_eq!(actions.get(&p("/src/local_edit.txt")), Some(&(PlanAction::PushEdit, None)));

        let report = plan.format_report();
        assert!(report.contains("PULL /src/remote_new.txt"));
        assert!(report.contains("DELETE_LOCAL /src/to_delete.txt"));
        assert!(report.contains("PUSH_EDIT /src/local_edit.txt"));
        assert!(report.contains(&plan.hash_hex()));

        let persisted = alice
            .storage()
            .saved_plan(&ck_src)
            .unwrap()
            .expect("saved plan in redb");
        assert_eq!(persisted.plan_hash, plan.plan_hash);
        master.disconnect(ALICE);
        plan.plan_hash
    };

    // 2. Drift case A: Master advances seq before normal start -> Alice MUST stay HELD!
    let (_, mseq_drifted) =
        commit_file_with(&mut master, BACKUP, "root", "/src/extra.txt", b"surprise", None, None);
    assert!(mseq_drifted > mseq_preview);
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

        assert!(alice.is_held("src"), "normal start must stay held when master_seq drifted");
        assert!(
            !sent.iter().any(|msg| matches!(msg, ProtocolMessage::Commit { .. })),
            "held slave must not send commits"
        );
        assert!(local_alice.join("to_delete.txt").exists(), "held slave must not delete local files");
        assert!(!local_alice.join("remote_new.txt").exists(), "held slave must not pull files");

        let updated = alice
            .storage()
            .saved_plan(&ck_src)
            .unwrap()
            .expect("updated saved plan");
        assert!(updated.entries.iter().any(|e| {
            e.path == p("/src/extra.txt")
                && e.action == PlanAction::Pull
                && e.seq == Some(mseq_drifted)
        }));
        assert_ne!(updated.plan_hash, saved_hash);
        master.disconnect(ALICE);
    }

    // 3. Drift case B: Local file fingerprint changes (chmod) -> Alice MUST stay HELD!
    let mut perms = fs::metadata(local_alice.join("local_edit.txt")).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(local_alice.join("local_edit.txt"), perms).unwrap();
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

        assert!(alice.is_held("src"), "normal start must stay held when local fingerprint changed");
        assert!(
            !sent.iter().any(|msg| matches!(msg, ProtocolMessage::Commit { .. })),
            "held slave must not send commits on local drift"
        );
        assert!(local_alice.join("to_delete.txt").exists());
        master.disconnect(ALICE);
    }

    // 4. Unchanged case: Nothing changes between updated saved plan and normal start ->
    //    Alice clears SAVED_PLAN, goes live, deletes /src/to_delete.txt locally, and syncs!
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let _sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

        assert!(!alice.is_held("src"), "normal start must go live when plan matches");
        assert!(
            alice.storage().saved_plan(&ck_src).unwrap().is_none(),
            "SAVED_PLAN must be cleared once live sync starts"
        );
        assert!(
            !local_alice.join("to_delete.txt").exists(),
            "live execution must apply DELETE_LOCAL for /src/to_delete.txt"
        );
        assert_eq!(
            fs::read(local_alice.join("remote_new.txt")).unwrap(),
            b"new-from-master"
        );
        assert_eq!(
            fs::read(local_alice.join("extra.txt")).unwrap(),
            b"surprise"
        );
    }
}

#[test]
fn safe_mode_catches_same_size_same_mtime_local_rewrite() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("root", "/")]);

    let (_, _) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/remote.txt",
        b"from-master",
        None,
        None,
    );

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-safe-statfp.redb");
    let ck_src = CheckoutId::new("src");

    // 1. Write local file "aaaa" and capture its exact mtime T.
    let edit_path = local_alice.join("edit.txt");
    fs::write(&edit_path, b"aaaa").unwrap();
    let st_before = fs::symlink_metadata(&edit_path).unwrap();
    let saved_mtime = filetime::FileTime::from_last_modification_time(&st_before);

    // 2. Run --safe preview.
    let saved_before = {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                true,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(alice.safe_plans_ready(), "safe mode must finish computing plan");
        assert!(
            !sent.iter().any(|msg| matches!(msg, ProtocolMessage::Commit { .. })),
            "safe mode must never send commits"
        );
        let plan = alice
            .plans(Some("src"))
            .into_iter()
            .next()
            .expect("plan for src");
        let actions: BTreeMap<CanonicalPath, PlanAction> = plan
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.action))
            .collect();
        assert_eq!(actions.get(&p("/src/edit.txt")), Some(&PlanAction::PushEdit));
        assert_eq!(actions.get(&p("/src/remote.txt")), Some(&PlanAction::Pull));
        let persisted = alice
            .storage()
            .saved_plan(&ck_src)
            .unwrap()
            .expect("saved plan in redb");
        master.disconnect(ALICE);
        persisted
    };

    // 3. Overwrite with same-size "bbbb" and restore exact mtime = T (only ctime advances).
    std::thread::sleep(std::time::Duration::from_millis(5));
    fs::write(&edit_path, b"bbbb").unwrap();
    filetime::set_file_mtime(&edit_path, saved_mtime).unwrap();
    let st_after = fs::symlink_metadata(&edit_path).unwrap();
    assert_eq!(st_after.len(), 4);
    assert_eq!(
        filetime::FileTime::from_last_modification_time(&st_after),
        saved_mtime
    );

    // 4. Start normally without --safe: StatFingerprint must detect the ctime/ino change
    //    and keep Alice held without pushing "bbbb" or mutating local/master state.
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

        assert!(
            alice.is_held("src"),
            "normal start must stay held after same-size same-mtime local rewrite"
        );
        assert!(
            !sent.iter().any(|msg| matches!(msg, ProtocolMessage::Commit { .. })),
            "held slave must not push overwritten file"
        );
        assert!(
            !sandbox.central_exists("src/edit.txt"),
            "master must not receive unpreviewed 'bbbb' bytes"
        );
        assert!(
            !local_alice.join("remote.txt").exists(),
            "held slave must not mutate local checkout"
        );
        let saved_after = alice
            .storage()
            .saved_plan(&ck_src)
            .unwrap()
            .expect("updated saved plan in redb");
        assert_eq!(saved_after.plan_hash, saved_before.plan_hash);
        assert_ne!(
            saved_after.fingerprints, saved_before.fingerprints,
            "updated saved plan must record the new StatFingerprint"
        );
        master.disconnect(ALICE);
    }

    // 5. With no further changes, a subsequent normal start matches the updated saved plan and executes.
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let crawl_msgs = alice.finish_crawl().unwrap();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, crawl_msgs);

        assert!(!alice.is_held("src"), "normal start must go live when plan matches");
        assert!(
            alice.storage().saved_plan(&ck_src).unwrap().is_none(),
            "SAVED_PLAN must be cleared once live sync starts"
        );
        assert_eq!(fs::read(local_alice.join("remote.txt")).unwrap(), b"from-master");
        assert_eq!(sandbox.read_central("src/edit.txt"), b"bbbb");
    }
}

// =========================================================================
// Test 5: Rule 5 store lifecycle — TOMBSTONES and CHANGE_LOG tombstone rows
//         empty cleanly once all synced checkouts advance past the deletes
// =========================================================================

#[test]
fn tombstone_and_change_log_lifecycle_empties_after_slaves_catch_up() {
    let sandbox = SyncSandbox::new();
    let master_db = sandbox.master_db();
    let master_cfg = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut alice = TestSlave::new(
        Slave::open(
            LoadedSlave::load(&cfg_alice).unwrap(),
            RedbStorage::in_memory().unwrap(),
        )
        .unwrap(),
        MemoryContent::new(),
    );

    let local_backup = sandbox.add_checkout("backup-1", "bak");
    let cfg_backup = sandbox.write_slave_config(
        "backup-1",
        vec![CheckoutConfig {
            id: "bak".into(),
            central: "/".into(),
            local: local_backup.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut backup = TestSlave::new(
        Slave::open(
            LoadedSlave::load(&cfg_backup).unwrap(),
            RedbStorage::in_memory().unwrap(),
        )
        .unwrap(),
        MemoryContent::new(),
    );

    {
        let mut master = TestMaster::new(
            Master::open(
                LoadedMaster::load(&master_cfg).unwrap(),
                RedbStorage::open(&master_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );

        let sub_a = alice.subscribe();
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub_a]);
        let sub_b = backup.subscribe();
        pump_pair(&sandbox, &mut master, BACKUP, &mut backup, vec![sub_b]);

        // Create two files on master and sync both slaves.
        fs::create_dir_all(sandbox.central_root().join("src")).unwrap();
        fs::write(sandbox.central_root().join("src/one.txt"), b"one").unwrap();
        fs::write(sandbox.central_root().join("src/two.txt"), b"two").unwrap();
        master.rescan().unwrap();
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
        pump_pair(&sandbox, &mut master, BACKUP, &mut backup, Vec::new());
        assert_eq!(fs::read(local_alice.join("one.txt")).unwrap(), b"one");
        assert_eq!(fs::read(local_backup.join("src/two.txt")).unwrap(), b"two");

        // Delete both files on master and sync both slaves.
        fs::remove_file(sandbox.central_root().join("src/one.txt")).unwrap();
        fs::remove_file(sandbox.central_root().join("src/two.txt")).unwrap();
        master.rescan().unwrap();
        assert!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/one.txt"))
                .unwrap()
                .is_some()
        );
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
        pump_pair(&sandbox, &mut master, BACKUP, &mut backup, Vec::new());
        assert!(!local_alice.join("one.txt").exists());
        assert!(!local_backup.join("src/two.txt").exists());

        // Periodic rescan RootReport confirms both checkouts converged to master_seq in memory;
        // GC runs off the request path via run_tombstone_gc() and SLAVE_SYNCED_SEQ persists on flush.
        let a_rescan = alice.run_rescan_stats("src");
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, a_rescan);
        let b_rescan = backup.run_rescan_stats("bak");
        pump_pair(&sandbox, &mut master, BACKUP, &mut backup, b_rescan);

        assert!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/one.txt"))
                .unwrap()
                .is_some(),
            "request-path GetChanges/RootReport must not run tombstone GC inline"
        );
        assert_eq!(master.run_tombstone_gc().unwrap(), 2);
        master.flush_synced_seqs().unwrap();

        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/one.txt"))
                .unwrap(),
            None
        );
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/two.txt"))
                .unwrap(),
            None
        );

        let snap = master
            .storage_handle()
            .read_changes_since(
                &p("/"),
                0,
                None,
                arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            )
            .unwrap();
        assert!(!snap.truncated);
        assert!(
            snap.entries
                .iter()
                .all(|e| matches!(e.kind, ChangeKind::Present(_))),
            "CHANGE_LOG must have 0 tombstone rows after GC: {:?}",
            snap.entries
        );
    }

    // Inspect physical redb tables directly.
    let db = Database::open(&master_db).unwrap();
    let txn = db.begin_read().unwrap();
    let live_count = txn.open_table(META_TBL).unwrap().len().unwrap();
    assert_eq!(
        txn.open_table(TOMBSTONES_TBL).unwrap().len().unwrap(),
        0,
        "TOMBSTONES must be completely empty (0 rows)"
    );
    assert_eq!(
        txn.open_table(TOMBSTONES_BY_SEQ_TBL).unwrap().len().unwrap(),
        0,
        "TOMBSTONES_BY_SEQ must be completely empty (0 rows)"
    );
    assert_eq!(
        txn.open_table(CHANGE_LOG_TBL).unwrap().len().unwrap(),
        live_count,
        "CHANGE_LOG row count must equal exact live entry count (0 tombstone rows)"
    );
    assert_eq!(
        txn.open_table(SLAVE_SYNCED_SEQ_TBL).unwrap().len().unwrap(),
        2
    );
}

// =========================================================================
// Test 6: Startup peer pruning in Master::open & offline age-cap expiry
// =========================================================================

#[test]
fn master_open_prunes_removed_peers_and_enforces_tombstone_age_cap() {
    let sandbox = SyncSandbox::new();
    let master_db = sandbox.master_db();
    let both_cfg = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);

    let s_base;
    let s_tomb1;
    {
        let mut master = TestMaster::new(
            Master::open(
                LoadedMaster::load(&both_cfg).unwrap(),
                RedbStorage::open(&master_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );
        master.sub_both();
        // Both peers confirm sync at initial seq (empty GetChanges advances SLAVE_SYNCED_SEQ).
        let (_, _, m0, _) = get_changes(&mut master, ALICE, "src", 0, CHANGES_PAGE_MAX_BYTES);
        let (_, _, _, _) = get_changes(&mut master, BACKUP, "bak", 0, CHANGES_PAGE_MAX_BYTES);
        // Confirm backup caught up via GetChanges(m0) so SLAVE_SYNCED_SEQ[(backup-1, bak)] = m0.
        let (_, _, _, _) = get_changes(&mut master, BACKUP, "bak", m0, CHANGES_PAGE_MAX_BYTES);
        s_base = m0;

        // Backup disconnects and stays pinned at s_base.
        master.disconnect(BACKUP);

        // Alice creates & deletes /src/ephemeral.txt, then catches up past s_tomb1.
        let (_, s_put) = commit_file_with(
            &mut master,
            ALICE,
            "src",
            "/src/ephemeral.txt",
            b"temp",
            None,
            None,
        );
        let _ = master
            .handle(ALICE, commit_delete("src", "/src/ephemeral.txt", Some(s_put)))
            .unwrap();
        s_tomb1 = master.master_seq().unwrap();
        assert!(s_tomb1 > s_base);
        let (_, _, _, _) = get_changes(&mut master, ALICE, "src", s_tomb1, CHANGES_PAGE_MAX_BYTES);
        master.flush_synced_seqs().unwrap();

        // Tombstone MUST still be retained because backup-1 is pinned at s_base.
        assert_eq!(master.run_tombstone_gc().unwrap(), 0);
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/ephemeral.txt"))
                .unwrap(),
            Some(s_tomb1)
        );
    }

    // Part A: Remove backup-1 from MasterConfig and restart Master::open.
    // Startup must prune backup-1 from SLAVE_SYNCED_SEQ and immediately GC s_tomb1!
    let alice_only_cfg =
        sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    {
        let master = Master::open(
            LoadedMaster::load(&alice_only_cfg).unwrap(),
            RedbStorage::open(&master_db).unwrap(),
        )
        .unwrap();
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/ephemeral.txt"))
                .unwrap(),
            None,
            "Master::open must prune removed peer and GC newly unpinned tombstone"
        );
    }
    {
        let db = Database::open(&master_db).unwrap();
        let txn = db.begin_read().unwrap();
        assert_eq!(txn.open_table(TOMBSTONES_TBL).unwrap().len().unwrap(), 0);
        assert_eq!(
            txn.open_table(TOMBSTONES_BY_SEQ_TBL).unwrap().len().unwrap(),
            0
        );
        assert_eq!(
            txn.open_table(SLAVE_SYNCED_SEQ_TBL).unwrap().len().unwrap(),
            1
        );
    }

    // Part B: With backup-1 configured and offline (lagging), backdate a new tombstone
    // past TOMBSTONE_MAX_AGE_SECS and verify Master::open reclaims it via the age cap.
    let both_cfg = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    let s_base2;
    let s_tomb2;
    {
        let mut master = TestMaster::new(
            Master::open(
                LoadedMaster::load(&both_cfg).unwrap(),
                RedbStorage::open(&master_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );
        master.sub_both();
        s_base2 = master.master_seq().unwrap();
        let _ = get_changes(&mut master, BACKUP, "bak", s_base2, CHANGES_PAGE_MAX_BYTES);
        master.disconnect(BACKUP);

        let (_, s_put) = commit_file_with(
            &mut master,
            ALICE,
            "src",
            "/src/aged.txt",
            b"old-data",
            None,
            None,
        );
        let _ = master
            .handle(ALICE, commit_delete("src", "/src/aged.txt", Some(s_put)))
            .unwrap();
        s_tomb2 = master.master_seq().unwrap();
        let _ = get_changes(&mut master, ALICE, "src", s_tomb2, CHANGES_PAGE_MAX_BYTES);
        master.flush_synced_seqs().unwrap();
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/aged.txt"))
                .unwrap(),
            Some(s_tomb2)
        );
    }

    // Backdate /src/aged.txt tombstone's deleted_at_secs to 0 (well past TOMBSTONE_MAX_AGE_SECS).
    {
        let db = Database::open(&master_db).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TOMBSTONES_BY_SEQ_TBL).unwrap();
            let mut aged = 0u64.to_le_bytes().to_vec();
            aged.extend_from_slice(b"/src/aged.txt");
            table
                .insert(s_tomb2.to_be_bytes().as_slice(), aged.as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    // Reopen with BOTH peers configured; age-cap GC in Master::open must still delete it!
    {
        let master = Master::open(
            LoadedMaster::load(&both_cfg).unwrap(),
            RedbStorage::open(&master_db).unwrap(),
        )
        .unwrap();
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/aged.txt"))
                .unwrap(),
            None,
            "Master::open must reclaim tombstones older than TOMBSTONE_MAX_AGE_SECS even with lagging peer"
        );
        // Lagging backup-1 at s_base2 (< s_tomb2) must now get truncated = true;
        // brand-new snapshot at since_seq = 0 must NOT be truncated!
        assert!(
            master
                .storage_handle()
                .read_changes_since(
                    &p("/"),
                    s_base2,
                    None,
                    arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                )
                .unwrap()
                .truncated
        );
        assert!(
            !master
                .storage_handle()
                .read_changes_since(
                    &p("/"),
                    0,
                    None,
                    arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                )
                .unwrap()
                .truncated
        );
    }

    let db = Database::open(&master_db).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(txn.open_table(TOMBSTONES_TBL).unwrap().len().unwrap(), 0);
    assert_eq!(
        txn.open_table(TOMBSTONES_BY_SEQ_TBL).unwrap().len().unwrap(),
        0
    );
}

// =========================================================================
// Test 7 (Slice A2): Seq-tagged RootReport/RootAck — lagging seq pulls
//         incrementally (no re-snapshot); same-seq drift triggers feed snapshot from 0
// =========================================================================

#[test]
fn root_report_lagging_seq_pulls_incrementally_and_same_seq_drift_resnapshots_from_zero() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-a2.redb");
    let mut alice = TestSlave::new(
        Slave::open(
            LoadedSlave::load(&cfg_alice).unwrap(),
            RedbStorage::open(&alice_db).unwrap(),
        )
        .unwrap(),
        MemoryContent::new(),
    );

    master.sub_backup(&[("root", "/")]);
    let sub = alice.subscribe();
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);

    let (_, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/a.txt", b"a-v1", None, None);
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
    assert_eq!(fs::read(local_alice.join("a.txt")).unwrap(), b"a-v1");
    let ck_src = CheckoutId::new("src");
    assert_eq!(alice.synced_seq("src").unwrap(), s1);

    // 1. Lagging RootReport: Backup commits /src/b.txt (advancing master_seq to s2 > s1).
    //    Drop master's ChangesAvailable notification so Alice still believes synced_seq == s1,
    //    then trigger a rescan RootReport at seq=s1.
    let (_, s2) = commit_file_with(&mut master, BACKUP, "root", "/src/b.txt", b"b-v1", None, None);
    assert!(s2 > s1);
    let _ = master.poll(ALICE); // discard ChangesAvailable wake-up

    let rescan_msgs = alice.rescan("src").unwrap();
    let report = rescan_msgs
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { seq, .. } if *seq == s1))
        .expect("rescan must emit RootReport tagged with synced_seq");
    let ack = match master.handle(ALICE, report).unwrap() {
        MasterReply::Send(
            ack @ ProtocolMessage::RootAck {
                matched: false,
                seq,
                ..
            },
        ) => {
            assert_eq!(seq, s2, "RootAck must advertise master_seq");
            ack
        }
        other => panic!("expected unmatched RootAck at s2, got {other:?}"),
    };
    let reply = alice.send(ack);
    assert!(
        matches!(
            &reply[..],
            [ProtocolMessage::GetChanges { checkout_id, since_seq, .. }]
                if checkout_id == "src" && *since_seq == s1
        ),
        "lagging RootAck must pull incrementally from synced_seq={s1}, not re-snapshot from 0: {reply:?}"
    );
    let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, reply);
    assert!(
        !sent.iter().any(|m| matches!(m, ProtocolMessage::GetChanges { since_seq: 0, .. })),
        "incremental catch-up must not re-snapshot from 0: {sent:?}"
    );
    assert_eq!(fs::read(local_alice.join("b.txt")).unwrap(), b"b-v1");
    assert_eq!(alice.synced_seq("src").unwrap(), s2);

    // 2. Genuine same-seq local drift: remove /src/a.txt from disk and clear its
    //    LAST_SYNCED row while master stays at s2 (and Alice's synced_seq == s2),
    //    so rescan updates META + DIR_NODES and emits a mismatched RootReport at seq=s2.
    fs::remove_file(local_alice.join("a.txt")).unwrap();
    alice
        .storage()
        .write_batch(|batch| {
            batch.del_last_synced(&ck_src, &p("/src/a.txt"))?;
            Ok(())
        })
        .unwrap();

    let drift_report = alice.rescan("src").unwrap();
    let sent_drift = pump_pair(&sandbox, &mut master, ALICE, &mut alice, drift_report);
    assert!(
        sent_drift
            .iter()
            .any(|m| matches!(m, ProtocolMessage::GetChanges { checkout_id, since_seq: 0, .. } if checkout_id == "src")),
        "same-seq RootAck mismatch must trigger full feed re-snapshot from seq=0: {sent_drift:?}"
    );
    assert_eq!(
        fs::read(local_alice.join("a.txt")).unwrap(),
        b"a-v1",
        "feed re-snapshot from seq=0 must restore missing local file"
    );
    assert_eq!(fs::read(local_alice.join("b.txt")).unwrap(), b"b-v1");
    assert_eq!(alice.synced_seq("src").unwrap(), s2);

    // Final RootReport at seq == s2 must match cleanly.
    let final_report = alice
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("RootReport");
    assert!(matches!(
        master.handle(ALICE, final_report).unwrap(),
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, seq, .. }) if seq == s2
    ));
}

// =========================================================================
// Test 8 (Slice A2): `--safe` preview on a lagging slave after tombstone GC
//         (truncated: true) builds its SyncPlan from a safe feed snapshot
// =========================================================================

#[test]
fn safe_mode_previews_truncated_tombstone_gc_via_feed_snapshot() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-safe-trunc.redb");

    master.sub_backup(&[("root", "/")]);
    let s_old = {
        let mut alice = TestSlave::new(
            Slave::open(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let (_, s_old) = commit_file_with(&mut master, BACKUP, "root", "/src/old.txt", b"old-data", None, None);
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
        assert_eq!(fs::read(local_alice.join("old.txt")).unwrap(), b"old-data");
        master.disconnect(ALICE);
        s_old
    };

    // While Alice is offline: delete /src/old.txt, create /src/fresh.txt, and GC tombstones!
    let _ = master
        .handle(BACKUP, commit_delete("root", "/src/old.txt", Some(s_old)))
        .unwrap();
    let (_, mseq_after) =
        commit_file_with(&mut master, BACKUP, "root", "/src/fresh.txt", b"fresh-data", None, None);
    master
        .storage_handle()
        .gc_tombstones(mseq_after, TOMBSTONE_MAX_AGE_SECS, 0)
        .unwrap();

    // Start Alice in `--safe` mode: initial GetChanges(old_seq) gets truncated=true -> safe snapshot from 0!
    let mut alice = TestSlave::new(
        Slave::open_with_mode(
            LoadedSlave::load(&cfg_alice).unwrap(),
            RedbStorage::open(&alice_db).unwrap(),
            true,
        )
        .unwrap(),
        MemoryContent::new(),
    );
    let sub = alice.subscribe();
    let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
    assert!(alice.safe_plans_ready());
    assert!(
        sent.iter()
            .any(|m| matches!(m, ProtocolMessage::GetChanges { since_seq: 0, .. })),
        "safe mode must fall back to feed snapshot from seq=0 on truncated response: {sent:?}"
    );
    // Must not mutate disk!
    assert!(local_alice.join("old.txt").exists());
    assert!(!local_alice.join("fresh.txt").exists());

    let plan = alice
        .plans(Some("src"))
        .into_iter()
        .next()
        .expect("plan for src");
    let actions: BTreeMap<CanonicalPath, (PlanAction, Option<u64>)> = plan
        .entries
        .iter()
        .map(|e| (e.path.clone(), (e.action, e.seq)))
        .collect();
    assert_eq!(actions.get(&p("/src/old.txt")), Some(&(PlanAction::DeleteLocal, None)));
    assert_eq!(actions.get(&p("/src/fresh.txt")), Some(&(PlanAction::Pull, Some(mseq_after))));
}

// =========================================================================
// Test 9 (Slice S5): Serial GetChanges keeps at most one request in flight,
//         emits the next GetChanges(next_seq) AHEAD of local apply steps so
//         RTT overlaps apply, applies pages in arrival order, and converges
// =========================================================================

#[test]
fn serial_get_changes_prefetches_next_page_before_apply_and_converges_root() {
    use arborsync_core::protocol::encode_control;

    let sandbox = SyncSandbox::new();
    let master_cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let mut master = TestMaster::new(
        Master::open(
            LoadedMaster::load(&master_cfg).unwrap(),
            RedbStorage::in_memory().unwrap(),
        )
        .unwrap(),
        MemoryContent::new(),
    );

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut alice = TestSlave::new(
        Slave::open(
            LoadedSlave::load(&cfg_alice).unwrap(),
            RedbStorage::in_memory().unwrap(),
        )
        .unwrap(),
        MemoryContent::new(),
    );

    // 1. Seed one initial file and sync Alice so synced_seq > 0 and SLAVE_SYNCED_SEQ is recorded.
    sandbox.tree(master.central_root()).file("src/init.txt", b"initial");
    master.rescan().unwrap();
    let sub = alice.subscribe();
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
    let rescan_init = alice.run_rescan_stats("src");
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, rescan_init);
    assert_eq!(fs::read(local_alice.join("init.txt")).unwrap(), b"initial");
    let s_init = alice.synced_seq("src").unwrap();
    assert!(s_init > 0);
    master.flush_synced_seqs().unwrap();
    assert_eq!(
        master
            .storage_handle()
            .load_slave_synced_seqs()
            .unwrap()
            .values()
            .copied()
            .min(),
        Some(s_init)
    );

    // 2. Disconnect Alice, delete init.txt, and write 30 unique files across 3 dirs on master.
    master.disconnect(ALICE);
    alice.reset_session_state();
    fs::remove_file(master.central_root().join("src/init.txt")).unwrap();
    master.rescan().unwrap();
    let tree = sandbox.tree(master.central_root());
    for d in 0..3usize {
        for f in 0..10usize {
            let body = format!("payload-d{d}-f{f:02}");
            tree.file(&format!("src/d{d}/f{f:02}.txt"), body.as_bytes());
        }
    }
    master.rescan().unwrap();
    let target_seq = master.master_seq().unwrap();
    assert!(
        master
            .storage_handle()
            .tombstone_seq(&p("/src/init.txt"))
            .unwrap()
            .is_some(),
        "offline delete must leave tombstone until Alice catches up"
    );

    // Compute a byte budget that splits (s_init, target_seq] into exactly 3 pages.
    let all = master
        .storage_handle()
        .read_changes_since(&p("/src"), s_init, None, CHANGES_PAGE_MAX_BYTES)
        .unwrap();
    let total_bytes: usize = all
        .entries
        .iter()
        .map(|e| bincode::serde::encode_to_vec(e, bincode::config::standard()).unwrap().len())
        .sum();
    let page_budget = ((total_bytes * 2) / 5) as u32;

    // 3. Reconnect Alice: SubscribeAck must emit AT MOST ONE GetChanges(s_init).
    let sub_again = alice.subscribe();
    let MasterReply::Send(sub_ack) = master.handle(ALICE, sub_again).unwrap() else {
        panic!("expected SubscribeAck");
    };
    let mut in_flight_get: Option<ProtocolMessage> = None;
    let mut pending_to_master = Vec::new();
    for msg in alice.send(sub_ack) {
        if matches!(msg, ProtocolMessage::GetChanges { .. }) {
            assert!(
                in_flight_get.is_none(),
                "at most one GetChanges may be outstanding per checkout"
            );
            in_flight_get = Some(msg);
        } else {
            pending_to_master.push(msg);
        }
    }
    assert!(
        in_flight_get.is_some(),
        "SubscribeAck must trigger an initial GetChanges"
    );
    // While GetChanges is in flight, a wake-up must NOT emit a second overlapping GetChanges.
    assert!(
        alice
            .send(ProtocolMessage::ChangesAvailable {
                master_seq: target_seq,
            })
            .is_empty(),
        "ChangesAvailable while GetChanges is in flight must not emit a second GetChanges"
    );

    // 4. Drive the 3-page serial catch-up one page at a time.
    let mut expected_since = s_init;
    let mut pages = 0usize;
    while let Some(req) = in_flight_get.take() {
        let ProtocolMessage::GetChanges {
            checkout_id,
            since_seq,
            after_path,
            max_bytes,
        } = req
        else {
            unreachable!();
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(since_seq, expected_since);
        assert_eq!(after_path, None);
        assert_eq!(max_bytes, CHANGES_PAGE_MAX_BYTES);

        let MasterReply::Send(resp) = master
            .handle(
                ALICE,
                ProtocolMessage::GetChanges {
                    checkout_id,
                    since_seq,
                    after_path,
                    max_bytes: page_budget,
                },
            )
            .unwrap()
        else {
            panic!("expected ChangesResponse");
        };
        encode_control(&resp).expect("ChangesResponse must fit MAX_CONTROL_FRAME");
        assert_eq!(
            master
                .storage_handle()
                .load_slave_synced_seqs()
                .unwrap()
                .values()
                .copied()
                .min(),
            Some(s_init),
            "GetChanges must not write SLAVE_SYNCED_SEQ to redb inline"
        );
        let ProtocolMessage::ChangesResponse {
            next_seq,
            master_seq,
            truncated,
            ..
        } = &resp
        else {
            unreachable!();
        };
        let (next_seq, master_seq, truncated) = (*next_seq, *master_seq, *truncated);
        assert!(!truncated);
        assert_eq!(master_seq, target_seq);
        assert!(next_seq > expected_since);
        pages += 1;

        let mut out = alice.send(resp);
        let get_count = out
            .iter()
            .filter(|m| matches!(m, ProtocolMessage::GetChanges { .. }))
            .count();
        if next_seq < target_seq {
            assert_eq!(get_count, 1, "page {pages} must prefetch exactly one next GetChanges");
            assert!(
                matches!(
                    &out[0],
                    ProtocolMessage::GetChanges {
                        checkout_id,
                        since_seq,
                        after_path: None,
                        max_bytes,
                    } if checkout_id == "src"
                        && *since_seq == next_seq
                        && *max_bytes == CHANGES_PAGE_MAX_BYTES
                ),
                "next GetChanges({next_seq}) must be emitted BEFORE apply steps: {out:?}"
            );
            assert!(
                out[1..]
                    .iter()
                    .any(|m| matches!(m, ProtocolMessage::NeedBlob { .. })),
                "received page {pages} must emit apply steps after the prefetched GetChanges"
            );
            in_flight_get = Some(out.remove(0));
            assert!(
                alice
                    .send(ProtocolMessage::ChangesAvailable {
                        master_seq: target_seq,
                    })
                    .is_empty(),
                "no second overlapping GetChanges may be emitted while page {}+1 is in flight",
                pages
            );
        } else {
            assert_eq!(get_count, 0, "final page must not emit another GetChanges");
        }
        // synced_seq must NOT pass pending unapplied downloads on arrival.
        assert!(
            alice.synced_seq("src").unwrap() < next_seq,
            "page {pages} must not advance synced_seq past pending downloads"
        );
        if pages == 1 {
            assert!(
                !local_alice.join("init.txt").exists(),
                "page 1 must apply the early delete of init.txt immediately"
            );
        }
        pending_to_master.extend(out);
        expected_since = next_seq;
    }
    assert_eq!(pages, 3, "expected a 3-page catch-up (got {pages})");

    // 5. Pump downloads, crawl completion, and final RootReport/RootAck until quiescent.
    pending_to_master.extend(alice.finish_crawl().unwrap());
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, pending_to_master);
    assert_eq!(alice.synced_seq("src").unwrap(), target_seq, "synced_seq must reach target_seq once downloads install");

    // 6. Verify all 30 files, exact Merkle root convergence, and post-catchup tombstone GC.
    for d in 0..3usize {
        for f in 0..10usize {
            let expected = format!("payload-d{d}-f{f:02}");
            let actual = fs::read(local_alice.join(format!("d{d}/f{f:02}.txt"))).unwrap();
            assert_eq!(actual, expected.as_bytes(), "mismatch at d{d}/f{f:02}.txt");
        }
    }
    let alice_root = alice
        .storage()
        .get_dir_node(&CheckoutId::new("src"), &p("/src"))
        .unwrap()
        .expect("alice /src dir node");
    let master_root = master
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .expect("master /src dir node");
    assert_eq!(alice_root, master_root, "slave must converge to exact master root");
    let final_report = alice
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("RootReport");
    assert!(matches!(
        master.handle(ALICE, final_report).unwrap(),
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, seq, .. }) if seq == target_seq
    ));
    master.flush_synced_seqs().unwrap();
    assert_eq!(
        master
            .storage_handle()
            .load_slave_synced_seqs()
            .unwrap()
            .values()
            .copied()
            .min(),
        Some(target_seq),
        "RootReport after serial catch-up must advance SLAVE_SYNCED_SEQ on flush"
    );
    assert_eq!(master.run_tombstone_gc().unwrap(), 1);
    assert_eq!(
        master
            .storage_handle()
            .tombstone_seq(&p("/src/init.txt"))
            .unwrap(),
        None,
        "tombstone must be GC'd once run_tombstone_gc runs after catch-up"
    );
}

// =========================================================================
// Test 10 (Slice S4): `--safe` drift is per planned path & checkout-scoped:
//   - write outside checkout on master -> matches & executes cleanly
//   - write to planned path on master (same Pull action, new seq) -> holds
//   - new write inside checkout on unplanned path -> holds
// =========================================================================

#[test]
fn safe_mode_ignores_outside_checkout_writes_and_holds_on_planned_seq_or_in_checkout_drift() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("root", "/")]);

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-s4.redb");
    let ck_src = CheckoutId::new("src");

    // Seed and sync initial files so Alice has synced_seq > 0 and LAST_SYNCED base_seq rows.
    let (_, s_existing) =
        commit_file_with(&mut master, BACKUP, "root", "/src/existing.txt", b"v0", None, None);
    let (_, s_del_local) =
        commit_file_with(&mut master, BACKUP, "root", "/src/to_del.txt", b"bye", None, None);
    {
        let mut alice = TestSlave::new(
            Slave::open(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let crawl = alice.finish_crawl().unwrap();
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, crawl);
        assert_eq!(fs::read(local_alice.join("existing.txt")).unwrap(), b"v0");
        assert_eq!(fs::read(local_alice.join("to_del.txt")).unwrap(), b"bye");
        assert!(alice.synced_seq("src").unwrap() >= s_del_local);
        master.disconnect(ALICE);
    }

    // While Alice is offline: master adds /src/remote_pull.txt, Alice edits existing.txt & deletes to_del.txt.
    let (_, s_pull1) =
        commit_file_with(&mut master, BACKUP, "root", "/src/remote_pull.txt", b"v1", None, None);
    fs::write(local_alice.join("existing.txt"), b"local-v1").unwrap();
    fs::remove_file(local_alice.join("to_del.txt")).unwrap();

    // 1. Run --safe preview.
    let saved_hash1 = {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                true,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(alice.safe_plans_ready());
        assert!(!sent.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));
        let plan = alice.plans(Some("src")).into_iter().next().expect("plan");
        let entries: BTreeMap<CanonicalPath, (PlanAction, Option<u64>)> =
            plan.entries.iter().map(|e| (e.path.clone(), (e.action, e.seq))).collect();
        assert_eq!(entries.get(&p("/src/remote_pull.txt")), Some(&(PlanAction::Pull, Some(s_pull1))));
        assert_eq!(entries.get(&p("/src/existing.txt")), Some(&(PlanAction::PushEdit, Some(s_existing))));
        assert_eq!(entries.get(&p("/src/to_del.txt")), Some(&(PlanAction::PushDelete, Some(s_del_local))));
        master.disconnect(ALICE);
        plan.plan_hash
    };

    // 2. Drift Case A: overwrite planned path /src/remote_pull.txt (action is STILL Pull, new seq) -> HOLDS!
    let (_, s_pull2) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/remote_pull.txt",
        b"v2",
        None,
        Some(s_pull1),
    );
    assert!(s_pull2 > s_pull1);
    let saved_hash2 = {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(
            alice.is_held("src"),
            "overwrite of planned Pull path at a newer seq must hold even though action is still Pull"
        );
        assert!(!sent.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));
        assert!(!local_alice.join("remote_pull.txt").exists());
        let updated = alice.storage().saved_plan(&ck_src).unwrap().expect("updated saved plan");
        assert_ne!(updated.plan_hash, saved_hash1);
        assert!(updated.entries.iter().any(|e| {
            e.path == p("/src/remote_pull.txt")
                && e.action == PlanAction::Pull
                && e.seq == Some(s_pull2)
        }));
        master.disconnect(ALICE);
        updated.plan_hash
    };

    // 3. Drift Case B: new write INSIDE checkout on an unplanned path (/src/unplanned.txt) -> HOLDS!
    let (_, s_unplanned) =
        commit_file_with(&mut master, BACKUP, "root", "/src/unplanned.txt", b"new", None, None);
    assert!(s_unplanned > s_pull2);
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(
            alice.is_held("src"),
            "new write inside checkout on unplanned path must hold"
        );
        assert!(!sent.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));
        assert!(!local_alice.join("unplanned.txt").exists());
        let updated = alice.storage().saved_plan(&ck_src).unwrap().expect("updated saved plan");
        assert_ne!(updated.plan_hash, saved_hash2);
        assert!(updated.entries.iter().any(|e| {
            e.path == p("/src/unplanned.txt")
                && e.action == PlanAction::Pull
                && e.seq == Some(s_unplanned)
        }));
        master.disconnect(ALICE);
    }

    // 4. No-drift Case C: write OUTSIDE checkout (/other/unrelated.txt) advances global master_seq ->
    //                     MUST MATCH SAVED_PLAN and execute cleanly!
    let (_, s_outside) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/other/unrelated.txt",
        b"outside-checkout",
        None,
        None,
    );
    assert!(s_outside > s_unplanned);
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let crawl = alice.finish_crawl().unwrap();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, crawl);

        assert!(
            !alice.is_held("src"),
            "write outside checkout (/other/unrelated.txt) must NOT invalidate /src saved plan"
        );
        assert!(
            alice.storage().saved_plan(&ck_src).unwrap().is_none(),
            "SAVED_PLAN must be cleared once live sync starts"
        );
        assert_eq!(fs::read(local_alice.join("remote_pull.txt")).unwrap(), b"v2");
        assert_eq!(fs::read(local_alice.join("unplanned.txt")).unwrap(), b"new");
        assert_eq!(sandbox.read_central("src/existing.txt"), b"local-v1");
        assert!(
            !sandbox.central_exists("src/to_del.txt"),
            "local delete must be pushed to master after plan matches"
        );
    }
}

// =========================================================================
// Test 11 (Slice S7): GetChanges/RootReport perform ZERO durable redb writes;
//         disconnect flushes dirty SLAVE_SYNCED_SEQ; GC runs off request path
// =========================================================================

#[test]
fn get_changes_performs_zero_durable_writes_and_disconnect_flushes_synced_seq() {
    let sandbox = SyncSandbox::new();
    let master_db = sandbox.master_db();
    let master_cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);

    let mseq = {
        let mut master = TestMaster::new(
            Master::open(
                LoadedMaster::load(&master_cfg).unwrap(),
                RedbStorage::open(&master_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        );
        master.sub_alice();

        // Seed live entries and a tombstone, then settle all initial writes on disk.
        let (_, s_live) =
            commit_file_with(&mut master, ALICE, "src", "/src/keep.txt", b"keep", None, None);
        let (_, s_del) =
            commit_file_with(&mut master, ALICE, "src", "/src/gone.txt", b"gone", None, None);
        let _ = master
            .handle(ALICE, commit_delete("src", "/src/gone.txt", Some(s_del)))
            .unwrap();
        let mseq = master.master_seq().unwrap();
        assert!(mseq > s_live);

        // Snapshot exact raw redb bytes before read-only request-path traffic.
        let db_bytes_before = fs::read(&master_db).unwrap();
        assert!(
            master
                .storage_handle()
                .load_slave_synced_seqs()
                .unwrap()
                .is_empty()
        );

        // Drive snapshot, incremental, and caught-up GetChanges plus a converged RootReport.
        let _ = get_changes(&mut master, ALICE, "src", 0, CHANGES_PAGE_MAX_BYTES);
        let _ = get_changes(&mut master, ALICE, "src", s_live, CHANGES_PAGE_MAX_BYTES);
        let _ = get_changes(&mut master, ALICE, "src", mseq, CHANGES_PAGE_MAX_BYTES);
        let src_root = master
            .storage_handle()
            .get_dir_node(&CheckoutId::master(), &p("/src"))
            .unwrap()
            .unwrap();
        assert!(matches!(
            master
                .handle(
                    ALICE,
                    ProtocolMessage::RootReport {
                        checkout_id: "src".into(),
                        path: p("/src"),
                        root: arborsync_core::hash::SubtreeRoot::from(src_root),
                        seq: mseq,
                        conflicts: 0,
                    },
                )
                .unwrap(),
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, seq, .. }) if seq == mseq
        ));

        // ZERO durable write transactions may have committed during GetChanges / RootReport.
        assert_eq!(
            fs::read(&master_db).unwrap(),
            db_bytes_before,
            "GetChanges and RootReport must perform ZERO redb write commits"
        );
        assert!(
            master
                .storage_handle()
                .load_slave_synced_seqs()
                .unwrap()
                .is_empty(),
            "SLAVE_SYNCED_SEQ must stay unflushed on disk until disconnect/timer/shutdown"
        );
        assert!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/gone.txt"))
                .unwrap()
                .is_some(),
            "tombstone GC must not run inline during GetChanges or RootReport"
        );

        // Disconnecting Alice must flush dirty SLAVE_SYNCED_SEQ durably to disk.
        master.disconnect(ALICE);
        let persisted = master.storage_handle().load_slave_synced_seqs().unwrap();
        assert_eq!(
            persisted.get(&("dev-alice".to_string(), "src".to_string())),
            Some(&mseq)
        );
        let db_bytes_after_disconnect = fs::read(&master_db).unwrap();
        assert_ne!(
            db_bytes_after_disconnect, db_bytes_before,
            "disconnect flush must commit a real redb write transaction"
        );

        // Calling flush_synced_seqs again when clean must be a zero-write no-op.
        master.flush_synced_seqs().unwrap();
        assert_eq!(
            fs::read(&master_db).unwrap(),
            db_bytes_after_disconnect,
            "clean flush_synced_seqs must perform zero redb writes"
        );

        // Explicit off-path tombstone GC reclaims the expired tombstone.
        assert_eq!(master.run_tombstone_gc().unwrap(), 1);
        assert_eq!(
            master
                .storage_handle()
                .tombstone_seq(&p("/src/gone.txt"))
                .unwrap(),
            None
        );
        mseq
    };

    // Reopen raw redb database to confirm persisted SLAVE_SYNCED_SEQ and empty tombstone tables.
    let db = Database::open(&master_db).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(txn.open_table(TOMBSTONES_TBL).unwrap().len().unwrap(), 0);
    assert_eq!(
        txn.open_table(TOMBSTONES_BY_SEQ_TBL).unwrap().len().unwrap(),
        0
    );
    assert_eq!(
        txn.open_table(SLAVE_SYNCED_SEQ_TBL).unwrap().len().unwrap(),
        1
    );
    drop(txn);
    drop(db);
    let reopened = RedbStorage::open(&master_db).unwrap();
    assert_eq!(
        reopened
            .load_slave_synced_seqs()
            .unwrap()
            .get(&("dev-alice".to_string(), "src".to_string())),
        Some(&mseq)
    );
}

// =========================================================================
// Test 12 (Slice U1): --safe mode and pre-reset SAVED_PLAN hold cleanly
//         across master index rebuilds (master_epoch rotation)
// =========================================================================

#[test]
fn safe_mode_and_saved_plan_hold_across_master_index_reset() {
    let sandbox = SyncSandbox::new();
    let master_db = sandbox.master_db();
    let cfg_path = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    let open_master = || {
        TestMaster::new(
            Master::open(
                LoadedMaster::load(&cfg_path).unwrap(),
                RedbStorage::open(&master_db).unwrap(),
            )
            .unwrap(),
            MemoryContent::new(),
        )
    };
    let mut master = open_master();
    master.sub_backup(&[("root", "/")]);

    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-epoch-safe.redb");
    let ck_src = CheckoutId::new("src");

    // Seed three files and sync Alice cleanly under Epoch 1.
    for (path, body) in [
        ("/src/keep.txt", b"keep-v1".as_slice()),
        ("/src/edit_local.txt", b"local-v1".as_slice()),
        ("/src/del_master.txt", b"gone-soon".as_slice()),
    ] {
        let (out, _) = commit_file_with(&mut master, BACKUP, "root", path, body, None, None);
        assert!(matches!(out, TransferOutcome::Accepted(_)), "{path}: {out:?}");
    }
    let epoch1 = master.storage_handle().master_epoch().unwrap();
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let crawl = alice.finish_crawl().unwrap();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, crawl);
        assert_eq!(alice.storage().synced_state(&ck_src).unwrap().0, epoch1);
        master.disconnect(ALICE);
    }

    // While Alice is offline: master disk changes & master's index.redb is rebuilt (Epoch 2);
    // Alice also edits /src/edit_local.txt offline.
    drop(master);
    fs::remove_file(&master_db).unwrap();
    fs::remove_file(sandbox.central_root().join("src/del_master.txt")).unwrap();
    fs::write(sandbox.central_root().join("src/new_master.txt"), b"from-e2").unwrap();
    fs::write(local_alice.join("edit_local.txt"), b"local-v2").unwrap();

    let mut master = open_master();
    let epoch2 = master.storage_handle().master_epoch().unwrap();
    assert_ne!(epoch2, 0);
    assert_ne!(epoch2, epoch1);

    // 1. Start Alice in --safe mode against Epoch 2: must compute snapshot plan and HOLD with zero disk/master mutations!
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                true,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(alice.safe_plans_ready(), "--safe must compute plan and hold after epoch reset");
        assert!(!sent.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));
        assert!(local_alice.join("del_master.txt").exists(), "--safe must not delete local files");
        assert!(!local_alice.join("new_master.txt").exists(), "--safe must not pull files");
        assert_eq!(sandbox.read_central("src/edit_local.txt"), b"local-v1", "--safe must not push edits");

        let plan = alice.plans(Some("src")).into_iter().next().expect("src plan");
        let actions: BTreeMap<CanonicalPath, PlanAction> =
            plan.entries.iter().map(|e| (e.path.clone(), e.action)).collect();
        assert_eq!(actions.get(&p("/src/del_master.txt")), Some(&PlanAction::DeleteLocal));
        assert_eq!(actions.get(&p("/src/new_master.txt")), Some(&PlanAction::Pull));
        assert_eq!(actions.get(&p("/src/edit_local.txt")), Some(&PlanAction::PushEdit));
        assert!(!actions.contains_key(&p("/src/keep.txt")));
        assert_eq!(alice.storage().synced_state(&ck_src).unwrap(), (epoch2, 0));
        assert!(alice.storage().saved_plan(&ck_src).unwrap().is_some());
        master.disconnect(ALICE);
    }

    // 2. Now rebuild master's index AGAIN (Epoch 3) with the EXACT same central_root files
    //    while Alice still has the Epoch 2 SAVED_PLAN!
    //    Starting Alice in NORMAL mode (without --safe) must detect epoch drift and HOLD instead of executing!
    drop(master);
    fs::remove_file(&master_db).unwrap();
    let mut master = open_master();
    let epoch3 = master.storage_handle().master_epoch().unwrap();
    assert_ne!(epoch3, 0);
    assert_ne!(epoch3, epoch2);
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let sent = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        assert!(
            alice.is_held("src"),
            "normal start with pre-reset SAVED_PLAN must HOLD on master epoch change"
        );
        assert!(!sent.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));
        assert!(local_alice.join("del_master.txt").exists(), "held checkout must not delete local files");
        assert!(!local_alice.join("new_master.txt").exists(), "held checkout must not pull files");
        assert_eq!(sandbox.read_central("src/edit_local.txt"), b"local-v1", "held checkout must not push");
        assert_eq!(alice.storage().synced_state(&ck_src).unwrap(), (epoch3, 0));
        assert!(alice.storage().saved_plan(&ck_src).unwrap().is_some());
        master.disconnect(ALICE);
    }

    // 3. Re-running Alice in normal mode against the SAME Epoch 3 now matches the refreshed SAVED_PLAN and executes cleanly!
    {
        let mut alice = TestSlave::new(
            Slave::open_with_mode(
                LoadedSlave::load(&cfg_alice).unwrap(),
                RedbStorage::open(&alice_db).unwrap(),
                false,
            )
            .unwrap(),
            MemoryContent::new(),
        );
        let sub = alice.subscribe();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, vec![sub]);
        let crawl = alice.finish_crawl().unwrap();
        let _ = pump_pair(&sandbox, &mut master, ALICE, &mut alice, crawl);
        assert!(!alice.is_held("src"));
        assert!(alice.storage().saved_plan(&ck_src).unwrap().is_none());
        assert!(!local_alice.join("del_master.txt").exists());
        assert_eq!(fs::read(local_alice.join("new_master.txt")).unwrap(), b"from-e2");
        assert_eq!(sandbox.read_central("src/edit_local.txt"), b"local-v2");
        assert_eq!(
            alice.storage().synced_state(&ck_src).unwrap(),
            (epoch3, master.master_seq().unwrap())
        );
    }
}
