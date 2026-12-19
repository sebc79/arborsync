//! Dedicated integration tests for Slice 5 (Fix 1):
//! 1. Master `seq` monotonicity, tombstones, `CHANGE_LOG` prefix pagination, and idempotent replay.
//! 2. Tombstone GC horizon truncation -> Merkle fallback without delete resurrection.
//! 3. Authoritative push flag bypassing `base_seq`/CAS.
//! 4. `--safe` preview/plan mode: read-only plan computation, saving to redb, normal-start
//!    execution when unchanged, and hold-on-drift when master `seq` or local fingerprint changed.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use arborsync_core::LoadedSlave;
use arborsync_core::config::CheckoutConfig;
use arborsync_core::hash::FileNode;
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{Master, Reply as MasterReply};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{FileMetadata, hash_bytes};
use arborsync_core::path::CanonicalPath;
use arborsync_core::plan::PlanAction;
use arborsync_core::protocol::{
    ChangeEntry, ChangeKind, ProtocolMessage, TransferId, TransferOutcome, TransferResult,
};
use arborsync_core::slave::Slave;
use arborsync_core::storage::{CheckoutId, LastSyncedRow, RedbStorage, TOMBSTONE_MAX_AGE_SECS};
use arborsync_core::test_support::{
    ALICE, BACKUP, MASTER_PIN, MemoryContent, SyncSandbox, TestMaster, TestSlave, file_meta, p,
    slave_acl, two_slave_master,
};
use arborsync_core::LoadedMaster;
use redb::{Database, ReadableTableMetadata, TableDefinition};

const TOMBSTONES_TBL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones");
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
    basis: Option<FileNode>,
    base_seq: Option<u64>,
    authoritative: bool,
) -> (TransferOutcome, u64) {
    master.offer(bytes);
    let msg = ProtocolMessage::FileAnnounce {
        transfer_id: TransferId(1),
        checkout_id: checkout_id.into(),
        path: p(path),
        new: file_meta(bytes),
        basis,
        basis_meta: None,
        base_seq,
        authoritative,
    };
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
    limit: u32,
) -> (Vec<ChangeEntry>, u64, u64, bool) {
    match master
        .handle(
            peer,
            ProtocolMessage::GetChanges {
                checkout_id: checkout_id.into(),
                since_seq,
                limit,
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
                    MasterReply::SendMany(ms) => to_slave.extend(ms),
                    MasterReply::Quiet | MasterReply::Hangup { .. } | MasterReply::Bulk(_) => {}
                }
            }
            SlaveReply::Hangup { .. } => {}
        }
    };

    for _ in 0..300 {
        if let Some(m) = to_slave.pop_front() {
            let reply = slave.handle(m).unwrap();
            handle_slave_reply(reply, master, &mut to_master, &mut to_slave);
            continue;
        }
        if let Some(msg) = to_master.pop_front() {
            sent_by_slave.push(msg.clone());
            match master.handle(peer, msg).unwrap() {
                MasterReply::Send(m) => to_slave.push_back(m),
                MasterReply::SendMany(ms) => to_slave.extend(ms),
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
    let (o1, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/a.txt", b"a-v1", None, None, false);
    assert!(matches!(o1, TransferOutcome::Accepted(_)));
    assert!(s1 > seq0);

    let (o2, s2) = commit_file_with(&mut master, BACKUP, "root", "/docs/readme.md", b"doc-v1", None, None, false);
    assert!(matches!(o2, TransferOutcome::Accepted(_)));
    assert!(s2 > s1);

    let (o3, s3) = commit_file_with(&mut master, BACKUP, "root", "/src/b.txt", b"b-v1", None, None, false);
    assert!(matches!(o3, TransferOutcome::Accepted(_)));
    assert!(s3 > s2);

    // Update /src/a.txt using base_seq = Some(s1); old seq for /src/a.txt is superseded.
    let basis_a1 = file_node(&file_meta(b"a-v1"));
    let (o4, s4) = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/a.txt",
        b"a-v2",
        Some(basis_a1),
        Some(s1),
        false,
    );
    assert!(matches!(o4, TransferOutcome::Accepted(_)));
    assert!(s4 > s3);

    // Delete /src/b.txt; creates a tombstone at s5.
    let basis_b1 = file_node(&file_meta(b"b-v1"));
    let del_reply = master
        .handle(
            BACKUP,
            ProtocolMessage::Delete {
                transfer_id: TransferId(99),
                checkout_id: "root".into(),
                path: p("/src/b.txt"),
                basis: basis_b1,
                base_seq: Some(s3),
                authoritative: false,
            },
        )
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
        Some(basis_a1),
        Some(s1),
        false,
    );
    assert!(matches!(o_replay, TransferOutcome::Accepted(_)));
    assert_eq!(s_replay, s4, "idempotent replay must return the existing entry_seq");
    assert_eq!(
        master.master_seq().unwrap(),
        seq_before_replay,
        "idempotent replay must not advance master_seq"
    );

    // 3. Prefix-filtered pagination for Alice's "/src" checkout with limit = 1.
    let mut collected: Vec<ChangeEntry> = Vec::new();
    let mut cursor = 0u64;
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
    let _ = commit_file_with(&mut master, BACKUP, "root", "/src/keep.txt", b"keep-v1", None, None, false);
    let (_, s_doomed) = commit_file_with(&mut master, BACKUP, "root", "/src/doomed.txt", b"goodbye", None, None, false);
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
    assert_eq!(fs::read(local_alice.join("keep.txt")).unwrap(), b"keep-v1");
    assert_eq!(fs::read(local_alice.join("doomed.txt")).unwrap(), b"goodbye");
    let ck_src = CheckoutId::new("src");
    let alice_synced_before = alice.storage().synced_seq(&ck_src).unwrap();
    assert!(alice_synced_before >= s_doomed);

    // Disconnect Alice.
    master.disconnect(ALICE);
    alice.reset_session_state();

    // While Alice is offline, Backup deletes /src/doomed.txt and updates /src/keep.txt.
    let del_basis = file_node(&file_meta(b"goodbye"));
    let _ = master
        .handle(
            BACKUP,
            ProtocolMessage::Delete {
                transfer_id: TransferId(10),
                checkout_id: "root".into(),
                path: p("/src/doomed.txt"),
                basis: del_basis,
                base_seq: Some(s_doomed),
                authoritative: false,
            },
        )
        .unwrap();
    let keep_basis = file_node(&file_meta(b"keep-v1"));
    let _ = commit_file_with(
        &mut master,
        BACKUP,
        "root",
        "/src/keep.txt",
        b"keep-v2",
        Some(keep_basis),
        None,
        false,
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
        .read_changes_since(&p("/src"), 0, 100)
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
        alice.storage().synced_seq(&ck_src).unwrap(),
        master.master_seq().unwrap(),
        "Alice's synced_seq must advance to master_seq after Merkle convergence"
    );
}

// =========================================================================
// Test 3: Authoritative push flag bypassing base_seq / CAS
// =========================================================================

#[test]
fn authoritative_push_and_delete_bypass_stale_base_seq_and_cas() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    // Seed /src/config.toml at v1, then advance to v2.
    let (_, s1) = commit_file_with(&mut master, ALICE, "src", "/src/config.toml", b"v1", None, None, false);
    let basis_v1 = file_node(&file_meta(b"v1"));
    let (o2, s2) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/config.toml",
        b"v2",
        Some(basis_v1),
        Some(s1),
        false,
    );
    assert!(matches!(o2, TransferOutcome::Accepted(_)));
    assert!(s2 > s1);

    // Non-authoritative push with stale basis_v1 & stale base_seq=s1 MUST be CAS-rejected.
    let (o_rej, _) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/config.toml",
        b"v3-non-auth",
        Some(basis_v1),
        Some(s1),
        false,
    );
    assert!(matches!(o_rej, TransferOutcome::Rejected { .. }));
    assert_eq!(sandbox.read_central("src/config.toml"), b"v2");

    // Authoritative push with the SAME stale basis_v1 & base_seq=s1 MUST succeed!
    let (o_auth, s3) = commit_file_with(
        &mut master,
        ALICE,
        "src",
        "/src/config.toml",
        b"v3-authoritative",
        Some(basis_v1),
        Some(s1),
        true,
    );
    assert!(matches!(o_auth, TransferOutcome::Accepted(_)));
    assert!(s3 > s2);
    assert_eq!(sandbox.read_central("src/config.toml"), b"v3-authoritative");

    // Non-authoritative delete with stale basis_v1 MUST be CAS-rejected.
    let rej_del = master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                transfer_id: TransferId(50),
                checkout_id: "src".into(),
                path: p("/src/config.toml"),
                basis: basis_v1,
                base_seq: Some(s1),
                authoritative: false,
            },
        )
        .unwrap();
    assert!(matches!(
        rej_del,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected { .. },
            ..
        }))
    ));
    assert!(sandbox.central_exists("src/config.toml"));

    // Authoritative delete with stale basis_v1 MUST succeed!
    let auth_del = master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                transfer_id: TransferId(51),
                checkout_id: "src".into(),
                path: p("/src/config.toml"),
                basis: basis_v1,
                base_seq: Some(s1),
                authoritative: true,
            },
        )
        .unwrap();
    let s4 = match auth_del {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(None),
            master_seq,
            ..
        })) => master_seq,
        other => panic!("expected authoritative delete accept, got {other:?}"),
    };
    assert!(s4 > s3);
    assert!(!sandbox.central_exists("src/config.toml"));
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
    let (_, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/to_delete.txt", b"old", None, None, false);
    let (_, _) = commit_file_with(&mut master, BACKUP, "root", "/src/remote_new.txt", b"new-from-master", None, None, false);

    // Prepare Alice's checkout & persistent redb database.
    let local_alice = sandbox.add_checkout("dev-alice", "src");
    let cfg_alice = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local_alice.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-safe.redb");

    // Put /src/to_delete.txt (matching last_synced) and /src/local_edit.txt (new local file) on disk.
    fs::write(local_alice.join("to_delete.txt"), b"old").unwrap();
    fs::write(local_alice.join("local_edit.txt"), b"edited-locally").unwrap();

    // Delete /src/to_delete.txt on master so master has a tombstone for it.
    let del_basis = file_node(&file_meta(b"old"));
    let _ = master
        .handle(
            BACKUP,
            ProtocolMessage::Delete {
                transfer_id: TransferId(20),
                checkout_id: "root".into(),
                path: p("/src/to_delete.txt"),
                basis: del_basis,
                base_seq: Some(s1),
                authoritative: false,
            },
        )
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
            !sent.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { .. }
                    | ProtocolMessage::Delete { .. }
                    | ProtocolMessage::Rename { .. }
            )),
            "safe mode must never send commits to master"
        );
        assert!(local_alice.join("to_delete.txt").exists(), "safe mode must not delete local files");
        assert!(!local_alice.join("remote_new.txt").exists(), "safe mode must not write pulled files");

        let plans = alice.plans(None);
        let plan = plans
            .iter()
            .find(|pl| pl.checkout_id == "src")
            .expect("plan for src");
        assert_eq!(plan.master_seq, mseq_preview);
        let actions: BTreeMap<CanonicalPath, PlanAction> = plan
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.action))
            .collect();
        assert_eq!(actions.get(&p("/src/remote_new.txt")), Some(&PlanAction::Pull));
        assert_eq!(actions.get(&p("/src/to_delete.txt")), Some(&PlanAction::DeleteLocal));
        assert_eq!(actions.get(&p("/src/local_edit.txt")), Some(&PlanAction::PushEdit));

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
        commit_file_with(&mut master, BACKUP, "root", "/src/extra.txt", b"surprise", None, None, false);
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
            !sent.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { .. } | ProtocolMessage::Delete { .. }
            )),
            "held slave must not send commits"
        );
        assert!(local_alice.join("to_delete.txt").exists(), "held slave must not delete local files");
        assert!(!local_alice.join("remote_new.txt").exists(), "held slave must not pull files");

        let updated = alice
            .storage()
            .saved_plan(&ck_src)
            .unwrap()
            .expect("updated saved plan");
        assert_eq!(updated.master_seq, mseq_drifted);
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
            !sent.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { .. } | ProtocolMessage::Delete { .. }
            )),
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

        // Periodic rescan RootReport confirms both checkouts converged to master_seq,
        // allowing production maybe_gc_tombstones() to reclaim every tombstone.
        let a_rescan = alice.run_rescan_stats("src");
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, a_rescan);
        let b_rescan = backup.run_rescan_stats("bak");
        pump_pair(&sandbox, &mut master, BACKUP, &mut backup, b_rescan);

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
            .read_changes_since(&p("/"), 0, 100)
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
        let (_, _, m0, _) = get_changes(&mut master, ALICE, "src", 0, 100);
        let (_, _, _, _) = get_changes(&mut master, BACKUP, "bak", 0, 100);
        // Confirm backup caught up via GetChanges(m0) so SLAVE_SYNCED_SEQ[(backup-1, bak)] = m0.
        let (_, _, _, _) = get_changes(&mut master, BACKUP, "bak", m0, 100);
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
            false,
        );
        let del_basis = file_node(&file_meta(b"temp"));
        let _ = master
            .handle(
                ALICE,
                ProtocolMessage::Delete {
                    transfer_id: TransferId(77),
                    checkout_id: "src".into(),
                    path: p("/src/ephemeral.txt"),
                    basis: del_basis,
                    base_seq: Some(s_put),
                    authoritative: false,
                },
            )
            .unwrap();
        s_tomb1 = master.master_seq().unwrap();
        assert!(s_tomb1 > s_base);
        let (_, _, _, _) = get_changes(&mut master, ALICE, "src", s_tomb1, 100);

        // Tombstone MUST still be retained because backup-1 is pinned at s_base.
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
        let _ = get_changes(&mut master, BACKUP, "bak", s_base2, 100);
        master.disconnect(BACKUP);

        let (_, s_put) = commit_file_with(
            &mut master,
            ALICE,
            "src",
            "/src/aged.txt",
            b"old-data",
            None,
            None,
            false,
        );
        let del_basis = file_node(&file_meta(b"old-data"));
        let _ = master
            .handle(
                ALICE,
                ProtocolMessage::Delete {
                    transfer_id: TransferId(78),
                    checkout_id: "src".into(),
                    path: p("/src/aged.txt"),
                    basis: del_basis,
                    base_seq: Some(s_put),
                    authoritative: false,
                },
            )
            .unwrap();
        s_tomb2 = master.master_seq().unwrap();
        let _ = get_changes(&mut master, ALICE, "src", s_tomb2, 100);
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
            let mut table = txn.open_table(TOMBSTONES_TBL).unwrap();
            let mut aged = [0u8; 16];
            aged[..8].copy_from_slice(&s_tomb2.to_le_bytes());
            aged[8..].copy_from_slice(&0u64.to_le_bytes());
            table.insert(b"/src/aged.txt".as_slice(), aged.as_slice()).unwrap();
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
                .read_changes_since(&p("/"), s_base2, 100)
                .unwrap()
                .truncated
        );
        assert!(
            !master
                .storage_handle()
                .read_changes_since(&p("/"), 0, 100)
                .unwrap()
                .truncated
        );
    }

    let db = Database::open(&master_db).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(txn.open_table(TOMBSTONES_TBL).unwrap().len().unwrap(), 0);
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

    let (_, s1) = commit_file_with(&mut master, BACKUP, "root", "/src/a.txt", b"a-v1", None, None, false);
    pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
    assert_eq!(fs::read(local_alice.join("a.txt")).unwrap(), b"a-v1");
    let ck_src = CheckoutId::new("src");
    assert_eq!(alice.synced_seq("src").unwrap(), s1);

    // 1. Lagging RootReport: Backup commits /src/b.txt (advancing master_seq to s2 > s1).
    //    Drop master's ChangesAvailable notification so Alice still believes synced_seq == s1,
    //    then trigger a rescan RootReport at seq=s1.
    let (_, s2) = commit_file_with(&mut master, BACKUP, "root", "/src/b.txt", b"b-v1", None, None, false);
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
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let alice_db = local_alice.parent().unwrap().join("alice-safe-trunc.redb");

    master.sub_backup(&[("root", "/")]);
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
        let _ = commit_file_with(&mut master, BACKUP, "root", "/src/old.txt", b"old-data", None, None, false);
        pump_pair(&sandbox, &mut master, ALICE, &mut alice, Vec::new());
        assert_eq!(fs::read(local_alice.join("old.txt")).unwrap(), b"old-data");
        master.disconnect(ALICE);
    }

    // While Alice is offline: delete /src/old.txt, create /src/fresh.txt, and GC tombstones!
    let old_basis = file_node(&file_meta(b"old-data"));
    let _ = master
        .handle(
            BACKUP,
            ProtocolMessage::Delete {
                transfer_id: TransferId(91),
                checkout_id: "root".into(),
                path: p("/src/old.txt"),
                basis: old_basis,
                base_seq: None,
                authoritative: false,
            },
        )
        .unwrap();
    let (_, mseq_after) =
        commit_file_with(&mut master, BACKUP, "root", "/src/fresh.txt", b"fresh-data", None, None, false);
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
    let actions: BTreeMap<CanonicalPath, PlanAction> = plan
        .entries
        .iter()
        .map(|e| (e.path.clone(), e.action))
        .collect();
    assert_eq!(actions.get(&p("/src/old.txt")), Some(&PlanAction::DeleteLocal));
    assert_eq!(actions.get(&p("/src/fresh.txt")), Some(&PlanAction::Pull));
}
