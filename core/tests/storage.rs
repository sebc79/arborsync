use std::collections::HashMap;
use std::fs;

use arborsync_core::hash::{ContentHash, DirNode, FileNode};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::FileMetadata;
use arborsync_core::plan::{PlanAction, PlanEntry, SyncPlan};
use arborsync_core::protocol::{
    CHANGES_PAGE_MAX_BYTES, ChangeKind, MAX_CONTROL_FRAME, ProtocolMessage, encode_control,
};
use arborsync_core::storage::{CheckoutId, LastSyncedRow, RedbStorage, TOMBSTONE_MAX_AGE_SECS};
use arborsync_core::test_support::p;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("synced_seq");
const TOMBSTONES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones");
const TOMBSTONES_BY_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones_by_seq");
const CHANGE_LOG: TableDefinition<&[u8], &[u8]> = TableDefinition::new("change_log");
const SLAVE_SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slave_synced_seq");

fn open_tmp() -> (tempfile::TempDir, RedbStorage) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = RedbStorage::open(&dir.path().join("index.redb")).expect("open");
    (dir, store)
}

fn meta(content_byte: u8) -> FileMetadata {
    FileMetadata::file(1, 0, 0o100644, ContentHash::from_bytes([content_byte; 32]))
}

#[test]
fn write_is_invisible_until_commit() {
    let (_dir, store) = open_tmp();
    let ck = CheckoutId::master();

    let mut txn = store.begin_write().unwrap();
    {
        let mut batch = txn.batch();
        batch.put_meta(&ck, &p("/src/foo.rs"), &meta(1)).unwrap();
    }
    drop(txn);
    assert!(store.get_meta(&ck, &p("/src/foo.rs")).unwrap().is_none());

    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/src/foo.rs"), &meta(1))?;
            batch.put_dir_node(&ck, &p("/src"), DirNode::from_bytes([9; 32]))?;
            batch.put_last_synced(&ck, &p("/src/foo.rs"), FileNode::from_bytes([8; 32]), None)?;
            Ok(())
        })
        .unwrap();

    assert_eq!(
        store.get_meta(&ck, &p("/src/foo.rs")).unwrap(),
        Some(meta(1))
    );
    assert_eq!(
        store.get_dir_node(&ck, &p("/src")).unwrap(),
        Some(DirNode::from_bytes([9; 32]))
    );
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/foo.rs")).unwrap(),
        Some(FileNode::from_bytes([8; 32]))
    );
    assert_eq!(
        store
            .get_last_synced_content(&ck, &p("/src/foo.rs"))
            .unwrap(),
        None
    );
}

#[test]
fn last_synced_row_keeps_the_content_hash() {
    let (_dir, store) = open_tmp();
    let ck = CheckoutId::master();
    let node = FileNode::from_bytes([8; 32]);
    let hash = ContentHash::from_bytes([3; 32]);
    store
        .write_batch(|batch| batch.put_last_synced(&ck, &p("/src/foo.rs"), node, Some(hash)))
        .unwrap();
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/foo.rs")).unwrap(),
        Some(node)
    );
    assert_eq!(
        store
            .get_last_synced_content(&ck, &p("/src/foo.rs"))
            .unwrap(),
        Some(hash)
    );
}

#[test]
fn range_follows_interest_and_isolates_checkouts() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();
    let src = CheckoutId::new("src");
    store
        .write_batch(|batch| {
            batch.put_meta(&master, &p("/src/foo.rs"), &meta(1))?;
            batch.put_meta(&master, &p("/src2/bar.rs"), &meta(2))?;
            batch.put_meta(&src, &p("/src/foo.rs"), &meta(3))?;
            batch.put_dir_node(&master, &p("/src"), DirNode::from_bytes([9; 32]))?;
            batch.put_dir_node(&master, &p("/src2"), DirNode::from_bytes([7; 32]))?;
            Ok(())
        })
        .unwrap();

    let under_src = store.range_meta(&master, &p("/src")).unwrap();
    assert_eq!(under_src.len(), 1);
    assert_eq!(under_src[0].0, p("/src/foo.rs"));
    assert_eq!(
        under_src[0].1.content_hash(),
        ContentHash::from_bytes([1; 32])
    );

    let dirs = store.range_dir_nodes(&master, &p("/src")).unwrap();
    assert_eq!(dirs, vec![(p("/src"), DirNode::from_bytes([9; 32]))]);

    assert_eq!(
        store
            .get_meta(&src, &p("/src/foo.rs"))
            .unwrap()
            .unwrap()
            .content_hash(),
        ContentHash::from_bytes([3; 32])
    );
}

#[test]
fn range_and_prefix_delete_keep_descendants_past_sorting_siblings() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();
    store
        .write_batch(|batch| {
            batch.put_meta(&master, &p("/src.foo"), &meta(4))?;
            batch.put_meta(&master, &p("/src/foo.rs"), &meta(5))?;
            batch.put_dir_node(&master, &p("/src"), DirNode::from_bytes([6; 32]))?;
            batch.put_dir_node(&master, &p("/src.foo"), DirNode::from_bytes([7; 32]))?;
            Ok(())
        })
        .unwrap();

    let under_src = store.range_meta(&master, &p("/src")).unwrap();
    assert_eq!(
        under_src
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["/src/foo.rs"]
    );
    let dirs = store.range_dir_nodes(&master, &p("/src")).unwrap();
    assert_eq!(dirs, vec![(p("/src"), DirNode::from_bytes([6; 32]))]);

    store
        .write_batch(|batch| {
            batch.del_meta_prefix(&master, &p("/src"))?;
            batch.del_dir_prefix(&master, &p("/src"))?;
            Ok(())
        })
        .unwrap();

    assert!(
        store
            .get_meta(&master, &p("/src/foo.rs"))
            .unwrap()
            .is_none()
    );
    assert!(store.get_dir_node(&master, &p("/src")).unwrap().is_none());
    assert_eq!(
        store.get_meta(&master, &p("/src.foo")).unwrap(),
        Some(meta(4))
    );
    assert_eq!(
        store.get_dir_node(&master, &p("/src.foo")).unwrap(),
        Some(DirNode::from_bytes([7; 32]))
    );
}

#[test]
fn range_meta_of_an_early_dir_returns_only_that_subtree() {
    let (_dir, store) = open_tmp();
    let ck = CheckoutId::master();
    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/aaa/d00/f00.txt"), &meta(1))?;
            batch.put_meta(&ck, &p("/aaa/d00/f01.txt"), &meta(2))?;
            for i in 0..512 {
                batch.put_meta(&ck, &p(&format!("/zzz/f{i:05}")), &meta(3))?;
            }
            Ok(())
        })
        .unwrap();

    let under = store.range_meta(&ck, &p("/aaa/d00")).unwrap();
    assert_eq!(
        under
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["/aaa/d00/f00.txt", "/aaa/d00/f01.txt"]
    );
}

#[test]
fn prefix_delete_and_checkout_delete() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();
    store
        .write_batch(|batch| {
            batch.put_meta(&master, &p("/src/foo.rs"), &meta(1))?;
            batch.put_meta(&master, &p("/src2/bar.rs"), &meta(2))?;
            batch.put_dir_node(&master, &p("/src"), DirNode::from_bytes([9; 32]))?;
            batch.put_dir_node(&master, &p("/src2"), DirNode::from_bytes([7; 32]))?;
            batch.put_last_synced(
                &master,
                &p("/src/foo.rs"),
                FileNode::from_bytes([8; 32]),
                None,
            )?;
            Ok(())
        })
        .unwrap();

    store
        .write_batch(|batch| {
            batch.del_meta_prefix(&master, &p("/src"))?;
            batch.del_dir_prefix(&master, &p("/src"))?;
            batch.del_last_synced(&master, &p("/src/foo.rs"))?;
            Ok(())
        })
        .unwrap();

    assert!(
        store
            .get_meta(&master, &p("/src/foo.rs"))
            .unwrap()
            .is_none()
    );
    assert!(store.get_dir_node(&master, &p("/src")).unwrap().is_none());
    assert!(
        store
            .get_last_synced(&master, &p("/src/foo.rs"))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_meta(&master, &p("/src2/bar.rs"))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.get_dir_node(&master, &p("/src2")).unwrap(),
        Some(DirNode::from_bytes([7; 32]))
    );

    store.delete_checkout(&master).unwrap();
    assert!(store.range_meta(&master, &p("/")).unwrap().is_empty());
    assert!(store.range_dir_nodes(&master, &p("/")).unwrap().is_empty());
}

#[test]
fn purge_prefix_clears_all_three_tables_and_spares_the_sibling() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();
    store
        .write_batch(|batch| {
            batch.put_meta(&master, &p("/src/foo.rs"), &meta(1))?;
            batch.put_meta(&master, &p("/src2/bar.rs"), &meta(2))?;
            batch.put_dir_node(&master, &p("/src"), DirNode::from_bytes([9; 32]))?;
            batch.put_dir_node(&master, &p("/src2"), DirNode::from_bytes([7; 32]))?;
            batch.put_last_synced(
                &master,
                &p("/src/foo.rs"),
                FileNode::from_bytes([8; 32]),
                None,
            )?;
            batch.put_last_synced(
                &master,
                &p("/src2/bar.rs"),
                FileNode::from_bytes([6; 32]),
                None,
            )?;
            Ok(())
        })
        .unwrap();

    store
        .write_batch(|batch| batch.purge_prefix(&master, &p("/src")))
        .unwrap();

    assert!(
        store
            .get_meta(&master, &p("/src/foo.rs"))
            .unwrap()
            .is_none()
    );
    assert!(store.get_dir_node(&master, &p("/src")).unwrap().is_none());
    assert!(
        store
            .get_last_synced(&master, &p("/src/foo.rs"))
            .unwrap()
            .is_none()
    );

    assert_eq!(
        store.get_meta(&master, &p("/src2/bar.rs")).unwrap(),
        Some(meta(2))
    );
    assert_eq!(
        store.get_dir_node(&master, &p("/src2")).unwrap(),
        Some(DirNode::from_bytes([7; 32]))
    );
    assert_eq!(
        store.get_last_synced(&master, &p("/src2/bar.rs")).unwrap(),
        Some(FileNode::from_bytes([6; 32]))
    );
}

#[test]
fn del_entry_clears_one_path_from_all_three_tables() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();
    store
        .write_batch(|batch| {
            batch.put_meta(&master, &p("/src"), &meta(1))?;
            batch.put_dir_node(&master, &p("/src"), DirNode::from_bytes([9; 32]))?;
            batch.put_last_synced(&master, &p("/src"), FileNode::from_bytes([8; 32]), None)?;
            batch.put_meta(&master, &p("/src/foo.rs"), &meta(2))?;
            Ok(())
        })
        .unwrap();

    store
        .write_batch(|batch| batch.del_entry(&master, &p("/src")))
        .unwrap();

    assert!(store.get_meta(&master, &p("/src")).unwrap().is_none());
    assert!(store.get_dir_node(&master, &p("/src")).unwrap().is_none());
    assert!(
        store
            .get_last_synced(&master, &p("/src"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.get_meta(&master, &p("/src/foo.rs")).unwrap(),
        Some(meta(2))
    );
}

#[test]
fn a_meta_row_from_a_different_schema_clears_and_rebuilds_cache_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("index.redb");
    let ck = CheckoutId::master();

    for unsupported in [1u16, 2u16, 3u16, 4u16, 5u16, 6u16, 7u16, 99u16] {
        let prev_epoch = {
            let store = RedbStorage::open(&path).unwrap();
            let epoch = store.master_epoch().unwrap();
            assert_ne!(epoch, 0);
            store
                .write_batch(|batch| batch.put_meta(&ck, &p("/src/foo.rs"), &meta(1)))
                .unwrap();
            epoch
        };
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(META).unwrap();
            let (key, value) = {
                let mut rows = table.iter().unwrap();
                let (key, value) = rows.next().unwrap().unwrap();
                (key.value().to_vec(), value.value().to_vec())
            };
            let mut rewritten = unsupported.to_le_bytes().to_vec();
            rewritten.extend_from_slice(&value[2..]);
            table.insert(key.as_slice(), rewritten.as_slice()).unwrap();
        }
        txn.commit().unwrap();
        drop(db);

        let store = RedbStorage::open(&path).unwrap();
        assert_eq!(store.get_meta(&ck, &p("/src/foo.rs")).unwrap(), None);
        let new_epoch = store.master_epoch().unwrap();
        assert_ne!(new_epoch, 0);
        assert_ne!(new_epoch, prev_epoch, "schema reset (v{unsupported}) must rotate master_epoch");
    }
}

#[test]
fn reopen_sees_committed_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("index.redb");
    let ck = CheckoutId::new("bak");
    let meta = FileMetadata::directory(12, 0o040755);

    {
        let store = RedbStorage::open(&path).unwrap();
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/"), &meta)?;
                batch.put_dir_node(&ck, &p("/"), DirNode::from_bytes([4; 32]))?;
                Ok(())
            })
            .unwrap();
    }

    let store = RedbStorage::open(&path).unwrap();
    assert_eq!(store.get_meta(&ck, &p("/")).unwrap(), Some(meta));
    assert_eq!(
        store.get_dir_node(&ck, &p("/")).unwrap(),
        Some(DirNode::from_bytes([4; 32]))
    );
    assert!(
        store
            .get_meta(&CheckoutId::master(), &p("/"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn read_txn_sees_consistent_snapshot_and_last_synced_row() {
    let (_dir, store) = open_tmp();
    let ck = CheckoutId::master();
    let node = FileNode::from_bytes([5; 32]);
    let hash = ContentHash::from_bytes([6; 32]);
    let dir_hash = DirNode::from_bytes([7; 32]);

    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/src/a.txt"), &meta(1))?;
            batch.put_dir_node(&ck, &p("/src"), dir_hash)?;
            batch.put_last_synced(&ck, &p("/src/a.txt"), node, Some(hash))?;
            Ok(())
        })
        .unwrap();

    let snap = store.begin_read().unwrap();

    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/src/a.txt"), &meta(9))?;
            batch.put_meta(&ck, &p("/src/b.txt"), &meta(2))?;
            batch.put_dir_node(&ck, &p("/src"), DirNode::from_bytes([8; 32]))?;
            Ok(())
        })
        .unwrap();

    assert_eq!(snap.get_meta(&ck, &p("/src/a.txt")).unwrap(), Some(meta(1)));
    assert_eq!(snap.get_meta(&ck, &p("/src/b.txt")).unwrap(), None);
    assert_eq!(snap.get_dir_node(&ck, &p("/src")).unwrap(), Some(dir_hash));
    let row = snap
        .get_last_synced_row(&ck, &p("/src/a.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(row.node, node);
    assert_eq!(row.content_hash, Some(hash));

    drop(snap);
    let fresh = store.begin_read().unwrap();
    assert_eq!(
        fresh.get_meta(&ck, &p("/src/a.txt")).unwrap(),
        Some(meta(9))
    );
    assert_eq!(
        fresh.get_meta(&ck, &p("/src/b.txt")).unwrap(),
        Some(meta(2))
    );
}

#[test]
fn change_log_compacts_to_one_row_per_path_across_overwrites_and_recreates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("index.redb");
    let master = CheckoutId::master();
    let path = p("/src/hot.txt");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        for i in 0u8..100 {
            store
                .write_batch(|batch| batch.put_meta(&master, &path, &meta(i)))
                .unwrap();
        }
        store
            .write_batch(|batch| batch.del_meta(&master, &path))
            .unwrap();
        for i in 100u8..105 {
            store
                .write_batch(|batch| batch.put_meta(&master, &path, &meta(i)))
                .unwrap();
        }
        let page = store
            .read_changes_since(
                &p("/"),
                0,
                None,
                arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            )
            .unwrap();
        assert!(!page.truncated);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].path, path);
        assert_eq!(page.entries[0].kind, ChangeKind::Present(meta(104)));
    }

    let db = Database::open(&db_path).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(
        txn.open_table(CHANGE_LOG).unwrap().len().unwrap(),
        1,
        "CHANGE_LOG must hold exactly 1 row for 1 live path after 105 overwrites + delete/recreate"
    );
    assert_eq!(txn.open_table(TOMBSTONES).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(TOMBSTONES_BY_SEQ).unwrap().len().unwrap(), 0);
}

#[test]
fn tombstone_gc_preserves_live_change_log_rows_and_snapshot_from_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("index.redb");
    let master = CheckoutId::master();
    let keep = p("/src/keep.txt");
    let doomed = p("/src/doomed.txt");
    let later = p("/src/later.txt");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        store
            .write_batch(|batch| {
                batch.put_meta(&master, &keep, &meta(1))?; // seq 1
                batch.put_meta(&master, &doomed, &meta(2))?; // seq 2
                batch.del_meta(&master, &doomed)?; // seq 3 (tombstone)
                batch.put_meta(&master, &later, &meta(3))?; // seq 4
                batch.del_meta(&master, &later)?; // seq 5 (tombstone)
                Ok(())
            })
            .unwrap();

        // Fast path: cutoff below oldest tombstone performs zero write transactions.
        let bytes_before = fs::read(&db_path).unwrap();
        assert_eq!(store.gc_tombstones(2, TOMBSTONE_MAX_AGE_SECS, 0).unwrap(), 0);
        assert_eq!(fs::read(&db_path).unwrap(), bytes_before);

        // Seq-ordered scan reclaims seq 3 and stops at unexpired seq 5.
        assert_eq!(store.gc_tombstones(3, TOMBSTONE_MAX_AGE_SECS, 0).unwrap(), 1);
        assert_eq!(store.tombstone_seq(&doomed).unwrap(), None);
        assert_eq!(store.tombstone_seq(&later).unwrap(), Some(5));

        // Reclaim the remaining tombstone at seq 5.
        assert_eq!(store.gc_tombstones(5, TOMBSTONE_MAX_AGE_SECS, 0).unwrap(), 1);
        assert_eq!(store.tombstone_seq(&later).unwrap(), None);

        // Full re-snapshot from seq 0 MUST NOT be truncated and MUST still contain live file keep.
        let snap = store
            .read_changes_since(
                &p("/"),
                0,
                None,
                arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            )
            .unwrap();
        assert!(!snap.truncated, "since_seq = 0 must never be truncated");
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].path, keep);
        assert_eq!(snap.entries[0].kind, ChangeKind::Present(meta(1)));

        // Incremental sync from 1 (< oldest_retained = 5) MUST be truncated; from 5 is not.
        assert!(
            store
                .read_changes_since(
                    &p("/"),
                    1,
                    None,
                    arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                )
                .unwrap()
                .truncated
        );
        assert!(
            !store
                .read_changes_since(
                    &p("/"),
                    5,
                    None,
                    arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                )
                .unwrap()
                .truncated
        );
    }

    let db = Database::open(&db_path).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(txn.open_table(TOMBSTONES).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(TOMBSTONES_BY_SEQ).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(CHANGE_LOG).unwrap().len().unwrap(), 1);
}

#[test]
fn slave_synced_seq_bulk_load_flush_and_delete_lifecycle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("index.redb");
    {
        let store = RedbStorage::open(&db_path).unwrap();
        assert!(store.load_slave_synced_seqs().unwrap().is_empty());

        // Empty flush is a no-op (zero write transactions).
        let bytes_before = fs::read(&db_path).unwrap();
        store.flush_slave_synced_seqs(&[], &[]).unwrap();
        assert_eq!(fs::read(&db_path).unwrap(), bytes_before);

        store
            .flush_slave_synced_seqs(
                &[
                    (("alice".into(), "src".into()), 5),
                    (("bob".into(), "bak".into()), 10),
                ],
                &[],
            )
            .unwrap();
        assert_eq!(
            store.load_slave_synced_seqs().unwrap(),
            HashMap::from([
                (("alice".into(), "src".into()), 5),
                (("bob".into(), "bak".into()), 10),
            ])
        );

        // Update alice and remove bob in a single bulk flush.
        store
            .flush_slave_synced_seqs(
                &[(("alice".into(), "src".into()), 12)],
                &[("bob".into(), "bak".into())],
            )
            .unwrap();
        assert_eq!(
            store.load_slave_synced_seqs().unwrap(),
            HashMap::from([(("alice".into(), "src".into()), 12)])
        );

        // Remove alice so the table drains completely.
        store
            .flush_slave_synced_seqs(&[], &[("alice".into(), "src".into())])
            .unwrap();
        assert!(store.load_slave_synced_seqs().unwrap().is_empty());
    }

    let db = Database::open(&db_path).unwrap();
    let txn = db.begin_read().unwrap();
    assert_eq!(txn.open_table(SLAVE_SYNCED_SEQ).unwrap().len().unwrap(), 0);
}

#[test]
fn change_log_read_pages_by_encoded_bytes_and_fits_large_batch_in_one_mib() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();

    // Seed 600 entries under `/src` plus interleaved entries under `/other`.
    store
        .write_batch(|batch| {
            for i in 0..600u32 {
                let path = p(&format!("/src/dir/file-{i:04}.txt"));
                batch.put_meta(&master, &path, &meta((i % 251) as u8))?;
                if i % 10 == 0 {
                    let other = p(&format!("/other/skip-{i:04}.txt"));
                    batch.put_meta(&master, &other, &meta(9))?;
                }
            }
            Ok(())
        })
        .unwrap();
    let master_seq = store.master_seq().unwrap();
    assert_eq!(master_seq, 660);

    // 1. With CHANGES_PAGE_MAX_BYTES (1 MiB), all 600 `/src` entries fit in a single page
    //    (unlike the old 256-entry cap) and encode cleanly inside MAX_CONTROL_FRAME.
    let single = store
        .read_changes_since(&p("/src"), 0, None, CHANGES_PAGE_MAX_BYTES)
        .unwrap();
    assert!(!single.truncated);
    assert_eq!(single.entries.len(), 600);
    assert_eq!(single.next_seq, master_seq);
    assert_eq!(single.next_after_path, None);
    assert_eq!(single.master_seq, master_seq);
    let wire = encode_control(&ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries: single.entries.clone(),
        next_seq: single.next_seq,
        next_after_path: single.next_after_path.clone(),
        master_seq: single.master_seq,
        truncated: single.truncated,
    })
    .expect("1 MiB ChangesResponse must encode cleanly");
    assert!(wire.len() - 4 <= MAX_CONTROL_FRAME);

    // 2. With a tight byte budget (512 bytes), incremental seq-ordered pagination splits accurately
    //    by encoded bytes, never truncating mid-entry and always making forward progress.
    let mut cursor = 1u64;
    let mut pages = 0usize;
    let mut collected = Vec::new();
    while cursor < master_seq {
        let page = store.read_changes_since(&p("/src"), cursor, None, 512).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.next_after_path, None);
        assert!(page.next_seq > cursor, "next_seq must advance past cursor {cursor}");
        assert!(
            !page.entries.is_empty(),
            "tight byte budget must emit at least one entry while entries remain"
        );
        let encoded_bytes: usize = page
            .entries
            .iter()
            .map(|e| bincode::serde::encode_to_vec(e, bincode::config::standard()).unwrap().len())
            .sum();
        if page.entries.len() > 1 {
            assert!(
                encoded_bytes <= 512,
                "multi-entry page encoded to {encoded_bytes} bytes (> 512)"
            );
        }
        for e in &page.entries {
            assert!(p("/src").covers(&e.path));
        }
        collected.extend(page.entries);
        cursor = page.next_seq;
        pages += 1;
        assert!(pages < 650, "byte-capped pagination loop did not terminate");
    }
    assert!(pages > 10, "512-byte cap should split 599 entries across many pages (got {pages})");
    assert_eq!(collected.len(), 599);
    assert!(collected.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(collected, single.entries[1..]);

    // 3. Even a 1-byte budget emits >= 1 complete entry and advances after_path (snapshot) / next_seq (incremental).
    let tiny_snap = store.read_changes_since(&p("/src"), 0, None, 1).unwrap();
    assert_eq!(tiny_snap.entries.len(), 1);
    assert_eq!(tiny_snap.next_seq, 0);
    assert_eq!(tiny_snap.next_after_path, Some(tiny_snap.entries[0].path.clone()));
    let tiny_inc = store.read_changes_since(&p("/src"), 1, None, 1).unwrap();
    assert_eq!(tiny_inc.entries.len(), 1);
    assert!(tiny_inc.next_seq > 1 && tiny_inc.next_seq <= master_seq);
    assert_eq!(tiny_inc.next_after_path, None);
}

#[test]
fn narrow_checkout_snapshot_pages_by_after_path_and_ignores_other_prefixes() {
    let (_dir, store) = open_tmp();
    let master = CheckoutId::master();

    // Populate /other (and sorting siblings /narrow-extra, /narrow.txt, /narrow2) plus /narrow.
    store
        .write_batch(|batch| {
            for i in 0..50u32 {
                batch.put_meta(&master, &p(&format!("/other/f{i:03}.txt")), &meta(1))?;
            }
            batch.put_meta(&master, &p("/narrow-extra"), &meta(2))?;
            batch.put_meta(&master, &p("/narrow.txt"), &meta(3))?;
            batch.put_meta(&master, &p("/narrow2/x.txt"), &meta(4))?;
            batch.put_meta(&master, &p("/narrow"), &FileMetadata::directory(0, 0o040755))?;
            for i in (0..12u32).rev() {
                // Insert in reverse path order to prove snapshot output is path-ordered, not seq-ordered.
                batch.put_meta(
                    &master,
                    &p(&format!("/narrow/item-{i:02}.txt")),
                    &meta((i + 10) as u8),
                )?;
            }
            // Delete one /narrow entry so a tombstone exists under /narrow (must NOT appear in snapshot).
            batch.del_meta(&master, &p("/narrow/item-05.txt"))?;
            Ok(())
        })
        .unwrap();
    let master_seq = store.master_seq().unwrap();

    let mut after: Option<arborsync_core::path::CanonicalPath> = None;
    let mut collected = Vec::new();
    let mut pages = 0usize;
    loop {
        let page = store
            .read_changes_since(&p("/narrow"), 0, after.as_ref(), 256)
            .unwrap();
        assert!(!page.truncated);
        assert_eq!(page.master_seq, master_seq);
        assert!(!page.entries.is_empty());
        for e in &page.entries {
            assert!(
                p("/narrow").covers(&e.path),
                "narrow snapshot leaked outside prefix: {}",
                e.path.as_str()
            );
            assert!(matches!(e.kind, ChangeKind::Present(_)));
            assert!(e.seq > 0, "snapshot entry must carry live ENTRY_SEQ");
        }
        collected.extend(page.entries);
        pages += 1;
        match page.next_after_path {
            Some(cursor) => {
                assert_eq!(page.next_seq, 0);
                assert_eq!(cursor, collected.last().unwrap().path);
                after = Some(cursor);
            }
            None => {
                assert_eq!(page.next_seq, master_seq);
                break;
            }
        }
        assert!(pages < 20, "after_path pagination loop did not terminate");
    }

    assert!(pages >= 2, "256-byte cap must split /narrow across multiple pages (got {pages})");
    // Exact live set under /narrow: /narrow plus 11 surviving item-XX.txt (item-05 deleted), in strict path order!
    let expected: Vec<String> = std::iter::once("/narrow".to_string())
        .chain((0..12u32).filter(|&i| i != 5).map(|i| format!("/narrow/item-{i:02}.txt")))
        .collect();
    let got: Vec<String> = collected.iter().map(|e| e.path.as_str().to_string()).collect();
    assert_eq!(got, expected);
    assert!(collected.windows(2).all(|w| w[0].path < w[1].path));
}

#[test]
fn master_epoch_lifecycle_synced_state_and_reset_checkout_epoch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("index.redb");

    // 1. Fresh DB generates non-zero master_epoch; reopen preserves exact same epoch.
    let epoch1 = {
        let store = RedbStorage::open(&db_path).unwrap();
        let e = store.master_epoch().unwrap();
        assert_ne!(e, 0);
        e
    };
    {
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.master_epoch().unwrap(), epoch1);

        // 2. synced_state defaults to (0, 0) and round-trips (epoch, seq).
        let ck_a = CheckoutId::new("a");
        let ck_b = CheckoutId::new("b");
        assert_eq!(reopened.synced_state(&ck_a).unwrap(), (0, 0));
        reopened.set_synced_state(&ck_a, epoch1, 42).unwrap();
        reopened.set_synced_state(&ck_b, epoch1, 99).unwrap();
        assert_eq!(reopened.synced_state(&ck_a).unwrap(), (epoch1, 42));

        let m_a = meta(1);
        let m_b = meta(2);
        reopened
            .write_batch(|b| {
                b.put_last_synced_row(
                    &ck_a,
                    &p("/a/f.txt"),
                    &LastSyncedRow {
                        node: file_node(&m_a),
                        content_hash: Some(m_a.content_hash()),
                        meta: Some(m_a.clone()),
                        base_seq: Some(10),
                    },
                )?;
                b.put_last_synced_row(
                    &ck_b,
                    &p("/b/g.txt"),
                    &LastSyncedRow {
                        node: file_node(&m_b),
                        content_hash: Some(m_b.content_hash()),
                        meta: Some(m_b.clone()),
                        base_seq: Some(20),
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let plan_a = SyncPlan::build(
            "a".into(),
            vec![PlanEntry { path: p("/a/f.txt"), action: PlanAction::Pull, seq: Some(11) }],
            Default::default(),
        )
        .to_saved();
        let plan_b = SyncPlan::build(
            "b".into(),
            vec![PlanEntry { path: p("/b/g.txt"), action: PlanAction::Pull, seq: Some(21) }],
            Default::default(),
        )
        .to_saved();
        reopened.set_saved_plan(&ck_a, &plan_a).unwrap();
        reopened.set_saved_plan(&ck_b, &plan_b).unwrap();

        // 3. reset_checkout_epoch resets ONLY ck_a atomically: (new_epoch, 0), base_seq=None
        //    preserving node/content_hash/meta, and deletes SAVED_PLAN[ck_a].
        let epoch2 = epoch1 ^ 0x55aa_55aa_55aa_55aa;
        reopened.reset_checkout_epoch(&ck_a, epoch2).unwrap();
        assert_eq!(reopened.synced_state(&ck_a).unwrap(), (epoch2, 0));
        assert_eq!(reopened.saved_plan(&ck_a).unwrap(), None);
        let row_a = reopened
            .begin_read()
            .unwrap()
            .get_last_synced_row(&ck_a, &p("/a/f.txt"))
            .unwrap()
            .expect("LAST_SYNCED row preserved");
        assert_eq!(row_a.node, file_node(&m_a));
        assert_eq!(row_a.content_hash, Some(m_a.content_hash()));
        assert_eq!(row_a.meta, Some(m_a));
        assert_eq!(row_a.base_seq, None);

        // ck_b must remain untouched.
        assert_eq!(reopened.synced_state(&ck_b).unwrap(), (epoch1, 99));
        assert_eq!(reopened.saved_plan(&ck_b).unwrap(), Some(plan_b));
        let row_b = reopened
            .begin_read()
            .unwrap()
            .get_last_synced_row(&ck_b, &p("/b/g.txt"))
            .unwrap()
            .unwrap();
        assert_eq!(row_b.base_seq, Some(20));
    }

    // 4. Legacy 8-byte SYNCED_SEQ (v7) with empty META also triggers schema reset and new epoch.
    {
        let db = Database::open(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(SYNCED_SEQ)
            .unwrap()
            .insert(b"a".as_slice(), 77u64.to_le_bytes().as_slice())
            .unwrap();
        txn.commit().unwrap();
    }
    let after_legacy = RedbStorage::open(&db_path).unwrap();
    let epoch3 = after_legacy.master_epoch().unwrap();
    assert_ne!(epoch3, 0);
    assert_ne!(epoch3, epoch1);
    assert_eq!(after_legacy.synced_state(&CheckoutId::new("a")).unwrap(), (0, 0));
}
