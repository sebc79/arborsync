use arborsync_core::hash::{ContentHash, DirNode, FileNode};
use arborsync_core::meta::FileMetadata;
use arborsync_core::storage::{CheckoutId, RedbStorage};
use arborsync_core::test_support::p;
use redb::{Database, ReadableTable, TableDefinition};

const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const SCHEMA_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
const SCHEMA_META_VERSION_KEY: &[u8] = b"meta_schema_version";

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
fn a_meta_row_from_a_future_schema_is_refused_not_reinterpreted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("index.redb");
    let ck = CheckoutId::master();
    {
        let store = RedbStorage::open(&path).unwrap();
        store
            .write_batch(|batch| batch.put_meta(&ck, &p("/src/foo.rs"), &meta(1)))
            .unwrap();
    }

    // 1. Unsupported `schema_meta` database version is refused immediately on `RedbStorage::open`.
    for unsupported in [0u16, 1u16, 4u16, 99u16] {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut sm = txn.open_table(SCHEMA_META).unwrap();
            sm.insert(
                SCHEMA_META_VERSION_KEY,
                unsupported.to_le_bytes().as_slice(),
            )
            .unwrap();
        }
        txn.commit().unwrap();
        drop(db);

        let open_err = match RedbStorage::open(&path) {
            Err(err) => err,
            Ok(_) => panic!("expected open to refuse schema_meta version {unsupported}"),
        };
        assert_eq!(
            open_err.to_string(),
            format!("unsupported meta schema version {unsupported}")
        );
    }

    // 2. Unsupported `meta` row prefix is refused on `get_meta` AND on `RedbStorage::open`
    //    when migrating a pre-v3 database (no `schema_meta` table).
    for unsupported in [0u16, 1u16, 4u16, 99u16] {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        let _ = txn.delete_table(SCHEMA_META).unwrap();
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

        let open_err = match RedbStorage::open(&path) {
            Err(err) => err,
            Ok(_) => panic!("expected open to refuse meta row schema version {unsupported}"),
        };
        assert_eq!(
            open_err.to_string(),
            format!("unsupported meta schema version {unsupported}")
        );

        let ro_store = RedbStorage::open_existing(&path).unwrap();
        let read_err = ro_store.get_meta(&ck, &p("/src/foo.rs")).unwrap_err();
        assert_eq!(
            read_err.to_string(),
            format!("unsupported meta schema version {unsupported}")
        );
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
fn applied_recovery_epochs_are_isolated_per_checkout_and_cleared_on_delete_checkout() {
    use arborsync_core::recovery::{AppliedEpochRecord, EpochId};

    let (_dir, store) = open_tmp();
    let src = CheckoutId::new("src");
    let bak = CheckoutId::new("bak");
    let r1 = AppliedEpochRecord {
        epoch_id: EpochId::random(),
        seq: 1,
    };
    let r2 = AppliedEpochRecord {
        epoch_id: EpochId::random(),
        seq: 2,
    };

    store.put_applied_recovery(&src, &p("/src"), r1).unwrap();
    assert_eq!(store.applied_recovery(&src, &p("/src")).unwrap(), Some(r1));
    assert_eq!(store.applied_recovery(&bak, &p("/src")).unwrap(), None);

    store.put_applied_recovery(&bak, &p("/src"), r2).unwrap();
    assert_eq!(store.applied_recovery(&src, &p("/src")).unwrap(), Some(r1));
    assert_eq!(store.applied_recovery(&bak, &p("/src")).unwrap(), Some(r2));

    store.delete_checkout(&src).unwrap();
    assert_eq!(store.applied_recovery(&src, &p("/src")).unwrap(), None);
    assert_eq!(store.applied_recovery(&bak, &p("/src")).unwrap(), Some(r2));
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
