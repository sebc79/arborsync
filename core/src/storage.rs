use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::{Bound, ControlFlow};
use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, DirNode, FileNode};
use crate::merkle::{DirChild, empty_dir_node, file_node, hash_dir_entry_bytes};
use crate::meta::{EntryKind, FileMetadata, StatFingerprint, now_wall_ns};
use crate::path::{CanonicalPath, EntryName};
use crate::plan::SavedSyncPlan;
use crate::protocol::{ChangeEntry, ChangeKind};

/// Layout of stored index rows. Bumped when any row encoding or table invariant changes.
/// On mismatch, `RedbStorage::open` drops and recreates all tables cleanly.
pub const META_SCHEMA_VERSION: u16 = 9;

/// Maximum time (7 days) a tombstone is retained for offline/lagging slaves before
/// age-cap GC reclaims it and advances `oldest_retained_seq`.
pub const TOMBSTONE_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// Stored `META` table payload (schema v3): `FileMetadata` paired with an
/// optional POSIX [`StatFingerprint`] and the wall-clock timestamp when the
/// row was observed/written (for git's racy-clean hash-cache check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaRow {
    pub meta: FileMetadata,
    pub stat: Option<StatFingerprint>,
    pub observed_at_ns: i64,
}

impl MetaRow {
    pub fn new(meta: FileMetadata, stat: Option<StatFingerprint>, observed_at_ns: i64) -> Self {
        Self {
            meta,
            stat,
            observed_at_ns,
        }
    }

    pub fn stat_pair(&self) -> Option<(StatFingerprint, i64)> {
        self.stat.map(|fp| (fp, self.observed_at_ns))
    }
}

fn encode_meta_row(row: &MetaRow) -> Result<Vec<u8>, RedbStoreError> {
    let mut out = META_SCHEMA_VERSION.to_le_bytes().to_vec();
    out.extend(
        bincode::serde::encode_to_vec(row, bincode::config::standard())
            .map_err(|e| RedbStoreError::Bincode(e.to_string()))?,
    );
    Ok(out)
}

fn decode_meta_row(bytes: &[u8]) -> Result<MetaRow, RedbStoreError> {
    let (prefix, body) = bytes
        .split_at_checked(2)
        .ok_or_else(|| RedbStoreError::Bincode("meta row has no schema prefix".into()))?;
    let version = u16::from_le_bytes([prefix[0], prefix[1]]);
    if version != META_SCHEMA_VERSION {
        return Err(RedbStoreError::Bincode(format!(
            "meta row schema version {version} != expected {META_SCHEMA_VERSION}"
        )));
    }
    let (row, _) = bincode::serde::decode_from_slice(body, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    Ok(row)
}

fn decode_meta(bytes: &[u8]) -> Result<FileMetadata, RedbStoreError> {
    decode_meta_row(bytes).map(|row| row.meta)
}

/// Master uses the empty string. Slaves pass the checkout’s stable id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckoutId(String);

impl CheckoutId {
    pub fn master() -> Self {
        Self(String::new())
    }

    pub fn new(id: impl Into<String>) -> Self {
        let id = id.into();
        assert!(
            !id.bytes().any(|b| b == 0 || b == 1),
            "checkout id must not contain NUL (0x00) or SOH (0x01)"
        );
        Self(id)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const DIR_NODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dir_nodes");
const CHILDREN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("children");
const LAST_SYNCED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("last_synced");
const FSEVENTS_CURSORS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("fsevents_cursors");
const MASTER_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("master_seq");
const ENTRY_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entry_seq");
const TOMBSTONES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones");
const TOMBSTONES_BY_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tombstones_by_seq");
const CHANGE_LOG: TableDefinition<&[u8], &[u8]> = TableDefinition::new("change_log");
const SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("synced_seq");
const SLAVE_SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slave_synced_seq");
const SAVED_PLAN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("saved_plan");
const CONTENT_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("content_index");

const MASTER_SEQ_KEY: &[u8] = b"seq";
const MASTER_EPOCH_KEY: &[u8] = b"master_epoch";
const OLDEST_RETAINED_SEQ_KEY: &[u8] = b"oldest_retained_seq";

/// Page of master change-log entries returned by [`RedbStorage::read_changes_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePage {
    pub entries: Vec<ChangeEntry>,
    pub next_seq: u64,
    pub next_after_path: Option<CanonicalPath>,
    pub master_seq: u64,
    pub truncated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RedbStoreError {
    #[error(transparent)]
    Redb(Box<redb::Error>),
    #[error("bincode: {0}")]
    Bincode(String),
    #[error("stored hash is not 32 bytes")]
    BadHash,
    #[error("system CSPRNG failed")]
    Csprng,
}

impl RedbStoreError {
    pub fn is_index_locked(&self) -> bool {
        matches!(
            self,
            Self::Redb(err) if matches!(err.as_ref(), redb::Error::DatabaseAlreadyOpen)
        )
    }
}

macro_rules! from_redb {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for RedbStoreError {
                fn from(err: $ty) -> Self {
                    Self::Redb(Box::new(redb::Error::from(err)))
                }
            }
        )+
    };
}

from_redb!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
);

/// On-disk (or in-memory) storage backed by a single redb database (`spec.md` §13).
#[derive(Clone)]
pub struct RedbStorage {
    db: Arc<Database>,
}

impl RedbStorage {
    pub fn open(path: &Path) -> Result<Self, RedbStoreError> {
        let db = Database::create(path)?;
        Self::ensure_tables(&db)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// Open a database that already exists without creating a file or writing table headers.
    pub fn open_existing(path: &Path) -> Result<Self, RedbStoreError> {
        Ok(Self {
            db: Arc::new(Database::open(path)?),
        })
    }

    /// In-memory redb database for tests.
    pub fn in_memory() -> Result<Self, RedbStoreError> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        Self::ensure_tables(&db)?;
        Ok(Self { db: Arc::new(db) })
    }

    fn ensure_tables(db: &Database) -> Result<(), RedbStoreError> {
        const ALL_TABLES: [TableDefinition<&[u8], &[u8]>; 14] = [
            META,
            DIR_NODES,
            CHILDREN,
            LAST_SYNCED,
            FSEVENTS_CURSORS,
            MASTER_SEQ,
            ENTRY_SEQ,
            TOMBSTONES,
            TOMBSTONES_BY_SEQ,
            CHANGE_LOG,
            SYNCED_SEQ,
            SLAVE_SYNCED_SEQ,
            SAVED_PLAN,
            CONTENT_INDEX,
        ];

        let txn = db.begin_write()?;
        for table in ALL_TABLES {
            txn.open_table(table)?;
        }
        let needs_rebuild = {
            let expected = META_SCHEMA_VERSION.to_le_bytes();
            txn.open_table(META)?.first()?.is_some_and(|(_, v)| v.value().get(..2) != Some(expected.as_slice()))
                || txn.open_table(SYNCED_SEQ)?.first()?.is_some_and(|(_, v)| v.value().len() != 16)
                || txn.open_table(TOMBSTONES)?.first()?.is_some_and(|(_, v)| v.value().len() != 9)
        };
        if needs_rebuild {
            log::warn!(
                "index schema version mismatch (expected v{META_SCHEMA_VERSION}); resetting database tables"
            );
            for table in ALL_TABLES {
                let _ = txn.delete_table(table)?;
                txn.open_table(table)?;
            }
        }
        if txn.open_table(MASTER_SEQ)?.get(MASTER_EPOCH_KEY)?.is_none() {
            txn.open_table(MASTER_SEQ)?.insert(MASTER_EPOCH_KEY, random_nonzero_u64()?.to_le_bytes().as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError> { Ok(RedbReadTxn::new(self.db.begin_read()?)) }
    pub fn get_fsevents_cursor(&self, ck: &CheckoutId) -> Result<Option<u64>, RedbStoreError> { self.read_opt_u64_table(FSEVENTS_CURSORS, ck.as_str().as_bytes()) }
    pub fn set_fsevents_cursor(&self, ck: &CheckoutId, event_id: u64) -> Result<(), RedbStoreError> { self.write_raw(FSEVENTS_CURSORS, ck.as_str().as_bytes(), Some(&event_id.to_le_bytes())) }
    pub fn clear_fsevents_cursor(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> { self.write_raw(FSEVENTS_CURSORS, ck.as_str().as_bytes(), None) }

    fn read_opt_u64_table(
        &self,
        def: TableDefinition<&[u8], &[u8]>,
        key: &[u8],
    ) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let Some(table) = open_opt_table(&txn, def)? else {
            return Ok(None);
        };
        read_opt_u64(&table, key)
    }

    fn write_raw(
        &self,
        def: TableDefinition<&[u8], &[u8]>,
        key: &[u8],
        val: Option<&[u8]>,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(def)?;
            match val {
                Some(v) => {
                    table.insert(key, v)?;
                }
                None => {
                    table.remove(key)?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get_meta(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileMetadata>, RedbStoreError> { self.begin_read()?.get_meta(ck, path) }
    pub fn get_meta_row(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<MetaRow>, RedbStoreError> { self.begin_read()?.get_meta_row(ck, path) }
    pub fn get_dir_node(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<DirNode>, RedbStoreError> { self.begin_read()?.get_dir_node(ck, path) }
    pub fn get_last_synced(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<FileNode>, RedbStoreError> { Ok(self.begin_read()?.get_last_synced_row(ck, path)?.map(|r| r.node)) }
    pub fn get_last_synced_content(&self, ck: &CheckoutId, path: &CanonicalPath) -> Result<Option<ContentHash>, RedbStoreError> { Ok(self.begin_read()?.get_last_synced_row(ck, path)?.and_then(|r| r.content_hash)) }
    pub fn range_meta(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> { self.begin_read()?.range_meta(ck, prefix) }
    pub fn range_dir_nodes(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError> { self.begin_read()?.range_dir_nodes(ck, prefix) }
    pub fn range_last_synced(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> { self.begin_read()?.range_last_synced(ck, prefix) }
    pub fn begin_write(&self) -> Result<RedbWriteTxn, RedbStoreError> { Ok(RedbWriteTxn { txn: self.db.begin_write()? }) }

    /// Execute a write batch inside a single write transaction, reusing open table handles
    /// across all writes and closing them before committing.
    pub fn write_batch<T>(
        &self,
        f: impl FnOnce(&mut RedbWriteBatch<'_>) -> Result<T, RedbStoreError>,
    ) -> Result<T, RedbStoreError> {
        let mut txn = self.begin_write()?;
        let out = {
            let mut batch = txn.batch();
            f(&mut batch)?
        };
        txn.commit()?;
        Ok(out)
    }

    pub fn delete_checkout(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        for table in [META, DIR_NODES, CHILDREN, LAST_SYNCED, CONTENT_INDEX] {
            delete_checkout_table(&txn, table, ck)?;
        }
        txn.open_table(FSEVENTS_CURSORS)?
            .remove(ck.as_str().as_bytes())?;
        txn.open_table(SYNCED_SEQ)?
            .remove(ck.as_str().as_bytes())?;
        txn.open_table(SAVED_PLAN)?
            .remove(ck.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    pub fn master_seq(&self) -> Result<u64, RedbStoreError> { Ok(self.read_opt_u64_table(MASTER_SEQ, MASTER_SEQ_KEY)?.unwrap_or(0)) }
    pub fn master_epoch(&self) -> Result<u64, RedbStoreError> { Ok(self.read_opt_u64_table(MASTER_SEQ, MASTER_EPOCH_KEY)?.unwrap_or(0)) }
    pub fn entry_seq(&self, path: &CanonicalPath) -> Result<Option<u64>, RedbStoreError> { self.read_opt_u64_table(ENTRY_SEQ, path.as_str().as_bytes()) }

    pub fn tombstone_seq(&self, path: &CanonicalPath) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let Some(table) = open_opt_table(&txn, TOMBSTONES)? else { return Ok(None); };
        table.get(path.as_str().as_bytes())?.map(|g| Ok(decode_tombstone(g.value())?.0)).transpose()
    }

    /// Read a consistent MVCC byte-capped page of changes under `prefix`.
    /// `since_seq == 0` scans live `META` in path order after `after_path` with `ENTRY_SEQ`.
    /// `since_seq > 0` scans `CHANGE_LOG` in seq order (`truncated: true` if `< oldest_retained_seq`).
    pub fn read_changes_since(
        &self,
        prefix: &CanonicalPath,
        since_seq: u64,
        after_path: Option<&CanonicalPath>,
        max_bytes: u32,
    ) -> Result<ChangePage, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let seq_table = txn.open_table(MASTER_SEQ)?;
        let master_seq = read_u64_key(&seq_table, MASTER_SEQ_KEY)?;
        let oldest_retained = read_u64_key(&seq_table, OLDEST_RETAINED_SEQ_KEY)?;
        let cap = max_bytes.max(1) as usize;
        let master_ck = CheckoutId::master();
        let meta_table = txn.open_table(META)?;
        let mut entries = Vec::new();
        let mut encoded_bytes = 0usize;
        let mut hit_limit = false;

        if since_seq == 0 {
            if master_seq > 0 {
                let entry_seq_table = txn.open_table(ENTRY_SEQ)?;
                for_each_in_prefix_window(
                    &meta_table,
                    &master_ck,
                    prefix,
                    after_path,
                    None,
                    |path, raw_meta| {
                        let entry = ChangeEntry {
                            seq: read_opt_u64(&entry_seq_table, path.as_str().as_bytes())?
                                .unwrap_or(0),
                            kind: ChangeKind::Present(decode_meta(raw_meta)?),
                            path,
                        };
                        if !push_capped(&mut entries, &mut encoded_bytes, cap, entry)? {
                            hit_limit = true;
                            return Ok(ControlFlow::Break(()));
                        }
                        Ok(ControlFlow::Continue(()))
                    },
                )?;
            }
            let (next_seq, next_after_path) = if hit_limit {
                (0, entries.last().map(|e| e.path.clone()))
            } else {
                (master_seq, None)
            };
            return Ok(ChangePage {
                entries,
                next_seq,
                next_after_path,
                master_seq,
                truncated: false,
            });
        }

        let truncated = since_seq < oldest_retained;
        let mut scanned_seq = since_seq;
        if since_seq < master_seq {
            let change_log = txn.open_table(CHANGE_LOG)?;
            let tombstones_table = txn.open_table(TOMBSTONES)?;
            let start = since_seq.saturating_add(1).to_be_bytes();
            let end = master_seq.to_be_bytes();
            for row in change_log.range(start.as_slice()..=end.as_slice())? {
                let (k, v) = row?;
                let seq = decode_u64_be(k.value())?;
                let path = CanonicalPath::from_stored(
                    std::str::from_utf8(v.value())
                        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?,
                );
                if !prefix.covers(&path) {
                    scanned_seq = seq;
                    continue;
                }
                let kind = if let Some(meta) =
                    get_row_from_table(&meta_table, &master_ck, &path, decode_meta)?
                {
                    ChangeKind::Present(meta)
                } else if let Some(guard) = tombstones_table.get(path.as_str().as_bytes())? {
                    if decode_tombstone(guard.value())?.1 { ChangeKind::Untracked } else { ChangeKind::Deleted }
                } else {
                    scanned_seq = seq;
                    continue;
                };
                if !push_capped(
                    &mut entries,
                    &mut encoded_bytes,
                    cap,
                    ChangeEntry { path, seq, kind },
                )? {
                    hit_limit = true;
                    break;
                }
                scanned_seq = seq;
            }
        }
        Ok(ChangePage {
            entries,
            next_seq: if hit_limit { scanned_seq } else { master_seq },
            next_after_path: None,
            master_seq,
            truncated,
        })
    }

    /// Load all persisted `(peer, checkout_id) -> synced_seq` entries once at startup.
    pub fn load_slave_synced_seqs(&self) -> Result<HashMap<(String, String), u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let Some(table) = open_opt_table(&txn, SLAVE_SYNCED_SEQ)? else {
            return Ok(HashMap::new());
        };
        let mut out = HashMap::new();
        for row in table.iter()? {
            let (k, v) = row?;
            if let Some((peer, ck)) = split_slave_synced_seq_key(k.value()) {
                out.insert((peer.to_owned(), ck.to_owned()), decode_u64_le(v.value())?);
            }
        }
        Ok(out)
    }

    /// Persist dirty `SLAVE_SYNCED_SEQ` updates and removals in one write transaction.
    pub fn flush_slave_synced_seqs(
        &self,
        updates: &[((String, String), u64)],
        removals: &[(String, String)],
    ) -> Result<(), RedbStoreError> {
        if updates.is_empty() && removals.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SLAVE_SYNCED_SEQ)?;
            for (peer, ck) in removals {
                let key = slave_synced_seq_key(peer, ck);
                table.remove(key.as_slice())?;
            }
            for ((peer, ck), seq) in updates {
                let key = slave_synced_seq_key(peer, ck);
                table.insert(key.as_slice(), seq.to_le_bytes().as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Garbage-collect expired tombstones in seq order (O(removed)), stopping at the first
    /// unexpired entry. Never removes live `CHANGE_LOG` rows.
    pub fn gc_tombstones(
        &self,
        cutoff_seq: u64,
        max_age_secs: u64,
        now_secs: u64,
    ) -> Result<usize, RedbStoreError> {
        let is_expired = |seq: u64, deleted_at: u64| {
            seq <= cutoff_seq || now_secs.saturating_sub(deleted_at) >= max_age_secs
        };
        {
            let txn = self.db.begin_read()?;
            let Some(by_seq) = open_opt_table(&txn, TOMBSTONES_BY_SEQ)? else {
                return Ok(0);
            };
            let Some((k, v)) = by_seq.first()? else {
                return Ok(0);
            };
            let (deleted_at, _) = decode_tombstone_by_seq(v.value())?;
            if !is_expired(decode_u64_be(k.value())?, deleted_at) {
                return Ok(0);
            }
        }
        let txn = self.db.begin_write()?;
        let removed = {
            let mut seq_table = txn.open_table(MASTER_SEQ)?;
            let mut tombstones = txn.open_table(TOMBSTONES)?;
            let mut by_seq = txn.open_table(TOMBSTONES_BY_SEQ)?;
            let mut change_log = txn.open_table(CHANGE_LOG)?;
            let mut expired: Vec<(u64, Vec<u8>)> = Vec::new();
            for row in by_seq.iter()? {
                let (k, v) = row?;
                let seq = decode_u64_be(k.value())?;
                let (deleted_at, path) = decode_tombstone_by_seq(v.value())?;
                if !is_expired(seq, deleted_at) {
                    break;
                }
                expired.push((seq, path.to_vec()));
            }
            if let Some(&(max_deleted_seq, _)) = expired.last() {
                for (seq, path) in &expired {
                    let seq_be = seq.to_be_bytes();
                    by_seq.remove(seq_be.as_slice())?;
                    tombstones.remove(path.as_slice())?;
                    change_log.remove(seq_be.as_slice())?;
                }
                let current_oldest = read_u64_key(&seq_table, OLDEST_RETAINED_SEQ_KEY)?;
                if max_deleted_seq > current_oldest {
                    seq_table.insert(
                        OLDEST_RETAINED_SEQ_KEY,
                        max_deleted_seq.to_le_bytes().as_slice(),
                    )?;
                }
            }
            expired.len()
        };
        if removed > 0 {
            txn.commit()?;
        }
        Ok(removed)
    }

    pub fn synced_state(&self, ck: &CheckoutId) -> Result<(u64, u64), RedbStoreError> {
        let txn = self.db.begin_read()?;
        let Some(table) = open_opt_table(&txn, SYNCED_SEQ)? else { return Ok((0, 0)); };
        let Some(guard) = table.get(ck.as_str().as_bytes())? else { return Ok((0, 0)); };
        let arr: [u8; 16] = guard.value().try_into()
            .map_err(|_| RedbStoreError::Bincode("synced_seq row is not 16 bytes".into()))?;
        let v = u128::from_le_bytes(arr);
        Ok((v as u64, (v >> 64) as u64))
    }

    pub fn set_synced_state(&self, ck: &CheckoutId, epoch: u64, seq: u64) -> Result<(), RedbStoreError> {
        let raw = ((epoch as u128) | ((seq as u128) << 64)).to_le_bytes();
        self.write_raw(SYNCED_SEQ, ck.as_str().as_bytes(), Some(&raw))
    }

    pub fn reset_checkout_epoch(&self, ck: &CheckoutId, new_epoch: u64) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let ck_bytes = ck.as_str().as_bytes();
            txn.open_table(SYNCED_SEQ)?.insert(ck_bytes, (new_epoch as u128).to_le_bytes().as_slice())?;
            let mut ls = txn.open_table(LAST_SYNCED)?;
            let mut updates = Vec::new();
            for item in ls.range(checkout_bound(ck, 0).as_slice()..checkout_bound(ck, 1).as_slice())? {
                let (k, v) = item?;
                let mut row = LastSyncedRow::decode(v.value())?;
                if row.base_seq.take().is_some() { updates.push((k.value().to_vec(), row.encode()?)); }
            }
            for (k, v) in updates { ls.insert(k.as_slice(), v.as_slice())?; }
            txn.open_table(SAVED_PLAN)?.remove(ck_bytes)?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn saved_plan(&self, ck: &CheckoutId) -> Result<Option<SavedSyncPlan>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let Some(table) = open_opt_table(&txn, SAVED_PLAN)? else {
            return Ok(None);
        };
        let Some(guard) = table.get(ck.as_str().as_bytes())? else {
            return Ok(None);
        };
        let (plan, _) =
            bincode::serde::decode_from_slice(guard.value(), bincode::config::standard())
                .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
        Ok(Some(plan))
    }

    pub fn set_saved_plan(
        &self,
        ck: &CheckoutId,
        plan: &SavedSyncPlan,
    ) -> Result<(), RedbStoreError> {
        let encoded = bincode::serde::encode_to_vec(plan, bincode::config::standard())
            .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
        self.write_raw(SAVED_PLAN, ck.as_str().as_bytes(), Some(&encoded))
    }

    pub fn clear_saved_plan(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        self.write_raw(SAVED_PLAN, ck.as_str().as_bytes(), None)
    }

    /// Return all indexed paths under `ck` whose regular file or symlink content has `hash`.
    pub fn find_paths_by_content_hash(
        &self,
        ck: &CheckoutId,
        hash: ContentHash,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        self.begin_read()?.find_paths_by_content_hash(ck, hash)
    }
}

type BytesReadTable = redb::ReadOnlyTable<&'static [u8], &'static [u8]>;
type BytesWriteTable<'txn> = redb::Table<'txn, &'static [u8], &'static [u8]>;

/// Consistent read snapshot backed by a single redb read transaction with cached table handles.
pub struct RedbReadTxn {
    txn: redb::ReadTransaction,
    meta: OnceCell<BytesReadTable>,
    dir_nodes: OnceCell<BytesReadTable>,
    children: OnceCell<BytesReadTable>,
    last_synced: OnceCell<BytesReadTable>,
    content_index: OnceCell<BytesReadTable>,
}

impl RedbReadTxn {
    fn new(txn: redb::ReadTransaction) -> Self {
        Self {
            txn,
            meta: OnceCell::new(),
            dir_nodes: OnceCell::new(),
            children: OnceCell::new(),
            last_synced: OnceCell::new(),
            content_index: OnceCell::new(),
        }
    }

    fn meta_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.meta, META)
    }
    fn dir_nodes_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.dir_nodes, DIR_NODES)
    }
    fn children_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.children, CHILDREN)
    }
    fn last_synced_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.last_synced, LAST_SYNCED)
    }
    fn content_index_table(&self) -> Result<&BytesReadTable, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.content_index, CONTENT_INDEX)
    }

    pub fn find_paths_by_content_hash(
        &self,
        ck: &CheckoutId,
        hash: ContentHash,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        let table = match self.content_index_table() {
            Ok(t) => t,
            Err(RedbStoreError::Redb(err))
                if matches!(err.as_ref(), redb::Error::TableDoesNotExist(_)) =>
            {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        };
        let (start, end) = scoped_range(ck, hash.as_bytes());
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            if let Some(raw_path) = content_index_path_from_key(ck, item?.0.value()) {
                out.push(CanonicalPath::from_stored(raw_path));
            }
        }
        Ok(out)
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        get_row_from_table(self.meta_table()?, ck, path, decode_meta)
    }

    pub fn get_meta_row(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<MetaRow>, RedbStoreError> {
        get_row_from_table(self.meta_table()?, ck, path, decode_meta_row)
    }

    pub fn get_dir_node(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, RedbStoreError> {
        get_row_from_table(self.dir_nodes_table()?, ck, path, decode_dir_node)
    }

    pub fn get_last_synced_row(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, RedbStoreError> {
        get_row_from_table(self.last_synced_table()?, ck, path, LastSyncedRow::decode)
    }

    pub fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        collect_prefix(self.meta_table()?, ck, prefix, decode_meta)
    }

    pub fn range_meta_rows(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, MetaRow)>, RedbStoreError> {
        collect_prefix(self.meta_table()?, ck, prefix, decode_meta_row)
    }

    /// Visit direct Merkle children of `dir` directly from the parent-indexed `CHILDREN` table
    /// without decoding `META` rows or issuing point lookups against `DIR_NODES`.
    pub(crate) fn visit_dir_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        mut visit: impl FnMut(DirChild) -> Result<ControlFlow<()>, RedbStoreError>,
    ) -> Result<(), RedbStoreError> {
        let children = self.children_table()?;
        #[cfg(test)]
        DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.set(steps.get() + 1));
        let (start, end) = children_range(ck, dir);
        for item in children.range(start.as_slice()..end.as_slice())? {
            let (key, val) = item?;
            let Some(name_str) = child_name_from_key(ck, dir, key.value()) else {
                continue;
            };
            let Ok(name) = EntryName::parse(name_str) else {
                continue;
            };
            let (kind, mode, node) = decode_child_value(val.value())?;
            if visit(DirChild::from_stored(kind, name, mode, node))?.is_break() {
                return Ok(());
            }
        }
        Ok(())
    }

    pub(crate) fn dir_has_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        table_dir_has_children(self.children_table()?, ck, dir)
    }

    pub fn range_dir_nodes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError> {
        collect_prefix(self.dir_nodes_table()?, ck, prefix, decode_dir_node)
    }

    pub fn range_last_synced(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        collect_prefix(self.last_synced_table()?, ck, prefix, LastSyncedRow::decode)
    }

    pub fn range_last_synced_window(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        after_path: Option<&CanonicalPath>,
        until_path: Option<&CanonicalPath>,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        let mut out = Vec::new();
        for_each_in_prefix_window(
            self.last_synced_table()?,
            ck,
            prefix,
            after_path,
            until_path,
            |path, value| {
                out.push((path, LastSyncedRow::decode(value)?));
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(out)
    }

    pub fn visit_unsynced_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        mut visit: impl FnMut(CanonicalPath, FileMetadata) -> Result<(), RedbStoreError>,
    ) -> Result<(), RedbStoreError> {
        let last_synced = self.last_synced_table()?;
        for_each_in_prefix_window(self.meta_table()?, ck, prefix, None, None, |path, value| {
            let key = storage_key(ck, &path);
            if last_synced.get(key.as_slice())?.is_none() {
                visit(path, decode_meta(value)?)?;
            }
            Ok(ControlFlow::Continue(()))
        })
    }
}

fn open_opt_table(
    txn: &redb::ReadTransaction,
    def: TableDefinition<&'static [u8], &'static [u8]>,
) -> Result<Option<BytesReadTable>, RedbStoreError> {
    match txn.open_table(def) {
        Ok(t) => Ok(Some(t)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn open_write_table<'a, 'txn>(
    txn: &'txn redb::WriteTransaction,
    slot: &'a mut Option<BytesWriteTable<'txn>>,
    def: TableDefinition<&'static [u8], &'static [u8]>,
) -> Result<&'a mut BytesWriteTable<'txn>, RedbStoreError> {
    if slot.is_none() {
        *slot = Some(txn.open_table(def)?);
    }
    Ok(slot.as_mut().expect("table opened"))
}

fn open_cached_read_table<'a>(
    txn: &redb::ReadTransaction,
    slot: &'a OnceCell<BytesReadTable>,
    def: TableDefinition<&'static [u8], &'static [u8]>,
) -> Result<&'a BytesReadTable, RedbStoreError> {
    if let Some(table) = slot.get() {
        return Ok(table);
    }
    let table = txn.open_table(def)?;
    Ok(slot.get_or_init(|| table))
}

pub struct RedbWriteTxn {
    txn: redb::WriteTransaction,
}

impl RedbWriteTxn {
    pub fn batch(&mut self) -> RedbWriteBatch<'_> {
        RedbWriteBatch::new(&self.txn)
    }

    pub fn commit(self) -> Result<(), RedbStoreError> {
        self.txn.commit()?;
        Ok(())
    }
}

pub struct RedbWriteBatch<'txn> {
    txn: &'txn redb::WriteTransaction,
    meta: Option<BytesWriteTable<'txn>>,
    dir_nodes: Option<BytesWriteTable<'txn>>,
    children: Option<BytesWriteTable<'txn>>,
    last_synced: Option<BytesWriteTable<'txn>>,
    master_seq: Option<BytesWriteTable<'txn>>,
    entry_seq: Option<BytesWriteTable<'txn>>,
    tombstones: Option<BytesWriteTable<'txn>>,
    tombstones_by_seq: Option<BytesWriteTable<'txn>>,
    change_log: Option<BytesWriteTable<'txn>>,
    content_index: Option<BytesWriteTable<'txn>>,
}

impl<'txn> RedbWriteBatch<'txn> {
    fn new(txn: &'txn redb::WriteTransaction) -> Self {
        Self {
            txn,
            meta: None,
            dir_nodes: None,
            children: None,
            last_synced: None,
            master_seq: None,
            entry_seq: None,
            tombstones: None,
            tombstones_by_seq: None,
            change_log: None,
            content_index: None,
        }
    }

    fn meta_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.meta, META)
    }
    fn dir_nodes_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.dir_nodes, DIR_NODES)
    }
    fn children_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.children, CHILDREN)
    }
    fn last_synced_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.last_synced, LAST_SYNCED)
    }
    fn master_seq_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.master_seq, MASTER_SEQ)
    }
    fn entry_seq_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.entry_seq, ENTRY_SEQ)
    }
    fn tombstones_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.tombstones, TOMBSTONES)
    }
    fn tombstones_by_seq_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.tombstones_by_seq, TOMBSTONES_BY_SEQ)
    }
    fn change_log_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.change_log, CHANGE_LOG)
    }
    fn content_index_table(&mut self) -> Result<&mut BytesWriteTable<'txn>, RedbStoreError> {
        open_write_table(self.txn, &mut self.content_index, CONTENT_INDEX)
    }

    /// `tombstone = None` for live writes, `Some(false)` for delete, `Some(true)` for untracked.
    fn record_master_change(&mut self, path: &CanonicalPath, tombstone: Option<bool>) -> Result<u64, RedbStoreError> {
        let seq = {
            let table = self.master_seq_table()?;
            let next = read_u64_key(table, MASTER_SEQ_KEY)?.saturating_add(1);
            table.insert(MASTER_SEQ_KEY, next.to_le_bytes().as_slice())?;
            next
        };
        let p = path.as_str().as_bytes();
        let prev_live = if tombstone.is_none() {
            self.entry_seq_table()?.insert(p, seq.to_le_bytes().as_slice())?
        } else {
            self.entry_seq_table()?.remove(p)?
        }
        .map(|g| decode_u64_le(g.value()))
        .transpose()?;
        let prev_tomb = match tombstone {
            None => self.tombstones_table()?.remove(p)?,
            Some(untracked) => {
                let raw = encode_tombstone(seq, untracked);
                self.tombstones_table()?.insert(p, raw.as_slice())?
            }
        }
        .map(|g| Ok::<_, RedbStoreError>(decode_tombstone(g.value())?.0))
        .transpose()?;
        if let Some(old_tomb) = prev_tomb {
            self.tombstones_by_seq_table()?.remove(old_tomb.to_be_bytes().as_slice())?;
        }
        if tombstone.is_some() {
            let val = encode_tombstone_by_seq(now_wall_secs(), p);
            self.tombstones_by_seq_table()?.insert(seq.to_be_bytes().as_slice(), val.as_slice())?;
        }
        let change_log = self.change_log_table()?;
        for old_seq in prev_live.into_iter().chain(prev_tomb) {
            change_log.remove(old_seq.to_be_bytes().as_slice())?;
        }
        change_log.insert(seq.to_be_bytes().as_slice(), p)?;
        Ok(seq)
    }

    pub fn get_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        get_row_from_table(self.meta_table()?, ck, path, decode_meta)
    }

    pub fn get_last_synced_row(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<LastSyncedRow>, RedbStoreError> {
        get_row_from_table(self.last_synced_table()?, ck, path, LastSyncedRow::decode)
    }

    /// Return the indexed [`EntryKind`] of `path` inside the active write transaction.
    /// For non-root paths this reads the 33-byte `CHILDREN` index without bincode decoding `META`.
    pub(crate) fn entry_kind(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<EntryKind>, RedbStoreError> {
        if let Some(ckey) = child_key_for_path(ck, path) {
            let children = self.children_table()?;
            return match children.get(ckey.as_slice())? {
                Some(guard) => {
                    let (kind, _, _) = decode_child_value(guard.value())?;
                    Ok(Some(kind))
                }
                None => Ok(None),
            };
        }
        Ok(self.get_meta(ck, path)?.map(|m| m.kind()))
    }

    pub(crate) fn dir_has_children(
        &mut self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        table_dir_has_children(self.children_table()?, ck, dir)
    }

    /// Stream all direct children of `dir` from `CHILDREN` in UTF-8 byte order directly into
    /// BLAKE3 to compute its transactional [`DirNode`] with zero intermediate allocations.
    pub(crate) fn hash_dir_from_children(
        &mut self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<DirNode, RedbStoreError> {
        let children = self.children_table()?;
        let (start, end) = children_range(ck, dir);
        let mut hasher = blake3::Hasher::new();
        for item in children.range(start.as_slice()..end.as_slice())? {
            let (key, val) = item?;
            let Some(name) = child_name_from_key(ck, dir, key.value()) else {
                continue;
            };
            let (kind, mode, node) = decode_child_value(val.value())?;
            hash_dir_entry_bytes(&mut hasher, kind, name.as_bytes(), mode, &node);
        }
        Ok(DirNode::from_bytes(*hasher.finalize().as_bytes()))
    }

    pub fn put_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
    ) -> Result<(), RedbStoreError> {
        self.put_meta_with_stat(ck, path, meta, None, now_wall_ns())
    }

    pub fn put_meta_with_stat(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
        stat: Option<StatFingerprint>,
        observed_at_ns: i64,
    ) -> Result<(), RedbStoreError> {
        let old_hash = get_row_from_table(self.meta_table()?, ck, path, decode_meta)?
            .and_then(|old| old.content().map(|(_, h)| h));
        let new_hash = meta.content().map(|(_, h)| h);
        let row = MetaRow::new(meta.clone(), stat, observed_at_ns);
        let encoded = encode_meta_row(&row)?;
        put_row(self.meta_table()?, ck, path, &encoded)?;
        if old_hash != new_hash {
            if let Some(old_h) = old_hash {
                let k = content_index_key(ck, old_h, path);
                self.content_index_table()?.remove(k.as_slice())?;
            }
            if let Some(new_h) = new_hash {
                let k = content_index_key(ck, new_h, path);
                self.content_index_table()?.insert(k.as_slice(), &[][..])?;
            }
        }
        if let Some(ckey) = child_key_for_path(ck, path) {
            let (mode, node) = match meta {
                FileMetadata::File(_) | FileMetadata::Symlink(_) => {
                    (0u32, *file_node(meta).as_bytes())
                }
                FileMetadata::Dir(dir) => (
                    dir.mode(),
                    *get_row_from_table(self.dir_nodes_table()?, ck, path, decode_dir_node)?
                        .unwrap_or_else(empty_dir_node)
                        .as_bytes(),
                ),
            };
            let val = encode_child_value(meta.kind(), mode, &node);
            self.children_table()?
                .insert(ckey.as_slice(), val.as_slice())?;
        }
        if ck.as_str().is_empty() {
            self.record_master_change(path, None)?;
        }
        Ok(())
    }

    pub fn del_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError> {
        let old_hash = get_row_from_table(self.meta_table()?, ck, path, decode_meta)?
            .and_then(|old| old.content().map(|(_, h)| h));
        let existed = remove_key(self.meta_table()?, ck, path)?;
        if let Some(old_h) = old_hash {
            let k = content_index_key(ck, old_h, path);
            self.content_index_table()?.remove(k.as_slice())?;
        }
        if let Some(ckey) = child_key_for_path(ck, path) {
            self.children_table()?.remove(ckey.as_slice())?;
        }
        if ck.as_str().is_empty() && existed {
            self.record_master_change(path, Some(false))?;
        }
        Ok(())
    }

    pub fn del_meta_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        self.remove_meta_prefix(ck, prefix, false)
    }

    fn remove_meta_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath, untracked: bool) -> Result<(), RedbStoreError> {
        let deleted_rows = collect_prefix(self.meta_table()?, ck, prefix, decode_meta)?;
        delete_interest_prefix(self.meta_table()?, ck, prefix)?;
        delete_children_prefix(self.children_table()?, ck, prefix)?;
        for (path, meta) in &deleted_rows {
            if let Some((_, h)) = meta.content() {
                let k = content_index_key(ck, h, path);
                self.content_index_table()?.remove(k.as_slice())?;
            }
        }
        if ck.as_str().is_empty() {
            for (path, _) in deleted_rows {
                self.record_master_change(&path, Some(untracked))?;
            }
        }
        Ok(())
    }

    pub fn put_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        node: DirNode,
    ) -> Result<(), RedbStoreError> {
        put_row(self.dir_nodes_table()?, ck, path, node.as_bytes())?;
        self.update_child_dir_node(ck, path, node.as_bytes())
    }

    pub fn del_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.dir_nodes_table()?, ck, path)?;
        self.update_child_dir_node(ck, path, empty_dir_node().as_bytes())
    }

    fn update_child_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        node_bytes: &[u8; 32],
    ) -> Result<(), RedbStoreError> {
        let Some(ckey) = child_key_for_path(ck, path) else {
            return Ok(());
        };
        let existing_mode = self
            .children_table()?
            .get(ckey.as_slice())?
            .and_then(|v| decode_child_value(v.value()).ok())
            .filter(|(kind, _, _)| *kind == EntryKind::Dir)
            .map(|(_, mode, _)| mode);
        if let Some(mode) = existing_mode {
            let val = encode_child_value(EntryKind::Dir, mode, node_bytes);
            self.children_table()?.insert(ckey.as_slice(), val.as_slice())?;
        }
        Ok(())
    }

    pub fn del_dir_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.dir_nodes_table()?, ck, prefix)
    }

    pub fn put_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        file_node: FileNode,
        content_hash: Option<ContentHash>,
    ) -> Result<(), RedbStoreError> {
        self.put_last_synced_row(
            ck,
            path,
            &LastSyncedRow {
                node: file_node,
                content_hash,
                meta: None,
                base_seq: None,
            },
        )
    }

    pub fn put_last_synced_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
    ) -> Result<(), RedbStoreError> {
        self.put_last_synced_row(
            ck,
            path,
            &LastSyncedRow {
                node: file_node(meta),
                content_hash: Some(meta.content_hash()),
                meta: Some(meta.clone()),
                base_seq: None,
            },
        )
    }

    pub fn put_last_synced_row(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        row: &LastSyncedRow,
    ) -> Result<(), RedbStoreError> {
        let encoded = row.encode()?;
        put_row(self.last_synced_table()?, ck, path, &encoded)
    }

    pub fn del_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        let _ = remove_key(self.last_synced_table()?, ck, path)?;
        Ok(())
    }

    pub fn del_last_synced_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.last_synced_table()?, ck, prefix)
    }

    /// Drop everything at or below `prefix` from all three tables.
    pub fn purge_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        self.remove_meta_prefix(ck, prefix, false)?;
        self.del_dir_prefix(ck, prefix)?;
        self.del_last_synced_prefix(ck, prefix)
    }

    /// Drop everything at or below `prefix` as `Untracked` (emits `Untracked` markers on master).
    pub fn untrack_prefix(&mut self, ck: &CheckoutId, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        self.remove_meta_prefix(ck, prefix, true)?;
        self.del_dir_prefix(ck, prefix)?;
        self.del_last_synced_prefix(ck, prefix)
    }

    /// Drop one path from all three tables.
    pub fn del_entry(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.del_meta(ck, path)?;
        self.del_dir_node(ck, path)?;
        self.del_last_synced(ck, path)
    }
}

fn decode_dir_node(bytes: &[u8]) -> Result<DirNode, RedbStoreError> {
    Ok(DirNode::from_bytes(
        bytes.try_into().map_err(|_| RedbStoreError::BadHash)?,
    ))
}

fn decode_u64_le(bytes: &[u8]) -> Result<u64, RedbStoreError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("u64 row is not 8 bytes".into()))?;
    Ok(u64::from_le_bytes(arr))
}

fn random_nonzero_u64() -> Result<u64, RedbStoreError> {
    let (rng, mut buf) = (SystemRandom::new(), [0u8; 8]);
    loop {
        rng.fill(&mut buf).map_err(|_| RedbStoreError::Csprng)?;
        if let v @ 1.. = u64::from_le_bytes(buf) { return Ok(v); }
    }
}

fn decode_u64_be(bytes: &[u8]) -> Result<u64, RedbStoreError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("u64 key is not 8 bytes".into()))?;
    Ok(u64::from_be_bytes(arr))
}

pub(crate) fn now_wall_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn encode_tombstone(seq: u64, untracked: bool) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[..8].copy_from_slice(&seq.to_le_bytes());
    out[8] = u8::from(untracked);
    out
}

fn decode_tombstone(bytes: &[u8]) -> Result<(u64, bool), RedbStoreError> {
    let arr: [u8; 9] = bytes.try_into().map_err(|_| RedbStoreError::Bincode("tombstone row is not 9 bytes".into()))?;
    Ok((u64::from_le_bytes(arr[..8].try_into().unwrap()), arr[8] == 1))
}

fn encode_tombstone_by_seq(deleted_at_secs: u64, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + path.len());
    out.extend_from_slice(&deleted_at_secs.to_le_bytes());
    out.extend_from_slice(path);
    out
}

fn decode_tombstone_by_seq(bytes: &[u8]) -> Result<(u64, &[u8]), RedbStoreError> {
    let (ts, path) = bytes
        .split_at_checked(8)
        .ok_or_else(|| RedbStoreError::Bincode("tombstone_by_seq row < 8 bytes".into()))?;
    Ok((decode_u64_le(ts)?, path))
}

fn slave_synced_seq_key(peer: &str, checkout_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(peer.len() + 1 + checkout_id.len());
    key.extend_from_slice(peer.as_bytes());
    key.push(0);
    key.extend_from_slice(checkout_id.as_bytes());
    key
}

fn split_slave_synced_seq_key(key: &[u8]) -> Option<(&str, &str)> {
    let sep = key.iter().position(|&b| b == 0)?;
    let peer = std::str::from_utf8(&key[..sep]).ok()?;
    let checkout_id = std::str::from_utf8(&key[sep + 1..]).ok()?;
    Some((peer, checkout_id))
}

fn read_u64_key<R>(table: &R, key: &[u8]) -> Result<u64, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    Ok(read_opt_u64(table, key)?.unwrap_or(0))
}

fn read_opt_u64<R>(table: &R, key: &[u8]) -> Result<Option<u64>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let Some(guard) = table.get(key)? else {
        return Ok(None);
    };
    Ok(Some(decode_u64_le(guard.value())?))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastSyncedRow {
    pub node: FileNode,
    pub content_hash: Option<ContentHash>,
    pub meta: Option<FileMetadata>,
    #[serde(default)]
    pub base_seq: Option<u64>,
}

impl LastSyncedRow {
    fn encode(&self) -> Result<Vec<u8>, RedbStoreError> {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map_err(|err| RedbStoreError::Bincode(err.to_string()))
    }

    fn decode(bytes: &[u8]) -> Result<Self, RedbStoreError> {
        let (row, consumed): (Self, usize) =
            bincode::serde::decode_from_slice(bytes, bincode::config::standard())
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
        if consumed != bytes.len() {
            return Err(RedbStoreError::BadHash);
        }
        Ok(row)
    }
}

fn storage_key(ck: &CheckoutId, path: &CanonicalPath) -> Vec<u8> {
    let path = path.as_str();
    let mut key = Vec::with_capacity(ck.0.len() + 1 + path.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

fn scoped_key(ck: &CheckoutId, mid: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(ck.0.len() + 2 + mid.len() + tail.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(mid);
    key.push(0);
    key.extend_from_slice(tail);
    key
}

fn scoped_range(ck: &CheckoutId, mid: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let start = scoped_key(ck, mid, &[]);
    let mut end = start.clone();
    *end.last_mut().expect("non-empty") = 1;
    (start, end)
}

fn content_index_key(ck: &CheckoutId, hash: ContentHash, path: &CanonicalPath) -> Vec<u8> {
    scoped_key(ck, hash.as_bytes(), path.as_str().as_bytes())
}

fn content_index_path_from_key<'a>(ck: &CheckoutId, key: &'a [u8]) -> Option<&'a str> {
    let prefix_len = ck.0.len() + 1 + 32 + 1;
    if key.len() < prefix_len
        || !key.starts_with(ck.0.as_bytes())
        || key[ck.0.len()] != 0
        || key[ck.0.len() + 1 + 32] != 0
    {
        return None;
    }
    std::str::from_utf8(&key[prefix_len..]).ok()
}

fn checkout_bound(ck: &CheckoutId, sep: u8) -> Vec<u8> {
    let mut key = ck.0.as_bytes().to_vec();
    key.push(sep);
    key
}

fn path_from_key(ck: &CheckoutId, key: &[u8]) -> Option<CanonicalPath> {
    let prefix_len = ck.0.len() + 1;
    if key.len() < prefix_len || !key.starts_with(ck.0.as_bytes()) || key[ck.0.len()] != 0 {
        return None;
    }
    let path = std::str::from_utf8(&key[prefix_len..]).ok()?;
    Some(CanonicalPath::from_stored(path))
}

fn descendant_range(ck: &CheckoutId, prefix: &CanonicalPath) -> (Vec<u8>, Vec<u8>) {
    if prefix.as_str() == "/" {
        return (storage_key(ck, prefix), checkout_bound(ck, 1));
    }
    let mut start = storage_key(ck, prefix);
    start.push(b'/');
    let mut end = start.clone();
    increment_key(&mut end);
    (start, end)
}

fn increment_key(key: &mut Vec<u8>) {
    for i in (0..key.len()).rev() {
        if key[i] != 0xFF {
            key[i] += 1;
            key.truncate(i + 1);
            return;
        }
    }
    key.push(0);
}

fn get_row_from_table<T, R>(
    table: &R,
    ck: &CheckoutId,
    path: &CanonicalPath,
    decode: fn(&[u8]) -> Result<T, RedbStoreError>,
) -> Result<Option<T>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let key = storage_key(ck, path);
    table
        .get(key.as_slice())?
        .map(|guard| decode(guard.value()))
        .transpose()
}

fn put_row(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    path: &CanonicalPath,
    value: &[u8],
) -> Result<(), RedbStoreError> {
    let key = storage_key(ck, path);
    table.insert(key.as_slice(), value)?;
    Ok(())
}

fn remove_key(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    path: &CanonicalPath,
) -> Result<bool, RedbStoreError> {
    let key = storage_key(ck, path);
    Ok(table.remove(key.as_slice())?.is_some())
}

fn collect_prefix<T, R>(
    table: &R,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
    decode: fn(&[u8]) -> Result<T, RedbStoreError>,
) -> Result<Vec<(CanonicalPath, T)>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut out = Vec::new();
    for_each_in_prefix_window(table, ck, prefix, None, None, |path, value| {
        out.push((path, decode(value)?));
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(out)
}

fn child_key_for_path(ck: &CheckoutId, path: &CanonicalPath) -> Option<Vec<u8>> {
    let parent = path.parent()?;
    Some(scoped_key(ck, parent.as_str().as_bytes(), path.name().as_bytes()))
}

fn children_range(ck: &CheckoutId, dir: &CanonicalPath) -> (Vec<u8>, Vec<u8>) {
    scoped_range(ck, dir.as_str().as_bytes())
}

fn child_name_from_key<'a>(ck: &CheckoutId, dir: &CanonicalPath, key: &'a [u8]) -> Option<&'a str> {
    let prefix_len = ck.0.len() + 1 + dir.as_str().len() + 1;
    if key.len() <= prefix_len {
        return None;
    }
    std::str::from_utf8(&key[prefix_len..]).ok()
}

struct EncodedChildValue {
    buf: [u8; 37],
    len: usize,
}

impl EncodedChildValue {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn encode_child_value(kind: EntryKind, mode: u32, node: &[u8; 32]) -> EncodedChildValue {
    let mut buf = [0u8; 37];
    buf[0] = u8::from(kind);
    let len = if kind == EntryKind::Dir {
        buf[1..5].copy_from_slice(&mode.to_be_bytes());
        buf[5..37].copy_from_slice(node);
        37
    } else {
        buf[1..33].copy_from_slice(node);
        33
    };
    EncodedChildValue { buf, len }
}

fn decode_child_value(bytes: &[u8]) -> Result<(EntryKind, u32, [u8; 32]), RedbStoreError> {
    let (&tag, rest) = bytes.split_first().ok_or(RedbStoreError::BadHash)?;
    let kind = EntryKind::try_from(tag).map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
    let (mode, node_bytes) = if kind == EntryKind::Dir {
        let (m, n) = rest.split_at_checked(4).ok_or(RedbStoreError::BadHash)?;
        (u32::from_be_bytes(m.try_into().unwrap()), n)
    } else {
        (0, rest)
    };
    let node: [u8; 32] = node_bytes.try_into().map_err(|_| RedbStoreError::BadHash)?;
    Ok((kind, mode, node))
}

fn table_dir_has_children<R>(
    table: &R,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let (start, end) = children_range(ck, dir);
    let mut range = table.range(start.as_slice()..end.as_slice())?;
    Ok(range.next().transpose()?.is_some())
}

fn delete_children_prefix(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    if prefix.as_str() == "/" {
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        table.retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
        return Ok(());
    }
    if let Some(ckey) = child_key_for_path(ck, prefix) {
        table.remove(ckey.as_slice())?;
    }
    let (direct_start, direct_end) = children_range(ck, prefix);
    table.retain_in(direct_start.as_slice()..direct_end.as_slice(), |_, _| false)?;
    let (desc_start, desc_end) = descendant_range(ck, prefix);
    table.retain_in(desc_start.as_slice()..desc_end.as_slice(), |_, _| false)?;
    Ok(())
}

fn for_each_in_prefix_window<T>(
    table: &T,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
    after_path: Option<&CanonicalPath>,
    until_path: Option<&CanonicalPath>,
    mut visit: impl FnMut(CanonicalPath, &[u8]) -> Result<ControlFlow<()>, RedbStoreError>,
) -> Result<(), RedbStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if prefix.as_str() != "/"
        && after_path.is_none_or(|ap| prefix > ap)
        && until_path.is_none_or(|up| prefix <= up)
    {
        if let Some(value) = table.get(storage_key(ck, prefix).as_slice())? {
            if visit(prefix.clone(), value.value())?.is_break() {
                return Ok(());
            }
        }
    }
    let (desc_start, desc_end) = descendant_range(ck, prefix);
    let after_key = after_path.map(|ap| storage_key(ck, ap));
    let until_key = until_path.map(|up| storage_key(ck, up));
    let lo = match after_key.as_deref() {
        Some(k) if k >= desc_end.as_slice() => return Ok(()),
        Some(k) if k >= desc_start.as_slice() => Bound::Excluded(k),
        _ => Bound::Included(desc_start.as_slice()),
    };
    let hi = match until_key.as_deref() {
        Some(k) if k < desc_start.as_slice() => return Ok(()),
        Some(k) if k < desc_end.as_slice() => Bound::Included(k),
        _ => Bound::Excluded(desc_end.as_slice()),
    };
    let non_empty = match (lo, hi) {
        (Bound::Included(a), Bound::Included(b)) => a <= b,
        (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) => a < b,
        _ => true,
    };
    if !non_empty {
        return Ok(());
    }
    for item in table.range::<&[u8]>((lo, hi))? {
        let (key, value) = item?;
        let Some(path) = path_from_key(ck, key.value()) else {
            continue;
        };
        if prefix.covers(&path) && visit(path, value.value())?.is_break() {
            break;
        }
    }
    Ok(())
}

fn push_capped(
    entries: &mut Vec<ChangeEntry>,
    encoded_bytes: &mut usize,
    cap: usize,
    entry: ChangeEntry,
) -> Result<bool, RedbStoreError> {
    let mut w = bincode::enc::write::SizeWriter::default();
    bincode::serde::encode_into_writer(&entry, &mut w, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    if !entries.is_empty() && encoded_bytes.saturating_add(w.bytes_written) > cap {
        return Ok(false);
    }
    *encoded_bytes = encoded_bytes.saturating_add(w.bytes_written);
    entries.push(entry);
    Ok(true)
}

#[cfg(test)]
thread_local! {
    static DIRECT_CHILD_RANGE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn take_direct_child_range_steps() -> usize {
    DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.replace(0))
}

fn delete_interest_prefix(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
) -> Result<(), RedbStoreError> {
    if prefix.as_str() != "/" {
        table.remove(storage_key(ck, prefix).as_slice())?;
    }
    let (start, end) = descendant_range(ck, prefix);
    table.retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
    Ok(())
}

fn delete_checkout_table(
    txn: &redb::WriteTransaction,
    table_def: TableDefinition<&[u8], &[u8]>,
    ck: &CheckoutId,
) -> Result<(), RedbStoreError> {
    let start = checkout_bound(ck, 0);
    let end = checkout_bound(ck, 1);
    txn.open_table(table_def)?
        .retain_in(start.as_slice()..end.as_slice(), |_, _| false)?;
    Ok(())
}

#[cfg(test)]
mod prefix_keys {
    use super::*;

    fn p(value: &str) -> CanonicalPath {
        CanonicalPath::parse(value).unwrap()
    }

    fn in_range(ck: &CheckoutId, prefix: &CanonicalPath, path: &CanonicalPath) -> bool {
        let (start, end) = descendant_range(ck, prefix);
        let key = storage_key(ck, path);
        start.as_slice() <= key.as_slice() && key.as_slice() < end.as_slice()
    }

    fn meta(content_byte: u8) -> FileMetadata {
        FileMetadata::file(1, 0, 0o100644, ContentHash::from_bytes([content_byte; 32]))
    }

    fn open_tmp() -> (tempfile::TempDir, RedbStorage) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = RedbStorage::open(&dir.path().join("index.redb")).expect("open");
        (dir, store)
    }

    #[test]
    fn descendant_key_range_stops_before_a_sorting_sibling() {
        let ck = CheckoutId::master();
        assert!(!in_range(&ck, &p("/src"), &p("/src")));
        assert!(in_range(&ck, &p("/src"), &p("/src/foo.rs")));
        assert!(!in_range(&ck, &p("/src"), &p("/src2")));
        assert!(!in_range(&ck, &p("/src"), &p("/src.foo")));
        assert!(!in_range(&ck, &p("/src"), &p("/zzz")));
    }

    #[test]
    fn root_prefix_covers_the_whole_checkout() {
        let ck = CheckoutId::master();
        assert!(in_range(&ck, &p("/"), &p("/")));
        assert!(in_range(&ck, &p("/"), &p("/zzz/f00000")));
    }

    fn collect_dir_child_names(
        txn: &RedbReadTxn,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Vec<String> {
        let mut names = Vec::new();
        txn.visit_dir_children(ck, dir, |child| {
            names.push(child.name().as_str().to_string());
            Ok(ControlFlow::Continue(()))
        })
        .unwrap();
        names
    }

    #[test]
    fn visit_dir_children_returns_only_direct_children() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/src"), &FileMetadata::directory(0, 0o040755))?;
                batch.put_meta(&ck, &p("/src/a"), &FileMetadata::directory(0, 0o040755))?;
                batch.put_meta(&ck, &p("/src/a/nested.txt"), &meta(1))?;
                batch.put_meta(&ck, &p("/src/a/deeper/file.txt"), &meta(2))?;
                batch.put_meta(&ck, &p("/src/b.txt"), &meta(3))?;
                batch.put_meta(&ck, &p("/other"), &FileMetadata::directory(0, 0o040755))?;
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/src")),
            ["a", "b.txt"]
        );
    }

    #[test]
    fn visit_dir_children_seeks_past_grandchild_keys() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/wide"), &FileMetadata::directory(0, 0o040755))?;
                for i in 0..8 {
                    let child = p(&format!("/wide/c{i:02}"));
                    batch.put_meta(&ck, &child, &FileMetadata::directory(0, 0o040755))?;
                    for j in 0..200 {
                        batch.put_meta(&ck, &p(&format!("/wide/c{i:02}/f{j:03}")), &meta(1))?;
                    }
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let _ = take_direct_child_range_steps();
        let kids = collect_dir_child_names(&txn, &ck, &p("/wide"));
        let steps = take_direct_child_range_steps();
        assert_eq!(kids.len(), 8);
        assert!(
            steps <= 24,
            "direct-child load touched {steps} range steps; expected a couple of seeks per child, not all grandchildren"
        );
    }

    #[test]
    fn visit_dir_children_keeps_a_sibling_that_extends_a_shorter_name() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                for path in [
                    "/course",
                    "/course/pages",
                    "/course/pages/index.md",
                    "/course/pages-v2",
                    "/course/pages-v2/brief.md",
                    "/course/ice",
                    "/course/ice-car",
                    "/course/readme",
                    "/course/readme.md",
                ] {
                    let meta = if path.ends_with(".md") {
                        meta(1)
                    } else {
                        FileMetadata::directory(0, 0o040755)
                    };
                    batch.put_meta(&ck, &p(path), &meta)?;
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course")),
            ["ice", "ice-car", "pages", "pages-v2", "readme", "readme.md"]
        );
    }

    #[test]
    #[should_panic(expected = "NUL (0x00) or SOH (0x01)")]
    fn checkout_id_rejects_nul_byte() {
        let _ = CheckoutId::new("bad\0id");
    }

    #[test]
    #[should_panic(expected = "NUL (0x00) or SOH (0x01)")]
    fn checkout_id_rejects_soh_byte() {
        let _ = CheckoutId::new("bad\x01id");
    }

    #[test]
    fn a_second_open_of_the_same_index_is_locked() {
        let (dir, _store) = open_tmp();
        let err = match RedbStorage::open(&dir.path().join("index.redb")) {
            Err(err) => err,
            Ok(_) => panic!("second open should fail while the first handle is live"),
        };
        assert!(err.is_index_locked(), "{err}");
    }

    #[test]
    fn fsevents_cursor_round_trips_and_clears() {
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        assert_eq!(store.get_fsevents_cursor(&ck).unwrap(), None);
        store.set_fsevents_cursor(&ck, 42_000_123).unwrap();
        assert_eq!(store.get_fsevents_cursor(&ck).unwrap(), Some(42_000_123));
        store.set_fsevents_cursor(&ck, 42_000_999).unwrap();
        assert_eq!(store.get_fsevents_cursor(&ck).unwrap(), Some(42_000_999));
        store.clear_fsevents_cursor(&ck).unwrap();
        assert_eq!(store.get_fsevents_cursor(&ck).unwrap(), None);
    }

    #[test]
    fn outdated_meta_schema_version_clears_and_rebuilds_cache_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.redb");
        let ck = CheckoutId::new("src");
        let path = p("/src/a.txt");

        // Seed a database with an outdated v2 META row plus entries in all cache tables.
        let epoch_before = {
            let store = RedbStorage::open(&db_path).unwrap();
            let epoch = store.master_epoch().unwrap();
            assert_ne!(epoch, 0);
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &path, &meta(1))?;
                    batch.put_dir_node(&ck, &p("/src"), empty_dir_node())?;
                    batch.put_last_synced_meta(&ck, &path, &meta(1))?;
                    Ok(())
                })
                .unwrap();
            store.set_synced_state(&ck, epoch, 77).unwrap();
            store.set_fsevents_cursor(&ck, 999).unwrap();

            // Overwrite the META row with an outdated schema version prefix (v2).
            let txn = store.db.begin_write().unwrap();
            {
                let mut table = txn.open_table(META).unwrap();
                let mut stale = 2u16.to_le_bytes().to_vec();
                stale.extend_from_slice(b"legacy-v2-bytes");
                put_row(&mut table, &ck, &path, &stale).unwrap();
            }
            txn.commit().unwrap();
            epoch
        };

        // Re-opening must NOT fail; it must clear all rebuildable cache tables cleanly.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.get_meta(&ck, &path).unwrap(), None);
        assert_eq!(reopened.get_dir_node(&ck, &p("/src")).unwrap(), None);
        assert_eq!(reopened.get_last_synced(&ck, &path).unwrap(), None);
        assert_eq!(reopened.synced_state(&ck).unwrap(), (0, 0));
        assert_ne!(reopened.master_epoch().unwrap(), 0);
        assert_ne!(reopened.master_epoch().unwrap(), epoch_before);
        assert_eq!(reopened.get_fsevents_cursor(&ck).unwrap(), None);
        assert!(
            reopened
                .find_paths_by_content_hash(&ck, meta(1).content_hash())
                .unwrap()
                .is_empty()
        );

        // Fresh v3 rows with StatFingerprint round-trip cleanly afterward.
        let fp = StatFingerprint {
            dev: 7,
            ino: 123,
            size: 10,
            mtime_ns: 500,
            ctime_ns: 600,
        };
        reopened
            .write_batch(|batch| batch.put_meta_with_stat(&ck, &path, &meta(1), Some(fp), 900))
            .unwrap();
        let row = reopened.get_meta_row(&ck, &path).unwrap().unwrap();
        assert_eq!(row.meta, meta(1));
        assert_eq!(row.stat, Some(fp));
        assert_eq!(row.observed_at_ns, 900);
    }
}
