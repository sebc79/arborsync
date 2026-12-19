use std::cell::OnceCell;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::hash::{ContentHash, DirNode, FileNode};
use crate::merkle::{DirChild, empty_dir_node, file_node, hash_dir_entry_bytes};
use crate::meta::{EntryKind, FileMetadata, StatFingerprint, now_wall_ns};
use crate::path::{CanonicalPath, EntryName};
use crate::plan::SavedSyncPlan;
use crate::protocol::{ChangeEntry, ChangeKind};

/// Layout of stored index rows. Bumped when any row encoding or table invariant changes.
/// On mismatch, `RedbStorage::open` drops and recreates all tables cleanly.
pub const META_SCHEMA_VERSION: u16 = 4;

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
const CHANGE_LOG: TableDefinition<&[u8], &[u8]> = TableDefinition::new("change_log");
const SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("synced_seq");
const SLAVE_SYNCED_SEQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slave_synced_seq");
const SAVED_PLAN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("saved_plan");
const CONTENT_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("content_index");

const MASTER_SEQ_KEY: &[u8] = b"seq";
const OLDEST_RETAINED_SEQ_KEY: &[u8] = b"oldest_retained_seq";

/// Page of master change-log entries returned by [`RedbStorage::read_changes_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePage {
    pub entries: Vec<ChangeEntry>,
    pub next_seq: u64,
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
        const ALL_TABLES: [TableDefinition<&[u8], &[u8]>; 13] = [
            META,
            DIR_NODES,
            CHILDREN,
            LAST_SYNCED,
            FSEVENTS_CURSORS,
            MASTER_SEQ,
            ENTRY_SEQ,
            TOMBSTONES,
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
            let meta = txn.open_table(META)?;
            let expected = META_SCHEMA_VERSION.to_le_bytes();
            let mut mismatch = false;
            if let Some(first) = meta.first()? {
                if first.1.value().get(..2) != Some(expected.as_slice()) {
                    mismatch = true;
                }
            }
            mismatch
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
        txn.commit()?;
        Ok(())
    }

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError> {
        Ok(RedbReadTxn::new(self.db.begin_read()?))
    }

    pub fn get_fsevents_cursor(&self, ck: &CheckoutId) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(FSEVENTS_CURSORS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let Some(guard) = table.get(ck.as_str().as_bytes())? else {
            return Ok(None);
        };
        let bytes = guard.value();
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| RedbStoreError::Bincode("fsevents cursor is not 8 bytes".into()))?;
        Ok(Some(u64::from_le_bytes(arr)))
    }

    pub fn set_fsevents_cursor(
        &self,
        ck: &CheckoutId,
        event_id: u64,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(FSEVENTS_CURSORS)?;
            let bytes = event_id.to_le_bytes();
            table.insert(ck.as_str().as_bytes(), bytes.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn clear_fsevents_cursor(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(FSEVENTS_CURSORS)?;
            table.remove(ck.as_str().as_bytes())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        self.begin_read()?.get_meta(ck, path)
    }

    pub fn get_meta_row(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<MetaRow>, RedbStoreError> {
        self.begin_read()?.get_meta_row(ck, path)
    }

    pub fn get_dir_node(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<DirNode>, RedbStoreError> {
        self.begin_read()?.get_dir_node(ck, path)
    }

    pub fn get_last_synced(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileNode>, RedbStoreError> {
        Ok(self
            .begin_read()?
            .get_last_synced_row(ck, path)?
            .map(|row| row.node))
    }

    pub fn get_last_synced_content(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<ContentHash>, RedbStoreError> {
        Ok(self
            .begin_read()?
            .get_last_synced_row(ck, path)?
            .and_then(|row| row.content_hash))
    }

    pub fn get_last_synced_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        Ok(self
            .begin_read()?
            .get_last_synced_row(ck, path)?
            .and_then(|row| row.meta))
    }

    pub fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        self.begin_read()?.range_meta(ck, prefix)
    }

    pub fn range_dir_nodes(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, DirNode)>, RedbStoreError> {
        self.begin_read()?.range_dir_nodes(ck, prefix)
    }

    pub fn range_last_synced(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        self.begin_read()?.range_last_synced(ck, prefix)
    }

    pub fn begin_write(&self) -> Result<RedbWriteTxn, RedbStoreError> {
        Ok(RedbWriteTxn {
            txn: self.db.begin_write()?,
        })
    }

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

    pub fn master_seq(&self) -> Result<u64, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(MASTER_SEQ) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(err) => return Err(err.into()),
        };
        read_u64_key(&table, MASTER_SEQ_KEY)
    }

    pub fn entry_seq(&self, path: &CanonicalPath) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(ENTRY_SEQ) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        read_opt_u64(&table, path.as_str().as_bytes())
    }

    pub fn tombstone_seq(&self, path: &CanonicalPath) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(TOMBSTONES) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        table
            .get(path.as_str().as_bytes())?
            .map(|guard| decode_tombstone(guard.value()).map(|(seq, _)| seq))
            .transpose()
    }

    /// Read a consistent MVCC page of changes under `prefix` with `seq > since_seq`.
    /// Returns `truncated: true` if `since_seq > 0 && since_seq < oldest_retained_seq`.
    pub fn read_changes_since(
        &self,
        prefix: &CanonicalPath,
        since_seq: u64,
        limit: u32,
    ) -> Result<ChangePage, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let seq_table = txn.open_table(MASTER_SEQ)?;
        let master_seq = read_u64_key(&seq_table, MASTER_SEQ_KEY)?;
        let oldest_retained = read_u64_key(&seq_table, OLDEST_RETAINED_SEQ_KEY)?;
        if since_seq > 0 && since_seq < oldest_retained {
            return Ok(ChangePage {
                entries: Vec::new(),
                next_seq: since_seq,
                master_seq,
                truncated: true,
            });
        }
        if since_seq >= master_seq || limit == 0 {
            return Ok(ChangePage {
                entries: Vec::new(),
                next_seq: since_seq.min(master_seq),
                master_seq,
                truncated: false,
            });
        }
        let change_log = txn.open_table(CHANGE_LOG)?;
        let tombstones_table = txn.open_table(TOMBSTONES)?;
        let meta_table = txn.open_table(META)?;
        let master_ck = CheckoutId::master();

        let start = since_seq.saturating_add(1).to_be_bytes();
        let end = master_seq.to_be_bytes();
        let cap = limit as usize;
        let mut entries = Vec::new();
        let mut next_seq = since_seq;
        let mut hit_limit = false;

        for row in change_log.range(start.as_slice()..=end.as_slice())? {
            let (k, v) = row?;
            let seq_bytes: [u8; 8] = k
                .value()
                .try_into()
                .map_err(|_| RedbStoreError::Bincode("change_log key is not 8 bytes".into()))?;
            let seq = u64::from_be_bytes(seq_bytes);
            let raw_path = std::str::from_utf8(v.value())
                .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
            let path = CanonicalPath::from_stored(raw_path);
            next_seq = seq;

            if !prefix.covers(&path) {
                continue;
            }
            if let Some(meta) = get_row_from_table(&meta_table, &master_ck, &path, decode_meta)? {
                entries.push(ChangeEntry {
                    path,
                    seq,
                    kind: ChangeKind::Present(meta),
                });
            } else if tombstones_table.get(path.as_str().as_bytes())?.is_some() {
                entries.push(ChangeEntry {
                    path,
                    seq,
                    kind: ChangeKind::Deleted,
                });
            }
            if entries.len() >= cap {
                hit_limit = true;
                break;
            }
        }
        if !hit_limit {
            next_seq = master_seq;
        }
        Ok(ChangePage {
            entries,
            next_seq,
            master_seq,
            truncated: false,
        })
    }

    /// Record a slave checkout's confirmed `synced_seq` monotonically in `SLAVE_SYNCED_SEQ`.
    pub fn record_slave_synced_seq(
        &self,
        peer: &str,
        checkout_id: &str,
        seq: u64,
    ) -> Result<(), RedbStoreError> {
        let key = slave_synced_seq_key(peer, checkout_id);
        {
            let txn = self.db.begin_read()?;
            if let Ok(table) = txn.open_table(SLAVE_SYNCED_SEQ) {
                if read_opt_u64(&table, key.as_slice())?.is_some_and(|prev| seq <= prev) {
                    return Ok(());
                }
            }
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SLAVE_SYNCED_SEQ)?;
            if read_opt_u64(&table, key.as_slice())?.is_none_or(|prev| seq > prev) {
                table.insert(key.as_slice(), seq.to_le_bytes().as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Return the minimum confirmed `synced_seq` across all tracked `(peer, checkout)` rows.
    pub fn min_slave_synced_seq(&self) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(SLAVE_SYNCED_SEQ) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let mut min: Option<u64> = None;
        for row in table.iter()? {
            let (_, v) = row?;
            let seq = decode_u64_le(v.value())?;
            min = Some(min.map_or(seq, |m| m.min(seq)));
        }
        Ok(min)
    }

    /// Remove `SLAVE_SYNCED_SEQ` rows for any peer no longer in `valid_peers`.
    pub fn prune_slave_synced_seqs(
        &self,
        valid_peers: &HashSet<String>,
    ) -> Result<u64, RedbStoreError> {
        self.prune_slave_synced_where(|peer, _| !valid_peers.contains(peer))
    }

    pub(crate) fn prune_slave_checkouts(
        &self,
        peer: &str,
        active_checkouts: &HashSet<&str>,
    ) -> Result<u64, RedbStoreError> {
        self.prune_slave_synced_where(|p, ck| p == peer && !active_checkouts.contains(ck))
    }

    fn prune_slave_synced_where(
        &self,
        should_remove: impl Fn(&str, &str) -> bool,
    ) -> Result<u64, RedbStoreError> {
        let stale: Vec<Vec<u8>> = {
            let txn = self.db.begin_read()?;
            let table = match txn.open_table(SLAVE_SYNCED_SEQ) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
                Err(err) => return Err(err.into()),
            };
            let mut out = Vec::new();
            for row in table.iter()? {
                let (k, _) = row?;
                let drop = match split_slave_synced_seq_key(k.value()) {
                    Some((peer, ck)) => should_remove(peer, ck),
                    None => true,
                };
                if drop {
                    out.push(k.value().to_vec());
                }
            }
            out
        };
        if stale.is_empty() {
            return Ok(0);
        }
        let removed = stale.len() as u64;
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SLAVE_SYNCED_SEQ)?;
            for k in stale {
                table.remove(k.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(removed)
    }

    /// Garbage-collect expired tombstones (and their matching `CHANGE_LOG` rows)
    /// where `tomb_seq <= cutoff_seq` or `now_secs - deleted_at >= max_age_secs`.
    /// Never removes live `CHANGE_LOG` rows. Advances `oldest_retained_seq` to
    /// at least the highest deleted tombstone sequence number.
    pub fn gc_tombstones(
        &self,
        cutoff_seq: u64,
        max_age_secs: u64,
        now_secs: u64,
    ) -> Result<u64, RedbStoreError> {
        let is_expired = |tomb_seq: u64, deleted_at: u64| {
            tomb_seq <= cutoff_seq || now_secs.saturating_sub(deleted_at) >= max_age_secs
        };
        let has_candidates = {
            let txn = self.db.begin_read()?;
            let tombstones = match txn.open_table(TOMBSTONES) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
                Err(err) => return Err(err.into()),
            };
            let mut found = false;
            for row in tombstones.iter()? {
                let (_, v) = row?;
                let (tomb_seq, deleted_at) = decode_tombstone(v.value())?;
                if is_expired(tomb_seq, deleted_at) {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_candidates {
            return Ok(0);
        }
        let txn = self.db.begin_write()?;
        let removed = {
            let mut seq_table = txn.open_table(MASTER_SEQ)?;
            let mut tombstones = txn.open_table(TOMBSTONES)?;
            let mut change_log = txn.open_table(CHANGE_LOG)?;
            let mut expired: Vec<(Vec<u8>, u64)> = Vec::new();
            for row in tombstones.iter()? {
                let (k, v) = row?;
                let (tomb_seq, deleted_at) = decode_tombstone(v.value())?;
                if is_expired(tomb_seq, deleted_at) {
                    expired.push((k.value().to_vec(), tomb_seq));
                }
            }
            let mut max_deleted_seq = 0u64;
            for (path_key, tomb_seq) in &expired {
                tombstones.remove(path_key.as_slice())?;
                change_log.remove(tomb_seq.to_be_bytes().as_slice())?;
                max_deleted_seq = max_deleted_seq.max(*tomb_seq);
            }
            if max_deleted_seq > 0 {
                let current_oldest = read_u64_key(&seq_table, OLDEST_RETAINED_SEQ_KEY)?;
                let next_oldest = current_oldest.max(max_deleted_seq);
                if next_oldest > current_oldest {
                    seq_table.insert(
                        OLDEST_RETAINED_SEQ_KEY,
                        next_oldest.to_le_bytes().as_slice(),
                    )?;
                }
            }
            expired.len() as u64
        };
        txn.commit()?;
        Ok(removed)
    }

    pub fn synced_seq(&self, ck: &CheckoutId) -> Result<u64, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(SYNCED_SEQ) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(err) => return Err(err.into()),
        };
        read_u64_key(&table, ck.as_str().as_bytes())
    }

    pub fn set_synced_seq(&self, ck: &CheckoutId, seq: u64) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SYNCED_SEQ)?;
            table.insert(ck.as_str().as_bytes(), seq.to_le_bytes().as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn saved_plan(&self, ck: &CheckoutId) -> Result<Option<SavedSyncPlan>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(SAVED_PLAN) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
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
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SAVED_PLAN)?;
            let encoded = bincode::serde::encode_to_vec(plan, bincode::config::standard())
                .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
            table.insert(ck.as_str().as_bytes(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn clear_saved_plan(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(SAVED_PLAN)?
            .remove(ck.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    /// Return all indexed paths under `ck` whose regular file or symlink content has `hash`.
    pub fn find_paths_by_content_hash(
        &self,
        ck: &CheckoutId,
        hash: ContentHash,
    ) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        self.begin_read()?.find_paths_by_content_hash(ck, hash)
    }

    /// Return the first indexed path under `ck` whose regular file or symlink content has `hash`.
    pub fn find_path_by_content_hash(
        &self,
        ck: &CheckoutId,
        hash: ContentHash,
    ) -> Result<Option<CanonicalPath>, RedbStoreError> {
        self.begin_read()?.find_path_by_content_hash(ck, hash)
    }
}

/// Consistent read snapshot backed by a single redb read transaction with cached table handles.
pub struct RedbReadTxn {
    txn: redb::ReadTransaction,
    meta: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    dir_nodes: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    children: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    last_synced: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    content_index: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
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

    fn meta_table(&self) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.meta, META)
    }

    fn dir_nodes_table(
        &self,
    ) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.dir_nodes, DIR_NODES)
    }

    fn children_table(
        &self,
    ) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.children, CHILDREN)
    }

    fn last_synced_table(
        &self,
    ) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.last_synced, LAST_SYNCED)
    }

    fn content_index_table(
        &self,
    ) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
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
        let (start, end) = content_index_range(ck, hash);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (k, _) = item?;
            if let Some(raw_path) = content_index_path_from_key(ck, k.value()) {
                out.push(CanonicalPath::from_stored(raw_path));
            }
        }
        Ok(out)
    }

    pub fn find_path_by_content_hash(
        &self,
        ck: &CheckoutId,
        hash: ContentHash,
    ) -> Result<Option<CanonicalPath>, RedbStoreError> {
        let table = match self.content_index_table() {
            Ok(t) => t,
            Err(RedbStoreError::Redb(err))
                if matches!(err.as_ref(), redb::Error::TableDoesNotExist(_)) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let (start, end) = content_index_range(ck, hash);
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (k, _) = item?;
            if let Some(raw_path) = content_index_path_from_key(ck, k.value()) {
                return Ok(Some(CanonicalPath::from_stored(raw_path)));
            }
        }
        Ok(None)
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

    /// Visit direct Merkle children of `dir` directly from the parent-indexed `CHILDREN` table
    /// without decoding `META` rows or issuing point lookups against `DIR_NODES`.
    pub(crate) fn visit_dir_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        after: Option<&EntryName>,
        mut visit: impl FnMut(DirChild) -> Result<ControlFlow<()>, RedbStoreError>,
    ) -> Result<(), RedbStoreError> {
        let children = self.children_table()?;
        #[cfg(test)]
        DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.set(steps.get() + 1));
        let (start, end) = children_range(ck, dir, after);
        for item in children.range(start.as_slice()..end.as_slice())? {
            let (key, val) = item?;
            let Some(name_str) = child_name_from_key(ck, dir, key.value()) else {
                continue;
            };
            let Ok(name) = EntryName::parse(name_str) else {
                continue;
            };
            let (kind, mode, node) = decode_child_value(val.value())?;
            if visit(DirChild::from_wire(kind, name, mode, node))?.is_break() {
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
}

fn open_cached_read_table<'a>(
    txn: &redb::ReadTransaction,
    slot: &'a OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    def: TableDefinition<&'static [u8], &'static [u8]>,
) -> Result<&'a redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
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
    meta: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    dir_nodes: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    children: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    last_synced: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    master_seq: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    entry_seq: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    tombstones: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    change_log: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
    content_index: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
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
            change_log: None,
            content_index: None,
        }
    }

    fn meta_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.meta.is_none() {
            self.meta = Some(self.txn.open_table(META)?);
        }
        Ok(self.meta.as_mut().expect("meta table opened"))
    }

    fn dir_nodes_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.dir_nodes.is_none() {
            self.dir_nodes = Some(self.txn.open_table(DIR_NODES)?);
        }
        Ok(self.dir_nodes.as_mut().expect("dir_nodes table opened"))
    }

    fn children_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.children.is_none() {
            self.children = Some(self.txn.open_table(CHILDREN)?);
        }
        Ok(self.children.as_mut().expect("children table opened"))
    }

    fn last_synced_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.last_synced.is_none() {
            self.last_synced = Some(self.txn.open_table(LAST_SYNCED)?);
        }
        Ok(self.last_synced.as_mut().expect("last_synced table opened"))
    }

    fn master_seq_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.master_seq.is_none() {
            self.master_seq = Some(self.txn.open_table(MASTER_SEQ)?);
        }
        Ok(self.master_seq.as_mut().expect("master_seq table opened"))
    }

    fn entry_seq_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.entry_seq.is_none() {
            self.entry_seq = Some(self.txn.open_table(ENTRY_SEQ)?);
        }
        Ok(self.entry_seq.as_mut().expect("entry_seq table opened"))
    }

    fn tombstones_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.tombstones.is_none() {
            self.tombstones = Some(self.txn.open_table(TOMBSTONES)?);
        }
        Ok(self.tombstones.as_mut().expect("tombstones table opened"))
    }

    fn change_log_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.change_log.is_none() {
            self.change_log = Some(self.txn.open_table(CHANGE_LOG)?);
        }
        Ok(self.change_log.as_mut().expect("change_log table opened"))
    }

    fn content_index_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.content_index.is_none() {
            self.content_index = Some(self.txn.open_table(CONTENT_INDEX)?);
        }
        Ok(self
            .content_index
            .as_mut()
            .expect("content_index table opened"))
    }

    fn bump_master_seq(&mut self) -> Result<u64, RedbStoreError> {
        let table = self.master_seq_table()?;
        let next = read_u64_key(table, MASTER_SEQ_KEY)?.saturating_add(1);
        table.insert(MASTER_SEQ_KEY, next.to_le_bytes().as_slice())?;
        Ok(next)
    }

    fn record_master_put(&mut self, path: &CanonicalPath) -> Result<u64, RedbStoreError> {
        let seq = self.bump_master_seq()?;
        let p = path.as_str().as_bytes();
        let prev_live = self
            .entry_seq_table()?
            .insert(p, seq.to_le_bytes().as_slice())?
            .map(|g| decode_u64_le(g.value()))
            .transpose()?;
        let prev_tomb = self
            .tombstones_table()?
            .remove(p)?
            .map(|g| decode_tombstone(g.value()).map(|(s, _)| s))
            .transpose()?;
        self.replace_change_log_seq(p, seq, prev_live, prev_tomb)?;
        Ok(seq)
    }

    fn record_master_delete(&mut self, path: &CanonicalPath) -> Result<u64, RedbStoreError> {
        let seq = self.bump_master_seq()?;
        let p = path.as_str().as_bytes();
        let prev_live = self
            .entry_seq_table()?
            .remove(p)?
            .map(|g| decode_u64_le(g.value()))
            .transpose()?;
        let tomb = encode_tombstone(seq, now_wall_secs());
        let prev_tomb = self
            .tombstones_table()?
            .insert(p, tomb.as_slice())?
            .map(|g| decode_tombstone(g.value()).map(|(s, _)| s))
            .transpose()?;
        self.replace_change_log_seq(p, seq, prev_live, prev_tomb)?;
        Ok(seq)
    }

    fn replace_change_log_seq(
        &mut self,
        path: &[u8],
        new_seq: u64,
        prev_live: Option<u64>,
        prev_tomb: Option<u64>,
    ) -> Result<(), RedbStoreError> {
        let change_log = self.change_log_table()?;
        for old_seq in prev_live.into_iter().chain(prev_tomb) {
            change_log.remove(old_seq.to_be_bytes().as_slice())?;
        }
        change_log.insert(new_seq.to_be_bytes().as_slice(), path)?;
        Ok(())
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

    pub fn range_meta(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        collect_prefix(self.meta_table()?, ck, prefix, decode_meta)
    }

    pub fn range_last_synced(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, LastSyncedRow)>, RedbStoreError> {
        collect_prefix(self.last_synced_table()?, ck, prefix, LastSyncedRow::decode)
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
        let (start, end) = children_range(ck, dir, None);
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
            self.record_master_put(path)?;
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
            self.record_master_delete(path)?;
        }
        Ok(())
    }

    pub fn del_meta_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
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
                self.record_master_delete(&path)?;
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
        if let Some(ckey) = child_key_for_path(ck, path) {
            let existing_mode = {
                let children = self.children_table()?;
                children
                    .get(ckey.as_slice())?
                    .and_then(|v| decode_child_value(v.value()).ok())
                    .filter(|(kind, _, _)| *kind == EntryKind::Dir)
                    .map(|(_, mode, _)| mode)
            };
            if let Some(mode) = existing_mode {
                let val = encode_child_value(EntryKind::Dir, mode, node.as_bytes());
                self.children_table()?
                    .insert(ckey.as_slice(), val.as_slice())?;
            }
        }
        Ok(())
    }

    pub fn del_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.dir_nodes_table()?, ck, path)?;
        if let Some(ckey) = child_key_for_path(ck, path) {
            let existing_mode = {
                let children = self.children_table()?;
                children
                    .get(ckey.as_slice())?
                    .and_then(|v| decode_child_value(v.value()).ok())
                    .filter(|(kind, _, _)| *kind == EntryKind::Dir)
                    .map(|(_, mode, _)| mode)
            };
            if let Some(mode) = existing_mode {
                let val = encode_child_value(EntryKind::Dir, mode, empty_dir_node().as_bytes());
                self.children_table()?
                    .insert(ckey.as_slice(), val.as_slice())?;
            }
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
    pub fn purge_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        self.del_meta_prefix(ck, prefix)?;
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

pub(crate) fn now_wall_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn encode_tombstone(seq: u64, deleted_at_secs: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&seq.to_le_bytes());
    out[8..].copy_from_slice(&deleted_at_secs.to_le_bytes());
    out
}

fn decode_tombstone(bytes: &[u8]) -> Result<(u64, u64), RedbStoreError> {
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("tombstone row is not 16 bytes".into()))?;
    let seq = u64::from_le_bytes(arr[..8].try_into().expect("8 bytes"));
    let deleted_at = u64::from_le_bytes(arr[8..].try_into().expect("8 bytes"));
    Ok((seq, deleted_at))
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

fn content_index_key(ck: &CheckoutId, hash: ContentHash, path: &CanonicalPath) -> Vec<u8> {
    let path = path.as_str();
    let mut key = Vec::with_capacity(ck.0.len() + 1 + 32 + 1 + path.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(hash.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

fn content_index_range(ck: &CheckoutId, hash: ContentHash) -> (Vec<u8>, Vec<u8>) {
    let mut start = Vec::with_capacity(ck.0.len() + 1 + 32 + 1);
    start.extend_from_slice(ck.0.as_bytes());
    start.push(0);
    start.extend_from_slice(hash.as_bytes());
    start.push(0);
    let mut end = start.clone();
    *end.last_mut().expect("non-empty") = 1;
    (start, end)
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
    let mut push = |path, value: &[u8]| {
        out.push((path, decode(value)?));
        Ok(())
    };
    for_each_in_prefix(table, ck, prefix, &mut push)?;
    Ok(out)
}

fn child_key(ck: &CheckoutId, parent: &CanonicalPath, name: &str) -> Vec<u8> {
    let p = parent.as_str();
    let mut key = Vec::with_capacity(ck.0.len() + 1 + p.len() + 1 + name.len());
    key.extend_from_slice(ck.0.as_bytes());
    key.push(0);
    key.extend_from_slice(p.as_bytes());
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    key
}

fn child_key_for_path(ck: &CheckoutId, path: &CanonicalPath) -> Option<Vec<u8>> {
    let parent = path.parent()?;
    Some(child_key(ck, &parent, path.name()))
}

fn children_range(
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
) -> (Vec<u8>, Vec<u8>) {
    let p = dir.as_str();
    let mut start = Vec::with_capacity(
        ck.0.len() + 1 + p.len() + 1 + after.map_or(0, |a| a.as_str().len() + 1),
    );
    start.extend_from_slice(ck.0.as_bytes());
    start.push(0);
    start.extend_from_slice(p.as_bytes());
    start.push(0);
    if let Some(after) = after {
        start.extend_from_slice(after.as_str().as_bytes());
        start.push(0);
    }
    let mut end = Vec::with_capacity(ck.0.len() + 1 + p.len() + 1);
    end.extend_from_slice(ck.0.as_bytes());
    end.push(0);
    end.extend_from_slice(p.as_bytes());
    end.push(1);
    (start, end)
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
    if bytes.is_empty() {
        return Err(RedbStoreError::BadHash);
    }
    let kind = EntryKind::try_from(bytes[0])
        .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
    if kind == EntryKind::Dir {
        if bytes.len() != 37 {
            return Err(RedbStoreError::BadHash);
        }
        let mode = u32::from_be_bytes(bytes[1..5].try_into().map_err(|_| RedbStoreError::BadHash)?);
        let node: [u8; 32] = bytes[5..37]
            .try_into()
            .map_err(|_| RedbStoreError::BadHash)?;
        Ok((kind, mode, node))
    } else {
        if bytes.len() != 33 {
            return Err(RedbStoreError::BadHash);
        }
        let node: [u8; 32] = bytes[1..33]
            .try_into()
            .map_err(|_| RedbStoreError::BadHash)?;
        Ok((kind, 0, node))
    }
}

fn table_dir_has_children<R>(
    table: &R,
    ck: &CheckoutId,
    dir: &CanonicalPath,
) -> Result<bool, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let (start, end) = children_range(ck, dir, None);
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
    let (direct_start, direct_end) = children_range(ck, prefix, None);
    table.retain_in(direct_start.as_slice()..direct_end.as_slice(), |_, _| false)?;
    let (desc_start, desc_end) = descendant_range(ck, prefix);
    table.retain_in(desc_start.as_slice()..desc_end.as_slice(), |_, _| false)?;
    Ok(())
}

fn for_each_in_prefix<T>(
    table: &T,
    ck: &CheckoutId,
    prefix: &CanonicalPath,
    mut visit: impl FnMut(CanonicalPath, &[u8]) -> Result<(), RedbStoreError>,
) -> Result<(), RedbStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if prefix.as_str() != "/" {
        let exact = storage_key(ck, prefix);
        if let Some(value) = table.get(exact.as_slice())? {
            visit(prefix.clone(), value.value())?;
        }
    }
    let (start, end) = descendant_range(ck, prefix);
    for item in table.range(start.as_slice()..end.as_slice())? {
        let (key, value) = item?;
        let Some(path) = path_from_key(ck, key.value()) else {
            continue;
        };
        if prefix.covers(&path) {
            visit(path, value.value())?;
        }
    }
    Ok(())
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
        after: Option<&EntryName>,
    ) -> Vec<String> {
        let mut names = Vec::new();
        txn.visit_dir_children(ck, dir, after, |child| {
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
            collect_dir_child_names(&txn, &ck, &p("/src"), None),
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
        let kids = collect_dir_child_names(&txn, &ck, &p("/wide"), None);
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
            collect_dir_child_names(&txn, &ck, &p("/course"), None),
            ["ice", "ice-car", "pages", "pages-v2", "readme", "readme.md"]
        );
    }

    #[test]
    fn visit_dir_children_after_cursor_paginates_without_scanning_prior_rows() {
        let (_dir, store) = open_tmp();
        let ck = CheckoutId::master();
        store
            .write_batch(|batch| {
                for path in [
                    "/course",
                    "/course/ice",
                    "/course/ice/deep.txt",
                    "/course/ice-car",
                    "/course/pages",
                    "/course/pages/index.md",
                    "/course/pages/nested/more.md",
                    "/course/pages-v2",
                    "/course/pages-v2/brief.md",
                    "/course/pages_extra.md",
                    "/course/readme",
                    "/course/readme.md",
                ] {
                    let m = if path.ends_with(".md") || path.ends_with(".txt") {
                        meta(1)
                    } else {
                        FileMetadata::directory(0, 0o040755)
                    };
                    batch.put_meta(&ck, &p(path), &m)?;
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let after_pages = EntryName::parse("pages").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_pages)),
            ["pages-v2", "pages_extra.md", "readme", "readme.md"]
        );

        let after_readme = EntryName::parse("readme").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_readme)),
            ["readme.md"]
        );

        let after_end = EntryName::parse("zzz").unwrap();
        assert!(collect_dir_child_names(&txn, &ck, &p("/course"), Some(&after_end)).is_empty());

        // Also test cursor pagination at root `/`.
        let root_after = EntryName::parse("course").unwrap();
        assert!(collect_dir_child_names(&txn, &ck, &p("/"), Some(&root_after)).is_empty());
        let root_before = EntryName::parse("aaa").unwrap();
        assert_eq!(
            collect_dir_child_names(&txn, &ck, &p("/"), Some(&root_before)),
            ["course"]
        );

        // Verify starting after a late cursor does not scan prior siblings or their subtrees.
        drop(txn);
        store
            .write_batch(|batch| {
                batch.put_meta(&ck, &p("/big"), &FileMetadata::directory(0, 0o040755))?;
                for i in 0..50 {
                    batch.put_meta(
                        &ck,
                        &p(&format!("/big/d{i:03}")),
                        &FileMetadata::directory(0, 0o040755),
                    )?;
                    for j in 0..20 {
                        batch.put_meta(&ck, &p(&format!("/big/d{i:03}/f{j:02}")), &meta(1))?;
                    }
                }
                Ok(())
            })
            .unwrap();

        let txn = store.begin_read().unwrap();
        let _ = take_direct_child_range_steps();
        let after_48 = EntryName::parse("d048").unwrap();
        let last = collect_dir_child_names(&txn, &ck, &p("/big"), Some(&after_48));
        let steps = take_direct_child_range_steps();
        assert_eq!(last, ["d049"]);
        assert!(
            steps <= 4,
            "cursor pagination after d048 touched {steps} range steps; expected direct seek"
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
        {
            let store = RedbStorage::open(&db_path).unwrap();
            store
                .write_batch(|batch| {
                    batch.put_meta(&ck, &path, &meta(1))?;
                    batch.put_dir_node(&ck, &p("/src"), empty_dir_node())?;
                    batch.put_last_synced_meta(&ck, &path, &meta(1))?;
                    Ok(())
                })
                .unwrap();
            store.set_synced_seq(&ck, 77).unwrap();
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
        }

        // Re-opening must NOT fail; it must clear all rebuildable cache tables cleanly.
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(reopened.get_meta(&ck, &path).unwrap(), None);
        assert_eq!(reopened.get_dir_node(&ck, &p("/src")).unwrap(), None);
        assert_eq!(reopened.get_last_synced(&ck, &path).unwrap(), None);
        assert_eq!(reopened.synced_seq(&ck).unwrap(), 0);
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
