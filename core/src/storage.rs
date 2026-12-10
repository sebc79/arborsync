use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};

use crate::hash::{ContentHash, DirNode, FileNode};
use crate::meta::FileMetadata;
use crate::path::{CanonicalPath, EntryName, join_central};
use crate::recovery::{AppliedEpochRecord, MasterRecoveryMark, SealedEpoch, SlaveEpochRecord, SourceRecovery};

/// Layout of a stored `meta` value. Bumped when the row encoding changes.
const META_SCHEMA_VERSION: u16 = 1;

fn encode_meta(meta: &FileMetadata) -> Result<Vec<u8>, RedbStoreError> {
    let mut out = META_SCHEMA_VERSION.to_le_bytes().to_vec();
    out.extend(
        bincode::serde::encode_to_vec(meta, bincode::config::standard())
            .map_err(|e| RedbStoreError::Bincode(e.to_string()))?,
    );
    Ok(out)
}

fn decode_meta(bytes: &[u8]) -> Result<FileMetadata, RedbStoreError> {
    let (prefix, body) = bytes
        .split_at_checked(2)
        .ok_or_else(|| RedbStoreError::Bincode("meta row has no schema prefix".into()))?;
    let version = u16::from_le_bytes([prefix[0], prefix[1]]);
    if version != META_SCHEMA_VERSION {
        return Err(RedbStoreError::UnsupportedMetaSchema(version));
    }
    let (meta, _) = bincode::serde::decode_from_slice(body, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    Ok(meta)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreMark {
    Replacing { generation: u64 },
    Sealed { generation: u64, dir_node: DirNode },
}

const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
const DIR_NODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dir_nodes");
const LAST_SYNCED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("last_synced");
const RESTORE_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("restore_epochs");
const APPLIED_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("applied_epochs");
const RECOVERY_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("recovery_epochs");
const SLAVE_EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slave_epochs");
const APPLIED_RECOVERY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("applied_recovery");
const SOURCE_RECOVERY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("source_recovery");

const RECOVERY_SEQ_KEY: &[u8] = b"\0next_seq";

#[derive(Debug, thiserror::Error)]
pub enum RedbStoreError {
    #[error(transparent)]
    Redb(Box<redb::Error>),
    #[error("bincode: {0}")]
    Bincode(String),
    #[error("unsupported meta schema version {0}")]
    UnsupportedMetaSchema(u16),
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
        let txn = db.begin_write()?;
        for table in [
            META,
            DIR_NODES,
            LAST_SYNCED,
            RESTORE_EPOCHS,
            APPLIED_EPOCHS,
            RECOVERY_EPOCHS,
            SLAVE_EPOCHS,
            APPLIED_RECOVERY,
            SOURCE_RECOVERY,
        ] {
            txn.open_table(table)?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn begin_read(&self) -> Result<RedbReadTxn, RedbStoreError> {
        Ok(RedbReadTxn::new(self.db.begin_read()?))
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        self.begin_read()?.get_meta(ck, path)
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

    pub fn range_meta(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        self.begin_read()?.range_meta(ck, prefix)
    }

    /// Direct children of `dir` only (one path component past `dir`), seeking past subtrees.
    pub fn range_meta_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        self.begin_read()?.range_meta_children(ck, dir, None)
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
        for table in [
            META,
            DIR_NODES,
            LAST_SYNCED,
            APPLIED_EPOCHS,
            APPLIED_RECOVERY,
        ] {
            delete_checkout_table(&txn, table, ck)?;
        }
        txn.open_table(SOURCE_RECOVERY)?
            .remove(ck.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    /// Master table `restore_epochs`. Sealed generations only; `Replacing` prefixes are omitted.
    pub fn restore_epochs(&self) -> Result<Vec<(CanonicalPath, u64)>, RedbStoreError> {
        Ok(list_marks(&self.db)?
            .into_iter()
            .filter_map(|(path, mark)| match mark {
                RestoreMark::Sealed { generation, .. } => Some((path, generation)),
                RestoreMark::Replacing { .. } => None,
            })
            .collect())
    }

    pub fn restore_mark(&self, prefix: &CanonicalPath) -> Result<Option<RestoreMark>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let rows = txn.open_table(RESTORE_EPOCHS)?;
        rows.get(prefix.as_str().as_bytes())?
            .map(|value| decode_mark(value.value()))
            .transpose()
    }

    pub fn put_restore_mark(
        &self,
        prefix: &CanonicalPath,
        mark: RestoreMark,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        let encoded = encode_mark(&mark);
        txn.open_table(RESTORE_EPOCHS)?
            .insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
        txn.commit()?;
        Ok(())
    }

    pub fn replacing_prefixes(&self) -> Result<Vec<CanonicalPath>, RedbStoreError> {
        Ok(list_marks(&self.db)?
            .into_iter()
            .filter_map(|(path, mark)| matches!(mark, RestoreMark::Replacing { .. }).then_some(path))
            .collect())
    }

    pub fn applied_epoch(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Option<u64>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(APPLIED_EPOCHS)?;
        get_row_from_table(&table, ck, prefix, decode_epoch)
    }

    pub fn put_applied_epoch(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        generation: u64,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(APPLIED_EPOCHS)?;
            put_row(&mut table, ck, prefix, &generation.to_le_bytes())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_restore_mark(&self, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(RESTORE_EPOCHS)?
            .remove(prefix.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    /// List all persisted master recovery marks (both active `Recovering` and `Sealed`).
    pub fn recovery_marks(&self) -> Result<Vec<(CanonicalPath, MasterRecoveryMark)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(RECOVERY_EPOCHS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            if key.value() == RECOVERY_SEQ_KEY {
                continue;
            }
            let raw = std::str::from_utf8(key.value())
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            let path = CanonicalPath::parse(raw)
                .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
            out.push((path, decode_bincode(value.value())?));
        }
        out.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(out)
    }

    pub fn recovery_mark(
        &self,
        prefix: &CanonicalPath,
    ) -> Result<Option<MasterRecoveryMark>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(RECOVERY_EPOCHS)?;
        table
            .get(prefix.as_str().as_bytes())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn put_recovery_mark(
        &self,
        prefix: &CanonicalPath,
        mark: &MasterRecoveryMark,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let encoded = encode_bincode(mark)?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_recovery_mark(&self, prefix: &CanonicalPath) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(RECOVERY_EPOCHS)?
            .remove(prefix.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    /// Atomically allocate the next globally monotonic recovery sequence number
    /// and store the mark built from it.
    pub fn allocate_recovery_mark(
        &self,
        prefix: &CanonicalPath,
        build: impl FnOnce(u64) -> MasterRecoveryMark,
    ) -> Result<MasterRecoveryMark, RedbStoreError> {
        let txn = self.db.begin_write()?;
        let mark = {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let mut next_seq = table
                .get(RECOVERY_SEQ_KEY)?
                .map(|v| decode_epoch(v.value()))
                .transpose()?
                .unwrap_or(1)
                .max(1);
            for row in table.iter()? {
                let (key, value) = row?;
                if key.value() == RECOVERY_SEQ_KEY {
                    continue;
                }
                let existing: MasterRecoveryMark = decode_bincode(value.value())?;
                next_seq = next_seq.max(existing.seq().saturating_add(1));
            }
            if let Ok(legacy) = txn.open_table(RESTORE_EPOCHS) {
                for row in legacy.iter()? {
                    let (_, value) = row?;
                    if let Ok(mark) = decode_mark(value.value()) {
                        let generation = match mark {
                            RestoreMark::Replacing { generation }
                            | RestoreMark::Sealed { generation, .. } => generation,
                        };
                        next_seq = next_seq.max(generation.saturating_add(1));
                    }
                }
            }
            let mark = build(next_seq);
            let encoded = encode_bincode(&mark)?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
            let following = next_seq.saturating_add(1);
            table.insert(RECOVERY_SEQ_KEY, following.to_le_bytes().as_slice())?;
            mark
        };
        txn.commit()?;
        Ok(mark)
    }

    /// Atomically seal `prefix`, subsume strictly-covered older sealed epochs,
    /// and (when given) record the source `(slave_id, checkout_id)` as cleared.
    pub fn seal_recovery_epoch(
        &self,
        prefix: &CanonicalPath,
        sealed: &SealedEpoch,
        source: Option<(&str, &str)>,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(RECOVERY_EPOCHS)?;
            let mut subsumed: Vec<Vec<u8>> = Vec::new();
            for row in table.iter()? {
                let (key, value) = row?;
                if key.value() == RECOVERY_SEQ_KEY {
                    continue;
                }
                let raw = std::str::from_utf8(key.value())
                    .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
                let other_path = CanonicalPath::parse(raw)
                    .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
                if other_path == *prefix || !prefix.covers(&other_path) {
                    continue;
                }
                let other_mark: MasterRecoveryMark = decode_bincode(value.value())?;
                if matches!(other_mark, MasterRecoveryMark::Sealed(s) if s.seq < sealed.seq) {
                    subsumed.push(key.value().to_vec());
                }
            }
            for key in subsumed {
                table.remove(key.as_slice())?;
            }
            let encoded = encode_bincode(&MasterRecoveryMark::Sealed(sealed.clone()))?;
            table.insert(prefix.as_str().as_bytes(), encoded.as_slice())?;
            let next_seq = sealed.seq.saturating_add(1);
            let current_next = table
                .get(RECOVERY_SEQ_KEY)?
                .map(|v| decode_epoch(v.value()))
                .transpose()?
                .unwrap_or(1);
            if next_seq > current_next {
                table.insert(RECOVERY_SEQ_KEY, next_seq.to_le_bytes().as_slice())?;
            }
        }
        if let Some((slave_id, checkout_id)) = source {
            let mut slave_table = txn.open_table(SLAVE_EPOCHS)?;
            let key = slave_epoch_key(slave_id, checkout_id, prefix);
            let record = SlaveEpochRecord {
                epoch_id: sealed.epoch_id,
                seq: sealed.seq,
                converged_at_unix: sealed.sealed_at_unix,
            };
            let encoded = encode_bincode(&record)?;
            slave_table.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn slave_epoch(
        &self,
        slave_id: &str,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Result<Option<SlaveEpochRecord>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SLAVE_EPOCHS)?;
        let key = slave_epoch_key(slave_id, checkout_id, prefix);
        table
            .get(key.as_slice())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn put_slave_epoch(
        &self,
        slave_id: &str,
        checkout_id: &str,
        prefix: &CanonicalPath,
        record: SlaveEpochRecord,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SLAVE_EPOCHS)?;
            let key = slave_epoch_key(slave_id, checkout_id, prefix);
            let encoded = encode_bincode(&record)?;
            table.insert(key.as_slice(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn list_slave_epochs(
        &self,
    ) -> Result<Vec<(String, String, CanonicalPath, SlaveEpochRecord)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SLAVE_EPOCHS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            if let Some((slave_id, checkout_id, prefix)) = parse_slave_epoch_key(key.value()) {
                out.push((slave_id, checkout_id, prefix, decode_bincode(value.value())?));
            }
        }
        Ok(out)
    }

    pub fn applied_recovery(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<Option<AppliedEpochRecord>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(APPLIED_RECOVERY)?;
        get_row_from_table(&table, ck, prefix, decode_bincode)
    }

    pub fn list_applied_recovery(
        &self,
        ck: &CheckoutId,
    ) -> Result<Vec<(CanonicalPath, AppliedEpochRecord)>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(APPLIED_RECOVERY)?;
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..end.as_slice())? {
            let (key, value) = item?;
            let Some(path) = path_from_key(ck, key.value()) else {
                continue;
            };
            out.push((path, decode_bincode(value.value())?));
        }
        Ok(out)
    }

    pub fn put_applied_recovery(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
        record: AppliedEpochRecord,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(APPLIED_RECOVERY)?;
            let encoded = encode_bincode(&record)?;
            put_row(&mut table, ck, prefix, encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn source_recovery(
        &self,
        ck: &CheckoutId,
    ) -> Result<Option<SourceRecovery>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SOURCE_RECOVERY)?;
        table
            .get(ck.as_str().as_bytes())?
            .map(|value| decode_bincode(value.value()))
            .transpose()
    }

    pub fn list_source_recoveries(&self) -> Result<Vec<SourceRecovery>, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(SOURCE_RECOVERY)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, value) = row?;
            out.push(decode_bincode(value.value())?);
        }
        Ok(out)
    }

    pub fn put_source_recovery(
        &self,
        ck: &CheckoutId,
        source: &SourceRecovery,
    ) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SOURCE_RECOVERY)?;
            let encoded = encode_bincode(source)?;
            table.insert(ck.as_str().as_bytes(), encoded.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn delete_source_recovery(&self, ck: &CheckoutId) -> Result<(), RedbStoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(SOURCE_RECOVERY)?
            .remove(ck.as_str().as_bytes())?;
        txn.commit()?;
        Ok(())
    }

    /// True if this checkout has ever synced or applied any epoch overlapping
    /// `prefix` (distinguishes an existing offline slave from a brand-new
    /// checkout with unverified local files under `prefix`).
    pub fn has_checkout_history_under(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<bool, RedbStoreError> {
        let txn = self.db.begin_read()?;
        let start = checkout_bound(ck, 0);
        let end = checkout_bound(ck, 1);

        let last_synced = txn.open_table(LAST_SYNCED)?;
        for row in last_synced.range(start.as_slice()..end.as_slice())? {
            let (key, _) = row?;
            if let Some(path) = path_from_key(ck, key.value()) {
                if crate::recovery::prefixes_overlap(prefix, &path) {
                    return Ok(true);
                }
            }
        }
        for table_def in [APPLIED_EPOCHS, APPLIED_RECOVERY] {
            let table = txn.open_table(table_def)?;
            for row in table.range(start.as_slice()..end.as_slice())? {
                let (key, _) = row?;
                if let Some(path) = path_from_key(ck, key.value()) {
                    if crate::recovery::prefixes_overlap(prefix, &path) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

/// Consistent read snapshot backed by a single redb read transaction with cached table handles.
pub struct RedbReadTxn {
    txn: redb::ReadTransaction,
    meta: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    dir_nodes: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
    last_synced: OnceCell<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>,
}

impl RedbReadTxn {
    fn new(txn: redb::ReadTransaction) -> Self {
        Self {
            txn,
            meta: OnceCell::new(),
            dir_nodes: OnceCell::new(),
            last_synced: OnceCell::new(),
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

    fn last_synced_table(
        &self,
    ) -> Result<&redb::ReadOnlyTable<&'static [u8], &'static [u8]>, RedbStoreError> {
        open_cached_read_table(&self.txn, &self.last_synced, LAST_SYNCED)
    }

    pub fn get_meta(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, RedbStoreError> {
        get_row_from_table(self.meta_table()?, ck, path, decode_meta)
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

    /// Direct children of `dir` only (one path component past `dir`), seeking past subtrees.
    /// When `after` is `Some(name)`, starts directly after `name` without scanning prior rows.
    pub fn range_meta_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        after: Option<&EntryName>,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, RedbStoreError> {
        collect_direct_children(self.meta_table()?, ck, dir, after, decode_meta)
    }

    /// Visit direct children of `dir` in ascending UTF-8 name order starting strictly after
    /// `after`, stopping immediately when `visit` returns [`ControlFlow::Break`].
    pub fn visit_meta_children(
        &self,
        ck: &CheckoutId,
        dir: &CanonicalPath,
        after: Option<&EntryName>,
        mut visit: impl FnMut(CanonicalPath, FileMetadata) -> Result<ControlFlow<()>, RedbStoreError>,
    ) -> Result<(), RedbStoreError> {
        for_each_direct_child(self.meta_table()?, ck, dir, after, |path, raw| {
            visit(path, decode_meta(raw)?)
        })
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
    last_synced: Option<redb::Table<'txn, &'static [u8], &'static [u8]>>,
}

impl<'txn> RedbWriteBatch<'txn> {
    fn new(txn: &'txn redb::WriteTransaction) -> Self {
        Self {
            txn,
            meta: None,
            dir_nodes: None,
            last_synced: None,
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

    fn last_synced_table(
        &mut self,
    ) -> Result<&mut redb::Table<'txn, &'static [u8], &'static [u8]>, RedbStoreError> {
        if self.last_synced.is_none() {
            self.last_synced = Some(self.txn.open_table(LAST_SYNCED)?);
        }
        Ok(self.last_synced.as_mut().expect("last_synced table opened"))
    }

    pub fn put_meta(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        meta: &FileMetadata,
    ) -> Result<(), RedbStoreError> {
        let encoded = encode_meta(meta)?;
        put_row(self.meta_table()?, ck, path, &encoded)
    }

    pub fn del_meta(&mut self, ck: &CheckoutId, path: &CanonicalPath) -> Result<(), RedbStoreError> {
        remove_key(self.meta_table()?, ck, path)
    }

    pub fn del_meta_prefix(
        &mut self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        delete_interest_prefix(self.meta_table()?, ck, prefix)
    }

    pub fn put_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
        node: DirNode,
    ) -> Result<(), RedbStoreError> {
        put_row(self.dir_nodes_table()?, ck, path, node.as_bytes())
    }

    pub fn del_dir_node(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.dir_nodes_table()?, ck, path)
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
        let value = LastSyncedRow {
            node: file_node,
            content_hash,
        }
        .encode();
        put_row(self.last_synced_table()?, ck, path, value.as_slice())
    }

    pub fn del_last_synced(
        &mut self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<(), RedbStoreError> {
        remove_key(self.last_synced_table()?, ck, path)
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

fn encode_bincode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, RedbStoreError> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))
}

fn decode_bincode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, RedbStoreError> {
    let (value, _) = bincode::serde::decode_from_slice(bytes, bincode::config::standard())
        .map_err(|e| RedbStoreError::Bincode(e.to_string()))?;
    Ok(value)
}

fn slave_epoch_key(slave_id: &str, checkout_id: &str, prefix: &CanonicalPath) -> Vec<u8> {
    let p = prefix.as_str();
    let mut key = Vec::with_capacity(slave_id.len() + 1 + checkout_id.len() + 1 + p.len());
    key.extend_from_slice(slave_id.as_bytes());
    key.push(0);
    key.extend_from_slice(checkout_id.as_bytes());
    key.push(0);
    key.extend_from_slice(p.as_bytes());
    key
}

fn parse_slave_epoch_key(key: &[u8]) -> Option<(String, String, CanonicalPath)> {
    let mut parts = key.splitn(3, |&b| b == 0);
    let slave = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let checkout = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let path = std::str::from_utf8(parts.next()?).ok()?;
    Some((slave, checkout, CanonicalPath::parse(path).ok()?))
}

fn list_marks(db: &Database) -> Result<Vec<(CanonicalPath, RestoreMark)>, RedbStoreError> {
    let txn = db.begin_read()?;
    let rows = txn.open_table(RESTORE_EPOCHS)?;
    let mut out = Vec::new();
    for row in rows.iter()? {
        let (key, value) = row?;
        let path = std::str::from_utf8(key.value())
            .map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
        let path =
            CanonicalPath::parse(path).map_err(|err| RedbStoreError::Bincode(err.to_string()))?;
        out.push((path, decode_mark(value.value())?));
    }
    out.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(out)
}

struct EncodedMark {
    buf: [u8; 41],
    len: usize,
}

impl EncodedMark {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn encode_mark(mark: &RestoreMark) -> EncodedMark {
    let mut buf = [0u8; 41];
    match *mark {
        RestoreMark::Replacing { generation } => {
            buf[0] = 1;
            buf[1..9].copy_from_slice(&generation.to_le_bytes());
            EncodedMark { buf, len: 9 }
        }
        RestoreMark::Sealed {
            generation,
            dir_node,
        } => {
            buf[0] = 2;
            buf[1..9].copy_from_slice(&generation.to_le_bytes());
            buf[9..41].copy_from_slice(dir_node.as_bytes());
            EncodedMark { buf, len: 41 }
        }
    }
}

fn decode_mark(bytes: &[u8]) -> Result<RestoreMark, RedbStoreError> {
    match bytes.split_first() {
        Some((1, rest)) if rest.len() == 8 => Ok(RestoreMark::Replacing {
            generation: decode_epoch(rest)?,
        }),
        Some((2, rest)) if rest.len() == 40 => {
            let (gen_bytes, node) = rest.split_at(8);
            Ok(RestoreMark::Sealed {
                generation: decode_epoch(gen_bytes)?,
                dir_node: decode_dir_node(node)?,
            })
        }
        _ => Err(RedbStoreError::Bincode(
            "epoch row is not a restore mark".into(),
        )),
    }
}

fn decode_epoch(bytes: &[u8]) -> Result<u64, RedbStoreError> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RedbStoreError::Bincode("epoch row is not 8 bytes".into()))?;
    Ok(u64::from_le_bytes(raw))
}

fn decode_dir_node(bytes: &[u8]) -> Result<DirNode, RedbStoreError> {
    Ok(DirNode::from_bytes(
        bytes.try_into().map_err(|_| RedbStoreError::BadHash)?,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastSyncedRow {
    pub node: FileNode,
    pub content_hash: Option<ContentHash>,
}

struct EncodedLastSynced {
    buf: [u8; 64],
    len: usize,
}

impl EncodedLastSynced {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl LastSyncedRow {
    fn encode(self) -> EncodedLastSynced {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(self.node.as_bytes());
        let len = match self.content_hash {
            Some(hash) => {
                buf[32..64].copy_from_slice(hash.as_bytes());
                64
            }
            None => 32,
        };
        EncodedLastSynced { buf, len }
    }

    fn decode(bytes: &[u8]) -> Result<Self, RedbStoreError> {
        let hash = |slice: &[u8]| -> Result<[u8; 32], RedbStoreError> {
            slice.try_into().map_err(|_| RedbStoreError::BadHash)
        };
        match bytes.len() {
            32 => Ok(Self {
                node: FileNode::from_bytes(hash(bytes)?),
                content_hash: None,
            }),
            64 => Ok(Self {
                node: FileNode::from_bytes(hash(&bytes[..32])?),
                content_hash: Some(ContentHash::from_bytes(hash(&bytes[32..])?)),
            }),
            _ => Err(RedbStoreError::BadHash),
        }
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
) -> Result<(), RedbStoreError> {
    let key = storage_key(ck, path);
    table.remove(key.as_slice())?;
    Ok(())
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

fn collect_direct_children<T, R>(
    table: &R,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
    decode: fn(&[u8]) -> Result<T, RedbStoreError>,
) -> Result<Vec<(CanonicalPath, T)>, RedbStoreError>
where
    R: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut out = Vec::new();
    let mut push = |path, value: &[u8]| {
        out.push((path, decode(value)?));
        Ok(ControlFlow::Continue(()))
    };
    for_each_direct_child(table, ck, dir, after, &mut push)?;
    Ok(out)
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

/// Walk only direct children of `dir`, skipping subtrees once inside them.
/// When `after` is `Some(name)`, starts strictly after `dir/<name>` without scanning prior rows.
fn for_each_direct_child<T>(
    table: &T,
    ck: &CheckoutId,
    dir: &CanonicalPath,
    after: Option<&EntryName>,
    mut visit: impl FnMut(CanonicalPath, &[u8]) -> Result<ControlFlow<()>, RedbStoreError>,
) -> Result<(), RedbStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    let (range_start, range_end) = descendant_range(ck, dir);
    let mut cursor = if let Some(after) = after {
        let mut key = storage_key(ck, dir);
        if dir.as_str() != "/" {
            key.push(b'/');
        }
        key.extend_from_slice(after.as_str().as_bytes());
        key.push(0);
        key
    } else if dir.as_str() == "/" {
        let mut after_root = storage_key(ck, dir);
        after_root.push(0);
        after_root
    } else {
        range_start
    };

    while cursor.as_slice() < range_end.as_slice() {
        #[cfg(test)]
        DIRECT_CHILD_RANGE_STEPS.with(|steps| steps.set(steps.get() + 1));

        let mut next_cursor: Option<Vec<u8>> = None;
        for item in table.range(cursor.as_slice()..range_end.as_slice())? {
            let (key, value) = item?;
            let Some(path) = path_from_key(ck, key.value()) else {
                let mut skip = key.value().to_vec();
                increment_key(&mut skip);
                next_cursor = Some(skip);
                break;
            };
            if !dir.covers(&path) || path.as_str() == dir.as_str() {
                break;
            }
            let Some(child) = first_direct_child(dir, &path) else {
                break;
            };
            if path == child {
                if visit(child, value.value())?.is_break() {
                    return Ok(());
                }
            } else {
                let (_, after_child) = descendant_range(ck, &child);
                next_cursor = Some(after_child);
                break;
            }
        }
        match next_cursor {
            Some(c) => cursor = c,
            None => break,
        }
    }
    Ok(())
}

fn first_direct_child(dir: &CanonicalPath, path: &CanonicalPath) -> Option<CanonicalPath> {
    if !dir.covers(path) || path == dir {
        return None;
    }
    let relative = if dir.as_str() == "/" {
        path.as_str().trim_start_matches('/')
    } else {
        path.as_str()
            .strip_prefix(dir.as_str())?
            .strip_prefix('/')?
    };
    join_central(dir, relative.split('/').next()?).ok()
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

    #[test]
    fn range_meta_children_returns_only_direct_children() {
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

        let kids = store.range_meta_children(&ck, &p("/src")).unwrap();
        assert_eq!(
            kids.iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["/src/a", "/src/b.txt"]
        );
    }

    #[test]
    fn range_meta_children_seeks_past_grandchild_keys() {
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

        let _ = take_direct_child_range_steps();
        let kids = store.range_meta_children(&ck, &p("/wide")).unwrap();
        let steps = take_direct_child_range_steps();
        assert_eq!(kids.len(), 8);
        assert!(
            steps <= 24,
            "direct-child load touched {steps} range steps; expected a couple of seeks per child, not all grandchildren"
        );
    }

    #[test]
    fn range_meta_children_keeps_a_sibling_that_extends_a_shorter_name() {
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

        let kids = store.range_meta_children(&ck, &p("/course")).unwrap();
        assert_eq!(
            kids.iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            [
                "/course/ice",
                "/course/ice-car",
                "/course/pages",
                "/course/pages-v2",
                "/course/readme",
                "/course/readme.md",
            ]
        );
    }

    #[test]
    fn range_meta_children_after_cursor_paginates_without_scanning_prior_rows() {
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
        let kids = txn
            .range_meta_children(&ck, &p("/course"), Some(&after_pages))
            .unwrap();
        assert_eq!(
            kids.iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            [
                "/course/pages-v2",
                "/course/pages_extra.md",
                "/course/readme",
                "/course/readme.md",
            ]
        );

        let after_readme = EntryName::parse("readme").unwrap();
        let tail = txn
            .range_meta_children(&ck, &p("/course"), Some(&after_readme))
            .unwrap();
        assert_eq!(
            tail.iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["/course/readme.md"]
        );

        let after_end = EntryName::parse("zzz").unwrap();
        assert!(
            txn.range_meta_children(&ck, &p("/course"), Some(&after_end))
                .unwrap()
                .is_empty()
        );

        // Also test cursor pagination at root `/`.
        let root_after = EntryName::parse("course").unwrap();
        assert!(
            txn.range_meta_children(&ck, &p("/"), Some(&root_after))
                .unwrap()
                .is_empty()
        );
        let root_before = EntryName::parse("aaa").unwrap();
        let root_kids = txn
            .range_meta_children(&ck, &p("/"), Some(&root_before))
            .unwrap();
        assert_eq!(
            root_kids
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["/course"]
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
        let last = txn
            .range_meta_children(&ck, &p("/big"), Some(&after_48))
            .unwrap();
        let steps = take_direct_child_range_steps();
        assert_eq!(
            last.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(),
            ["/big/d049"]
        );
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
}
