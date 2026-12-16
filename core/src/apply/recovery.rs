use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::meta::{self, FileMetadata};
use crate::path::{EntryName, RESERVED_TMP};
use crate::storage::{CheckoutId, RedbStorage};

use super::displacement::{
    DISPLACED_SUBDIR, DecodedDisplacedRecord, DisplacedDisposition, decode_displaced_record,
};
use super::filesystem::{
    create_dir_all_with_mode, dir_is_empty, exchange_with_dir_widen, is_exists_err,
    is_not_empty_err, kind_from_metadata, open_dir_nofollow, read_dir_names_fd, remove_path_tree,
    rename_noreplace_with_dir_widen, sync_dir, sync_parent, widen_parent,
};
use super::rollback::TargetIdentity;
use super::sidecar::rescue_displaced_to_conflicts;
use super::{ApplyError, ExpectedEntry, apply_err_into_io, at, host_in_root};

/// Operational role of a root directory during startup recovery (`prepare_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootRole {
    /// Master central root: restores missing `RestoreIfMissing` targets and
    /// never creates `.arborsync-conflicts/`.
    Master,
    /// Slave checkout root: rescues `PreserveAsConflict` entries into
    /// `.arborsync-conflicts/` before wiping disposable `.arborsync-tmp/` files.
    Slave,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordRecoveryOutcome {
    Resolved,
    Retained,
}

fn staged_matches_isolated(
    path: &Path,
    staged_ino: (u64, u64),
    staged_meta: &FileMetadata,
    swapped_orig_mode: Option<u32>,
) -> io::Result<bool> {
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    if (md.dev(), md.ino()) != staged_ino {
        return Ok(false);
    }
    let Ok(kind) = kind_from_metadata(&md) else {
        return Ok(false);
    };
    if kind != staged_meta.kind() {
        return Ok(false);
    }
    if staged_meta.is_dir() {
        match dir_is_empty(path) {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(err) => return Err(apply_err_into_io(err)),
        }
        let eff_mode = swapped_orig_mode.unwrap_or_else(|| md.mode()) & 0o7777;
        return Ok(eff_mode == (staged_meta.mode() & 0o7777) || eff_mode == 0o700);
    }
    let id = TargetIdentity::new(
        staged_ino.0,
        staged_ino.1,
        kind,
        Some(ExpectedEntry::from_meta(staged_meta)),
    );
    id.matches_path_verified(path, None, false)
}

fn recover_displaced_record(
    root: &Path,
    displaced_dir: &Path,
    record_path: &Path,
    record: DecodedDisplacedRecord,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<RecordRecoveryOutcome, ApplyError> {
    let entry_path = displaced_dir.join(&record.entry_name);

    // State 2: v2 record whose `MutationId` is durably recorded in `COMMITTED_MUTATIONS`.
    // The index update (and on Slave, conflict preservation) already committed.
    // Reclaim `.entry` and `.record` without resurrecting deletions or writing spurious sidecars.
    if let (Some(mid), Some(s)) = (record.mutation_id, store) {
        if s.has_committed_mutation(mid)? {
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            let _ = s.delete_committed_mutation(mid);
            return Ok(RecordRecoveryOutcome::Resolved);
        }
    }

    // State 4 (missing `.entry` for an uncommitted `.record`): retain `.record`
    // and warn rather than silently erasing crash evidence.
    let md = match fs::symlink_metadata(&entry_path) {
        Ok(md) => md,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            log::warn!(
                "displaced record {} references missing entry {}; retaining record for inspection",
                record_path.display(),
                entry_path.display()
            );
            return Ok(RecordRecoveryOutcome::Retained);
        }
        Err(err) => return Err(at(&entry_path)(err)),
    };

    // State 1: prepared, displacement never happened (`entry_path` still holds
    // our unswapped staging inode, not displaced user data).
    if record.staged_ino == Some((md.dev(), md.ino())) {
        remove_path_tree(&entry_path, false, true)?;
        fs::remove_file(record_path).map_err(at(record_path))?;
        sync_dir(displaced_dir, None)?;
        return Ok(RecordRecoveryOutcome::Resolved);
    }

    // State 3: displaced, index transaction uncommitted.
    match record.disposition {
        DisplacedDisposition::PreserveAsConflict { canonical_path } => {
            if role == RootRole::Master {
                log::warn!(
                    "retaining unexpected PreserveAsConflict record {} on Master root",
                    record_path.display()
                );
                return Ok(RecordRecoveryOutcome::Retained);
            }
            rescue_displaced_to_conflicts(root, &canonical_path, &entry_path)?;
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            Ok(RecordRecoveryOutcome::Resolved)
        }
        DisplacedDisposition::RestoreIfMissing => {
            if role == RootRole::Slave {
                log::warn!(
                    "retaining unexpected RestoreIfMissing record {} on Slave root",
                    record_path.display()
                );
                return Ok(RecordRecoveryOutcome::Retained);
            }
            let target = host_in_root(root, &record.target_rel)?;
            match fs::symlink_metadata(&target) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Case 3a: `target` is absent on disk.
                    if record.mutation_id.is_none() {
                        if record.staged_ino.is_none() {
                            // Legacy v1 delete record: consult Master's index to avoid
                            // resurrecting a deletion that already committed to redb.
                            if let Some(s) = store {
                                if s.get_meta(&CheckoutId::master(), &record.target_rel)?
                                    .is_none()
                                {
                                    remove_path_tree(&entry_path, false, true)?;
                                    fs::remove_file(record_path).map_err(at(record_path))?;
                                    sync_dir(displaced_dir, None)?;
                                    return Ok(RecordRecoveryOutcome::Resolved);
                                }
                            }
                        } else {
                            // Legacy v1 swap record whose target is now absent: outcome is
                            // ambiguous without `mutation_id`, so retain `.entry` safely.
                            log::warn!(
                                "retaining legacy v1 swap displaced entry {} for absent target {}",
                                entry_path.display(),
                                target.display()
                            );
                            return Ok(RecordRecoveryOutcome::Retained);
                        }
                    }
                    if let Some(parent) = target.parent() {
                        if !parent.as_os_str().is_empty() && !parent.exists() {
                            create_dir_all_with_mode(parent, 0o755, None)?;
                        }
                    }
                    let _widen = widen_parent(&target)?;
                    let is_dir = md.file_type().is_dir();
                    match rename_noreplace_with_dir_widen(&entry_path, &target, is_dir) {
                        Ok(_) => {
                            if let Some(orig_mode) = record.orig_dir_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            sync_parent(&target, None)?;
                            fs::remove_file(record_path).map_err(at(record_path))?;
                            sync_dir(displaced_dir, None)?;
                            Ok(RecordRecoveryOutcome::Resolved)
                        }
                        Err(err) if is_exists_err(&err) => {
                            log::warn!(
                                "target {} appeared while restoring displaced entry {}; retaining both versions",
                                target.display(),
                                entry_path.display()
                            );
                            Ok(RecordRecoveryOutcome::Retained)
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                Ok(target_md) => {
                    // Case 3b: `target` exists on disk (uncommitted post-swap or concurrent write).
                    // NEVER discard unvalidated `.entry` just because `target` exists!
                    // Only swap `.entry` back into `target` and discard the ex-target when we can
                    // prove (via v2 `mutation_id`, `staged_ino`, and `staged_meta`) that `target`
                    // still holds our exact unmodified uncommitted staged entry.
                    if record.mutation_id.is_some() {
                        if let (Some(staged_ino), Some(staged_meta)) =
                            (record.staged_ino, record.staged_meta.as_ref())
                        {
                            if (target_md.dev(), target_md.ino()) == staged_ino {
                                let _widen = widen_parent(&target)?;
                                match exchange_with_dir_widen(&entry_path, &target) {
                                    Ok((true, swapped_orig_mode)) => {
                                        let matches = staged_matches_isolated(
                                            &entry_path,
                                            staged_ino,
                                            staged_meta,
                                            swapped_orig_mode,
                                        )
                                        .unwrap_or(false);
                                        if matches {
                                            if let Some(orig_mode) = record.orig_dir_mode {
                                                let _ = fs::set_permissions(
                                                    &target,
                                                    Permissions::from_mode(orig_mode & 0o7777),
                                                );
                                            }
                                            sync_parent(&target, None)?;
                                            remove_path_tree(&entry_path, false, true)?;
                                            fs::remove_file(record_path)
                                                .map_err(at(record_path))?;
                                            sync_dir(displaced_dir, None)?;
                                            return Ok(RecordRecoveryOutcome::Resolved);
                                        }
                                        // Target was modified in place (or raced) after crash:
                                        // swap back immediately and retain BOTH versions!
                                        if let Ok((true, _)) =
                                            exchange_with_dir_widen(&entry_path, &target)
                                        {
                                            if let Some(orig_mode) = swapped_orig_mode {
                                                let _ = fs::set_permissions(
                                                    &target,
                                                    Permissions::from_mode(orig_mode & 0o7777),
                                                );
                                            }
                                        }
                                        log::warn!(
                                            "uncommitted displaced entry {} could not replace {} because target was modified after crash; retaining both versions",
                                            entry_path.display(),
                                            target.display()
                                        );
                                        return Ok(RecordRecoveryOutcome::Retained);
                                    }
                                    Ok((false, _)) | Err(_) => {
                                        log::warn!(
                                            "failed to atomically swap uncommitted displaced entry {} back into {}; retaining both versions",
                                            entry_path.display(),
                                            target.display()
                                        );
                                        return Ok(RecordRecoveryOutcome::Retained);
                                    }
                                }
                            }
                        }
                    }
                    log::warn!(
                        "retaining uncommitted displaced entry {} for {} because target exists with unverified state",
                        entry_path.display(),
                        target.display()
                    );
                    Ok(RecordRecoveryOutcome::Retained)
                }
                Err(err) => Err(at(&target)(err)),
            }
        }
        DisplacedDisposition::DisposableTrash => {
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            Ok(RecordRecoveryOutcome::Resolved)
        }
    }
}

/// Recover all records in `displaced_dir`. Returns `Ok(true)` if `displaced_dir`
/// is absent or was emptied and removed cleanly, or `Ok(false)` if one or more
/// ambiguous/retained/orphaned files remain inside `displaced_dir` (which MUST
/// NOT be wiped).
fn recover_displaced_dir(
    root: &Path,
    displaced_dir: &Path,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<bool, ApplyError> {
    let md = match fs::symlink_metadata(displaced_dir) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(true),
        Err(err) => return Err(at(displaced_dir)(err)),
    };
    if !md.file_type().is_dir() {
        log::warn!(
            "retaining unexpected non-directory at displaced path {}",
            displaced_dir.display()
        );
        return Ok(false);
    }

    let d_fd = open_dir_nofollow(displaced_dir)?;
    let names = read_dir_names_fd(d_fd.as_raw_fd(), displaced_dir)?;
    drop(d_fd);

    let mut record_paths: Vec<PathBuf> = names
        .into_iter()
        .filter_map(|c_name| {
            let s = c_name.to_str().ok()?;
            s.ends_with(".record").then(|| displaced_dir.join(s))
        })
        .collect();
    record_paths.sort();

    let mut retained_any = false;
    let mut accounted_retained: HashSet<OsString> = HashSet::new();

    for rec in &record_paths {
        let raw = match fs::read(rec) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(at(rec)(err)),
        };
        let record = match decode_displaced_record(&raw) {
            Ok(rec) => rec,
            Err(msg) => {
                log::warn!("retaining corrupt displaced record {}: {msg}", rec.display());
                retained_any = true;
                if let Some(name) = rec.file_name() {
                    accounted_retained.insert(name.to_os_string());
                }
                continue;
            }
        };
        if let Err(err) = EntryName::parse(&record.entry_name) {
            log::warn!(
                "retaining displaced record {} with invalid entry name {:?}: {err}",
                rec.display(),
                record.entry_name
            );
            retained_any = true;
            if let Some(name) = rec.file_name() {
                accounted_retained.insert(name.to_os_string());
            }
            continue;
        }
        let entry_name = OsString::from(&record.entry_name);
        match recover_displaced_record(root, displaced_dir, rec, record, role, store)? {
            RecordRecoveryOutcome::Resolved => {}
            RecordRecoveryOutcome::Retained => {
                retained_any = true;
                accounted_retained.insert(entry_name);
                if let Some(name) = rec.file_name() {
                    accounted_retained.insert(name.to_os_string());
                }
            }
        }
    }

    // Re-inspect `displaced_dir`: remove only interrupted `.record.tmp` files;
    // NEVER delete orphaned `.entry` files or any retained records!
    let d_fd = open_dir_nofollow(displaced_dir)?;
    let remaining = read_dir_names_fd(d_fd.as_raw_fd(), displaced_dir)?;
    drop(d_fd);
    for c_name in remaining {
        let name = OsStr::from_bytes(c_name.as_bytes());
        if name
            .to_str()
            .is_some_and(|s| s.starts_with('.') && s.ends_with(".tmp"))
        {
            let _ = fs::remove_file(displaced_dir.join(name));
            continue;
        }
        if !accounted_retained.contains(name) {
            log::warn!(
                "retaining orphaned entry in displaced directory: {}",
                displaced_dir.join(name).display()
            );
        }
        retained_any = true;
    }

    if retained_any {
        return Ok(false);
    }

    match fs::remove_dir(displaced_dir) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) if is_not_empty_err(&err) => {
            log::warn!(
                "displaced directory {} not empty after recovery; retaining",
                displaced_dir.display()
            );
            Ok(false)
        }
        Err(err) => Err(at(displaced_dir)(err)),
    }
}

/// Recover any un-reclaimed displaced entries in `{root}/.arborsync-tmp/displaced/`
/// (consulting `store` for committed `MutationId`s) BEFORE wiping disposable
/// staging files in `{root}/.arborsync-tmp/`.
///
/// If recovering any displaced record fails with an I/O error or encounters an
/// ambiguous state, those entries are left intact in `displaced/` (NEVER wiped).
fn recover_and_wipe_tmp_inner(
    root: &Path,
    role: RootRole,
    store: Option<&RedbStorage>,
) -> Result<(), ApplyError> {
    let tmp_dir = root.join(RESERVED_TMP);
    let md = match fs::symlink_metadata(&tmp_dir) {
        Ok(md) => md,
        Err(err) if meta::is_absent_err(&err) => return Ok(()),
        Err(err) => return Err(at(&tmp_dir)(err)),
    };
    if !md.file_type().is_dir() {
        return remove_path_tree(&tmp_dir, false, true);
    }

    // 1. Recover every record in `.arborsync-tmp/displaced/` FIRST, before wiping tmp.
    let displaced_clean =
        recover_displaced_dir(root, &tmp_dir.join(DISPLACED_SUBDIR), role, store)?;

    // 2. Wipe all disposable staging entries in `.arborsync-tmp/` outside `displaced/`.
    let dir_fd = open_dir_nofollow(&tmp_dir)?;
    let top_names = read_dir_names_fd(dir_fd.as_raw_fd(), &tmp_dir)?;
    drop(dir_fd);
    for c_name in top_names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        if name == OsStr::new(DISPLACED_SUBDIR) {
            continue;
        }
        remove_path_tree(&tmp_dir.join(name), false, true)?;
    }

    // 3. Remove `.arborsync-tmp` itself ONLY when `displaced/` is completely clean.
    if displaced_clean {
        match fs::remove_dir(&tmp_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) if is_not_empty_err(&err) => {}
            Err(err) => return Err(at(&tmp_dir)(err)),
        }
    }
    Ok(())
}

#[cfg(test)]
fn recover_and_wipe_tmp(root: &Path, role: RootRole) -> Result<(), ApplyError> {
    recover_and_wipe_tmp_inner(root, role, None)
}

pub(crate) fn recover_and_wipe_tmp_with_store(
    root: &Path,
    role: RootRole,
    store: &RedbStorage,
) -> Result<(), ApplyError> {
    recover_and_wipe_tmp_inner(root, role, Some(store))
}

#[cfg(test)]
pub(super) fn prepare_root(configured: &Path, role: RootRole) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    recover_and_wipe_tmp(&root, role)?;
    Ok(root)
}

pub(crate) fn prepare_root_with_store(
    configured: &Path,
    role: RootRole,
    store: &RedbStorage,
) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    recover_and_wipe_tmp_with_store(&root, role, store)?;
    Ok(root)
}

#[cfg(test)]
pub(super) fn prepare_slave_root(configured: &Path) -> Result<PathBuf, ApplyError> {
    prepare_root(configured, RootRole::Slave)
}

pub(crate) fn prepare_slave_root_with_store(
    configured: &Path,
    store: &RedbStorage,
) -> Result<PathBuf, ApplyError> {
    prepare_root_with_store(configured, RootRole::Slave, store)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::displacement::displaced_dir_for;
    use crate::apply::{
        LiveSource, Mutation, PreparedEntry, PreparedMutation, TxOutcome,
        write_test_displaced_record_v2,
    };
    use crate::meta::hash_bytes;
    use crate::path::{CanonicalPath, conflict_sidecar_path};
    use crate::storage::MutationId;

    #[test]
    fn crash_recovery_rescues_uncommitted_slave_displaced_file_and_directory() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        // 1. Seed a local file, displace it via Slave ForceInstall (`PreserveAsConflict`),
        //    and drop `ValidatedMutation` WITHOUT committing or rolling back (simulating crash).
        let local_bytes = b"precious-unsynced-file";
        fs::write(root.join("note.txt"), local_bytes).unwrap();
        let remote_bytes = b"incoming-master-file";
        let remote_meta = FileMetadata::file(
            remote_bytes.len() as u64,
            1_700_000_001_000,
            0o100644,
            hash_bytes(remote_bytes),
        );
        let TxOutcome::Ready(validated_file) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/note.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(
                LiveSource::Bytes(remote_bytes),
                remote_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/note.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_file_path = validated_file.displaced().unwrap().entry_path().to_path_buf();
        drop(validated_file);

        // Drop MUST NOT delete recoverable displaced file or its `.record`.
        assert_eq!(fs::read(root.join("note.txt")).unwrap(), remote_bytes);
        assert!(displaced_file_path.exists());
        assert_eq!(fs::read(&displaced_file_path).unwrap(), local_bytes);
        assert!(displaced_dir_for(&root).exists());

        // 2. Also displace a local directory containing nested files + symlink via ForceInstall(File),
        //    and drop without committing or rolling back.
        fs::create_dir_all(root.join("pkg/sub")).unwrap();
        fs::write(root.join("pkg/a.txt"), b"dir-file-a").unwrap();
        fs::write(root.join("pkg/sub/b.txt"), b"dir-file-b").unwrap();
        symlink("../target", root.join("pkg/link")).unwrap();
        let replacement = b"file-replacing-dir";
        let rep_meta = FileMetadata::file(
            replacement.len() as u64,
            1_700_000_002_000,
            0o100644,
            hash_bytes(replacement),
        );
        let TxOutcome::Ready(validated_dir) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/pkg").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(
                LiveSource::Bytes(replacement),
                rep_meta,
            )),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/pkg").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_dir_path = validated_dir.displaced().unwrap().entry_path().to_path_buf();
        drop(validated_dir);

        assert!(displaced_dir_path.is_dir());
        assert_eq!(
            fs::read(displaced_dir_path.join("sub/b.txt")).unwrap(),
            b"dir-file-b"
        );

        // 3. Startup recovery (`prepare_slave_root`) rescues ALL displaced files/symlinks into
        //    `.arborsync-conflicts/` and cleans up `.arborsync-tmp/`.
        prepare_slave_root(&root).unwrap();
        assert!(!root.join(RESERVED_TMP).exists());

        let sc_note = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/note.txt").unwrap(),
            &hash_bytes(local_bytes),
        );
        let sc_a = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/a.txt").unwrap(),
            &hash_bytes(b"dir-file-a"),
        );
        let sc_b = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/sub/b.txt").unwrap(),
            &hash_bytes(b"dir-file-b"),
        );
        let sc_link = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/pkg/link").unwrap(),
            &hash_bytes(b"../target"),
        );
        assert_eq!(fs::read(&sc_note).unwrap(), local_bytes);
        assert_eq!(fs::read(&sc_a).unwrap(), b"dir-file-a");
        assert_eq!(fs::read(&sc_b).unwrap(), b"dir-file-b");
        assert_eq!(fs::read(&sc_link).unwrap(), b"../target");
    }

    #[test]
    fn master_crash_recovery_restores_uncommitted_remove_and_does_not_resurrect_committed_trash() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();

        // 1. Uncommitted conditional Remove (crash before redb commit): restored on startup.
        let v1 = b"must-not-vanish";
        let host1 = root.join("keep.txt");
        fs::write(&host1, v1).unwrap();
        let obs1 = meta::observe_path(&host1).unwrap().into_present().unwrap();
        let TxOutcome::Ready(uncommitted_rm) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/keep.txt").unwrap(),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(obs1.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(!host1.exists());
        drop(uncommitted_rm);

        prepare_root(&root, RootRole::Master).unwrap();
        assert_eq!(fs::read(&host1).unwrap(), v1);
        assert!(!root.join(RESERVED_TMP).exists());
        assert!(!root.join(crate::path::RESERVED_CONFLICTS).exists());

        // 2. Committed conditional Remove (`into_trash_path` called after redb commit,
        //    crash before off-actor `remove_trash`): must NOT resurrect on startup.
        let host2 = root.join("deleted.txt");
        fs::write(&host2, b"gone-for-good").unwrap();
        let obs2 = meta::observe_path(&host2).unwrap().into_present().unwrap();
        let TxOutcome::Ready(committed_rm) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/deleted.txt").unwrap(),
            Mutation::Remove {
                expected: ExpectedEntry::from_meta(obs2.as_meta()),
            },
            DisplacedDisposition::RestoreIfMissing,
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let trash = committed_rm.commit().into_trash_path().unwrap().unwrap();
        assert!(trash.exists());
        assert!(!host2.exists());

        prepare_root(&root, RootRole::Master).unwrap();
        assert!(!host2.exists());
        assert!(!trash.exists());
        assert!(!root.join(RESERVED_TMP).exists());
    }

    #[test]
    fn failed_crash_rescue_preserves_displaced_record_and_entry_intact() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let root = prepare_slave_root(&base.path().join("checkout")).unwrap();

        let local_bytes = b"locked-user-data";
        let host = root.join("locked.txt");
        fs::write(&host, local_bytes).unwrap();
        let incoming = b"incoming";
        let meta = FileMetadata::file(
            incoming.len() as u64,
            1_700_000_020_000,
            0o100644,
            hash_bytes(incoming),
        );
        let TxOutcome::Ready(validated) = PreparedMutation::execute(
            &root,
            &CanonicalPath::parse("/locked.txt").unwrap(),
            Mutation::ForceInstall(PreparedEntry::File(LiveSource::Bytes(incoming), meta)),
            DisplacedDisposition::PreserveAsConflict {
                canonical_path: CanonicalPath::parse("/src/locked.txt").unwrap(),
            },
            None,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        let displaced_path = validated.displaced().unwrap().entry_path().to_path_buf();
        drop(validated);

        // Make the displaced file unreadable so rescuing into `.arborsync-conflicts/` fails.
        fs::set_permissions(&displaced_path, Permissions::from_mode(0o000)).unwrap();
        let err = prepare_slave_root(&root)
            .expect_err("unreadable displaced file must cause prepare_slave_root to fail");
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied
        ));
        // Both the displaced entry AND its `.record` MUST remain intact (never wiped!).
        assert!(displaced_path.exists());
        let records: Vec<_> = fs::read_dir(displaced_dir_for(&root))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".record")))
            .collect();
        assert_eq!(records.len(), 1);

        // Once readable again, startup recovery rescues it cleanly and removes `.arborsync-tmp/`.
        fs::set_permissions(&displaced_path, Permissions::from_mode(0o644)).unwrap();
        prepare_slave_root(&root).unwrap();
        assert!(!root.join(RESERVED_TMP).exists());
        let sidecar = conflict_sidecar_path(
            &root,
            &CanonicalPath::parse("/src/locked.txt").unwrap(),
            &hash_bytes(local_bytes),
        );
        assert_eq!(fs::read(&sidecar).unwrap(), local_bytes);
    }

    #[test]
    fn ambiguous_displaced_states_are_never_deleted() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();
        let store = RedbStorage::in_memory().unwrap();

        let displaced = displaced_dir_for(&root);
        fs::create_dir_all(&displaced).unwrap();

        // 1. Corrupt `.record` alongside its `.entry`.
        let corrupt_rec = displaced.join("disp-corrupt.record");
        let corrupt_entry = displaced.join("disp-corrupt.entry");
        fs::write(&corrupt_rec, b"\xff\xfe\xfdnot-valid-bincode").unwrap();
        fs::write(&corrupt_entry, b"corrupt-record-data").unwrap();

        // 2. Uncommitted v2 `.record` whose `.entry` is missing.
        let missing_entry_rec = write_test_displaced_record_v2(
            &root,
            "disp-missing",
            MutationId::random(),
            "disp-missing.entry",
            CanonicalPath::parse("/src/missing").unwrap(),
            None,
            None,
            None,
            None,
            DisplacedDisposition::RestoreIfMissing,
        )
        .unwrap();

        // 3. Orphaned `.entry` with no `.record` at all.
        let orphan_entry = displaced.join("disp-orphan.entry");
        fs::write(&orphan_entry, b"orphan-user-bytes").unwrap();

        // 4. Disposable staging file outside `displaced/` (SHOULD be wiped).
        let disposable = root.join(RESERVED_TMP).join("stage-disposable");
        fs::write(&disposable, b"junk").unwrap();

        recover_and_wipe_tmp_with_store(&root, RootRole::Master, &store).unwrap();

        assert!(!disposable.exists(), "disposable staging outside displaced/ must be wiped");
        assert!(corrupt_rec.exists(), "corrupt .record must be retained");
        assert_eq!(fs::read(&corrupt_entry).unwrap(), b"corrupt-record-data");
        assert!(missing_entry_rec.exists(), "uncommitted .record with missing .entry must be retained");
        assert_eq!(fs::read(&orphan_entry).unwrap(), b"orphan-user-bytes");
    }
}
