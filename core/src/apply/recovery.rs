use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, EntryName, RESERVED_TMP};
use crate::storage::{CheckoutId, MutationId, RedbStorage};

use super::displacement::{
    DISPLACED_SUBDIR, DecodedDisplacedRecord, DisplacedDisposition, RETAINED_SUBDIR,
    decode_displaced_record, retained_dir_for,
};
use super::filesystem::{
    create_dir_all_with_mode, dir_is_empty, exchange_with_dir_widen, is_exists_err,
    is_not_empty_err, kind_from_metadata, open_dir_nofollow, open_new_nofollow, read_dir_names_fd,
    remove_path_tree, rename_noreplace_with_dir_widen, rename_with_dir_widen, sync_dir,
    sync_parent, unique_tmp_name, widen_parent,
};
use super::rollback::TargetIdentity;
use super::sidecar::rescue_displaced_to_conflicts;
use super::staging::TempFile;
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

fn write_retained_info(
    retained_dir: &Path,
    final_name: &str,
    target_rel: &CanonicalPath,
    mutation_id: Option<MutationId>,
    disposition: &DisplacedDisposition,
    reason: &str,
    overwrite: bool,
) -> Result<(), ApplyError> {
    let info_stem = final_name.strip_suffix(".entry").unwrap_or(final_name);
    let info_path = retained_dir.join(format!("{info_stem}.info"));
    if !overwrite && info_path.exists() {
        return Ok(());
    }
    let tmp_path = retained_dir.join(format!(".{info_stem}.info.tmp"));
    let _ = fs::remove_file(&tmp_path);
    let mut tmp = TempFile(tmp_path);
    let body = format!(
        "entry={final_name}\ntarget_rel={}\nmutation_id={mutation_id:?}\ndisposition={disposition:?}\nreason={reason}\n",
        target_rel.as_str()
    );
    let mut file = open_new_nofollow(tmp.path())?;
    file.write_all(body.as_bytes()).map_err(at(tmp.path()))?;
    file.sync_all().map_err(at(tmp.path()))?;
    drop(file);
    fs::rename(tmp.path(), &info_path).map_err(at(&info_path))?;
    tmp.disarm();
    Ok(())
}

/// Durably move an unresolved/divergent displaced entry into Bucket C
/// (`.arborsync-conflicts/` on Slave, `.arborsync-tmp/retained/` on Master),
/// and delete its pending `.record` from `displaced/` ONLY AFTER the
/// quarantined copy is durable on disk.
///
/// Bucket C entries are NEVER wiped by startup and NEVER auto-restored into
/// the live namespace.
#[allow(clippy::too_many_arguments)]
pub(super) fn quarantine_displaced_entry(
    root: &Path,
    displaced_dir: &Path,
    record_path: Option<&Path>,
    entry_path: &Path,
    entry_name: &str,
    target_rel: &CanonicalPath,
    mutation_id: Option<MutationId>,
    disposition: &DisplacedDisposition,
    role: RootRole,
    reason: &str,
) -> Result<PathBuf, ApplyError> {
    match role {
        RootRole::Slave => {
            let conflict_canon = match disposition {
                DisplacedDisposition::PreserveAsConflict { canonical_path } => canonical_path,
                DisplacedDisposition::RollbackCheck {
                    canonical_path: Some(canonical_path),
                } => canonical_path,
                DisplacedDisposition::RestoreIfMissing
                | DisplacedDisposition::DisposableTrash
                | DisplacedDisposition::RollbackCheck {
                    canonical_path: None,
                } => target_rel,
            };
            let rescued = rescue_displaced_to_conflicts(root, conflict_canon, entry_path)?;
            remove_path_tree(entry_path, false, true)?;
            if let Some(rec) = record_path {
                match fs::remove_file(rec) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(at(rec)(err)),
                }
                sync_dir(displaced_dir, None)?;
            }
            log::warn!(
                "quarantined displaced entry for {} into slave conflicts at {} ({reason})",
                conflict_canon.as_str(),
                rescued.display()
            );
            Ok(rescued)
        }
        RootRole::Master => {
            let tmp_dir = root.join(RESERVED_TMP);
            let retained_dir = retained_dir_for(root);
            fs::create_dir_all(&retained_dir).map_err(at(&retained_dir))?;
            sync_dir(&tmp_dir, None)?;

            let primary_dst = retained_dir.join(entry_name);
            let final_dst = match fs::symlink_metadata(entry_path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if fs::symlink_metadata(&primary_dst).is_ok() {
                        primary_dst
                    } else {
                        return Err(at(entry_path)(err));
                    }
                }
                Err(err) => return Err(at(entry_path)(err)),
                Ok(md) => {
                    let is_dir = md.file_type().is_dir();
                    match rename_noreplace_with_dir_widen(entry_path, &primary_dst, is_dir) {
                        Ok(_) => primary_dst,
                        Err(err) if is_exists_err(&err) => {
                            let alt_name =
                                format!("{}-{entry_name}", unique_tmp_name("conflict-"));
                            let alt_dst = retained_dir.join(&alt_name);
                            rename_with_dir_widen(entry_path, &alt_dst)?;
                            alt_dst
                        }
                        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                            if fs::symlink_metadata(&primary_dst).is_err() {
                                rename_with_dir_widen(entry_path, &primary_dst)?;
                                primary_dst
                            } else {
                                let alt_name =
                                    format!("{}-{entry_name}", unique_tmp_name("conflict-"));
                                let alt_dst = retained_dir.join(&alt_name);
                                rename_with_dir_widen(entry_path, &alt_dst)?;
                                alt_dst
                            }
                        }
                        Err(err) => return Err(at(&primary_dst)(err)),
                    }
                }
            };

            let final_name = final_dst
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(entry_name);
            write_retained_info(
                &retained_dir,
                final_name,
                target_rel,
                mutation_id,
                disposition,
                reason,
                true,
            )?;
            sync_dir(&retained_dir, None)?;

            if let Some(rec) = record_path {
                match fs::remove_file(rec) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(at(rec)(err)),
                }
                sync_dir(displaced_dir, None)?;
            }
            log::warn!(
                "quarantined unresolved displaced entry for {} to {} ({reason})",
                target_rel.as_str(),
                final_dst.display()
            );
            Ok(final_dst)
        }
    }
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
    let retained_dir = retained_dir_for(root);
    let retained_entry = retained_dir.join(&record.entry_name);

    // Step 1: Partial quarantine restart idempotency.
    // If a previous run already moved `.entry` into Bucket C (`retained/`) and
    // crashed before deleting `.record` from `displaced/`, finish cleanup
    // without touching the live tree or the quarantined copy.
    let entry_md_res = fs::symlink_metadata(&entry_path);
    if let Err(ref err) = entry_md_res {
        if err.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(&retained_entry).is_ok() {
            let _ = write_retained_info(
                &retained_dir,
                &record.entry_name,
                &record.target_rel,
                record.mutation_id,
                &record.disposition,
                "completed partial quarantine cleanup on restart",
                false,
            );
            let _ = sync_dir(&retained_dir, None);
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            return Ok(RecordRecoveryOutcome::Resolved);
        }
    }

    // Step 2: Committed in `redb` (`COMMITTED_MUTATIONS`).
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

    // Missing `.entry` for an uncommitted `.record` that was NOT quarantined:
    // retain `.record` and warn rather than silently erasing crash evidence.
    let md = match entry_md_res {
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

    // Step 3: Content-verified disposable staging disposal rule.
    // NEVER discard an entry based on `(dev, ino)` alone! Even if `entry_path`
    // has `(dev, ino) == staged_ino`, require full verified BLAKE3 content +
    // metadata (or empty dir + mode) equality against `staged_meta`.
    if let (Some(staged_ino), Some(staged_meta)) = (record.staged_ino, record.staged_meta.as_ref())
    {
        if staged_matches_isolated(&entry_path, staged_ino, staged_meta, record.orig_dir_mode)
            .map_err(at(&entry_path))?
        {
            remove_path_tree(&entry_path, false, true)?;
            fs::remove_file(record_path).map_err(at(record_path))?;
            sync_dir(displaced_dir, None)?;
            return Ok(RecordRecoveryOutcome::Resolved);
        }
    }

    // Uncommitted displaced entry with potentially user-authored bytes:
    match record.disposition {
        // Step 4: RollbackCheck isolation record whose isolated target did NOT
        // match `staged_meta` (meaning a concurrent user edit was present!).
        DisplacedDisposition::RollbackCheck { .. } => {
            let target = host_in_root(root, &record.target_rel)?;
            let is_dir = md.file_type().is_dir();
            match fs::symlink_metadata(&target) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if let Some(parent) = target.parent() {
                        if !parent.as_os_str().is_empty() && !parent.exists() {
                            create_dir_all_with_mode(parent, 0o755, None)?;
                        }
                    }
                    let _widen = widen_parent(&target)?;
                    match rename_noreplace_with_dir_widen(&entry_path, &target, is_dir) {
                        Ok(widened_orig) => {
                            if let Some(orig_mode) = record.orig_dir_mode.or(widened_orig) {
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
                        Err(err)
                            if is_exists_err(&err) || err.kind() == io::ErrorKind::Unsupported =>
                        {
                            quarantine_displaced_entry(
                                root,
                                displaced_dir,
                                Some(record_path),
                                &entry_path,
                                &record.entry_name,
                                &record.target_rel,
                                record.mutation_id,
                                &record.disposition,
                                role,
                                "rollback-isolated modified entry could not restore because target appeared",
                            )?;
                            Ok(RecordRecoveryOutcome::Resolved)
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                Ok(_) => {
                    quarantine_displaced_entry(
                        root,
                        displaced_dir,
                        Some(record_path),
                        &entry_path,
                        &record.entry_name,
                        &record.target_rel,
                        record.mutation_id,
                        &record.disposition,
                        role,
                        "rollback-isolated modified entry could not restore because target exists",
                    )?;
                    Ok(RecordRecoveryOutcome::Resolved)
                }
                Err(err) => Err(at(&target)(err)),
            }
        }
        // Step 5: Slave uncommitted displacement -> rescue to `.arborsync-conflicts/`
        // (or Master `retained/` if unexpectedly found on a Master root).
        DisplacedDisposition::PreserveAsConflict { .. } => {
            let reason = if role == RootRole::Master {
                "unexpected PreserveAsConflict record on Master root"
            } else {
                "uncommitted slave displacement rescued on startup"
            };
            quarantine_displaced_entry(
                root,
                displaced_dir,
                Some(record_path),
                &entry_path,
                &record.entry_name,
                &record.target_rel,
                record.mutation_id,
                &record.disposition,
                role,
                reason,
            )?;
            Ok(RecordRecoveryOutcome::Resolved)
        }
        // Step 6: Master uncommitted displacement.
        DisplacedDisposition::RestoreIfMissing => {
            if role == RootRole::Slave {
                quarantine_displaced_entry(
                    root,
                    displaced_dir,
                    Some(record_path),
                    &entry_path,
                    &record.entry_name,
                    &record.target_rel,
                    record.mutation_id,
                    &record.disposition,
                    RootRole::Slave,
                    "unexpected RestoreIfMissing record on Slave root",
                )?;
                return Ok(RecordRecoveryOutcome::Resolved);
            }
            let target = host_in_root(root, &record.target_rel)?;
            match fs::symlink_metadata(&target) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Case 6a: `target` is absent on disk.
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
                            // ambiguous without `mutation_id`, so quarantine safely into Bucket C.
                            quarantine_displaced_entry(
                                root,
                                displaced_dir,
                                Some(record_path),
                                &entry_path,
                                &record.entry_name,
                                &record.target_rel,
                                record.mutation_id,
                                &record.disposition,
                                role,
                                "legacy v1 swap record with absent target",
                            )?;
                            return Ok(RecordRecoveryOutcome::Resolved);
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
                        Ok(widened_orig) => {
                            if let Some(orig_mode) = record.orig_dir_mode.or(widened_orig) {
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
                        Err(err)
                            if is_exists_err(&err) || err.kind() == io::ErrorKind::Unsupported =>
                        {
                            quarantine_displaced_entry(
                                root,
                                displaced_dir,
                                Some(record_path),
                                &entry_path,
                                &record.entry_name,
                                &record.target_rel,
                                record.mutation_id,
                                &record.disposition,
                                role,
                                "target appeared while restoring displaced entry",
                            )?;
                            Ok(RecordRecoveryOutcome::Resolved)
                        }
                        Err(err) => Err(at(&target)(err)),
                    }
                }
                Ok(target_md) => {
                    // Case 6b: `target` exists on disk.
                    // Inspect `target` BEFORE swapping: only swap `.entry` back into
                    // `target` if `target` is proven to hold our exact unmodified
                    // uncommitted staged entry (`staged_ino` + verified `staged_meta`).
                    let target_matches_staged = if record.mutation_id.is_some() {
                        if let (Some(staged_ino), Some(staged_meta)) =
                            (record.staged_ino, record.staged_meta.as_ref())
                        {
                            (target_md.dev(), target_md.ino()) == staged_ino
                                && staged_matches_isolated(&target, staged_ino, staged_meta, None)
                                    .unwrap_or(false)
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if !target_matches_staged {
                        // `target` does not match `staged_meta` (or legacy v1 record):
                        // leave `target` untouched and quarantine `entry_path` into Bucket C
                        // so BOTH versions survive and future restarts NEVER resurrect!
                        quarantine_displaced_entry(
                            root,
                            displaced_dir,
                            Some(record_path),
                            &entry_path,
                            &record.entry_name,
                            &record.target_rel,
                            record.mutation_id,
                            &record.disposition,
                            role,
                            "target exists and does not match uncommitted staged metadata",
                        )?;
                        return Ok(RecordRecoveryOutcome::Resolved);
                    }

                    let staged_ino = record.staged_ino.expect("verified above");
                    let staged_meta = record.staged_meta.as_ref().expect("verified above");
                    let _widen = widen_parent(&target)?;
                    match exchange_with_dir_widen(&entry_path, &target) {
                        Ok((true, swapped_orig_mode)) => {
                            if let Some(orig_mode) = record.orig_dir_mode {
                                let _ = fs::set_permissions(
                                    &target,
                                    Permissions::from_mode(orig_mode & 0o7777),
                                );
                            }
                            sync_parent(&target, None)?;
                            // Re-verify the now-isolated ex-target (at `entry_path`) to catch
                            // any external write that raced right before the swap.
                            let still_matches = staged_matches_isolated(
                                &entry_path,
                                staged_ino,
                                staged_meta,
                                swapped_orig_mode,
                            )
                            .unwrap_or(false);
                            if still_matches {
                                remove_path_tree(&entry_path, false, true)?;
                                fs::remove_file(record_path).map_err(at(record_path))?;
                                sync_dir(displaced_dir, None)?;
                                Ok(RecordRecoveryOutcome::Resolved)
                            } else {
                                // External writer raced right before swap: `target` holds the
                                // displaced original and `entry_path` holds the raced edit.
                                // Quarantine `entry_path` into Bucket C so BOTH survive!
                                quarantine_displaced_entry(
                                    root,
                                    displaced_dir,
                                    Some(record_path),
                                    &entry_path,
                                    &record.entry_name,
                                    &record.target_rel,
                                    record.mutation_id,
                                    &record.disposition,
                                    role,
                                    "target was modified concurrently right before recovery swap",
                                )?;
                                Ok(RecordRecoveryOutcome::Resolved)
                            }
                        }
                        Ok((false, _)) | Err(_) => {
                            quarantine_displaced_entry(
                                root,
                                displaced_dir,
                                Some(record_path),
                                &entry_path,
                                &record.entry_name,
                                &record.target_rel,
                                record.mutation_id,
                                &record.disposition,
                                role,
                                "failed to atomically swap uncommitted displaced entry back into target",
                            )?;
                            Ok(RecordRecoveryOutcome::Resolved)
                        }
                    }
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

    // 1. Recover every record in `.arborsync-tmp/displaced/` (Bucket B) FIRST,
    //    before wiping disposable Bucket A staging.
    let displaced_clean =
        recover_displaced_dir(root, &tmp_dir.join(DISPLACED_SUBDIR), role, store)?;

    // 2. Wipe ONLY Bucket A entries directly under `.arborsync-tmp/`
    //    (NEVER wiping Bucket B `displaced/` or Bucket C `retained/`).
    let dir_fd = open_dir_nofollow(&tmp_dir)?;
    let top_names = read_dir_names_fd(dir_fd.as_raw_fd(), &tmp_dir)?;
    drop(dir_fd);
    let mut has_retained = false;
    for c_name in top_names {
        let name = OsStr::from_bytes(c_name.as_bytes());
        if name == OsStr::new(DISPLACED_SUBDIR) {
            continue;
        }
        if name == OsStr::new(RETAINED_SUBDIR) {
            has_retained = true;
            continue;
        }
        remove_path_tree(&tmp_dir.join(name), false, true)?;
    }

    // 3. Remove `.arborsync-tmp` itself ONLY when empty (neither `displaced/`
    //    nor `retained/` remains).
    if displaced_clean && !has_retained {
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
        let trash = committed_rm
            .commit_with(|_| Ok::<_, ()>(()))
            .unwrap()
            .0
            .into_trash_path()
            .unwrap()
            .unwrap();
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

    #[test]
    fn crash_during_rollback_check_preserves_in_place_user_edit() {
        use std::fs::OpenOptions;

        use filetime::FileTime;

        // 1. Master, target absent: edited-in-place (same inode, same size, same mtime!)
        //    entry isolated by RollbackCheck MUST be restored to `target`, NEVER wiped.
        let base_m1 = tempfile::tempdir().unwrap();
        let root_m1 = prepare_root(&base_m1.path().join("central"), RootRole::Master).unwrap();
        let displaced_m1 = displaced_dir_for(&root_m1);
        fs::create_dir_all(&displaced_m1).unwrap();
        let entry_m1 = displaced_m1.join("disp-rb-m1.entry");
        fs::write(&entry_m1, b"staged-abc").unwrap();
        let md_before = fs::symlink_metadata(&entry_m1).unwrap();
        let orig_mtime = FileTime::from_last_modification_time(&md_before);
        let staged_meta = meta::observe_path(&entry_m1)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&entry_m1)
                .unwrap();
            f.write_all(b"edited-xyz").unwrap();
            f.sync_all().unwrap();
        }
        filetime::set_file_mtime(&entry_m1, orig_mtime).unwrap();
        let md_after = fs::symlink_metadata(&entry_m1).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_after.dev(), md_after.ino())
        );
        write_test_displaced_record_v2(
            &root_m1,
            "disp-rb-m1",
            MutationId::random(),
            "disp-rb-m1.entry",
            CanonicalPath::parse("/src/created.txt").unwrap(),
            None,
            Some((md_before.dev(), md_before.ino())),
            Some(staged_meta.clone()),
            None,
            DisplacedDisposition::RollbackCheck {
                canonical_path: None,
            },
        )
        .unwrap();

        prepare_root(&root_m1, RootRole::Master).unwrap();
        assert_eq!(
            fs::read(root_m1.join("src/created.txt")).unwrap(),
            b"edited-xyz"
        );
        assert!(!root_m1.join(RESERVED_TMP).exists());

        // 2. Master, target present: RollbackCheck MUST leave live `target` untouched,
        //    quarantine edited entry into Bucket C (`.arborsync-tmp/retained/`), and NEVER
        //    resurrect it if `target` is later deleted.
        let base_m2 = tempfile::tempdir().unwrap();
        let root_m2 = prepare_root(&base_m2.path().join("central"), RootRole::Master).unwrap();
        let live_m2 = root_m2.join("src/created.txt");
        fs::create_dir_all(live_m2.parent().unwrap()).unwrap();
        fs::write(&live_m2, b"newer-live-file").unwrap();

        let displaced_m2 = displaced_dir_for(&root_m2);
        fs::create_dir_all(&displaced_m2).unwrap();
        let entry_m2 = displaced_m2.join("disp-rb-m2.entry");
        fs::write(&entry_m2, b"staged-abc").unwrap();
        let md_m2 = fs::symlink_metadata(&entry_m2).unwrap();
        let staged_meta_m2 = meta::observe_path(&entry_m2)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&entry_m2)
                .unwrap();
            f.write_all(b"edited-in-place-master").unwrap();
            f.sync_all().unwrap();
        }
        write_test_displaced_record_v2(
            &root_m2,
            "disp-rb-m2",
            MutationId::random(),
            "disp-rb-m2.entry",
            CanonicalPath::parse("/src/created.txt").unwrap(),
            None,
            Some((md_m2.dev(), md_m2.ino())),
            Some(staged_meta_m2),
            None,
            DisplacedDisposition::RollbackCheck {
                canonical_path: None,
            },
        )
        .unwrap();

        prepare_root(&root_m2, RootRole::Master).unwrap();
        assert_eq!(fs::read(&live_m2).unwrap(), b"newer-live-file");
        assert!(!displaced_dir_for(&root_m2).exists());
        let quarantined_m2 = retained_dir_for(&root_m2).join("disp-rb-m2.entry");
        assert_eq!(
            fs::read(&quarantined_m2).unwrap(),
            b"edited-in-place-master"
        );
        // Deleting live file and restarting must NOT resurrect the quarantined edit.
        fs::remove_file(&live_m2).unwrap();
        prepare_root(&root_m2, RootRole::Master).unwrap();
        assert!(!live_m2.exists());
        assert_eq!(
            fs::read(&quarantined_m2).unwrap(),
            b"edited-in-place-master"
        );

        // 3. Slave, target absent -> restored; Slave, target present -> rescued into `.arborsync-conflicts/`.
        let base_s = tempfile::tempdir().unwrap();
        let root_s = prepare_slave_root(&base_s.path().join("checkout")).unwrap();
        let displaced_s = displaced_dir_for(&root_s);
        fs::create_dir_all(&displaced_s).unwrap();

        // 3a. Target absent on Slave.
        let entry_s1 = displaced_s.join("disp-rb-s1.entry");
        fs::write(&entry_s1, b"staged-s1").unwrap();
        let md_s1 = fs::symlink_metadata(&entry_s1).unwrap();
        let meta_s1 = meta::observe_path(&entry_s1)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&entry_s1)
                .unwrap();
            f.write_all(b"slave-in-place-absent").unwrap();
            f.sync_all().unwrap();
        }
        write_test_displaced_record_v2(
            &root_s,
            "disp-rb-s1",
            MutationId::random(),
            "disp-rb-s1.entry",
            CanonicalPath::parse("/a.txt").unwrap(),
            None,
            Some((md_s1.dev(), md_s1.ino())),
            Some(meta_s1),
            None,
            DisplacedDisposition::RollbackCheck {
                canonical_path: Some(CanonicalPath::parse("/src/a.txt").unwrap()),
            },
        )
        .unwrap();

        // 3b. Target already exists on Slave.
        fs::write(root_s.join("b.txt"), b"slave-newer-live").unwrap();
        let entry_s2 = displaced_s.join("disp-rb-s2.entry");
        fs::write(&entry_s2, b"staged-s2").unwrap();
        let md_s2 = fs::symlink_metadata(&entry_s2).unwrap();
        let meta_s2 = meta::observe_path(&entry_s2)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&entry_s2)
                .unwrap();
            f.write_all(b"slave-in-place-present").unwrap();
            f.sync_all().unwrap();
        }
        write_test_displaced_record_v2(
            &root_s,
            "disp-rb-s2",
            MutationId::random(),
            "disp-rb-s2.entry",
            CanonicalPath::parse("/b.txt").unwrap(),
            None,
            Some((md_s2.dev(), md_s2.ino())),
            Some(meta_s2),
            None,
            DisplacedDisposition::RollbackCheck {
                canonical_path: Some(CanonicalPath::parse("/src/b.txt").unwrap()),
            },
        )
        .unwrap();

        prepare_slave_root(&root_s).unwrap();
        assert_eq!(fs::read(root_s.join("a.txt")).unwrap(), b"slave-in-place-absent");
        assert_eq!(fs::read(root_s.join("b.txt")).unwrap(), b"slave-newer-live");
        let sc_b = conflict_sidecar_path(
            &root_s,
            &CanonicalPath::parse("/src/b.txt").unwrap(),
            &hash_bytes(b"slave-in-place-present"),
        );
        assert_eq!(fs::read(&sc_b).unwrap(), b"slave-in-place-present");
        assert!(!root_s.join(RESERVED_TMP).exists());
    }

    #[test]
    fn crash_during_rollback_check_cleans_up_unmodified_staged_target() {
        for role in [RootRole::Master, RootRole::Slave] {
            let base = tempfile::tempdir().unwrap();
            let root = prepare_root(&base.path().join("root"), role).unwrap();
            let displaced = displaced_dir_for(&root);
            fs::create_dir_all(&displaced).unwrap();
            let entry = displaced.join("disp-rb-clean.entry");
            fs::write(&entry, b"unmodified-staged-bytes").unwrap();
            let md = fs::symlink_metadata(&entry).unwrap();
            let staged_meta = meta::observe_path(&entry)
                .unwrap()
                .into_present()
                .unwrap()
                .into_inner();
            let canonical_path = (role == RootRole::Slave)
                .then(|| CanonicalPath::parse("/src/unmodified.txt").unwrap());
            write_test_displaced_record_v2(
                &root,
                "disp-rb-clean",
                MutationId::random(),
                "disp-rb-clean.entry",
                CanonicalPath::parse("/unmodified.txt").unwrap(),
                None,
                Some((md.dev(), md.ino())),
                Some(staged_meta),
                None,
                DisplacedDisposition::RollbackCheck { canonical_path },
            )
            .unwrap();

            prepare_root(&root, role).unwrap();
            assert!(!root.join("unmodified.txt").exists());
            assert!(!root.join(RESERVED_TMP).exists());
            assert!(!root.join(crate::path::RESERVED_CONFLICTS).exists());
        }
    }

    #[test]
    fn partial_quarantine_crash_is_idempotent_on_restart() {
        let base = tempfile::tempdir().unwrap();
        let root = prepare_root(&base.path().join("central"), RootRole::Master).unwrap();
        let store = RedbStorage::in_memory().unwrap();

        let live_present = root.join("src/present.txt");
        fs::create_dir_all(live_present.parent().unwrap()).unwrap();
        fs::write(&live_present, b"live-stays-untouched").unwrap();

        // Simulate crash AFTER moving `displaced/{id}.entry` -> `retained/{id}.entry`
        // and BEFORE removing `displaced/{id}.record`, for both a present and absent live path.
        let retained = retained_dir_for(&root);
        fs::create_dir_all(&retained).unwrap();
        let ret_present = retained.join("disp-partial-present.entry");
        let ret_absent = retained.join("disp-partial-absent.entry");
        fs::write(&ret_present, b"quarantined-present-bytes").unwrap();
        fs::write(&ret_absent, b"quarantined-absent-bytes").unwrap();

        write_test_displaced_record_v2(
            &root,
            "disp-partial-present",
            MutationId::random(),
            "disp-partial-present.entry",
            CanonicalPath::parse("/src/present.txt").unwrap(),
            None,
            None,
            None,
            None,
            DisplacedDisposition::RestoreIfMissing,
        )
        .unwrap();
        write_test_displaced_record_v2(
            &root,
            "disp-partial-absent",
            MutationId::random(),
            "disp-partial-absent.entry",
            CanonicalPath::parse("/src/deleted.txt").unwrap(),
            None,
            None,
            None,
            None,
            DisplacedDisposition::RestoreIfMissing,
        )
        .unwrap();

        recover_and_wipe_tmp_with_store(&root, RootRole::Master, &store).unwrap();
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&live_present).unwrap(), b"live-stays-untouched");
        assert!(!root.join("src/deleted.txt").exists());
        assert_eq!(fs::read(&ret_present).unwrap(), b"quarantined-present-bytes");
        assert_eq!(fs::read(&ret_absent).unwrap(), b"quarantined-absent-bytes");
        assert!(retained.join("disp-partial-present.info").exists());
        assert!(retained.join("disp-partial-absent.info").exists());

        // A second restart must remain a clean no-op and NEVER wipe `retained/`.
        recover_and_wipe_tmp_with_store(&root, RootRole::Master, &store).unwrap();
        assert!(!displaced_dir_for(&root).exists());
        assert_eq!(fs::read(&live_present).unwrap(), b"live-stays-untouched");
        assert!(!root.join("src/deleted.txt").exists());
        assert_eq!(fs::read(&ret_present).unwrap(), b"quarantined-present-bytes");
        assert_eq!(fs::read(&ret_absent).unwrap(), b"quarantined-absent-bytes");
    }
}
