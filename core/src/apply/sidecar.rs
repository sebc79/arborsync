use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind};
use crate::path::{
    CanonicalPath, RESERVED_CONFLICTS, conflict_sidecar_path, conflict_sidecar_path_raw,
};

use super::filesystem::{
    create_dir_all_with_mode, open_new_nofollow, open_nofollow_nonblock, sync_parent,
    unique_tmp_name, walk_raw_dir_tree,
};
use super::staging::TempFile;
use super::{ApplyError, at};

/// Copy `live` into a temp file under the sidecar's parent directory, hashing
/// the exact bytes written while streaming (so an external writer holding an
/// open fd or hard link cannot cause a filename/content hash mismatch), fsync,
/// and atomically rename to `sidecar_for_hash(&actual_hash)`.
pub(crate) fn write_sidecar_hashed(
    live: &Path,
    kind: EntryKind,
    sidecar_for_hash: impl Fn(&ContentHash) -> PathBuf,
) -> Result<(PathBuf, ContentHash), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok((sidecar_for_hash(&ContentHash::ZERO), ContentHash::ZERO));
    }
    let probe = sidecar_for_hash(&ContentHash::ZERO);
    let parent = probe.parent();
    if let Some(parent) = parent {
        create_dir_all_with_mode(parent, 0o755, None)?;
    }
    let tmp_dir = parent.unwrap_or_else(|| Path::new("."));
    let mut tmp = TempFile(tmp_dir.join(unique_tmp_name(".sidecar-tmp-")));
    let mut dst = open_new_nofollow(tmp.path())?;
    let mut hasher = blake3::Hasher::new();
    match kind {
        EntryKind::Symlink => {
            let target = fs::read_link(live).map_err(at(live))?;
            let bytes = target.as_os_str().as_bytes();
            hasher.update(bytes);
            dst.write_all(bytes).map_err(at(tmp.path()))?;
        }
        EntryKind::File => {
            let mut src = open_nofollow_nonblock(live).map_err(at(live))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = src.read(&mut buf).map_err(at(live))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                dst.write_all(&buf[..n]).map_err(at(tmp.path()))?;
            }
        }
        EntryKind::Dir => unreachable!(),
    }
    dst.sync_all().map_err(at(tmp.path()))?;
    drop(dst);
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    let sidecar = sidecar_for_hash(&actual_hash);
    fs::rename(tmp.path(), &sidecar).map_err(at(&sidecar))?;
    tmp.disarm();
    sync_parent(&sidecar, None)?;
    Ok((sidecar, actual_hash))
}

#[cfg(test)]
fn write_sidecar(live: &Path, sidecar: &Path, kind: EntryKind) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let target = sidecar.to_path_buf();
    write_sidecar_hashed(live, kind, |_| target.clone())?;
    Ok(())
}

pub(super) fn rescue_displaced_to_conflicts(
    root: &Path,
    canonical_path: &CanonicalPath,
    entry_path: &Path,
) -> Result<PathBuf, ApplyError> {
    let md = fs::symlink_metadata(entry_path).map_err(at(entry_path))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let (sidecar, _) = write_sidecar_hashed(entry_path, EntryKind::Symlink, |hash| {
            conflict_sidecar_path(root, canonical_path, hash)
        })?;
        return Ok(sidecar);
    }
    if ft.is_file() {
        let (sidecar, _) = write_sidecar_hashed(entry_path, EntryKind::File, |hash| {
            conflict_sidecar_path(root, canonical_path, hash)
        })?;
        return Ok(sidecar);
    }
    if ft.is_dir() {
        walk_raw_dir_tree(
            entry_path,
            canonical_path,
            false,
            true,
            |p, err| at(p)(err),
            |canon_opt, rel_raw, child_host| {
                let child_md = match fs::symlink_metadata(child_host) {
                    Ok(md) => md,
                    Err(err) if meta::is_absent_err(&err) => return Ok(false),
                    Err(err) => return Err(at(child_host)(err)),
                };
                let cft = child_md.file_type();
                if cft.is_dir() {
                    return Ok(true);
                }
                let kind = if cft.is_symlink() {
                    EntryKind::Symlink
                } else if cft.is_file() {
                    EntryKind::File
                } else {
                    log::warn!(
                        "skipping special file {} during displaced conflict rescue",
                        child_host.display()
                    );
                    return Ok(false);
                };
                if let Some(child_canon) = canon_opt {
                    write_sidecar_hashed(child_host, kind, |hash| {
                        conflict_sidecar_path(root, child_canon, hash)
                    })?;
                } else {
                    let segs: Vec<&[u8]> = rel_raw.iter().map(Vec::as_slice).collect();
                    write_sidecar_hashed(child_host, kind, |hash| {
                        conflict_sidecar_path_raw(root, canonical_path, &segs, hash)
                    })?;
                }
                Ok(false)
            },
        )?;
        return Ok(root.join(RESERVED_CONFLICTS));
    }
    log::warn!(
        "skipping special displaced entry {} during conflict rescue",
        entry_path.display()
    );
    Ok(root.join(RESERVED_CONFLICTS))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::staging::snapshot_basis;

    #[test]
    fn fifo_and_symlink_safety_for_read_and_sidecar() {
        let base = tempfile::tempdir().unwrap();
        let fifo = base.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        // Must not hang on FIFO.
        assert!(open_nofollow_nonblock(&fifo).is_err());
        assert_eq!(snapshot_basis(&fifo, base.path()).unwrap(), None);
        let sidecar = base.path().join("conflicts/pipe--0000000000000000");
        assert!(write_sidecar(&fifo, &sidecar, EntryKind::File).is_err());

        // write_sidecar with EntryKind::File must not follow a symlink.
        let secret = base.path().join("secret.txt");
        let link = base.path().join("link.txt");
        fs::write(&secret, b"secret").unwrap();
        symlink(&secret, &link).unwrap();
        let err = write_sidecar(&link, &sidecar, EntryKind::File).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)
        ));

        // Atomic write_sidecar on a regular file succeeds and leaves no temp files behind.
        let sidecar_ok = base.path().join("conflicts/ok--0123456789abcdef");
        write_sidecar(&secret, &sidecar_ok, EntryKind::File).unwrap();
        assert_eq!(fs::read(&sidecar_ok).unwrap(), b"secret");
        let entries: Vec<_> = fs::read_dir(base.path().join("conflicts"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }
}
