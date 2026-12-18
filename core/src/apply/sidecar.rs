use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind};
use crate::path::{
    CanonicalPath, RESERVED_CONFLICTS, conflict_sidecar_path, conflict_sidecar_path_raw,
};

use super::filesystem::{
    open_new_at_nofollow, open_nofollow_nonblock, open_or_create_subdir_fd, renameat_fd,
    sync_dir_fd, unique_tmp_name, walk_raw_dir_tree,
};
use super::{ApplyError, at, verify_live_root};

fn relative_components_under<'a>(root: &Path, path: &'a Path) -> Result<Vec<&'a str>, ApplyError> {
    let rel = path.strip_prefix(root).map_err(|_| ApplyError::EscapesRoot)?;
    let mut comps = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or(ApplyError::EscapesRoot)?;
                comps.push(s);
            }
            Component::CurDir => {}
            _ => return Err(ApplyError::EscapesRoot),
        }
    }
    Ok(comps)
}

struct TempAt<'a> {
    dir_fd: &'a OwnedFd,
    name: Option<CString>,
}

impl Drop for TempAt<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

/// Copy `live` into a temp file under the sidecar's parent directory (strictly
/// anchored on `root`), hashing the exact bytes written while streaming (so an
/// external writer holding an open fd or hard link cannot cause a
/// filename/content hash mismatch), fsync, and atomically `renameat` to
/// `sidecar_for_hash(&actual_hash)`.
pub(crate) fn write_sidecar_hashed(
    root: &meta::RootHandle,
    live: &Path,
    kind: EntryKind,
    sidecar_for_hash: impl Fn(&ContentHash) -> PathBuf,
) -> Result<(PathBuf, ContentHash), ApplyError> {
    verify_live_root(root)?;
    if kind == EntryKind::Dir {
        return Ok((sidecar_for_hash(&ContentHash::ZERO), ContentHash::ZERO));
    }
    let probe = sidecar_for_hash(&ContentHash::ZERO);
    let parent_path = probe.parent().ok_or(ApplyError::EscapesRoot)?;
    let parent_comps = relative_components_under(root.display_root(), parent_path)?;
    let parent_fd = open_or_create_subdir_fd(root, &parent_comps)?;
    let tmp_name_str = unique_tmp_name(".sidecar-tmp-");
    let tmp_name_c =
        meta::c_string_from_bytes(tmp_name_str.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    let tmp_display = parent_path.join(&tmp_name_str);
    let mut dst = open_new_at_nofollow(parent_fd.as_raw_fd(), &tmp_name_c, &tmp_display)?;
    let mut tmp_guard = TempAt {
        dir_fd: &parent_fd,
        name: Some(tmp_name_c.clone()),
    };
    let mut hasher = blake3::Hasher::new();
    match kind {
        EntryKind::Symlink => {
            let target = fs::read_link(live).map_err(at(live))?;
            let bytes = target.as_os_str().as_bytes();
            hasher.update(bytes);
            dst.write_all(bytes).map_err(at(&tmp_display))?;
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
                dst.write_all(&buf[..n]).map_err(at(&tmp_display))?;
            }
        }
        EntryKind::Dir => unreachable!(),
    }
    dst.sync_all().map_err(at(&tmp_display))?;
    drop(dst);
    let actual_hash = ContentHash::from_bytes(*hasher.finalize().as_bytes());
    let sidecar = sidecar_for_hash(&actual_hash);
    if sidecar.parent() != Some(parent_path) {
        return Err(at(&sidecar)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sidecar parent directory changed between hash probe and final path",
        )));
    }
    let final_name = sidecar.file_name().ok_or(ApplyError::EscapesRoot)?;
    let final_name_c =
        meta::c_string_from_bytes(final_name.as_bytes()).map_err(|_| ApplyError::EscapesRoot)?;
    renameat_fd(
        parent_fd.as_raw_fd(),
        &tmp_name_c,
        parent_fd.as_raw_fd(),
        &final_name_c,
    )
    .map_err(at(&sidecar))?;
    tmp_guard.name = None;
    sync_dir_fd(parent_fd.as_raw_fd(), parent_path, None)?;
    Ok((sidecar, actual_hash))
}

#[cfg(test)]
fn write_sidecar(
    root: &meta::RootHandle,
    live: &Path,
    sidecar: &Path,
    kind: EntryKind,
) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let target = sidecar.to_path_buf();
    write_sidecar_hashed(root, live, kind, |_| target.clone())?;
    Ok(())
}

pub(super) fn rescue_displaced_to_conflicts(
    root: &meta::RootHandle,
    canonical_path: &CanonicalPath,
    entry_path: &Path,
) -> Result<PathBuf, ApplyError> {
    verify_live_root(root)?;
    let root_path = root.display_root();
    let md = fs::symlink_metadata(entry_path).map_err(at(entry_path))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let (sidecar, _) = write_sidecar_hashed(root, entry_path, EntryKind::Symlink, |hash| {
            conflict_sidecar_path(root_path, canonical_path, hash)
        })?;
        return Ok(sidecar);
    }
    if ft.is_file() {
        let (sidecar, _) = write_sidecar_hashed(root, entry_path, EntryKind::File, |hash| {
            conflict_sidecar_path(root_path, canonical_path, hash)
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
                    write_sidecar_hashed(root, child_host, kind, |hash| {
                        conflict_sidecar_path(root_path, child_canon, hash)
                    })?;
                } else {
                    let segs: Vec<&[u8]> = rel_raw.iter().map(Vec::as_slice).collect();
                    write_sidecar_hashed(root, child_host, kind, |hash| {
                        conflict_sidecar_path_raw(root_path, canonical_path, &segs, hash)
                    })?;
                }
                Ok(false)
            },
        )?;
        return Ok(root_path.join(RESERVED_CONFLICTS));
    }
    log::warn!(
        "skipping special displaced entry {} during conflict rescue",
        entry_path.display()
    );
    Ok(root_path.join(RESERVED_CONFLICTS))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::apply::staging::snapshot_basis_rooted;

    #[test]
    fn fifo_and_symlink_safety_for_read_and_sidecar() {
        let base = tempfile::tempdir().unwrap();
        let root = meta::RootHandle::open(base.path()).unwrap();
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
        assert!(
            snapshot_basis_rooted(&meta::RootedTarget::new(
                root.clone(),
                CanonicalPath::parse("/pipe").unwrap(),
            ))
            .unwrap()
            .is_none()
        );
        let sidecar = base.path().join("conflicts/pipe--0000000000000000");
        assert!(write_sidecar(&root, &fifo, &sidecar, EntryKind::File).is_err());

        // write_sidecar with EntryKind::File must not follow a symlink.
        let secret = base.path().join("secret.txt");
        let link = base.path().join("link.txt");
        fs::write(&secret, b"secret").unwrap();
        symlink(&secret, &link).unwrap();
        let err = write_sidecar(&root, &link, &sidecar, EntryKind::File).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::Io { source, .. } if source.raw_os_error() == Some(libc::ELOOP)
        ));

        // Atomic write_sidecar on a regular file succeeds and leaves no temp files behind.
        let sidecar_ok = base.path().join("conflicts/ok--0123456789abcdef");
        write_sidecar(&root, &secret, &sidecar_ok, EntryKind::File).unwrap();
        assert_eq!(fs::read(&sidecar_ok).unwrap(), b"secret");
        let entries: Vec<_> = fs::read_dir(base.path().join("conflicts"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }
}
