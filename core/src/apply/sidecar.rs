use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use crate::hash::ContentHash;
use crate::meta::{self, EntryKind};
use crate::path::{
    CanonicalPath, RESERVED_CONFLICTS, conflict_sidecar_path, conflict_sidecar_path_raw,
    join_central,
};

use super::filesystem::{
    WidenParentGuard, make_child_dir_owner_rwx, open_child_dir_nofollow, open_dir_or_widen,
    open_new_at_nofollow, open_nofollow_nonblock, open_or_create_subdir_fd, read_dir_names_fd,
    renameat_fd, sync_dir_fd, unique_tmp_name,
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

/// Descriptor-relative counterpart to [`write_sidecar_hashed`]: reads the source
/// entry strictly via `(src_dir_fd, src_name)` without following symlinks or
/// traversing any host pathname, streams and hashes into a temp file under
/// `root.as_raw_fd()`, fsyncs, and atomically `renameat`s to `sidecar_for_hash`.
pub(super) fn write_sidecar_hashed_at(
    root: &meta::RootHandle,
    src_dir_fd: RawFd,
    src_name: &CStr,
    src_display: &Path,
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
            let st = meta::fstatat_nofollow(src_dir_fd, src_name).map_err(at(src_display))?;
            let bytes =
                meta::readlinkat_confined(src_dir_fd, src_name, st.len()).map_err(at(src_display))?;
            hasher.update(&bytes);
            dst.write_all(&bytes).map_err(at(&tmp_display))?;
        }
        EntryKind::File => {
            let (mut src, _) =
                meta::open_regular_at_nofollow(src_dir_fd, src_name).map_err(at(src_display))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = src.read(&mut buf).map_err(at(src_display))?;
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

/// Descriptor-relative rescue of a displaced entry `(parent_fd, entry_name)`
/// into `{root}/.arborsync-conflicts/`, anchored strictly on `root` and
/// `parent_fd` without traversing any host pathname.
pub(super) fn rescue_displaced_at_to_conflicts(
    root: &meta::RootHandle,
    canonical_path: &CanonicalPath,
    parent_fd: RawFd,
    entry_name: &CStr,
    entry_display: &Path,
) -> Result<PathBuf, ApplyError> {
    verify_live_root(root)?;
    let root_path = root.display_root();
    let st = meta::fstatat_nofollow(parent_fd, entry_name).map_err(at(entry_display))?;
    if st.is_symlink() {
        let (sidecar, _) = write_sidecar_hashed_at(
            root,
            parent_fd,
            entry_name,
            entry_display,
            EntryKind::Symlink,
            |hash| conflict_sidecar_path(root_path, canonical_path, hash),
        )?;
        return Ok(sidecar);
    }
    if st.is_file() {
        let (sidecar, _) = write_sidecar_hashed_at(
            root,
            parent_fd,
            entry_name,
            entry_display,
            EntryKind::File,
            |hash| conflict_sidecar_path(root_path, canonical_path, hash),
        )?;
        return Ok(sidecar);
    }
    if st.is_dir() {
        struct Frame {
            dir_fd: OwnedFd,
            display: PathBuf,
            canonical: Option<CanonicalPath>,
            rel_raw: Vec<Vec<u8>>,
        }

        let mut widen_guards: Vec<WidenParentGuard> = Vec::new();
        let res = (|| -> Result<(), ApplyError> {
            let Some((root_dir_fd, root_orig_mode)) = open_dir_or_widen(
                || open_child_dir_nofollow(parent_fd, entry_name, entry_display),
                || make_child_dir_owner_rwx(parent_fd, entry_name, entry_display),
            )?
            else {
                return Ok(());
            };
            let mut pending = Vec::new();
            if let Some(mode) = root_orig_mode {
                let walk_fd = open_child_dir_nofollow(parent_fd, entry_name, entry_display)?;
                widen_guards.push(WidenParentGuard::from_widened(root_dir_fd, mode));
                pending.push(Frame {
                    dir_fd: walk_fd,
                    display: entry_display.to_path_buf(),
                    canonical: Some(canonical_path.clone()),
                    rel_raw: Vec::new(),
                });
            } else {
                pending.push(Frame {
                    dir_fd: root_dir_fd,
                    display: entry_display.to_path_buf(),
                    canonical: Some(canonical_path.clone()),
                    rel_raw: Vec::new(),
                });
            }

            while let Some(frame) = pending.pop() {
                let names = read_dir_names_fd(frame.dir_fd.as_raw_fd(), &frame.display)?;
                for c_name in names {
                    let raw_bytes = c_name.as_bytes();
                    let name_os = OsStr::from_bytes(raw_bytes);
                    let child_display = frame.display.join(name_os);
                    let child_st = match meta::fstatat_nofollow(frame.dir_fd.as_raw_fd(), &c_name) {
                        Ok(st) => st,
                        Err(err) if meta::is_absent_err(&err) => continue,
                        Err(err) => return Err(at(&child_display)(err)),
                    };
                    let mut child_rel = frame.rel_raw.clone();
                    child_rel.push(raw_bytes.to_vec());
                    let child_canonical = frame.canonical.as_ref().and_then(|parent_canon| {
                        std::str::from_utf8(raw_bytes)
                            .ok()
                            .and_then(|s| join_central(parent_canon, s).ok())
                    });
                    if child_st.is_dir() {
                        let Some((child_fd, orig_mode)) = open_dir_or_widen(
                            || {
                                open_child_dir_nofollow(
                                    frame.dir_fd.as_raw_fd(),
                                    &c_name,
                                    &child_display,
                                )
                            },
                            || {
                                make_child_dir_owner_rwx(
                                    frame.dir_fd.as_raw_fd(),
                                    &c_name,
                                    &child_display,
                                )
                            },
                        )?
                        else {
                            continue;
                        };
                        if let Some(mode) = orig_mode {
                            let walk_fd = open_child_dir_nofollow(
                                frame.dir_fd.as_raw_fd(),
                                &c_name,
                                &child_display,
                            )?;
                            widen_guards.push(WidenParentGuard::from_widened(child_fd, mode));
                            pending.push(Frame {
                                dir_fd: walk_fd,
                                display: child_display,
                                canonical: child_canonical,
                                rel_raw: child_rel,
                            });
                        } else {
                            pending.push(Frame {
                                dir_fd: child_fd,
                                display: child_display,
                                canonical: child_canonical,
                                rel_raw: child_rel,
                            });
                        }
                        continue;
                    }
                    let kind = if child_st.is_symlink() {
                        EntryKind::Symlink
                    } else if child_st.is_file() {
                        EntryKind::File
                    } else {
                        log::warn!(
                            "skipping special file {} during displaced conflict rescue",
                            child_display.display()
                        );
                        continue;
                    };
                    if let Some(child_canon) = child_canonical.as_ref() {
                        write_sidecar_hashed_at(
                            root,
                            frame.dir_fd.as_raw_fd(),
                            &c_name,
                            &child_display,
                            kind,
                            |hash| conflict_sidecar_path(root_path, child_canon, hash),
                        )?;
                    } else {
                        let segs: Vec<&[u8]> = child_rel.iter().map(Vec::as_slice).collect();
                        write_sidecar_hashed_at(
                            root,
                            frame.dir_fd.as_raw_fd(),
                            &c_name,
                            &child_display,
                            kind,
                            |hash| conflict_sidecar_path_raw(root_path, canonical_path, &segs, hash),
                        )?;
                    }
                }
            }
            Ok(())
        })();
        while let Some(guard) = widen_guards.pop() {
            drop(guard);
        }
        res?;
        return Ok(root_path.join(RESERVED_CONFLICTS));
    }
    log::warn!(
        "skipping special displaced entry {} during conflict rescue",
        entry_display.display()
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
