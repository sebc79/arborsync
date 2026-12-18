use std::io;
use std::path::PathBuf;

pub use crate::meta::HashSnapshot;
use crate::meta::{self, FileMetadata, RootedTarget};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashKey {
    Central(CanonicalPath),
    Checkout { id: String, path: CanonicalPath },
}

#[derive(Clone, Debug)]
pub struct HashNeed {
    pub key: HashKey,
    pub target: RootedTarget,
    pub previous: Option<FileMetadata>,
    pub generation: u64,
}

#[derive(Debug)]
pub struct HashDone {
    pub key: HashKey,
    pub previous: Option<FileMetadata>,
    pub generation: u64,
    pub outcome: HashOutcome,
    pub snapshot: Option<HashSnapshot>,
    pub root_identity: Option<(u64, u64)>,
}

#[derive(Debug)]
pub enum HashOutcome {
    File(FileMetadata),
    Absent,
    /// A strict ancestor component beneath the rooted target was obstructed by
    /// a non-directory (regular file, symlink, symlink loop, etc.). Holds the
    /// root-relative obstructing ancestor path.
    Obstructed(CanonicalPath),
    Skipped,
    Io(io::ErrorKind),
}

/// Exhaustive live-disk freshness classification for a completed [`HashDone`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VerifiedHash {
    Present(FileMetadata),
    Absent,
    /// A strict ancestor component is obstructed by a non-directory; holds the
    /// obstructing ancestor remapped into central coordinates by `RootedFs`.
    Obstructed(CanonicalPath),
    Rediscover,
    Unresolved { io_error: Option<io::ErrorKind> },
}

#[derive(Default, Debug)]
pub struct HashPlan {
    pub send: Vec<ProtocolMessage>,
    pub hash: Vec<HashNeed>,
}

impl HashPlan {
    pub fn send(send: Vec<ProtocolMessage>) -> Self {
        Self {
            send,
            hash: Vec::new(),
        }
    }

    pub fn append(&mut self, other: Self) {
        self.send.extend(other.send);
        self.hash.extend(other.hash);
    }
}

impl HashNeed {
    pub fn display_path(&self) -> PathBuf {
        self.target.display_path()
    }

    pub fn run(self) -> HashDone {
        let root_identity = Some((
            self.target.root_handle().dev(),
            self.target.root_handle().ino(),
        ));
        let (outcome, snapshot) = match self.target.collect_for_hash() {
            Ok((meta::Collected::Present(meta), snapshot)) => (HashOutcome::File(meta), snapshot),
            Ok((meta::Collected::Absent, _)) => (HashOutcome::Absent, None),
            Ok((meta::Collected::Obstructed(rel_anc), _)) => {
                (HashOutcome::Obstructed(rel_anc), None)
            }
            Ok((meta::Collected::Skipped, snapshot)) => (HashOutcome::Skipped, snapshot),
            Err((err, snapshot)) => (HashOutcome::Io(err.kind()), snapshot),
        };
        HashDone {
            key: self.key,
            previous: self.previous,
            generation: self.generation,
            outcome,
            snapshot,
            root_identity,
        }
    }
}

impl HashDone {
    pub(crate) fn verify_at(&self, fs: meta::RootedFs<'_>, path: &CanonicalPath) -> VerifiedHash {
        // Validate live root identity unconditionally BEFORE matching
        // `&self.outcome` so detached or mismatched roots NEVER produce
        // `Present`, `Absent`, or `Obstructed` (e.g. a spurious Delete).
        if let Err(err) = fs.ensure_live_root() {
            return match err {
                meta::RootedFsError::Io { source, .. } => VerifiedHash::Unresolved {
                    io_error: Some(source.kind()),
                },
                meta::RootedFsError::Path(_) => VerifiedHash::Unresolved { io_error: None },
            };
        }
        if self
            .root_identity
            .is_some_and(|(dev, ino)| (dev, ino) != (fs.handle().dev(), fs.handle().ino()))
        {
            return VerifiedHash::Unresolved {
                io_error: Some(io::ErrorKind::Other),
            };
        }
        match &self.outcome {
            HashOutcome::File(found) => match &self.snapshot {
                None => VerifiedHash::Present(found.clone()),
                Some(snap) => match fs.verify_snapshot(path, snap, found) {
                    Ok(true) => VerifiedHash::Present(found.clone()),
                    Ok(false) => VerifiedHash::Rediscover,
                    Err(meta::RootedFsError::Io { source, .. }) => VerifiedHash::Unresolved {
                        io_error: Some(source.kind()),
                    },
                    Err(meta::RootedFsError::Path(_)) => {
                        VerifiedHash::Unresolved { io_error: None }
                    }
                },
            },
            HashOutcome::Absent | HashOutcome::Obstructed(_) => match fs.inspect_target(path) {
                Ok(meta::TargetState::Missing) => VerifiedHash::Absent,
                Ok(meta::TargetState::Obstructed(anc)) => VerifiedHash::Obstructed(anc),
                Ok(meta::TargetState::Present(_)) => VerifiedHash::Rediscover,
                Ok(meta::TargetState::Unreadable) | Err(meta::RootedFsError::Path(_)) => {
                    VerifiedHash::Unresolved { io_error: None }
                }
                Err(meta::RootedFsError::Io { source, .. }) => VerifiedHash::Unresolved {
                    io_error: Some(source.kind()),
                },
            },
            HashOutcome::Skipped => match fs.inspect_target(path) {
                Ok(meta::TargetState::Missing | meta::TargetState::Obstructed(_)) => {
                    VerifiedHash::Rediscover
                }
                Ok(meta::TargetState::Unreadable) | Err(meta::RootedFsError::Path(_)) => {
                    VerifiedHash::Unresolved { io_error: None }
                }
                Err(meta::RootedFsError::Io { source, .. }) => VerifiedHash::Unresolved {
                    io_error: Some(source.kind()),
                },
                Ok(meta::TargetState::Present(md)) => match &self.snapshot {
                    None => {
                        if meta::entry_kind(&md).is_none() {
                            VerifiedHash::Unresolved { io_error: None }
                        } else {
                            VerifiedHash::Rediscover
                        }
                    }
                    Some(snap) => {
                        if snap.still_same_unreadable_entry(&md) {
                            VerifiedHash::Unresolved { io_error: None }
                        } else {
                            VerifiedHash::Rediscover
                        }
                    }
                },
            },
            HashOutcome::Io(kind) => match fs.inspect_target(path) {
                Ok(meta::TargetState::Missing | meta::TargetState::Obstructed(_)) => {
                    VerifiedHash::Rediscover
                }
                Ok(meta::TargetState::Unreadable) | Err(meta::RootedFsError::Path(_)) => {
                    VerifiedHash::Unresolved {
                        io_error: Some(*kind),
                    }
                }
                Err(meta::RootedFsError::Io { source, .. }) => VerifiedHash::Unresolved {
                    io_error: Some(source.kind()),
                },
                Ok(meta::TargetState::Present(md)) => match &self.snapshot {
                    Some(snap) if !snap.still_same_failing_entry(&md) => VerifiedHash::Rediscover,
                    None if matches!(
                        meta::entry_kind(&md),
                        Some(meta::EntryKind::Dir | meta::EntryKind::Symlink)
                    ) =>
                    {
                        VerifiedHash::Rediscover
                    }
                    _ => VerifiedHash::Unresolved {
                        io_error: Some(*kind),
                    },
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    fn hash_need(root: &meta::RootHandle, path: &CanonicalPath) -> HashNeed {
        HashNeed {
            key: HashKey::Central(path.clone()),
            target: RootedTarget::new(root.clone(), path.clone()),
            previous: None,
            generation: 1,
        }
    }

    #[test]
    fn verify_at_classifies_present_absent_skipped_and_io_outcomes() {
        let p = |raw: &str| CanonicalPath::parse(raw).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let handle = meta::RootHandle::open(root).unwrap();
        let rfs = meta::RootedFs::at_handle(&handle);

        // 1. FIFO (Skipped without snapshot): still FIFO -> Unresolved;
        // replaced by regular file -> Rediscover; deleted -> Rediscover.
        let fifo = root.join("pipe");
        let fifo_p = p("/pipe");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
        let fifo_done = hash_need(&handle, &fifo_p).run();
        assert!(matches!(fifo_done.outcome, HashOutcome::Skipped));
        assert!(fifo_done.snapshot.is_none());
        assert_eq!(
            fifo_done.verify_at(rfs, &fifo_p),
            VerifiedHash::Unresolved { io_error: None }
        );
        fs::remove_file(&fifo).unwrap();
        fs::write(&fifo, b"now-regular").unwrap();
        assert_eq!(fifo_done.verify_at(rfs, &fifo_p), VerifiedHash::Rediscover);
        fs::remove_file(&fifo).unwrap();
        assert_eq!(fifo_done.verify_at(rfs, &fifo_p), VerifiedHash::Rediscover);

        // 2. chmod 000 regular file (Skipped with snapshot): skip gracefully
        // when running as root (geteuid() == 0 bypasses DAC permissions).
        if unsafe { libc::geteuid() } != 0 {
            let locked = root.join("locked.txt");
            let locked_p = p("/locked.txt");
            fs::write(&locked, b"secret").unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

            let locked_done = hash_need(&handle, &locked_p).run();
            assert!(matches!(locked_done.outcome, HashOutcome::Skipped));
            assert!(
                locked_done.snapshot.is_some(),
                "chmod 000 regular file must retain lstat snapshot on Skipped"
            );
            assert_eq!(
                locked_done.verify_at(rfs, &locked_p),
                VerifiedHash::Unresolved { io_error: None }
            );

            fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                locked_done.verify_at(rfs, &locked_p),
                VerifiedHash::Rediscover
            );

            // Re-lock, re-hash, then delete -> Rediscover.
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let locked_done2 = hash_need(&handle, &locked_p).run();
            assert!(matches!(locked_done2.outcome, HashOutcome::Skipped));
            assert!(locked_done2.snapshot.is_some());
            fs::remove_file(&locked).unwrap();
            assert_eq!(
                locked_done2.verify_at(rfs, &locked_p),
                VerifiedHash::Rediscover
            );
        }

        // 3. HashOutcome::Io with snapshot: unchanged -> Unresolved; modified
        // -> Rediscover; deleted -> Rediscover.
        let io_file = root.join("flaky.txt");
        let io_p = p("/flaky.txt");
        fs::write(&io_file, b"v1").unwrap();
        let (_, io_snap) = RootedTarget::new(handle.clone(), io_p.clone())
            .collect_for_hash()
            .unwrap();
        assert!(io_snap.is_some());
        let io_done = HashDone {
            key: HashKey::Central(io_p.clone()),
            previous: None,
            generation: 1,
            outcome: HashOutcome::Io(io::ErrorKind::Interrupted),
            snapshot: io_snap,
            root_identity: Some((handle.dev(), handle.ino())),
        };
        assert_eq!(
            io_done.verify_at(rfs, &io_p),
            VerifiedHash::Unresolved {
                io_error: Some(io::ErrorKind::Interrupted),
            }
        );
        fs::write(&io_file, b"v2-longer").unwrap();
        assert_eq!(io_done.verify_at(rfs, &io_p), VerifiedHash::Rediscover);
        fs::remove_file(&io_file).unwrap();
        assert_eq!(io_done.verify_at(rfs, &io_p), VerifiedHash::Rediscover);

        // 3b. HashOutcome::Io without snapshot (e.g. panicked worker): regular
        // file stays Unresolved so a panicking worker cannot spin, while
        // synchronously inspected dir/symlink replacements or deletion return
        // Rediscover.
        let io_nosnap_file = root.join("nosnap");
        let io_nosnap_p = p("/nosnap");
        fs::write(&io_nosnap_file, b"reg").unwrap();
        let io_nosnap_done = HashDone {
            key: HashKey::Central(io_nosnap_p.clone()),
            previous: None,
            generation: 1,
            outcome: HashOutcome::Io(io::ErrorKind::Other),
            snapshot: None,
            root_identity: Some((handle.dev(), handle.ino())),
        };
        assert_eq!(
            io_nosnap_done.verify_at(rfs, &io_nosnap_p),
            VerifiedHash::Unresolved {
                io_error: Some(io::ErrorKind::Other),
            }
        );
        fs::remove_file(&io_nosnap_file).unwrap();
        fs::create_dir(&io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(rfs, &io_nosnap_p),
            VerifiedHash::Rediscover
        );
        fs::remove_dir(&io_nosnap_file).unwrap();
        std::os::unix::fs::symlink("target", &io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(rfs, &io_nosnap_p),
            VerifiedHash::Rediscover
        );
        fs::remove_file(&io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(rfs, &io_nosnap_p),
            VerifiedHash::Rediscover
        );

        // 4. HashOutcome::File(Dir): unchanged -> Present; mtime changed ->
        // Rediscover; mode changed -> Rediscover.
        let sub = root.join("sub");
        let sub_p = p("/sub");
        fs::create_dir(&sub).unwrap();
        let dir_done = hash_need(&handle, &sub_p).run();
        let HashOutcome::File(ref dir_meta) = dir_done.outcome else {
            panic!("expected dir outcome");
        };
        assert!(dir_meta.is_dir());
        assert_eq!(
            dir_done.verify_at(rfs, &sub_p),
            VerifiedHash::Present(dir_meta.clone())
        );

        let shifted_mtime = filetime::FileTime::from_unix_time(
            dir_meta.mtime_ns().div_euclid(1_000_000_000) + 10,
            0,
        );
        filetime::set_file_mtime(&sub, shifted_mtime).unwrap();
        assert_eq!(dir_done.verify_at(rfs, &sub_p), VerifiedHash::Rediscover);

        let dir_done2 = hash_need(&handle, &sub_p).run();
        let HashOutcome::File(ref dir_meta2) = dir_done2.outcome else {
            panic!("expected refreshed dir outcome");
        };
        assert_eq!(
            dir_done2.verify_at(rfs, &sub_p),
            VerifiedHash::Present(dir_meta2.clone())
        );
        let toggled_mode = if (dir_meta2.mode() & 0o7777) == 0o700 {
            0o755
        } else {
            0o700
        };
        fs::set_permissions(&sub, fs::Permissions::from_mode(toggled_mode)).unwrap();
        assert_eq!(dir_done2.verify_at(rfs, &sub_p), VerifiedHash::Rediscover);

        // 5. HashOutcome::Absent: still gone -> Absent; recreated -> Rediscover.
        let missing = root.join("missing.txt");
        let missing_p = p("/missing.txt");
        let absent_done = hash_need(&handle, &missing_p).run();
        assert!(matches!(absent_done.outcome, HashOutcome::Absent));
        assert_eq!(absent_done.verify_at(rfs, &missing_p), VerifiedHash::Absent);
        fs::write(&missing, b"recreated").unwrap();
        assert_eq!(
            absent_done.verify_at(rfs, &missing_p),
            VerifiedHash::Rediscover
        );

        // 6a. Symlink loop ancestor (`loop_a -> loop_b -> loop_a`): confined
        // RootedFs traversal never triggers ELOOP; HashNeed::run produces
        // HashOutcome::Obstructed("/loop_a"), Absent/Obstructed classify as
        // VerifiedHash::Obstructed(remapped_ancestor), and File/Skipped/Io
        // classify as Rediscover.
        let loop_a = root.join("loop_a");
        let loop_b = root.join("loop_b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
        let looped_p = p("/loop_a/entry");
        let regular_for_loop = root.join("reg-for-loop.txt");
        let regular_for_loop_p = p("/reg-for-loop.txt");
        fs::write(&regular_for_loop, b"body").unwrap();
        let file_done = hash_need(&handle, &regular_for_loop_p).run();
        assert!(matches!(file_done.outcome, HashOutcome::File(_)));
        assert!(file_done.snapshot.is_some());

        let obstructed_done = hash_need(&handle, &looped_p).run();
        assert!(
            matches!(obstructed_done.outcome, HashOutcome::Obstructed(ref anc) if anc == &p("/loop_a")),
            "expected HashOutcome::Obstructed(/loop_a), got {:?}",
            obstructed_done.outcome
        );
        assert!(obstructed_done.snapshot.is_none());

        assert_eq!(fifo_done.verify_at(rfs, &looped_p), VerifiedHash::Rediscover);
        assert_eq!(file_done.verify_at(rfs, &looped_p), VerifiedHash::Rediscover);
        assert_eq!(dir_done2.verify_at(rfs, &looped_p), VerifiedHash::Rediscover);
        assert_eq!(
            absent_done.verify_at(rfs, &looped_p),
            VerifiedHash::Obstructed(p("/loop_a"))
        );
        assert_eq!(
            obstructed_done.verify_at(rfs, &looped_p),
            VerifiedHash::Obstructed(p("/loop_a"))
        );
        let src_prefix = p("/src");
        let prefixed_rfs = meta::RootedFs::from_handle(&handle, &src_prefix);
        assert_eq!(
            obstructed_done.verify_at(prefixed_rfs, &p("/src/loop_a/entry")),
            VerifiedHash::Obstructed(p("/src/loop_a"))
        );
        assert_eq!(io_done.verify_at(rfs, &looped_p), VerifiedHash::Rediscover);

        // Removing the obstructing symlink turns Obstructed -> Absent;
        // recreating the real directory + file turns Obstructed -> Rediscover.
        fs::remove_file(&loop_a).unwrap();
        assert_eq!(obstructed_done.verify_at(rfs, &looped_p), VerifiedHash::Absent);
        fs::create_dir(&loop_a).unwrap();
        fs::write(loop_a.join("entry"), b"now-present").unwrap();
        assert_eq!(
            obstructed_done.verify_at(rfs, &looped_p),
            VerifiedHash::Rediscover
        );

        // 6b. Genuine I/O error (ENAMETOOLONG): verify_at is infallible and
        // returns Unresolved { io_error: Some(<ENAMETOOLONG ErrorKind>) } across
        // all four HashOutcome variants.
        let overlong_seg = "a".repeat(300);
        let overlong_p = p(&format!("/{overlong_seg}"));
        let overlong_err = fs::symlink_metadata(dir.path().join(&overlong_seg)).unwrap_err();
        assert_eq!(overlong_err.raw_os_error(), Some(libc::ENAMETOOLONG));
        let expected_overlong = VerifiedHash::Unresolved {
            io_error: Some(overlong_err.kind()),
        };

        assert_eq!(fifo_done.verify_at(rfs, &overlong_p), expected_overlong);
        assert_eq!(file_done.verify_at(rfs, &overlong_p), expected_overlong);
        assert_eq!(dir_done2.verify_at(rfs, &overlong_p), expected_overlong);
        assert_eq!(absent_done.verify_at(rfs, &overlong_p), expected_overlong);
        assert_eq!(io_done.verify_at(rfs, &overlong_p), expected_overlong);
    }

    #[test]
    fn verify_at_rejects_detached_or_mismatched_root_across_all_outcomes() {
        let p = |raw: &str| CanonicalPath::parse(raw).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let root_a = tmp.path().join("root_a");
        let root_b = tmp.path().join("root_b");
        fs::create_dir(&root_a).unwrap();
        fs::create_dir(&root_b).unwrap();
        fs::write(root_a.join("f.txt"), b"hello").unwrap();
        fs::write(root_a.join("obs"), b"not-a-dir").unwrap();

        let handle_a = meta::RootHandle::open(&root_a).unwrap();
        let handle_b = meta::RootHandle::open(&root_b).unwrap();

        let file_done = hash_need(&handle_a, &p("/f.txt")).run();
        let absent_done = hash_need(&handle_a, &p("/missing.txt")).run();
        let obstructed_done = hash_need(&handle_a, &p("/obs/child")).run();
        assert!(matches!(file_done.outcome, HashOutcome::File(_)));
        assert!(matches!(absent_done.outcome, HashOutcome::Absent));
        assert!(matches!(obstructed_done.outcome, HashOutcome::Obstructed(_)));

        // 1. Mismatched root identity (handle_a work verified against handle_b)
        //    must return Unresolved for File, Absent, AND Obstructed.
        let rfs_b = meta::RootedFs::at_handle(&handle_b);
        for (done, path) in [
            (&file_done, p("/f.txt")),
            (&absent_done, p("/missing.txt")),
            (&obstructed_done, p("/obs/child")),
        ] {
            assert_eq!(
                done.verify_at(rfs_b, &path),
                VerifiedHash::Unresolved {
                    io_error: Some(io::ErrorKind::Other),
                }
            );
        }

        // 2. Detached root (root_a renamed away and replaced with a fresh dir):
        //    even Absent and Obstructed MUST return Unresolved (never Absent/Obstructed).
        let moved = tmp.path().join("root_a_moved");
        fs::rename(&root_a, &moved).unwrap();
        fs::create_dir(&root_a).unwrap();
        let rfs_a_detached = meta::RootedFs::at_handle(&handle_a);
        for (done, path) in [
            (&file_done, p("/f.txt")),
            (&absent_done, p("/missing.txt")),
            (&obstructed_done, p("/obs/child")),
        ] {
            assert!(
                matches!(
                    done.verify_at(rfs_a_detached, &path),
                    VerifiedHash::Unresolved { io_error: Some(_) }
                ),
                "detached root must return Unresolved for {:?}",
                done.outcome
            );
        }
    }
}
