use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub use crate::meta::HashSnapshot;
use crate::meta::{self, FileMetadata};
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
    pub host: PathBuf,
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
}

#[derive(Debug)]
pub enum HashOutcome {
    File(FileMetadata),
    Absent,
    Skipped,
    Io(io::ErrorKind),
}

/// Exhaustive live-disk freshness classification for a completed [`HashDone`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VerifiedHash {
    Present(FileMetadata),
    Absent,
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
    pub fn run(self) -> HashDone {
        let (outcome, snapshot) = match meta::collect_for_hash(&self.host) {
            Ok((meta::Collected::Present(meta), snapshot)) => (HashOutcome::File(meta), snapshot),
            Ok((meta::Collected::Absent, _)) => (HashOutcome::Absent, None),
            Ok((meta::Collected::Skipped, snapshot)) => (HashOutcome::Skipped, snapshot),
            Err((err, snapshot)) => (HashOutcome::Io(err.kind()), snapshot),
        };
        HashDone {
            key: self.key,
            previous: self.previous,
            generation: self.generation,
            outcome,
            snapshot,
        }
    }
}

impl HashDone {
    pub(crate) fn verify_at(&self, host: &Path) -> io::Result<VerifiedHash> {
        match &self.outcome {
            HashOutcome::File(found) => match &self.snapshot {
                None => Ok(VerifiedHash::Present(found.clone())),
                Some(snap) => {
                    if snap.verify_fresh(host, found)? {
                        Ok(VerifiedHash::Present(found.clone()))
                    } else {
                        Ok(VerifiedHash::Rediscover)
                    }
                }
            },
            HashOutcome::Absent => match meta::probe_presence(host)? {
                meta::PathPresence::Gone => Ok(VerifiedHash::Absent),
                meta::PathPresence::Here => Ok(VerifiedHash::Rediscover),
                meta::PathPresence::Unreadable => Ok(VerifiedHash::Unresolved { io_error: None }),
            },
            HashOutcome::Skipped => match fs::symlink_metadata(host) {
                Err(err) if meta::is_absent_err(&err) => Ok(VerifiedHash::Rediscover),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(VerifiedHash::Unresolved { io_error: None })
                }
                Err(err) => Err(err),
                Ok(md) => match &self.snapshot {
                    None => {
                        if meta::entry_kind(&md).is_none() {
                            Ok(VerifiedHash::Unresolved { io_error: None })
                        } else {
                            Ok(VerifiedHash::Rediscover)
                        }
                    }
                    Some(snap) => {
                        if snap.still_same_unreadable_entry(&md) {
                            Ok(VerifiedHash::Unresolved { io_error: None })
                        } else {
                            Ok(VerifiedHash::Rediscover)
                        }
                    }
                },
            },
            HashOutcome::Io(kind) => match fs::symlink_metadata(host) {
                Err(err) if meta::is_absent_err(&err) => Ok(VerifiedHash::Rediscover),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(VerifiedHash::Unresolved {
                        io_error: Some(*kind),
                    })
                }
                Err(err) => Ok(VerifiedHash::Unresolved {
                    io_error: Some(err.kind()),
                }),
                Ok(md) => match &self.snapshot {
                    Some(snap) if !snap.still_same_failing_entry(&md) => {
                        Ok(VerifiedHash::Rediscover)
                    }
                    None if matches!(
                        meta::entry_kind(&md),
                        Some(meta::EntryKind::Dir | meta::EntryKind::Symlink)
                    ) =>
                    {
                        Ok(VerifiedHash::Rediscover)
                    }
                    _ => Ok(VerifiedHash::Unresolved {
                        io_error: Some(*kind),
                    }),
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    fn hash_need(host: &Path) -> HashNeed {
        HashNeed {
            key: HashKey::Central(CanonicalPath::parse("/entry").unwrap()),
            host: host.to_path_buf(),
            previous: None,
            generation: 1,
        }
    }

    #[test]
    fn verify_at_classifies_present_absent_skipped_and_io_outcomes() {
        let dir = tempfile::tempdir().unwrap();

        // 1. FIFO (Skipped without snapshot): still FIFO -> Unresolved;
        // replaced by regular file -> Rediscover; deleted -> Rediscover.
        let fifo = dir.path().join("pipe");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
        let fifo_done = hash_need(&fifo).run();
        assert!(matches!(fifo_done.outcome, HashOutcome::Skipped));
        assert!(fifo_done.snapshot.is_none());
        assert_eq!(
            fifo_done.verify_at(&fifo).unwrap(),
            VerifiedHash::Unresolved { io_error: None }
        );
        fs::remove_file(&fifo).unwrap();
        fs::write(&fifo, b"now-regular").unwrap();
        assert_eq!(fifo_done.verify_at(&fifo).unwrap(), VerifiedHash::Rediscover);
        fs::remove_file(&fifo).unwrap();
        assert_eq!(fifo_done.verify_at(&fifo).unwrap(), VerifiedHash::Rediscover);

        // 2. chmod 000 regular file (Skipped with snapshot): skip gracefully
        // when running as root (geteuid() == 0 bypasses DAC permissions).
        if unsafe { libc::geteuid() } != 0 {
            let locked = dir.path().join("locked.txt");
            fs::write(&locked, b"secret").unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

            let locked_done = hash_need(&locked).run();
            assert!(matches!(locked_done.outcome, HashOutcome::Skipped));
            assert!(
                locked_done.snapshot.is_some(),
                "chmod 000 regular file must retain lstat snapshot on Skipped"
            );
            assert_eq!(
                locked_done.verify_at(&locked).unwrap(),
                VerifiedHash::Unresolved { io_error: None }
            );

            fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                locked_done.verify_at(&locked).unwrap(),
                VerifiedHash::Rediscover
            );

            // Re-lock, re-hash, then delete -> Rediscover.
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let locked_done2 = hash_need(&locked).run();
            assert!(matches!(locked_done2.outcome, HashOutcome::Skipped));
            assert!(locked_done2.snapshot.is_some());
            fs::remove_file(&locked).unwrap();
            assert_eq!(
                locked_done2.verify_at(&locked).unwrap(),
                VerifiedHash::Rediscover
            );
        }

        // 3. HashOutcome::Io with snapshot: unchanged -> Unresolved; modified
        // -> Rediscover; deleted -> Rediscover.
        let io_file = dir.path().join("flaky.txt");
        fs::write(&io_file, b"v1").unwrap();
        let (_, io_snap) = meta::collect_for_hash(&io_file).unwrap();
        assert!(io_snap.is_some());
        let io_done = HashDone {
            key: HashKey::Central(CanonicalPath::parse("/flaky.txt").unwrap()),
            previous: None,
            generation: 1,
            outcome: HashOutcome::Io(io::ErrorKind::Interrupted),
            snapshot: io_snap,
        };
        assert_eq!(
            io_done.verify_at(&io_file).unwrap(),
            VerifiedHash::Unresolved {
                io_error: Some(io::ErrorKind::Interrupted),
            }
        );
        fs::write(&io_file, b"v2-longer").unwrap();
        assert_eq!(
            io_done.verify_at(&io_file).unwrap(),
            VerifiedHash::Rediscover
        );
        fs::remove_file(&io_file).unwrap();
        assert_eq!(
            io_done.verify_at(&io_file).unwrap(),
            VerifiedHash::Rediscover
        );

        // 3b. HashOutcome::Io without snapshot (e.g. panicked worker): regular
        // file stays Unresolved so a panicking worker cannot spin, while
        // synchronously inspected dir/symlink replacements or deletion return
        // Rediscover.
        let io_nosnap_file = dir.path().join("nosnap");
        fs::write(&io_nosnap_file, b"reg").unwrap();
        let io_nosnap_done = HashDone {
            key: HashKey::Central(CanonicalPath::parse("/nosnap").unwrap()),
            previous: None,
            generation: 1,
            outcome: HashOutcome::Io(io::ErrorKind::Other),
            snapshot: None,
        };
        assert_eq!(
            io_nosnap_done.verify_at(&io_nosnap_file).unwrap(),
            VerifiedHash::Unresolved {
                io_error: Some(io::ErrorKind::Other),
            }
        );
        fs::remove_file(&io_nosnap_file).unwrap();
        fs::create_dir(&io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(&io_nosnap_file).unwrap(),
            VerifiedHash::Rediscover
        );
        fs::remove_dir(&io_nosnap_file).unwrap();
        std::os::unix::fs::symlink("target", &io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(&io_nosnap_file).unwrap(),
            VerifiedHash::Rediscover
        );
        fs::remove_file(&io_nosnap_file).unwrap();
        assert_eq!(
            io_nosnap_done.verify_at(&io_nosnap_file).unwrap(),
            VerifiedHash::Rediscover
        );

        // 4. HashOutcome::File(Dir): unchanged -> Present; mtime changed ->
        // Rediscover; mode changed -> Rediscover.
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let dir_done = hash_need(&sub).run();
        let HashOutcome::File(ref dir_meta) = dir_done.outcome else {
            panic!("expected dir outcome");
        };
        assert!(dir_meta.is_dir());
        assert_eq!(
            dir_done.verify_at(&sub).unwrap(),
            VerifiedHash::Present(dir_meta.clone())
        );

        let shifted_mtime = filetime::FileTime::from_unix_time(
            dir_meta.mtime_ns().div_euclid(1_000_000_000) + 10,
            0,
        );
        filetime::set_file_mtime(&sub, shifted_mtime).unwrap();
        assert_eq!(dir_done.verify_at(&sub).unwrap(), VerifiedHash::Rediscover);

        let dir_done2 = hash_need(&sub).run();
        let HashOutcome::File(ref dir_meta2) = dir_done2.outcome else {
            panic!("expected refreshed dir outcome");
        };
        assert_eq!(
            dir_done2.verify_at(&sub).unwrap(),
            VerifiedHash::Present(dir_meta2.clone())
        );
        let toggled_mode = if (dir_meta2.mode() & 0o7777) == 0o700 {
            0o755
        } else {
            0o700
        };
        fs::set_permissions(&sub, fs::Permissions::from_mode(toggled_mode)).unwrap();
        assert_eq!(dir_done2.verify_at(&sub).unwrap(), VerifiedHash::Rediscover);

        // 5. HashOutcome::Absent: still gone -> Absent; recreated -> Rediscover.
        let missing = dir.path().join("missing.txt");
        let absent_done = hash_need(&missing).run();
        assert!(matches!(absent_done.outcome, HashOutcome::Absent));
        assert_eq!(absent_done.verify_at(&missing).unwrap(), VerifiedHash::Absent);
        fs::write(&missing, b"recreated").unwrap();
        assert_eq!(
            absent_done.verify_at(&missing).unwrap(),
            VerifiedHash::Rediscover
        );
    }
}
