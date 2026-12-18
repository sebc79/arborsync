use std::io;
use std::path::PathBuf;

use crate::meta::{self, FileMetadata, StatFingerprint};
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
    pub stat: Option<StatFingerprint>,
}

#[derive(Debug)]
pub enum HashOutcome {
    File(FileMetadata),
    Absent,
    Skipped,
    Io(io::ErrorKind),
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
        let (outcome, stat) = match meta::collect_from_path_with_stat(&self.host) {
            Ok((meta::Collected::Present(meta), stat)) => (HashOutcome::File(meta), stat),
            Ok((meta::Collected::Absent, _)) => (HashOutcome::Absent, None),
            Ok((meta::Collected::Skipped, _)) => (HashOutcome::Skipped, None),
            Err(err) => (HashOutcome::Io(err.kind()), None),
        };
        HashDone {
            key: self.key,
            previous: self.previous,
            generation: self.generation,
            outcome,
            stat,
        }
    }
}
