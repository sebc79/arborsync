use serde::{Deserialize, Serialize};

use crate::hash::{DirNode, FileNode};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::EntryName;

/// One child of a directory node. The variant fixes which brand of node hash
/// the child carries, so a directory child cannot hold a [`FileNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirChild {
    File {
        name: EntryName,
        node: FileNode,
    },
    Directory {
        name: EntryName,
        mode: u32,
        node: DirNode,
    },
    Symlink {
        name: EntryName,
        node: FileNode,
    },
}

impl DirChild {
    pub fn name(&self) -> &EntryName {
        self.parts().1
    }

    pub fn kind(&self) -> EntryKind {
        self.parts().0
    }

    pub fn dir_mode(&self) -> Option<u32> {
        match self {
            Self::Directory { mode, .. } => Some(*mode),
            Self::File { .. } | Self::Symlink { .. } => None,
        }
    }

    pub(crate) fn parts(&self) -> (EntryKind, &EntryName, &[u8; 32]) {
        match self {
            Self::File { name, node } => (EntryKind::File, name, node.as_bytes()),
            Self::Directory { name, node, .. } => (EntryKind::Dir, name, node.as_bytes()),
            Self::Symlink { name, node } => (EntryKind::Symlink, name, node.as_bytes()),
        }
    }

    pub(crate) fn from_wire(
        kind: EntryKind,
        name: EntryName,
        mode: u32,
        node_hash: [u8; 32],
    ) -> Self {
        match kind {
            EntryKind::File => Self::File {
                name,
                node: FileNode::from_bytes(node_hash),
            },
            EntryKind::Dir => Self::Directory {
                name,
                mode: (mode & 0o7777) | crate::meta::DIR_TYPE_BIT,
                node: DirNode::from_bytes(node_hash),
            },
            EntryKind::Symlink => Self::Symlink {
                name,
                node: FileNode::from_bytes(node_hash),
            },
        }
    }
}

/// Field order is the wire order of `DirEntry` (`spec.md` §11).
#[derive(Deserialize)]
#[serde(rename = "DirEntry")]
struct WireDirChild {
    name: EntryName,
    kind: EntryKind,
    node_hash: [u8; 32],
    mode: u32,
}

#[derive(Serialize)]
#[serde(rename = "DirEntry")]
struct WireDirChildRef<'a> {
    name: &'a EntryName,
    kind: EntryKind,
    node_hash: &'a [u8; 32],
    mode: u32,
}

impl Serialize for DirChild {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, name, node_hash) = self.parts();
        let mode = self.dir_mode().unwrap_or(0);
        WireDirChildRef {
            name,
            kind,
            node_hash,
            mode,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DirChild {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireDirChild::deserialize(deserializer)?;
        Ok(Self::from_wire(wire.kind, wire.name, wire.mode, wire.node_hash))
    }
}

/// For regular files and symlinks:
/// `FileNode = BLAKE3(u8 kind || content_hash || u64be size || i64be mtime_ns || u32be mode)`.
/// For directories (mtime excluded from identity and CAS):
/// `FileNode = BLAKE3(u8 Dir || u32be mode)`.
pub fn file_node(meta: &FileMetadata) -> FileNode {
    match meta {
        FileMetadata::Dir(dir) => {
            let mut buf = [0u8; 5];
            buf[0] = u8::from(EntryKind::Dir);
            buf[1..5].copy_from_slice(&dir.mode().to_be_bytes());
            FileNode::from_bytes(*blake3::hash(&buf).as_bytes())
        }
        _ => {
            let mut buf = [0u8; 53];
            buf[0] = u8::from(meta.kind());
            buf[1..33].copy_from_slice(meta.content_hash().as_bytes());
            buf[33..41].copy_from_slice(&meta.size().to_be_bytes());
            buf[41..49].copy_from_slice(&meta.mtime_ns().to_be_bytes());
            buf[49..53].copy_from_slice(&meta.mode().to_be_bytes());
            FileNode::from_bytes(*blake3::hash(&buf).as_bytes())
        }
    }
}

/// `DirNode = BLAKE3(concat(entries))` with each
/// `entry = u8 kind || u32be name_len || name || [u32be mode if Dir] || [u8; 32] child`.
/// Children are sorted by name as raw UTF-8 bytes.
pub fn dir_node(entries: &[DirChild]) -> DirNode {
    let mut sorted: Vec<&DirChild> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        a.name()
            .as_str()
            .as_bytes()
            .cmp(b.name().as_str().as_bytes())
    });
    let mut hasher = blake3::Hasher::new();
    for child in sorted {
        let (kind, name, node_hash) = child.parts();
        let mode = child.dir_mode().unwrap_or(0);
        hash_dir_entry(&mut hasher, kind, name, mode, node_hash);
    }
    DirNode::from_bytes(*hasher.finalize().as_bytes())
}

pub(crate) fn hash_dir_entry(
    hasher: &mut blake3::Hasher,
    kind: EntryKind,
    name: &EntryName,
    dir_mode: u32,
    node: &[u8; 32],
) {
    hash_dir_entry_bytes(hasher, kind, name.as_str().as_bytes(), dir_mode, node);
}

pub(crate) fn hash_dir_entry_bytes(
    hasher: &mut blake3::Hasher,
    kind: EntryKind,
    name_bytes: &[u8],
    dir_mode: u32,
    node: &[u8; 32],
) {
    hasher.update(&[u8::from(kind)]);
    hasher.update(&(name_bytes.len() as u32).to_be_bytes());
    hasher.update(name_bytes);
    if kind == EntryKind::Dir {
        hasher.update(&dir_mode.to_be_bytes());
    }
    hasher.update(node);
}

/// Empty directory hash is `BLAKE3("")`.
pub fn empty_dir_node() -> DirNode {
    DirNode::from_bytes(*blake3::hash(&[]).as_bytes())
}
