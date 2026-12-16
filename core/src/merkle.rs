use serde::{Deserialize, Serialize};

use crate::hash::{DirNode, FileNode};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::EntryName;

/// One child of a directory node. The variant fixes which brand of node hash
/// the child carries, so a directory child cannot hold a [`FileNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirChild {
    File { name: EntryName, node: FileNode },
    Directory { name: EntryName, node: DirNode },
    Symlink { name: EntryName, node: FileNode },
}

impl DirChild {
    pub fn name(&self) -> &EntryName {
        self.parts().1
    }

    pub fn kind(&self) -> EntryKind {
        self.parts().0
    }

    pub(crate) fn parts(&self) -> (EntryKind, &EntryName, &[u8; 32]) {
        match self {
            Self::File { name, node } => (EntryKind::File, name, node.as_bytes()),
            Self::Directory { name, node } => (EntryKind::Dir, name, node.as_bytes()),
            Self::Symlink { name, node } => (EntryKind::Symlink, name, node.as_bytes()),
        }
    }

    pub(crate) fn from_wire(kind: EntryKind, name: EntryName, node_hash: [u8; 32]) -> Self {
        match kind {
            EntryKind::File => Self::File {
                name,
                node: FileNode::from_bytes(node_hash),
            },
            EntryKind::Dir => Self::Directory {
                name,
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
}

#[derive(Serialize)]
#[serde(rename = "DirEntry")]
struct WireDirChildRef<'a> {
    name: &'a EntryName,
    kind: EntryKind,
    node_hash: &'a [u8; 32],
}

impl Serialize for DirChild {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, name, node_hash) = self.parts();
        WireDirChildRef {
            name,
            kind,
            node_hash,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DirChild {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireDirChild::deserialize(deserializer)?;
        Ok(Self::from_wire(wire.kind, wire.name, wire.node_hash))
    }
}

/// `FileNode = BLAKE3(u8 kind || content_hash || u64be size || i64be mtime_ns || u32be mode)`.
pub fn file_node(meta: &FileMetadata) -> FileNode {
    file_node_with_raw_mode(meta, meta.mode())
}

/// Compute a [`FileNode`] using an explicit raw `mode` instead of `meta.mode()`.
/// Used during schema v2 -> v3 migration to reproduce historical `FileNode`
/// hashes derived from non-canonical POSIX modes.
pub(crate) fn file_node_with_raw_mode(meta: &FileMetadata, raw_mode: u32) -> FileNode {
    let mut buf = [0u8; 53];
    buf[0] = u8::from(meta.kind());
    buf[1..33].copy_from_slice(meta.content_hash().as_bytes());
    buf[33..41].copy_from_slice(&meta.size().to_be_bytes());
    buf[41..49].copy_from_slice(&meta.mtime_ns().to_be_bytes());
    buf[49..53].copy_from_slice(&raw_mode.to_be_bytes());
    FileNode::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// `DirNode = BLAKE3(concat(entries))` with each
/// `entry = u8 kind || u32be name_len || name || [u8; 32] child`.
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
        hash_dir_entry(&mut hasher, kind, name, node_hash);
    }
    DirNode::from_bytes(*hasher.finalize().as_bytes())
}

pub(crate) fn hash_dir_entry(
    hasher: &mut blake3::Hasher,
    kind: EntryKind,
    name: &EntryName,
    node: &[u8; 32],
) {
    hash_dir_entry_bytes(hasher, kind, name.as_str().as_bytes(), node);
}

pub(crate) fn hash_dir_entry_bytes(
    hasher: &mut blake3::Hasher,
    kind: EntryKind,
    name_bytes: &[u8],
    node: &[u8; 32],
) {
    hasher.update(&[u8::from(kind)]);
    hasher.update(&(name_bytes.len() as u32).to_be_bytes());
    hasher.update(name_bytes);
    hasher.update(node);
}

/// Empty directory hash is `BLAKE3("")`.
pub fn empty_dir_node() -> DirNode {
    DirNode::from_bytes(*blake3::hash(&[]).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::ContentHash;
    use crate::meta::SYMLINK_MODE;

    #[test]
    fn file_node_with_raw_mode_matches_canonical_and_distinguishes_legacy_modes() {
        let hash = ContentHash::from_bytes([0x5A; 32]);
        let file = FileMetadata::file(12, 345, 0o100644, hash);
        let dir = FileMetadata::directory(345, 0o040755);
        let link = FileMetadata::symlink(6, 345, SYMLINK_MODE, hash);

        assert_eq!(file_node_with_raw_mode(&file, file.mode()), file_node(&file));
        assert_eq!(file_node_with_raw_mode(&dir, dir.mode()), file_node(&dir));
        assert_eq!(file_node_with_raw_mode(&link, link.mode()), file_node(&link));

        assert_ne!(file_node_with_raw_mode(&file, 0o644), file_node(&file));
        assert_ne!(file_node_with_raw_mode(&dir, 0o755), file_node(&dir));
        assert_ne!(file_node_with_raw_mode(&link, 0o120755), file_node(&link));
    }
}
