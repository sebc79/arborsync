use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash::ContentHash;

/// Reserved directory at a checkout root and at `central_root`.
pub const RESERVED_TMP: &str = ".arborsync-tmp";
/// Reserved conflict sidecar directory at a checkout root and at `central_root`.
pub const RESERVED_CONFLICTS: &str = ".arborsync-conflicts";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path is not valid UTF-8")]
    NotUtf8,
    #[error("path is not absolute: {0}")]
    NotAbsolute(String),
    #[error("path contains '.' or '..' after normalization: {0}")]
    DotComponent(String),
    #[error("path contains NUL byte")]
    NullByte,
    #[error("path is outside the bound root")]
    EscapesRoot,
    #[error("path is not canonical: {value} normalizes to {normalized}")]
    NonCanonical { value: String, normalized: String },
    #[error("not a single path component: {0}")]
    BadEntryName(String),
}

/// A logical path in the central hierarchy: absolute, UTF-8, no `.` or `..`,
/// no empty components, no trailing slash (`spec.md` §1, §4).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalPath(String);

impl std::borrow::Borrow<str> for CanonicalPath {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl CanonicalPath {
    pub fn root() -> Self {
        Self("/".into())
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Parse external input. Rejects a path that normalizes to something
    /// spelled differently, so `//src` is an error rather than a silent
    /// rewrite to `/src`.
    pub fn parse(value: &str) -> Result<Self, PathError> {
        let normalized = normalize_canonical(value)?;
        if normalized != value {
            return Err(PathError::NonCanonical {
                value: value.into(),
                normalized,
            });
        }
        Ok(Self(normalized))
    }

    pub(crate) fn from_stored(value: &str) -> Self {
        debug_assert_eq!(Self::parse(value).as_ref().map(Self::as_str), Ok(value));
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn name(&self) -> &str {
        match self.0.rsplit_once('/') {
            Some((_, name)) if !name.is_empty() => name,
            _ => "/",
        }
    }

    /// `None` at the hierarchy root. `/src/a` yields `/src`, `/src` yields `/`.
    pub fn parent(&self) -> Option<CanonicalPath> {
        if self.0 == "/" {
            return None;
        }
        let (head, _) = self.0.rsplit_once('/')?;
        if head.is_empty() {
            return Some(Self::root());
        }
        Some(Self(head.into()))
    }

    /// Number of path segments (`/` is 0, `/src` is 1, `/src/a` is 2).
    pub fn depth(&self) -> usize {
        if self.0 == "/" {
            0
        } else {
            self.0.bytes().filter(|&b| b == b'/').count()
        }
    }

    /// Strict ancestors, nearest first, ending at `/`. Empty at `/`.
    pub fn ancestors(&self) -> impl Iterator<Item = CanonicalPath> {
        let mut next = self.parent();
        std::iter::from_fn(move || {
            let current = next.take()?;
            next = current.parent();
            Some(current)
        })
    }

    /// True iff `other` is this path or below it: `/src` covers `/src` and
    /// `/src/foo.rs`, but not the sibling `/src2` (`spec.md` §2). `/` covers
    /// everything.
    pub fn covers(&self, other: &CanonicalPath) -> bool {
        if self.0 == "/" {
            return true;
        }
        match other.0.strip_prefix(self.0.as_str()) {
            Some(rest) => rest.is_empty() || rest.starts_with('/'),
            None => false,
        }
    }

    /// Invoke `f` with the exact half-open ASCII `str` range bounds covering
    /// every strict descendant of this path in lexicographical (`Ord`) order.
    ///
    /// For a non-root canonical path `p` (e.g. `"/src/a"`), strict descendants
    /// are precisely the keys in `[format!("{p}/"), format!("{p}0"))` because
    /// `'/' == 0x2F` and `'0' == 0x30 == '/' + 1`, while `'-'` (`0x2D`) and
    /// `'.'` (`0x2E`) sort strictly before `'/'`. Uses stack storage for paths
    /// shorter than 256 bytes so empty-range probes perform zero heap
    /// allocations.
    ///
    /// For root (`"/"`), every non-root canonical path is a strict descendant,
    /// so `f` receives `(Bound::Excluded("/"), Bound::Unbounded)`.
    pub(crate) fn with_strict_descendant_bounds<R>(
        &self,
        f: impl FnOnce(std::ops::Bound<&str>, std::ops::Bound<&str>) -> R,
    ) -> R {
        if self.is_root() {
            return f(std::ops::Bound::Excluded("/"), std::ops::Bound::Unbounded);
        }
        let s = self.as_str();
        const STACK_CAP: usize = 256;
        if s.len() < STACK_CAP {
            let mut lo = [0u8; STACK_CAP];
            let mut hi = [0u8; STACK_CAP];
            let n = s.len();
            lo[..n].copy_from_slice(s.as_bytes());
            lo[n] = b'/';
            hi[..n].copy_from_slice(s.as_bytes());
            hi[n] = b'0';
            let lo_str = std::str::from_utf8(&lo[..=n]).expect("valid UTF-8 + ASCII '/'");
            let hi_str = std::str::from_utf8(&hi[..=n]).expect("valid UTF-8 + ASCII '0'");
            f(
                std::ops::Bound::Included(lo_str),
                std::ops::Bound::Excluded(hi_str),
            )
        } else {
            let mut lo = String::with_capacity(s.len() + 1);
            lo.push_str(s);
            lo.push('/');
            let mut hi = String::with_capacity(s.len() + 1);
            hi.push_str(s);
            hi.push('0');
            f(
                std::ops::Bound::Included(lo.as_str()),
                std::ops::Bound::Excluded(hi.as_str()),
            )
        }
    }

    /// True when the first component is a reserved sidecar name
    /// (`spec.md` §6). `/.arborsync-tmp/x` is reserved. `/src/.arborsync-tmp`
    /// is not.
    pub fn has_reserved_root_name(&self) -> bool {
        self.as_str()
            .trim_start_matches('/')
            .split('/')
            .next()
            .is_some_and(is_reserved_root_entry)
    }
}

impl Serialize for CanonicalPath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CanonicalPath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Normalized collection of non-overlapping subtree prefixes and exact paths
/// not already covered by any subtree prefix.
///
/// Inserting a broader prefix removes any subsumed narrower prefixes and exact
/// entries via bounded `BTreeSet` range scans, and inserting a prefix or exact
/// entry already covered by an existing subtree prefix is a no-op.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathScopes {
    subtrees: BTreeSet<CanonicalPath>,
    entries: BTreeSet<CanonicalPath>,
}

impl PathScopes {
    pub fn is_empty(&self) -> bool {
        self.subtrees.is_empty() && self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.subtrees.clear();
        self.entries.clear();
    }

    pub fn subtrees(&self) -> &BTreeSet<CanonicalPath> {
        &self.subtrees
    }

    pub fn entries(&self) -> &BTreeSet<CanonicalPath> {
        &self.entries
    }

    fn has_covering_subtree(&self, path: &CanonicalPath) -> bool {
        if self.subtrees.is_empty() {
            return false;
        }
        if self.subtrees.contains(path.as_str()) {
            return true;
        }
        if path.is_root() {
            return false;
        }
        if self.subtrees.contains("/") {
            return true;
        }
        let mut cur = path.as_str();
        while let Some((head, _)) = cur.rsplit_once('/') {
            if head.is_empty() {
                break;
            }
            if self.subtrees.contains(head) {
                return true;
            }
            cur = head;
        }
        false
    }

    /// Add a subtree prefix, ignoring prefixes already covered by an existing
    /// subtree/ancestor and removing any subsumed narrower prefixes or exact
    /// entries via bounded `BTreeSet` range scans.
    pub fn add_subtree(&mut self, prefix: CanonicalPath) {
        if self.has_covering_subtree(&prefix) {
            return;
        }
        if prefix.is_root() {
            self.subtrees.clear();
            self.entries.clear();
            self.subtrees.insert(prefix);
            return;
        }
        let subsumed_subtrees: Vec<CanonicalPath> = prefix.with_strict_descendant_bounds(|lo, hi| {
            self.subtrees.range::<str, _>((lo, hi)).cloned().collect()
        });
        for sub in subsumed_subtrees {
            self.subtrees.remove(&sub);
        }
        self.entries.remove(&prefix);
        let subsumed_entries: Vec<CanonicalPath> = prefix.with_strict_descendant_bounds(|lo, hi| {
            self.entries.range::<str, _>((lo, hi)).cloned().collect()
        });
        for entry in subsumed_entries {
            self.entries.remove(&entry);
        }
        self.subtrees.insert(prefix);
    }

    /// Add an exact entry path, ignoring paths already covered by a subtree
    /// prefix or already present.
    pub fn add_entry(&mut self, path: CanonicalPath) {
        if self.has_covering_subtree(&path) {
            return;
        }
        self.entries.insert(path);
    }

    /// Merge all subtrees and exact entries from `other` into `self`,
    /// preserving normalization.
    pub fn merge(&mut self, other: &Self) {
        for sub in &other.subtrees {
            self.add_subtree(sub.clone());
        }
        for entry in &other.entries {
            self.add_entry(entry.clone());
        }
    }

    pub fn covers_entry(&self, path: &CanonicalPath) -> bool {
        self.has_covering_subtree(path) || self.entries.contains(path)
    }

    pub fn covers_subtree(&self, prefix: &CanonicalPath) -> bool {
        self.has_covering_subtree(prefix)
    }

    /// True iff any subtree or exact entry in `self` is covered by `prefix`
    /// OR `prefix` (or an ancestor of `prefix`) is in `self.subtrees`.
    pub fn overlaps_subtree(&self, prefix: &CanonicalPath) -> bool {
        if self.is_empty() {
            return false;
        }
        if prefix.is_root() {
            return true;
        }
        if self.has_covering_subtree(prefix) || self.entries.contains(prefix.as_str()) {
            return true;
        }
        prefix.with_strict_descendant_bounds(|lo, hi| {
            self.subtrees.range::<str, _>((lo, hi)).next().is_some()
                || self.entries.range::<str, _>((lo, hi)).next().is_some()
        })
    }
}

/// One component of a path: not empty, no `/`, not `.` or `..`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryName(String);

impl EntryName {
    pub fn parse(value: &str) -> Result<Self, PathError> {
        if value.is_empty()
            || value == "."
            || value == ".."
            || value.contains('/')
            || value.contains('\0')
        {
            return Err(PathError::BadEntryName(value.into()));
        }
        Ok(Self(value.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for EntryName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EntryName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Reserved names are skipped only at the tree root being walked
/// (`spec.md` §6).
pub fn is_reserved_root_entry(name: &str) -> bool {
    name == RESERVED_TMP || name == RESERVED_CONFLICTS
}

pub fn local_to_canonical(
    local: &Path,
    central: &CanonicalPath,
    host_path: &Path,
) -> Result<CanonicalPath, PathError> {
    let relative = host_to_canonical(local, host_path)?;
    if relative.as_str() == "/" {
        return Ok(central.clone());
    }
    join_central(central, relative.as_str().trim_start_matches('/'))
}

/// Convert a host path under `root` (already canonicalized) to a logical
/// canonical path.
pub fn host_to_canonical(root: &Path, host_path: &Path) -> Result<CanonicalPath, PathError> {
    let root_str = root.to_str().ok_or(PathError::NotUtf8)?;
    let host_str = host_path.to_str().ok_or(PathError::NotUtf8)?;
    if !root.is_absolute() {
        return Err(PathError::NotAbsolute(root_str.into()));
    }
    if !host_path.is_absolute() {
        return Err(PathError::NotAbsolute(host_str.into()));
    }
    let rel = host_path
        .strip_prefix(root)
        .map_err(|_| PathError::EscapesRoot)?;
    if rel.as_os_str().is_empty() {
        return Ok(CanonicalPath::root());
    }
    let rel_str = rel.to_str().ok_or(PathError::NotUtf8)?;
    let mut canonical = String::with_capacity(1 + rel_str.len());
    canonical.push('/');
    canonical.push_str(rel_str);
    Ok(CanonicalPath(normalize_canonical(&canonical)?))
}

/// The inverse of [`host_to_canonical`]: `central_root` plus the canonical
/// path's components. `/` is the root itself.
pub fn canonical_to_host(central_root: &Path, path: &CanonicalPath) -> PathBuf {
    let relative = path.as_str().trim_start_matches('/');
    if relative.is_empty() {
        return central_root.to_path_buf();
    }
    central_root.join(relative)
}

/// Join `root` and `path`, refusing the result when any existing ancestor
/// component is a symlink (in-tree symlinks are never followed, `spec.md` §1/§6).
/// Missing components stay lexical.
pub fn confine_host(root: &Path, path: &CanonicalPath) -> Result<PathBuf, PathError> {
    let relative = path.as_str().trim_start_matches('/');
    if relative.is_empty() {
        return Ok(root.to_path_buf());
    }
    let mut current = root.to_path_buf();
    let parts: Vec<&str> = relative
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for (i, part) in parts.iter().enumerate() {
        let next = current.join(part);
        if i + 1 == parts.len() {
            return Ok(next);
        }
        match fs::symlink_metadata(&next) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut host = next;
                for rest in &parts[i + 1..] {
                    host.push(rest);
                }
                return Ok(host);
            }
            Err(_) => return Err(PathError::EscapesRoot),
            Ok(meta) if meta.file_type().is_symlink() => return Err(PathError::EscapesRoot),
            Ok(_) => current = next,
        }
    }
    Ok(current)
}

pub fn strip_central(
    central: &CanonicalPath,
    path: &CanonicalPath,
) -> Result<CanonicalPath, PathError> {
    if !central.covers(path) {
        return Err(PathError::EscapesRoot);
    }
    if path == central {
        return Ok(CanonicalPath::root());
    }
    if central.as_str() == "/" {
        return Ok(path.clone());
    }
    CanonicalPath::parse(
        path.as_str()
            .strip_prefix(central.as_str())
            .expect("covers"),
    )
}

pub fn join_central(central: &CanonicalPath, relative: &str) -> Result<CanonicalPath, PathError> {
    if relative.is_empty() {
        return Ok(central.clone());
    }
    let relative = relative.trim_start_matches('/');
    let joined = if central.as_str() == "/" {
        format!("/{relative}")
    } else {
        format!("{}/{relative}", central.as_str())
    };
    Ok(CanonicalPath(normalize_canonical(&joined)?))
}

fn normalize_canonical(path: &str) -> Result<String, PathError> {
    if path.contains('\0') {
        return Err(PathError::NullByte);
    }
    if !path.starts_with('/') {
        return Err(PathError::NotAbsolute(path.into()));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err(PathError::DotComponent(path.into()));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Ok("/".into());
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Resolve `path` by canonicalizing its deepest existing ancestor and rejoining
/// any non-existent trailing components. This catches symlinked parents such as
/// macOS `/tmp` -> `/private/tmp` even when the target directory does not yet exist.
pub fn resolve_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    let mut existing = if path.is_relative() {
        std::env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut canon) => {
                for comp in tail.into_iter().rev() {
                    canon.push(comp);
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
                    return Err(err);
                };
                tail.push(name);
                let Some(parent) = existing.parent() else {
                    return Err(err);
                };
                existing = parent.to_path_buf();
            }
            Err(err) => return Err(err),
        }
    }
}

/// Two absolute paths overlap iff they are equal or one is a parent of the
/// other after canonicalization (`spec.md` §3). `/opt/a` and `/opt/a/b`
/// overlap; `/opt/a` and `/opt/ab` do not.
pub fn local_paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// `{checkout_local}/.arborsync-conflicts/{canonical-relative}--{content_hash_hex[0..16]}`
/// (`spec.md` §8). If appending `--{hex16}` would exceed `NAME_MAX` (255 bytes)
/// for the final filename component, the stem is truncated on a UTF-8 char boundary.
pub fn conflict_sidecar_path(
    checkout_local: &Path,
    canonical: &CanonicalPath,
    content_hash: &ContentHash,
) -> PathBuf {
    const NAME_MAX_BYTES: usize = 255;
    const SUFFIX_BYTES: usize = 2 + 16; // "--" + 16 hex chars
    const MAX_STEM_BYTES: usize = NAME_MAX_BYTES - SUFFIX_BYTES;

    let relative = canonical.as_str().trim_start_matches('/');
    let hex16 = hex_prefix(content_hash.as_bytes(), 16);
    let base = checkout_local.join(RESERVED_CONFLICTS);
    match relative.rsplit_once('/') {
        Some((dir, name)) => {
            let stem = truncate_utf8_bytes(name, MAX_STEM_BYTES);
            base.join(dir).join(format!("{stem}--{hex16}"))
        }
        None => {
            let stem = truncate_utf8_bytes(relative, MAX_STEM_BYTES);
            base.join(format!("{stem}--{hex16}"))
        }
    }
}

/// Build a deterministic, collision-free UTF-8 conflict sidecar path under
/// `{checkout_local}/.arborsync-conflicts/` for a descendant path below
/// `base_canonical` whose raw OS-byte segments may include non-UTF-8 filenames.
///
/// When `rel_segments` is empty or every segment is a valid UTF-8 [`EntryName`],
/// the resulting path matches [`conflict_sidecar_path`] identically. Any non-UTF-8
/// (or otherwise non-`EntryName`) segment is percent-hex-escaped and tagged with
/// `~raw-{blake3_hex[0..8]}` of its exact raw bytes, truncated to respect POSIX
/// `NAME_MAX` (255 bytes).
pub fn conflict_sidecar_path_raw(
    checkout_local: &Path,
    base_canonical: &CanonicalPath,
    rel_segments: &[&[u8]],
    content_hash: &ContentHash,
) -> PathBuf {
    const NAME_MAX_BYTES: usize = 255;
    const SUFFIX_BYTES: usize = 2 + 16; // "--" + 16 hex chars
    const MAX_STEM_BYTES: usize = NAME_MAX_BYTES - SUFFIX_BYTES;

    if rel_segments.is_empty() {
        return conflict_sidecar_path(checkout_local, base_canonical, content_hash);
    }

    let hex16 = hex_prefix(content_hash.as_bytes(), 16);
    let mut out = checkout_local.join(RESERVED_CONFLICTS);
    let base_rel = base_canonical.as_str().trim_start_matches('/');
    if !base_rel.is_empty() {
        out.push(base_rel);
    }
    let last_idx = rel_segments.len() - 1;
    for (idx, raw) in rel_segments.iter().enumerate() {
        if idx == last_idx {
            let stem = sanitize_raw_segment(raw, MAX_STEM_BYTES);
            out.push(format!("{stem}--{hex16}"));
        } else {
            out.push(sanitize_raw_segment(raw, NAME_MAX_BYTES));
        }
    }
    out
}

fn sanitize_raw_segment(raw: &[u8], max_bytes: usize) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        if EntryName::parse(s).is_ok() {
            return truncate_utf8_bytes(s, max_bytes).to_string();
        }
    }
    let tag = format!("~raw-{}", hex_prefix(blake3::hash(raw).as_bytes(), 8));
    let escaped = escape_raw_bytes(raw);
    let stem = truncate_utf8_bytes(&escaped, max_bytes.saturating_sub(tag.len()));
    format!("{stem}{tag}")
}

fn escape_raw_bytes(mut bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let push_valid = |out: &mut String, valid: &str| {
        for ch in valid.chars() {
            match ch {
                '%' | '/' | '\0' => {
                    let b = ch as u8;
                    out.push('%');
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
                _ => out.push(ch),
            }
        }
    };
    let mut out = String::with_capacity(bytes.len() * 2);
    while !bytes.is_empty() {
        match std::str::from_utf8(bytes) {
            Ok(valid) => {
                push_valid(&mut out, valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    let valid = std::str::from_utf8(&bytes[..valid_len]).expect("valid_up_to");
                    push_valid(&mut out, valid);
                }
                let bad_len = err.error_len().unwrap_or(bytes.len() - valid_len);
                for &b in &bytes[valid_len..valid_len + bad_len] {
                    out.push('%');
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
                bytes = &bytes[valid_len + bad_len..];
            }
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn hex_prefix(bytes: &[u8], hex_chars: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(hex_chars);
    for &b in bytes {
        if out.len() == hex_chars {
            break;
        }
        out.push(HEX[(b >> 4) as usize] as char);
        if out.len() == hex_chars {
            break;
        }
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod stored {
    use super::*;

    #[test]
    fn from_stored_matches_parse_for_a_canonical_path() {
        assert_eq!(
            CanonicalPath::from_stored("/src/foo.rs"),
            CanonicalPath::parse("/src/foo.rs").unwrap()
        );
        assert_eq!(CanonicalPath::from_stored("/"), CanonicalPath::root());
    }

    #[test]
    fn conflict_sidecar_path_raw_handles_utf8_and_non_utf8_segments() {
        let root = Path::new("/tmp/checkout");
        let base = CanonicalPath::parse("/src/d").unwrap();
        let hash = ContentHash::from_bytes([0xAB; 32]);

        // Pure UTF-8 segments match `conflict_sidecar_path` identically.
        assert_eq!(
            conflict_sidecar_path_raw(root, &base, &[b"sub", b"note.txt"], &hash),
            conflict_sidecar_path(root, &CanonicalPath::parse("/src/d/sub/note.txt").unwrap(), &hash)
        );
        assert_eq!(
            conflict_sidecar_path_raw(root, &base, &[], &hash),
            conflict_sidecar_path(root, &base, &hash)
        );

        // Non-UTF-8 leaf segment (`bad\xff`) is deterministic, valid UTF-8, under `.arborsync-conflicts/`,
        // and does not collide with literal UTF-8 `bad%ff`.
        let raw_path = conflict_sidecar_path_raw(root, &base, &[b"bad\xff"], &hash);
        let utf8_path = conflict_sidecar_path_raw(root, &base, &[b"bad%ff"], &hash);
        assert!(raw_path.starts_with(root.join(RESERVED_CONFLICTS).join("src/d")));
        let raw_name = raw_path.file_name().unwrap().to_str().unwrap();
        assert!(raw_name.starts_with("bad%ff~raw-"), "got {raw_name}");
        assert!(raw_name.ends_with("--abababababababab"), "got {raw_name}");
        assert!(raw_name.len() <= 255);
        assert_ne!(raw_path, utf8_path);

        // Nested non-UTF-8 directory + non-UTF-8 file.
        let nested = conflict_sidecar_path_raw(root, &base, &[b"dir\xfe", b"bad\xff"], &hash);
        assert!(nested.starts_with(root.join(RESERVED_CONFLICTS).join("src/d")));
        let parent_name = nested.parent().unwrap().file_name().unwrap().to_str().unwrap();
        assert!(parent_name.starts_with("dir%fe~raw-"), "got {parent_name}");
        assert!(parent_name.len() <= 255);
        let leaf_name = nested.file_name().unwrap().to_str().unwrap();
        assert!(leaf_name.starts_with("bad%ff~raw-"), "got {leaf_name}");
        assert!(leaf_name.len() <= 255);

        // Very long non-UTF-8 names still respect NAME_MAX (255 bytes) and stay distinct.
        let mut long_a = vec![b'a'; 240];
        long_a.push(0xff);
        let mut long_b = vec![b'a'; 240];
        long_b.push(0xfe);
        let path_a = conflict_sidecar_path_raw(root, &base, &[&long_a], &hash);
        let path_b = conflict_sidecar_path_raw(root, &base, &[&long_b], &hash);
        assert!(path_a.file_name().unwrap().to_str().unwrap().len() <= 255);
        assert!(path_b.file_name().unwrap().to_str().unwrap().len() <= 255);
        assert_ne!(path_a, path_b);
    }

    #[test]
    fn path_scopes_subsumption_overlap_and_exact_dedup() {
        let p = |raw: &str| CanonicalPath::parse(raw).unwrap();

        let mut scopes = PathScopes::default();
        assert!(scopes.is_empty());
        assert!(!scopes.overlaps_subtree(&CanonicalPath::root()));
        assert!(!scopes.overlaps_subtree(&p("/src")));

        // Exact entry deduplication & sibling boundaries around '/' vs '-', '.', '2'.
        scopes.add_entry(p("/src/a/f1"));
        scopes.add_entry(p("/src/a/f1"));
        scopes.add_entry(p("/src/a/sub/f2"));
        scopes.add_entry(p("/src/a"));
        scopes.add_entry(p("/src/other"));
        scopes.add_entry(p("/src-dash/f"));
        scopes.add_entry(p("/src.dot/f"));
        scopes.add_entry(p("/src2/f"));

        // Exact entry `/src/a` overlaps `/src` and `/src/a`, NOT `/src/a/sub` (exact is not subtree),
        // and `/src/a/sub/f2` DOES overlap `/src/a/sub`.
        assert!(scopes.overlaps_subtree(&p("/src")));
        assert!(scopes.overlaps_subtree(&p("/src/a")));
        assert!(scopes.overlaps_subtree(&p("/src/a/sub")));
        assert!(!scopes.overlaps_subtree(&p("/src/other/child")));
        assert!(scopes.overlaps_subtree(&p("/src/other")));
        assert!(!scopes.overlaps_subtree(&p("/src3")));

        // Adding a narrower subtree subsumes covered exact entries and narrower subtrees.
        scopes.add_subtree(p("/src/a/sub"));
        scopes.add_subtree(p("/src/a/sub/deep"));
        scopes.add_subtree(p("/src/a/sub"));
        scopes.add_subtree(p("/src2/sub"));
        assert!(scopes.subtrees().contains(&p("/src/a/sub")));
        assert!(!scopes.subtrees().contains(&p("/src/a/sub/deep")));
        assert!(!scopes.entries().contains(&p("/src/a/sub/f2")));

        // Broader subtree `/src/a` subsumes `/src/a/sub` and exact `/src/a`, `/src/a/f1`,
        // leaving siblings untouched.
        scopes.add_subtree(p("/src/a"));
        assert_eq!(
            scopes.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src/a"), p("/src2/sub")]
        );
        assert_eq!(
            scopes.entries().iter().cloned().collect::<Vec<_>>(),
            vec![
                p("/src-dash/f"),
                p("/src.dot/f"),
                p("/src/other"),
                p("/src2/f"),
            ]
        );

        // Descendant entry/subtree under `/src/a` is ignored.
        scopes.add_entry(p("/src/a/nested/file"));
        scopes.add_subtree(p("/src/a/nested"));
        assert_eq!(scopes.subtrees().len(), 2);
        assert_eq!(scopes.entries().len(), 4);

        // `covers_entry` / `covers_subtree` / `overlaps_subtree` with sibling boundary `/src` vs `/src2`.
        let mut src_only = PathScopes::default();
        src_only.add_subtree(p("/src"));
        assert!(src_only.covers_subtree(&p("/src")));
        assert!(src_only.covers_subtree(&p("/src/a")));
        assert!(src_only.covers_entry(&p("/src/a/b")));
        assert!(src_only.overlaps_subtree(&CanonicalPath::root()));
        assert!(src_only.overlaps_subtree(&p("/src")));
        assert!(src_only.overlaps_subtree(&p("/src/deep")));
        assert!(!src_only.covers_subtree(&p("/src2")));
        assert!(!src_only.covers_entry(&p("/src2/f")));
        assert!(!src_only.overlaps_subtree(&p("/src2")));
        assert!(!src_only.overlaps_subtree(&p("/src-dash")));
        assert!(!src_only.overlaps_subtree(&p("/src.dot")));

        // Merge combines two scopes and preserves normalization.
        let mut merged = scopes.clone();
        merged.merge(&src_only);
        assert_eq!(
            merged.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src"), p("/src2/sub")]
        );
        assert_eq!(
            merged.entries().iter().cloned().collect::<Vec<_>>(),
            vec![p("/src-dash/f"), p("/src.dot/f"), p("/src2/f")]
        );

        // Exact-only overlap checks: exact `/a/b` overlaps `/a` and `/a/b`, NOT `/a/b/c` or `/a/b2`.
        let mut exact_only = PathScopes::default();
        exact_only.add_entry(p("/a/b"));
        assert!(exact_only.overlaps_subtree(&CanonicalPath::root()));
        assert!(exact_only.overlaps_subtree(&p("/a")));
        assert!(exact_only.overlaps_subtree(&p("/a/b")));
        assert!(!exact_only.overlaps_subtree(&p("/a/b/c")));
        assert!(!exact_only.overlaps_subtree(&p("/a/b2")));
        assert!(!exact_only.overlaps_subtree(&p("/a2")));

        // Root `/` subsumes everything; `clear` empties both sets.
        merged.add_subtree(CanonicalPath::root());
        assert_eq!(
            merged.subtrees().iter().cloned().collect::<Vec<_>>(),
            vec![CanonicalPath::root()]
        );
        assert!(merged.entries().is_empty());
        assert!(merged.covers_subtree(&p("/anything")));
        assert!(merged.overlaps_subtree(&p("/anything")));

        merged.clear();
        assert!(merged.is_empty());
        assert!(!merged.overlaps_subtree(&CanonicalPath::root()));
    }
}
