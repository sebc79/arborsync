use std::borrow::Cow;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash::ContentHash;
pub use crate::unicode::{fold_case_nfc, normalize_nfc};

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
        let normalized = normalize_nfc(value);
        if normalized.as_ref() != value {
            return Err(PathError::NonCanonical {
                value: value.into(),
                normalized: normalized.into_owned(),
            });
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("path is outside the bound root")]
pub struct EscapesRoot;

impl From<EscapesRoot> for PathError {
    fn from(_: EscapesRoot) -> Self {
        Self::EscapesRoot
    }
}

/// Host filesystem path resolved below a checkout root or `central_root`.
///
/// Only constructible via [`HostPath::resolve`] (or [`HostPath::resolve_in_checkout`]),
/// which refuses symlinked ancestors with [`EscapesRoot`] and preserves on-disk
/// NFC-equivalent spelling for non-ASCII components.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostPath(PathBuf);

impl HostPath {
    /// Resolve `relative` under `root`, refusing any symlinked ancestor component
    /// with [`EscapesRoot`] and preserving the actual on-disk spelling of any
    /// existing non-ASCII component whose NFC form matches.
    pub fn resolve(root: &Path, relative: &CanonicalPath) -> Result<Self, EscapesRoot> {
        let rel = relative.as_str().trim_start_matches('/');
        if rel.is_empty() {
            return Ok(Self(root.to_path_buf()));
        }
        let mut current = root.to_path_buf();
        let mut dir_exists = true;
        let mut parts = rel.split('/').filter(|p| !p.is_empty()).peekable();
        while let Some(part) = parts.next() {
            let next = if dir_exists && !part.is_ascii() {
                match find_nfc_matching_entry(&current, part) {
                    Some(os_name) => current.join(os_name),
                    None => current.join(part),
                }
            } else {
                current.join(part)
            };
            if parts.peek().is_none() {
                return Ok(Self(next));
            }
            if !dir_exists {
                current = next;
                continue;
            }
            match fs::symlink_metadata(&next) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    dir_exists = false;
                    current = next;
                }
                Err(_) => return Err(EscapesRoot),
                Ok(meta) if meta.file_type().is_symlink() => return Err(EscapesRoot),
                Ok(meta) => {
                    dir_exists = meta.is_dir();
                    current = next;
                }
            }
        }
        Ok(Self(current))
    }

    /// Resolve a central canonical `path` inside a checkout rooted at `(local_root, central_prefix)`.
    pub fn resolve_in_checkout(
        local_root: &Path,
        central_prefix: &CanonicalPath,
        path: &CanonicalPath,
    ) -> Result<Self, EscapesRoot> {
        let relative = strip_central(central_prefix, path).map_err(|_| EscapesRoot)?;
        Self::resolve(local_root, &relative)
    }

    /// Read direct single-component children of this verified directory without
    /// following a symlink at `self`.
    pub(crate) fn read_dir(&self) -> io::Result<Vec<(std::ffi::OsString, Self)>> {
        if fs::symlink_metadata(&self.0)?.file_type().is_symlink() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            let raw = entry?.file_name();
            let child = Self(self.0.join(&raw));
            out.push((raw, child));
        }
        Ok(out)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl AsRef<Path> for HostPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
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
    let mut parts: Vec<Cow<'_, str>> = Vec::new();
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err(PathError::DotComponent(path.into()));
        }
        parts.push(normalize_nfc(part));
    }
    if parts.is_empty() {
        return Ok("/".into());
    }
    let mut out = String::with_capacity(path.len());
    for part in parts {
        out.push('/');
        out.push_str(&part);
    }
    Ok(out)
}

/// Two prefixes overlap when either covers the other.
pub fn prefixes_overlap(a: &CanonicalPath, b: &CanonicalPath) -> bool {
    a.covers(b) || b.covers(a)
}

/// Detect whether the filesystem containing `path` is case-insensitive.
///
/// On macOS, calls `pathconf(_PC_CASE_SENSITIVE)` on the deepest existing
/// ancestor of `path` (0 = case-insensitive, 1 = case-sensitive, -1 = fallback
/// to `false`). On non-macOS platforms, defaults to `false`.
pub fn is_case_insensitive_path(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let mut probe = path;
        while !probe.exists() {
            match probe.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
                _ => break,
            }
        }
        let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) else {
            return false;
        };
        let res = unsafe { libc::pathconf(c_path.as_ptr(), libc::_PC_CASE_SENSITIVE) };
        res == 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn find_nfc_matching_entry(dir: &Path, nfc_target: &str) -> Option<std::ffi::OsString> {
    let rd = fs::read_dir(dir).ok()?;
    for entry in rd.flatten() {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if normalize_nfc(name).as_ref() == nfc_target {
            return Some(os_name);
        }
    }
    None
}

/// Check whether creating or installing `relative` under `root` would collide
/// with an existing on-disk entry that has a different exact NFC spelling but
/// the same case-folded NFC form (e.g. `README` vs `readme`).
///
/// Returns `Ok(Some(existing_name))` on collision, `Ok(None)` otherwise.
pub fn find_on_disk_case_collision(
    root: &Path,
    relative: &CanonicalPath,
) -> io::Result<Option<String>> {
    let rel = relative.as_str().trim_start_matches('/');
    if rel.is_empty() {
        return Ok(None);
    }
    let mut current = root.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        let rd = match fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotADirectory => return Ok(None),
            Err(err) => return Err(err),
        };
        let folded_target = fold_case_nfc(part);
        let mut exact_match: Option<std::ffi::OsString> = None;
        let mut collision: Option<String> = None;
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            let nfc_name = normalize_nfc(name);
            if nfc_name.as_ref() == part {
                if entry.file_type().is_ok_and(|ft| ft.is_symlink()) {
                    return Ok(None);
                }
                exact_match = Some(os_name);
                break;
            }
            if collision.is_none() && fold_case_nfc(nfc_name.as_ref()) == folded_target {
                collision = Some(name.to_owned());
            }
        }
        if let Some(matched) = exact_match {
            current.push(matched);
        } else if let Some(existing) = collision {
            return Ok(Some(existing));
        } else {
            return Ok(None);
        }
    }
    Ok(None)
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

/// Normalize a host path against `cwd` (defaulting to current dir), collapsing
/// `.`/`..` and canonicalizing its parent while preserving a leaf symlink name.
pub fn normalize_host_path(path: &Path, cwd: Option<&Path>) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match cwd { Some(d) => d.join(path), None => std::env::current_dir()?.join(path) }
    };
    let mut lexical = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => { lexical.pop(); }
            other => lexical.push(other.as_os_str()),
        }
    }
    let (Some(parent), Some(name)) = (lexical.parent(), lexical.file_name()) else {
        return Ok(lexical);
    };
    Ok(resolve_existing_ancestor(parent).unwrap_or_else(|_| parent.to_path_buf()).join(name))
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
}
