use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use filetime::FileTime;

use crate::hash::ContentHash;
use crate::meta::{EntryKind, FileMetadata, hash_bytes, hash_file};
use crate::path::{CanonicalPath, RESERVED_TMP, confine_host, is_reserved_root_entry};
use crate::protocol::{BulkEncoding, BulkHeader};

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("staged bytes do not hash to the announced content hash")]
    ContentMismatch,
    #[error("path leaves the checkout root")]
    EscapesRoot,
}

fn host_in_root(root: &Path, path: &CanonicalPath) -> Result<PathBuf, ApplyError> {
    confine_host(root, path).map_err(|_| ApplyError::EscapesRoot)
}

fn at(path: &Path) -> impl Fn(io::Error) -> ApplyError + '_ {
    move |source| ApplyError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Work that can run without the state mutex: stream or patch into tmp, then BLAKE3.
pub enum ApplyBulkPlan<K, R> {
    Done(R),
    Reconstruct(ApplyBulkJob<K>),
}

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub struct ApplyBulkJob<K> {
    key: K,
    path: CanonicalPath,
    encoding: BulkEncoding,
    stage_root: PathBuf,
    /// Streamed copy of the live basis for a delta. Not the file bytes.
    basis_tmp: Option<TempFile>,
    want_hash: ContentHash,
}

pub enum ApplyBulkOutcome<K> {
    Ready {
        key: K,
        verified: VerifiedContent,
        want_hash: ContentHash,
    },
    Failed {
        key: K,
        path: CanonicalPath,
    },
}

impl<K> ApplyBulkJob<K> {
    pub(crate) fn prepare(
        key: K,
        header: &BulkHeader,
        stage_root: PathBuf,
        host: &Path,
        kind_changed: bool,
    ) -> Result<Self, ApplyError> {
        let basis_tmp = if header.encoding == BulkEncoding::Whole || kind_changed {
            None
        } else {
            snapshot_basis(host, &stage_root)?.map(TempFile)
        };
        Ok(Self {
            key,
            path: header.path.clone(),
            encoding: header.encoding,
            stage_root,
            basis_tmp,
            want_hash: header.want_hash,
        })
    }

    pub fn is_delta(&self) -> bool {
        self.encoding == BulkEncoding::Delta
    }

    pub fn open_stage(&self) -> Result<BulkStage, ApplyError> {
        BulkStage::create(&self.stage_root)
    }

    pub fn complete_whole(self, stage: BulkStage) -> ApplyBulkOutcome<K> {
        let want = self.want_hash;
        self.outcome_from(stage.finish(want))
    }

    pub fn complete_delta(self, body: Vec<u8>) -> ApplyBulkOutcome<K> {
        let staged = stage_delta(
            &self.stage_root,
            self.basis_tmp.as_ref().map(|t| t.0.as_path()),
            &body,
            self.want_hash,
        );
        self.outcome_from(staged)
    }

    pub(crate) fn run_slice(self, body: &[u8]) -> Result<ApplyBulkOutcome<K>, ApplyError> {
        if self.is_delta() {
            Ok(self.complete_delta(body.to_vec()))
        } else {
            let mut stage = self.open_stage()?;
            stage.write_all(body).map_err(at(stage.path()))?;
            Ok(self.complete_whole(stage))
        }
    }

    fn outcome_from(self, staged: Result<VerifiedContent, ApplyError>) -> ApplyBulkOutcome<K> {
        let want_hash = self.want_hash;
        match staged {
            Ok(verified) => ApplyBulkOutcome::Ready {
                key: self.key,
                verified,
                want_hash,
            },
            Err(_) => ApplyBulkOutcome::Failed {
                key: self.key,
                path: self.path,
            },
        }
    }
}

/// Whole-file (or symlink target) bytes for an accepted CAS.
pub trait ContentHook {
    fn fetch(&mut self, want: ContentHash) -> ContentBytes;
}

pub enum ContentBytes {
    Whole(Vec<u8>),
    /// Reply with `SignatureRequest` and write nothing.
    AskSender,
}

#[derive(Default)]
pub struct MemoryContent {
    bodies: HashMap<ContentHash, Vec<u8>>,
}

impl MemoryContent {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn offer(&mut self, hash: ContentHash, bytes: Vec<u8>) {
        self.bodies.insert(hash, bytes);
    }
}

impl ContentHook for MemoryContent {
    fn fetch(&mut self, want: ContentHash) -> ContentBytes {
        match self.bodies.get(&want) {
            Some(bytes) => ContentBytes::Whole(bytes.clone()),
            None => ContentBytes::AskSender,
        }
    }
}

pub struct WholeFileLater;

impl ContentHook for WholeFileLater {
    fn fetch(&mut self, _want: ContentHash) -> ContentBytes {
        ContentBytes::AskSender
    }
}

/// Bytes whose BLAKE3 matched the announced hash. Only [`BulkStage::finish`]
/// produces one, so unhashed bytes cannot reach the live tree.
#[must_use]
pub struct VerifiedContent {
    tmp: PathBuf,
}

/// Chunk writer for `{root}/.arborsync-tmp`. Drop removes the file unless
/// [`BulkStage::finish`] or [`BulkStage::publish_copied`] consumes it.
pub struct BulkStage {
    tmp: PathBuf,
    file: Option<File>,
    finished: bool,
}

impl Write for BulkStage {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file is closed"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file is closed"))?
            .flush()
    }
}

impl Drop for BulkStage {
    fn drop(&mut self) {
        self.file.take();
        if !self.finished {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

impl BulkStage {
    pub fn create(root: &Path) -> Result<Self, ApplyError> {
        let tmp = tmp_path(root)?;
        let file = File::create(&tmp).map_err(at(&tmp))?;
        Ok(Self {
            tmp,
            file: Some(file),
            finished: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.tmp
    }

    fn sync(&mut self) -> Result<(), ApplyError> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(at(&self.tmp))?;
        }
        Ok(())
    }

    pub fn finish(mut self, want: ContentHash) -> Result<VerifiedContent, ApplyError> {
        self.sync()?;
        if hash_file(&self.tmp).map_err(at(&self.tmp))? != want {
            return Err(ApplyError::ContentMismatch);
        }
        self.finished = true;
        Ok(VerifiedContent {
            tmp: self.tmp.clone(),
        })
    }
}

impl Drop for VerifiedContent {
    fn drop(&mut self) {
        if !self.tmp.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

impl VerifiedContent {
    pub fn read_bytes(&self) -> Result<Vec<u8>, ApplyError> {
        fs::read(&self.tmp).map_err(at(&self.tmp))
    }

    /// The rename is the publish point.
    pub fn publish(mut self, target: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
        publish_tmp_file(&self.tmp, target, meta)?;
        self.tmp.clear();
        Ok(())
    }
}

fn publish_tmp_file(tmp: &Path, target: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    if let Some(parent) = target.parent() {
        create_dir_all_with_mode(parent, 0o755)?;
    }
    fs::set_permissions(tmp, Permissions::from_mode(meta.mode & 0o7777)).map_err(at(tmp))?;
    filetime::set_file_mtime(tmp, file_time(meta.mtime_ns)).map_err(at(tmp))?;
    fs::rename(tmp, target).map_err(at(target))
}

/// Stage a copy of `source_host` into `.arborsync-tmp` and atomically publish it at `target`.
pub(crate) fn copy_file_live(
    root: &Path,
    source_host: &Path,
    target: &Path,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let mut src = File::open(source_host).map_err(at(source_host))?;
    let mut stage = BulkStage::create(root)?;
    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
    stage.sync()?;
    publish_tmp_file(&stage.tmp, target, meta)?;
    stage.finished = true;
    Ok(())
}

/// Stage a symlink in `.arborsync-tmp` and atomically publish it at `target`.
pub(crate) fn stage_symlink_target(
    root: &Path,
    link_target: &OsStr,
    target: &Path,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let tmp = tmp_path(root)?;
    std::os::unix::fs::symlink(link_target, &tmp).map_err(at(&tmp))?;
    let mtime = file_time(meta.mtime_ns);
    if let Err(err) = filetime::set_symlink_file_times(&tmp, mtime, mtime) {
        let _ = fs::remove_file(&tmp);
        return Err(at(&tmp)(err));
    }
    if let Some(parent) = target.parent() {
        if let Err(err) = create_dir_all_with_mode(parent, 0o755) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(at(target)(err));
    }
    Ok(())
}

/// Copy a regular file into `.arborsync-tmp` with a small buffer, so a delta
/// basis is not held in RAM. `None` when the path is missing or not a file.
pub fn snapshot_basis(host: &Path, stage_root: &Path) -> Result<Option<PathBuf>, ApplyError> {
    match fs::symlink_metadata(host) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(at(host)(err)),
        Ok(md) if !md.file_type().is_file() => return Ok(None),
        Ok(_) => {}
    }
    let mut src = File::open(host).map_err(at(host))?;
    let mut stage = BulkStage::create(stage_root)?;
    io::copy(&mut src, &mut stage).map_err(at(stage.path()))?;
    stage.sync()?;
    stage.finished = true;
    Ok(Some(stage.tmp.clone()))
}

pub fn stage_delta(
    stage_root: &Path,
    basis: Option<&Path>,
    delta: &[u8],
    want: ContentHash,
) -> Result<VerifiedContent, ApplyError> {
    let mut stage = BulkStage::create(stage_root)?;
    let basis_file = basis.map(|p| File::open(p).map_err(at(p))).transpose()?;
    crate::transfer::patch_into(basis_file, delta, &mut stage).map_err(|err| ApplyError::Io {
        path: stage.path().to_path_buf(),
        source: io::Error::other(err.to_string()),
    })?;
    stage.finish(want)
}

enum LiveBytes<'a> {
    Slice(&'a [u8]),
    Verified(VerifiedContent),
}

fn install_live(
    root: &Path,
    path: &CanonicalPath,
    new: &FileMetadata,
    previous: Option<&FileMetadata>,
    bytes: LiveBytes<'_>,
) -> Result<(), ApplyError> {
    if previous.is_some_and(|prev| prev.kind != new.kind) {
        remove_live(root, path)?;
    }
    match (new.kind, bytes) {
        (EntryKind::Dir, _) => mkdir_live(root, path, new),
        (EntryKind::File, LiveBytes::Slice(body)) => atomic_put(root, path, new, body),
        (EntryKind::File, LiveBytes::Verified(verified)) => {
            let target = host_in_root(root, path)?;
            verified.publish(&target, new)
        }
        (EntryKind::Symlink, LiveBytes::Slice(body)) => atomic_symlink(root, path, new, body),
        (EntryKind::Symlink, LiveBytes::Verified(verified)) => {
            let body = verified.read_bytes()?;
            drop(verified);
            atomic_symlink(root, path, new, &body)
        }
    }
}

pub fn install_verified(
    root: &Path,
    path: &CanonicalPath,
    new: &FileMetadata,
    previous: Option<&FileMetadata>,
    verified: VerifiedContent,
) -> Result<(), ApplyError> {
    install_live(root, path, new, previous, LiveBytes::Verified(verified))
}

pub fn replace_live(
    root: &Path,
    path: &CanonicalPath,
    new: &FileMetadata,
    body: &[u8],
    previous: Option<&FileMetadata>,
) -> Result<(), ApplyError> {
    install_live(root, path, new, previous, LiveBytes::Slice(body))
}

/// True when the live file or symlink target hashes to `want`, without
/// reading a regular file into one buffer.
pub fn content_matches(host: &Path, want: ContentHash) -> io::Result<bool> {
    match fs::symlink_metadata(host) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
        Ok(md) if md.file_type().is_symlink() => {
            Ok(hash_bytes(fs::read_link(host)?.as_os_str().as_bytes()) == want)
        }
        Ok(md) if md.file_type().is_file() => Ok(hash_file(host)? == want),
        Ok(_) => Ok(false),
    }
}

pub fn atomic_put(
    central_root: &Path,
    path: &CanonicalPath,
    meta: &FileMetadata,
    bytes: &[u8],
) -> Result<(), ApplyError> {
    let target = host_in_root(central_root, path)?;
    let mut stage = BulkStage::create(central_root)?;
    stage.write_all(bytes).map_err(at(stage.path()))?;
    stage.finish(meta.content_hash)?.publish(&target, meta)
}

pub fn atomic_symlink(
    central_root: &Path,
    path: &CanonicalPath,
    meta: &FileMetadata,
    target_bytes: &[u8],
) -> Result<(), ApplyError> {
    if hash_bytes(target_bytes) != meta.content_hash {
        return Err(ApplyError::ContentMismatch);
    }
    let link = host_in_root(central_root, path)?;
    stage_symlink_target(central_root, OsStr::from_bytes(target_bytes), &link, meta)
}

pub fn mkdir_live(
    central_root: &Path,
    path: &CanonicalPath,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let dir = host_in_root(central_root, path)?;
    create_dir_all_with_mode(&dir, meta.mode & 0o7777)?;
    apply_mode_and_mtime(&dir, meta)
}

/// Create `dir` and any missing parents, then set `mode` on each directory
/// this call created so umask does not win over an announced mode.
fn create_dir_all_with_mode(dir: &Path, mode: u32) -> Result<(), ApplyError> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(parent) if parent != cur => cur = parent.to_path_buf(),
                    _ => break,
                }
            }
            Err(err) => return Err(at(&cur)(err)),
        }
    }
    fs::create_dir_all(dir).map_err(at(dir))?;
    for created in missing.iter().rev() {
        fs::set_permissions(created, Permissions::from_mode(mode)).map_err(at(created))?;
    }
    Ok(())
}

pub fn rename_live(
    root: &Path,
    from: &CanonicalPath,
    to: &CanonicalPath,
    meta: &FileMetadata,
) -> Result<(), ApplyError> {
    let from_host = host_in_root(root, from)?;
    let to_host = host_in_root(root, to)?;
    if let Some(parent) = to_host.parent() {
        create_dir_all_with_mode(parent, 0o755)?;
    }
    fs::rename(&from_host, &to_host).map_err(at(&to_host))?;
    match meta.kind {
        EntryKind::Symlink => {
            let mtime = file_time(meta.mtime_ns);
            filetime::set_symlink_file_times(&to_host, mtime, mtime).map_err(at(&to_host))
        }
        EntryKind::File | EntryKind::Dir => apply_mode_and_mtime(&to_host, meta),
    }
}

pub fn remove_live(central_root: &Path, path: &CanonicalPath) -> Result<(), ApplyError> {
    if path.as_str() == "/" {
        return remove_path_tree(central_root, true, false);
    }
    let host = host_in_root(central_root, path)?;
    remove_path_tree(&host, false, true)
}

fn remove_path_tree(path: &Path, skip_reserved: bool, remove_self: bool) -> Result<(), ApplyError> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(at(path)(err)),
        Ok(md) if !md.is_dir() => return fs::remove_file(path).map_err(at(path)),
        Ok(_) => {}
    }
    for entry in fs::read_dir(path).map_err(at(path))? {
        let entry = entry.map_err(at(path))?;
        if skip_reserved
            && entry
                .file_name()
                .to_str()
                .is_some_and(is_reserved_root_entry)
        {
            continue;
        }
        remove_path_tree(&entry.path(), false, true)?;
    }
    if remove_self {
        fs::remove_dir(path).map_err(at(path))?;
    }
    Ok(())
}

pub fn sidecar_if_content_differs(
    live: &Path,
    sidecar: &Path,
    previous: &FileMetadata,
    incoming: ContentHash,
) -> Result<(), ApplyError> {
    if previous.kind == EntryKind::Dir || previous.content_hash == incoming {
        return Ok(());
    }
    write_sidecar(live, sidecar, previous.kind)
}

pub fn write_sidecar(live: &Path, sidecar: &Path, kind: EntryKind) -> Result<(), ApplyError> {
    if kind == EntryKind::Dir {
        return Ok(());
    }
    let bytes = match kind {
        EntryKind::Symlink => fs::read_link(live)
            .map_err(at(live))?
            .as_os_str()
            .as_bytes()
            .to_vec(),
        _ => fs::read(live).map_err(at(live))?,
    };
    if let Some(parent) = sidecar.parent() {
        fs::create_dir_all(parent).map_err(at(parent))?;
    }
    fs::write(sidecar, bytes).map_err(at(sidecar))
}

pub fn try_read_file_or_link(host: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(host) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
        Ok(md) if md.file_type().is_symlink() => {
            Ok(Some(fs::read_link(host)?.as_os_str().as_bytes().to_vec()))
        }
        Ok(md) if md.file_type().is_file() => Ok(Some(fs::read(host)?)),
        Ok(_) => Ok(None),
    }
}

pub(crate) fn prepare_root(configured: &Path) -> Result<PathBuf, ApplyError> {
    fs::create_dir_all(configured).map_err(at(configured))?;
    let root = fs::canonicalize(configured).map_err(at(configured))?;
    wipe_tmp(&root)?;
    Ok(root)
}

pub fn wipe_tmp(central_root: &Path) -> Result<(), ApplyError> {
    let dir = central_root.join(RESERVED_TMP);
    match fs::remove_dir_all(&dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(at(&dir)(err)),
        Ok(()) => Ok(()),
    }
}

fn apply_mode_and_mtime(path: &Path, meta: &FileMetadata) -> Result<(), ApplyError> {
    for (what, res) in [
        (
            "mode",
            fs::set_permissions(path, Permissions::from_mode(meta.mode & 0o7777)),
        ),
        (
            "mtime",
            filetime::set_file_mtime(path, file_time(meta.mtime_ns)),
        ),
    ] {
        if let Err(err) = res {
            if err.kind() == io::ErrorKind::PermissionDenied {
                log::warn!("skipping {what} on {}: permission denied", path.display());
            } else {
                return Err(at(path)(err));
            }
        }
    }
    Ok(())
}

pub(crate) fn file_time(mtime_ns: i64) -> FileTime {
    FileTime::from_unix_time(
        mtime_ns.div_euclid(1_000_000_000),
        mtime_ns.rem_euclid(1_000_000_000) as u32,
    )
}

fn tmp_path(root: &Path) -> Result<PathBuf, ApplyError> {
    let dir = root.join(RESERVED_TMP);
    fs::create_dir_all(&dir).map_err(at(&dir))?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    Ok(dir.join(format!(
        "{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    fn with_umask<T>(mask: libc::mode_t, f: impl FnOnce() -> T) -> T {
        let old = unsafe { libc::umask(mask) };
        let out = f();
        unsafe { libc::umask(old) };
        out
    }

    #[test]
    fn atomic_put_does_not_write_through_a_symlink_that_leaves_the_root() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("escape")).unwrap();
        let bytes = b"pwned";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));
        let result = atomic_put(&root, &CanonicalPath::parse("/escape/pwned").unwrap(), &meta, bytes);
        assert!(!outside.join("pwned").exists(), "wrote outside the checkout root");
        assert!(matches!(result, Err(ApplyError::EscapesRoot)));
    }

    #[test]
    fn atomic_put_and_remove_do_not_follow_an_in_tree_symlink() {
        let base = tempfile::tempdir().unwrap();
        let root_raw = base.path().join("root");
        fs::create_dir_all(&root_raw).unwrap();
        let root = fs::canonicalize(&root_raw).unwrap();
        let real_dir = root.join("real");
        let conflicts = root.join(crate::path::RESERVED_CONFLICTS);
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&conflicts).unwrap();
        fs::write(real_dir.join("important.txt"), b"precious").unwrap();
        fs::write(conflicts.join("saved"), b"conflict").unwrap();
        symlink(&real_dir, root.join("alias")).unwrap();
        symlink(&conflicts, root.join("c_alias")).unwrap();

        let overwrite = b"clobbered";
        let meta = FileMetadata::file(overwrite.len() as u64, 0, 0o100644, hash_bytes(overwrite));
        assert!(matches!(
            atomic_put(&root, &CanonicalPath::parse("/alias/important.txt").unwrap(), &meta, overwrite),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            remove_live(&root, &CanonicalPath::parse("/alias/important.txt").unwrap()),
            Err(ApplyError::EscapesRoot)
        ));
        assert!(matches!(
            remove_live(&root, &CanonicalPath::parse("/c_alias/saved").unwrap()),
            Err(ApplyError::EscapesRoot)
        ));
        assert_eq!(fs::read(real_dir.join("important.txt")).unwrap(), b"precious");
        assert_eq!(fs::read(conflicts.join("saved")).unwrap(), b"conflict");

        remove_live(&root, &CanonicalPath::parse("/alias").unwrap()).unwrap();
        assert!(!root.join("alias").exists());
        assert_eq!(fs::read(real_dir.join("important.txt")).unwrap(), b"precious");
    }

    #[test]
    fn mkdir_live_uses_announced_mode_not_umask() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let meta = FileMetadata::directory(1_700_000_000_000, 0o40750);
        with_umask(0o077, || mkdir_live(&root, &CanonicalPath::parse("/nested/dir").unwrap(), &meta))
            .unwrap();
        assert_eq!(fs::symlink_metadata(root.join("nested/dir")).unwrap().mode() & 0o7777, 0o0750);
        assert_eq!(fs::symlink_metadata(root.join("nested")).unwrap().mode() & 0o7777, 0o0750);
    }

    #[test]
    fn file_parents_are_0755_under_a_restrictive_umask() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let bytes = b"hello";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));
        with_umask(0o077, || {
            atomic_put(&root, &CanonicalPath::parse("/nested/hello.txt").unwrap(), &meta, bytes)
        })
        .unwrap();
        assert_eq!(fs::symlink_metadata(root.join("nested")).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn chunked_stage_publishes_without_a_second_buffer() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let bytes = b"hello-from-chunks";
        let meta = FileMetadata::file(bytes.len() as u64, 0, 0o100644, hash_bytes(bytes));

        let mut stage = BulkStage::create(&root).unwrap();
        stage.write_all(&bytes[..5]).unwrap();
        stage.write_all(&bytes[5..]).unwrap();
        let verified = stage.finish(meta.content_hash).unwrap();
        install_verified(&root, &CanonicalPath::parse("/hello.txt").unwrap(), &meta, None, verified)
            .unwrap();

        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), bytes);
        assert_eq!(fs::read_dir(root.join(RESERVED_TMP)).map(|d| d.count()).unwrap_or(0), 0);
    }
}
