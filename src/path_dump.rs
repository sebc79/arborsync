use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;
use arborsync_core::keys::format_hex_key;
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{self, EntryKind, FileMetadata};
use arborsync_core::path::{
    CanonicalPath, canonical_to_host, host_to_canonical, local_to_canonical,
    resolve_existing_ancestor, strip_central,
};
use arborsync_core::storage::{CheckoutId, RedbStorage};
use arborsync_core::{LoadedMaster, LoadedSlave};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigRole {
    Master,
    Slave,
}

fn detect_config_role(text: &str) -> anyhow::Result<ConfigRole> {
    let table: toml::Table = toml::from_str(text).context("parse TOML config")?;
    let is_master = table.contains_key("central_root");
    let is_slave = table.contains_key("slave_id");
    match (is_master, is_slave) {
        (true, false) => Ok(ConfigRole::Master),
        (false, true) => Ok(ConfigRole::Slave),
        (true, true) => anyhow::bail!("config contains both central_root and slave_id"),
        (false, false) => anyhow::bail!("config is neither a master nor a slave config"),
    }
}

pub fn run(config: Option<PathBuf>, path: PathBuf) -> anyhow::Result<()> {
    let config_path = config.unwrap_or_else(|| PathBuf::from(crate::DEFAULT_MASTER_CONFIG));
    let text = fs::read_to_string(&config_path)
        .with_context(|| format!("read {}", config_path.display()))?;
    let role_kind = detect_config_role(&text)
        .with_context(|| format!("inspect {}", config_path.display()))?;
    let (role, root_key, root_val, db_path, checkout_label, checkout, central, host) =
        match role_kind {
            ConfigRole::Master => {
                let cfg = LoadedMaster::load(&config_path)
                    .with_context(|| format!("load {}", config_path.display()))?;
                let root = existing_root(cfg.central_root());
                let (central, host) = master_path(&root, &path)?;
                (
                    "master",
                    "central_root",
                    root,
                    cfg.db_path().to_path_buf(),
                    "-".to_string(),
                    CheckoutId::master(),
                    central,
                    host,
                )
            }
            ConfigRole::Slave => {
                let cfg = LoadedSlave::load(&config_path)
                    .with_context(|| format!("load {}", config_path.display()))?;
                let (checkout, central, host, local) = slave_path(&cfg, &path)?;
                let label = checkout.as_str().to_string();
                (
                    "slave",
                    "local",
                    local,
                    cfg.db_path().to_path_buf(),
                    label,
                    checkout,
                    central,
                    host,
                )
            }
        };
    let snap = snapshot(&db_path)?;
    println!("role={role}");
    println!("{root_key}={}", root_val.display());
    println!("db={}", db_path.display());
    println!("snapshot={}", snap.label);
    println!("checkout={checkout_label}");
    print_record(&snap.store, &checkout, &central, &host)
}

struct Snapshot {
    // Declared before `_copy` so redb closes the file handle before TempPath unlinks it.
    store: RedbStorage,
    label: &'static str,
    _copy: Option<tempfile::TempPath>,
}

fn snapshot(db: &Path) -> anyhow::Result<Snapshot> {
    match RedbStorage::open_existing(db) {
        Ok(store) => Ok(Snapshot {
            store,
            label: "live",
            _copy: None,
        }),
        Err(err) if err.is_index_locked() => {
            let mut tmp = tempfile::Builder::new()
                .prefix("arborsync-path-")
                .suffix(".redb")
                .tempfile()
                .context("create temporary index snapshot")?;
            let mut src = fs::File::open(db)
                .with_context(|| format!("open locked index {}", db.display()))?;
            std::io::copy(&mut src, tmp.as_file_mut())
                .with_context(|| format!("copy locked index {}", db.display()))?;
            let copy = tmp.into_temp_path();
            let store = RedbStorage::open_existing(&copy)
                .with_context(|| format!("open copy of {}", db.display()))?;
            Ok(Snapshot {
                store,
                label: "copy",
                _copy: Some(copy),
            })
        }
        Err(err) => Err(err).with_context(|| format!("open index {}", db.display())),
    }
}

fn print_record(
    store: &RedbStorage,
    checkout: &CheckoutId,
    central: &CanonicalPath,
    host: &Path,
) -> anyhow::Result<()> {
    let read_txn = store
        .begin_read()
        .with_context(|| format!("begin read {}", central.as_str()))?;
    let indexed = read_txn
        .get_meta(checkout, central)
        .with_context(|| format!("read meta {}", central.as_str()))?;
    let dir_node = read_txn
        .get_dir_node(checkout, central)
        .with_context(|| format!("read dir node {}", central.as_str()))?;
    let last_row = read_txn
        .get_last_synced_row(checkout, central)
        .with_context(|| format!("read last_synced {}", central.as_str()))?;
    let last_synced = last_row.map(|row| row.node);
    let last_content = last_row.and_then(|row| row.content_hash);
    let disk = read_disk(host)?;

    println!("central={}", central.as_str());
    println!("host={}", host.display());
    match &disk {
        Disk::Absent => println!("disk=absent"),
        Disk::Skipped { reason } => println!("disk=skipped reason={reason}"),
        Disk::Error { message } => println!("disk=error {message}"),
        Disk::Here(meta) => println!("disk={}", meta_fields(meta)),
    }
    println!(
        "index={}",
        indexed
            .as_ref()
            .map_or_else(|| "absent".into(), meta_fields)
    );
    let hex_opt = |bytes: Option<&[u8; 32]>| {
        bytes.map_or_else(|| "absent".into(), format_hex_key)
    };
    println!("dir_node={}", hex_opt(dir_node.as_ref().map(|n| n.as_bytes())));
    println!(
        "last_synced={}",
        hex_opt(last_synced.as_ref().map(|n| n.as_bytes()))
    );
    println!(
        "last_synced_content={}",
        hex_opt(last_content.as_ref().map(|h| h.as_bytes()))
    );
    println!(
        "disk_index={}",
        match (&disk, &indexed) {
            (Disk::Here(live), Some(stored)) if live == stored => "match",
            (Disk::Here(_), Some(_)) => "differ",
            (Disk::Here(_), None) => "disk_only",
            (Disk::Absent | Disk::Skipped { .. } | Disk::Error { .. }, Some(_)) => "index_only",
            (Disk::Absent | Disk::Skipped { .. } | Disk::Error { .. }, None) => "both_absent",
        }
    );
    println!(
        "index_last_synced={}",
        match (&indexed, last_synced) {
            (None, _) => "no_index",
            (Some(_), None) => "unset",
            (Some(meta), Some(synced)) if file_node(meta) == synced => "match",
            (Some(_), Some(_)) => "differ",
        }
    );
    Ok(())
}

enum Disk {
    Absent,
    Skipped { reason: &'static str },
    Error { message: String },
    Here(FileMetadata),
}

fn read_disk(host: &Path) -> anyhow::Result<Disk> {
    match fs::symlink_metadata(host) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Disk::Absent),
        Err(err) => Ok(Disk::Error {
            message: err.to_string(),
        }),
        Ok(md) => {
            let kind = md.file_type();
            if !kind.is_file() && !kind.is_dir() && !kind.is_symlink() {
                return Ok(Disk::Skipped {
                    reason: "not a file, directory, or symlink",
                });
            }
            match meta::collect_from_path(host)
                .with_context(|| format!("stat {}", host.display()))?
            {
                Some(found) => Ok(Disk::Here(found)),
                None => Ok(Disk::Skipped {
                    reason: "unreadable",
                }),
            }
        }
    }
}

fn meta_fields(meta: &FileMetadata) -> String {
    format!(
        "{} size={} mode={:06o} mtime_ns={} content_hash={} file_node={}",
        kind_name(meta.kind()),
        meta.size(),
        meta.mode(),
        meta.mtime_ns(),
        format_hex_key(meta.content_hash().as_bytes()),
        format_hex_key(file_node(meta).as_bytes()),
    )
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Dir => "dir",
        EntryKind::Symlink => "symlink",
    }
}

fn master_path(root: &Path, arg: &Path) -> anyhow::Result<(CanonicalPath, PathBuf)> {
    let host = normalize_host(arg)?;
    if host.starts_with(root) {
        let central = host_to_canonical(root, &host)
            .with_context(|| format!("{} is under {}", host.display(), root.display()))?;
        return Ok((central, host));
    }
    let central = canonical_arg(arg)?;
    Ok((central.clone(), canonical_to_host(root, &central)))
}

fn slave_path(
    cfg: &LoadedSlave,
    arg: &Path,
) -> anyhow::Result<(CheckoutId, CanonicalPath, PathBuf, PathBuf)> {
    let host = normalize_host(arg)?;
    let mut best: Option<(usize, &arborsync_core::config::LoadedCheckout)> = None;
    for checkout in cfg.checkouts() {
        let local = existing_root(checkout.local());
        if host.starts_with(&local) {
            let len = local.components().count();
            if best.map(|(best_len, _)| len > best_len).unwrap_or(true) {
                best = Some((len, checkout));
            }
        }
    }
    if let Some((_, checkout)) = best {
        let local = existing_root(checkout.local());
        let central = local_to_canonical(&local, checkout.central(), &host).with_context(|| {
            format!(
                "{} is under checkout {}",
                host.display(),
                checkout.id().as_str()
            )
        })?;
        return Ok((checkout.id().clone(), central, host, local));
    }
    let central = canonical_arg(arg)?;
    let checkout = cfg
        .checkouts()
        .iter()
        .filter(|checkout| checkout.central().covers(&central))
        .max_by_key(|checkout| checkout.central().as_str().len())
        .with_context(|| format!("{} is not in a checkout", central.as_str()))?;
    let local = existing_root(checkout.local());
    let relative = strip_central(checkout.central(), &central)?;
    let host = canonical_to_host(&local, &relative);
    Ok((checkout.id().clone(), central, host, local))
}

fn canonical_arg(arg: &Path) -> anyhow::Result<CanonicalPath> {
    let text = arg.to_str().context("path is not valid UTF-8")?;
    CanonicalPath::parse(text).with_context(|| format!("{text} is not a canonical path"))
}

fn existing_root(path: &Path) -> PathBuf {
    resolve_existing_ancestor(path).unwrap_or_else(|_| path.to_path_buf())
}

fn normalize_host(path: &Path) -> anyhow::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("current directory")?
            .join(path)
    };
    let mut lexical = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                lexical.pop();
            }
            other => lexical.push(other.as_os_str()),
        }
    }
    let (Some(parent), Some(name)) = (lexical.parent(), lexical.file_name()) else {
        return Ok(lexical);
    };
    let resolved_parent =
        resolve_existing_ancestor(parent).unwrap_or_else(|_| parent.to_path_buf());
    Ok(resolved_parent.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_role_detection_ignores_comments_and_string_values() {
        let slave_with_comment = r#"
# central_root = "/srv/sync"
slave_id = "central_root"
master_addr = "127.0.0.1:4433"
"#;
        assert_eq!(
            detect_config_role(slave_with_comment).unwrap(),
            ConfigRole::Slave
        );

        let master_with_comment = r#"
# slave_id = "dev-alice"
central_root = "/srv/sync"
listen_addr = "0.0.0.0:4433"
"#;
        assert_eq!(
            detect_config_role(master_with_comment).unwrap(),
            ConfigRole::Master
        );

        assert!(detect_config_role("log_level = \"info\"\n").is_err());
        assert!(
            detect_config_role("central_root = \"/srv\"\nslave_id = \"a\"\n").is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn normalize_host_preserves_leaf_symlink_and_resolves_parent_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let canonical_dir = fs::canonicalize(dir.path()).unwrap();
        let target = dir.path().join("real.txt");
        fs::write(&target, b"hello").unwrap();

        let link = dir.path().join("leaf-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            normalize_host(&link).unwrap(),
            canonical_dir.join("leaf-link"),
            "leaf symlink must not be followed"
        );

        let dangling = dir.path().join("dangling-link");
        std::os::unix::fs::symlink("/no/such/target/anywhere", &dangling).unwrap();
        assert_eq!(
            normalize_host(&dangling).unwrap(),
            canonical_dir.join("dangling-link")
        );

        let missing = dir.path().join("missing-sub").join("file.txt");
        assert_eq!(
            normalize_host(&missing).unwrap(),
            canonical_dir.join("missing-sub").join("file.txt")
        );
    }
}
