use std::path::{Path, PathBuf};

use anyhow::Context;
use arborsync_core::RedbStorage;
use arborsync_core::master::recompute_index;

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    let store = open_existing_index(cfg.db_path())?;
    if recompute_index(&store).context("recompute")? {
        println!("recomputed directory hashes");
    } else {
        println!("directory hashes already match");
    }
    Ok(())
}

fn open_existing_index(path: &Path) -> anyhow::Result<RedbStorage> {
    match RedbStorage::open_existing(path) {
        Ok(store) => Ok(store),
        Err(err) if err.is_index_locked() => {
            anyhow::bail!(
                "stop the master before recompute. The index at {} is locked.",
                path.display()
            )
        }
        Err(err) => Err(err).with_context(|| format!("open index {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_index_fails_without_creating_db_and_locked_index_gives_actionable_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("typo.redb");
        assert!(open_existing_index(&missing).is_err());
        assert!(
            !missing.exists(),
            "recompute must not create an empty database on a typoed path"
        );

        let db_path = dir.path().join("index.redb");
        let _held = RedbStorage::open(&db_path).unwrap();
        let err = open_existing_index(&db_path)
            .err()
            .expect("locked index must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("stop the master before recompute") && msg.contains("locked"),
            "unexpected locked error message: {msg}"
        );
    }
}
