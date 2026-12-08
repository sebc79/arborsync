use std::path::{Path, PathBuf};

use anyhow::Context;
use arborsync_core::RedbStorage;
use arborsync_core::master::recompute_index;

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    let store = open_index(cfg.db_path())?;
    if recompute_index(&store).context("recompute")? {
        println!("recomputed directory hashes");
    } else {
        println!("directory hashes already match");
    }
    Ok(())
}

fn open_index(path: &Path) -> anyhow::Result<RedbStorage> {
    match RedbStorage::open(path) {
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
    fn missing_parent_fails_fresh_index_recomputes_and_locked_index_gives_actionable_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing_parent = dir.path().join("missing-dir").join("typo.redb");
        assert!(open_index(&missing_parent).is_err());
        assert!(
            !missing_parent.parent().unwrap().exists(),
            "recompute must not create missing parent directories on a typoed path"
        );

        let db_path = dir.path().join("index.redb");
        {
            let store = open_index(&db_path).expect("fresh index in existing dir");
            assert!(recompute_index(&store).unwrap());
            assert!(!recompute_index(&store).unwrap());
        }

        let _held = RedbStorage::open(&db_path).unwrap();
        let err = open_index(&db_path)
            .err()
            .expect("locked index must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("stop the master before recompute") && msg.contains("locked"),
            "unexpected locked error message: {msg}"
        );
    }
}
