use std::path::PathBuf;

use anyhow::Context;
use arborsync_core::master::recompute_index;

pub fn run(config: Option<PathBuf>) -> anyhow::Result<()> {
    let (_, cfg) = crate::load_master_config(config)?;
    let store = crate::open_db(cfg.db_path(), "index")?;
    if recompute_index(&store).context("recompute")? {
        println!("recomputed directory hashes");
    } else {
        println!("directory hashes already match");
    }
    Ok(())
}
