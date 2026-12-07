use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

use crate::campaign::{execute, replay};
use crate::schedule::{Bin, Limits, Schedule};
use crate::types::{HarnessError, Verdict};

#[derive(Parser, Debug)]
#[command(name = "arborsync-fuzz")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum Command {
    /// Drive a real master and one or two slaves.
    Run {
        #[arg(long)]
        bin: Option<PathBuf>,
        #[arg(long)]
        seed: Option<u64>,
        #[arg(long, default_value_t = 32)]
        steps: u16,
        #[arg(long, default_value_t = 2)]
        slaves: u8,
    },
    /// Re-run one finding artifact with shrink turned off.
    Replay {
        #[arg(long)]
        bin: Option<PathBuf>,
        artifact: PathBuf,
    },
}

pub(crate) fn main_from_env() -> i32 {
    match Cli::try_parse() {
        Ok(cli) => main_result(cli.command),
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            if code == 0 { 0 } else { 2 }
        }
    }
}

pub(crate) fn main_result(cmd: Command) -> i32 {
    let result = match cmd {
        Command::Run {
            bin,
            seed,
            steps,
            slaves,
        } => run_new(bin, seed, steps, slaves),
        Command::Replay { bin, artifact } => open_bin(bin).and_then(|bin| replay(&bin, &artifact)),
    };
    match result {
        Ok(Verdict::Clean) => 0,
        Ok(Verdict::Finding { found, artifact }) => {
            eprintln!("{found} at {}", artifact.display());
            1
        }
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}

fn run_new(
    bin: Option<PathBuf>,
    seed: Option<u64>,
    steps: u16,
    slaves: u8,
) -> Result<Verdict, HarnessError> {
    let limits = Limits::new(steps, slaves)?;
    let seed = seed.unwrap_or_else(draw_seed);
    println!("seed {seed}");
    let bin = open_bin(bin)?;
    execute(&bin, Schedule::from_seed(seed, limits))
}

fn open_bin(path: Option<PathBuf>) -> Result<Bin, HarnessError> {
    Bin::new(path.unwrap_or_else(|| PathBuf::from("arborsync")))
}

fn draw_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(1);
    nanos ^ ((std::process::id() as u64) << 32)
}
