//! Live schedule and fault-injection soak runner. Public surface is [`Bin`],
//! [`Limits`], [`Schedule`], [`SoakConfig`], [`SoakSummary`], [`Verdict`],
//! [`Finding`], [`execute`], [`replay`], [`replay_with`], [`run_soak`], and
//! [`parse_duration`].

mod campaign;
mod cli;
mod oracle;
mod proxy;
mod schedule;
mod soak;
mod types;
mod world;

pub use campaign::{execute, replay, replay_with};
pub use schedule::{Bin, Limits, Schedule};
pub use soak::{FaultCounts, SoakConfig, SoakSummary, parse_duration, run_soak};
pub use types::{Finding, HarnessError, Verdict};

#[doc(hidden)]
pub fn arborsync_fuzz_main() -> i32 {
    cli::main_from_env()
}
