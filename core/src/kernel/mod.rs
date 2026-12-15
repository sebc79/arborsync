//! Pure Sans-I/O protocol kernel for ArborSync.
//!
//! This module contains zero filesystem, database, networking, clock, or lock
//! dependencies (`std::fs`, `redb`, `tokio`, `Instant`, `Mutex` are all absent).
//! Every state transition is a total, deterministic function:
//!
//! - [`MasterKernel::step`]`(&mut self, event: MasterEvent) -> Vec<MasterEffect>`
//! - [`SlaveKernel::step`]`(&mut self, event: SlaveEvent) -> Vec<SlaveEffect>`
//!
//! All state maps use [`std::collections::BTreeMap`] / [`std::collections::BTreeSet`]
//! for deterministic iteration order, and all core conflict, CAS, rename, and
//! reconcile decisions invoke the exact production decision functions
//! ([`crate::master::decide_cas`], [`crate::slave::decide_incoming`],
//! [`crate::slave::decide_master_won_delete`], [`crate::slave::decide_rename`],
//! [`crate::reconcile::decide_under`]).
//!
//! Because every external side effect is an explicit algebraic value, this
//! kernel maps 1-to-1 to a formal state-machine specification (e.g. Lean 4)
//! and is verified directly by the exhaustive adversarial simulator in
//! `core/tests/kernel_proof.rs`. Note that [`SlaveKernel`] models bottom-up
//! offline delete propagation (including non-empty directories), whereas the
//! live daemon reconciler in `crate::slave` currently follows `doc/spec.md` §10
//! and pulls master-only entries.

pub mod master;
pub mod slave;
pub mod tree;
pub mod types;

pub use master::MasterKernel;
pub use slave::SlaveKernel;
pub use tree::MerkleTree;
pub use types::{
    CheckoutKey, MasterEffect, MasterEvent, PeerId, RecoveryFence, Sidecar, SlaveEffect,
    SlaveEvent, WireMsg,
};
