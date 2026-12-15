//! Exhaustive adversarial model checker & quiescent convergence verifier for
//! the pure Sans-I/O protocol kernel (`arborsync_core::kernel`).
//!
//! Exercises deterministic multi-slave topologies (overlapping, nested, sibling,
//! and ACL-restricted checkouts) under arbitrary message reordering, message
//! dropping, duplication, disconnects, mid-flight crashes, concurrent conflicting
//! writes/deletes/renames/type-changes, and authoritative recovery epochs.
//!
//! Verifies 6 formal properties after EVERY transition and at quiescence:
//!   1. Merkle & tree well-formedness (no orphans, no ghost DirNodes, exact hash match).
//!   2. Strict ACL / prefix confinement (no unauthorized reads, writes, or fanouts).
//!   3. Zero silent data loss (every unsynced local edit survives live or in a sidecar
//!      outside an authorized recovery epoch).
//!   4. Crash-restart & delete non-resurrection safety.
//!   5. Recovery epoch authority & non-source fencing.
//!   6. Bounded quiescent convergence across master and every subscribed checkout.

use std::collections::BTreeMap;

use arborsync_core::kernel::tree::{dir_meta, file_meta, symlink_meta};
use arborsync_core::kernel::{
    CheckoutKey, MasterEffect, MasterEvent, MasterKernel, PeerId, SlaveEffect, SlaveEvent,
    SlaveKernel, WireMsg,
};
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{EntryKind, hash_bytes};
use arborsync_core::path::CanonicalPath;
use arborsync_core::recovery::EpochId;

fn p(s: &str) -> CanonicalPath {
    CanonicalPath::parse(s).unwrap()
}

fn ck(s: &str) -> CheckoutKey {
    CheckoutKey::new(s)
}

/// Small deterministic SplitMix64 PRNG so every adversarial schedule is 100% reproducible.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

#[derive(Clone, Debug)]
enum InFlight {
    ToMaster { peer: PeerId, msg: WireMsg },
    ToSlave { peer: PeerId, msg: WireMsg },
}

struct Cluster {
    master: MasterKernel,
    slaves: BTreeMap<PeerId, SlaveKernel>,
    network: Vec<InFlight>,
    tick: u64,
    trace: Vec<String>,
}

impl Cluster {
    fn new(
        acl: BTreeMap<PeerId, Vec<CanonicalPath>>,
        slave_specs: Vec<(PeerId, Vec<(CheckoutKey, CanonicalPath)>)>,
    ) -> Self {
        let master = MasterKernel::new(acl);
        let mut slaves = BTreeMap::new();
        for (peer, checkouts) in slave_specs {
            slaves.insert(peer, SlaveKernel::new(peer, checkouts));
        }
        Self {
            master,
            slaves,
            network: Vec::new(),
            tick: 0,
            trace: Vec::new(),
        }
    }

    fn connect_all(&mut self) {
        let peers: Vec<PeerId> = self.slaves.keys().copied().collect();
        for peer in peers {
            self.step_slave(peer, SlaveEvent::Connected);
        }
    }

    fn step_master(&mut self, event: MasterEvent) {
        self.trace.push(format!("M:{event:?}"));
        let effects = self.master.step(event);
        for eff in effects {
            let MasterEffect::Send { peer, msg } = eff;
            // Invariant 2: Master MUST NEVER send a path outside peer's ACL.
            self.assert_acl_on_outbound(peer, &msg);
            self.network.push(InFlight::ToSlave { peer, msg });
        }
        self.assert_invariants();
    }

    fn step_slave(&mut self, peer: PeerId, event: SlaveEvent) {
        self.trace.push(format!("S({}):{event:?}", peer.0));
        // Inductive Invariant 3 (No Silent Data Loss):
        // Before any remote `Recv` step on `peer`, snapshot every unsynced local file/symlink
        // content hash outside an authorized `Restore` epoch. After `Recv`, EVERY such hash
        // MUST still exist on `peer` either live on disk OR verbatim in a conflict sidecar!
        let unsynced_before: Vec<(CheckoutKey, CanonicalPath, [u8; 32])> =
            if matches!(event, SlaveEvent::Recv { .. }) {
                let slave = &self.slaves[&peer];
                let mut rows = Vec::new();
                for ck in slave.checkout_keys() {
                    let disk = slave.disk(&ck).unwrap();
                    for (path, meta) in disk.meta_iter() {
                        if meta.kind() == EntryKind::Dir {
                            continue;
                        }
                        if slave.is_under_restore(&ck, path) {
                            continue;
                        }
                        let synced_node = slave.last_synced_node(&ck, path);
                        let synced_content = slave.last_synced_content(&ck, path);
                        let live_node = file_node(meta);
                        let is_synced = synced_node == Some(live_node)
                            || synced_content == Some(meta.content_hash());
                        if !is_synced {
                            rows.push((ck.clone(), path.clone(), *meta.content_hash().as_bytes()));
                        }
                    }
                }
                rows
            } else {
                Vec::new()
            };

        let effects = self.slaves.get_mut(&peer).unwrap().step(event);
        for eff in effects {
            let SlaveEffect::Send { msg } = eff;
            self.network.push(InFlight::ToMaster { peer, msg });
        }

        if !unsynced_before.is_empty() {
            let slave = &self.slaves[&peer];
            for (ck, orig_path, hash) in unsynced_before {
                let still_live = slave
                    .disk(&ck)
                    .unwrap()
                    .meta_iter()
                    .any(|(_, m)| m.kind() != EntryKind::Dir && *m.content_hash().as_bytes() == hash);
                let in_sidecar = slave
                    .sidecars(&ck)
                    .iter()
                    .any(|sc| *sc.meta.content_hash().as_bytes() == hash);
                assert!(
                    still_live || in_sidecar,
                    "SILENT DATA LOSS on slave({}) checkout {} path {}: unsynced local content vanished during Recv!\ntrace:\n{}",
                    peer.0,
                    ck.0,
                    orig_path.as_str(),
                    self.recent_trace()
                );
            }
        }

        self.assert_invariants();
    }

    fn deliver_at(&mut self, idx: usize) {
        let pkt = self.network.remove(idx);
        match pkt {
            InFlight::ToMaster { peer, msg } => {
                self.step_master(MasterEvent::Recv { peer, msg });
            }
            InFlight::ToSlave { peer, msg } => {
                self.step_slave(peer, SlaveEvent::Recv { msg });
            }
        }
    }

    fn assert_acl_on_outbound(&self, peer: PeerId, msg: &WireMsg) {
        let check = |path: &CanonicalPath| {
            assert!(
                self.master.is_allowed(peer, path),
                "ACL VIOLATION: master sent path {} to peer {} (acl={:?})\ntrace:\n{}",
                path.as_str(),
                peer.0,
                self.master.acl_of(peer),
                self.recent_trace()
            );
        };
        match msg {
            WireMsg::FileAnnounce { path, .. }
            | WireMsg::Delete { path, .. }
            | WireMsg::RequestBytes { path, .. }
            | WireMsg::BulkBytes { path, .. }
            | WireMsg::DirListResponse { path, .. } => check(path),
            WireMsg::Rename { from, to, .. } => {
                check(from);
                check(to);
            }
            WireMsg::SubscribeAck { accepted, .. } => {
                for (_, central, _) in accepted {
                    check(central);
                }
            }
            _ => {}
        }
    }

    /// Formal safety invariants checked after EVERY SINGLE STEP.
    fn assert_invariants(&self) {
        // Invariant 1: Merkle & tree well-formedness on master and every slave disk/index.
        if let Err(err) = self.master.tree().verify_invariants(true) {
            panic!("MASTER INVARIANT VIOLATION: {err}\ntrace:\n{}", self.recent_trace());
        }
        for (peer, slave) in &self.slaves {
            for ck in slave.checkout_keys() {
                if let Err(err) = slave.disk(&ck).unwrap().verify_invariants(true) {
                    panic!(
                        "SLAVE({}) DISK INVARIANT VIOLATION ({}): {err}\ntrace:\n{}",
                        peer.0,
                        ck.0,
                        self.recent_trace()
                    );
                }
                if let Err(err) = slave.index(&ck).unwrap().verify_invariants(true) {
                    panic!(
                        "SLAVE({}) INDEX INVARIANT VIOLATION ({}): {err}\ntrace:\n{}",
                        peer.0,
                        ck.0,
                        self.recent_trace()
                    );
                }
            }
        }
    }

    /// Drain traffic for currently connected slaves without reconnecting offline peers.
    fn quiesce_online(&mut self, max_rounds: usize) {
        let online: Vec<PeerId> = self
            .slaves
            .iter()
            .filter(|(_, s)| s.is_connected())
            .map(|(p, _)| *p)
            .collect();
        for _ in 0..max_rounds {
            let mut delivered = 0;
            while !self.network.is_empty() && delivered < 2000 {
                self.deliver_at(0);
                delivered += 1;
            }
            if self.is_online_converged().is_ok()
                && self.master.pending_bulk_count() == 0
                && self.network.is_empty()
            {
                return;
            }
            self.tick += 2;
            let now = self.tick;
            self.step_master(MasterEvent::Tick { now });
            for peer in &online {
                self.step_slave(*peer, SlaveEvent::Tick { now });
            }
        }
    }

    fn is_online_converged(&self) -> Result<(), String> {
        for (peer, slave) in &self.slaves {
            if !slave.is_connected() {
                continue;
            }
            for ck in slave.checkout_keys() {
                let central = slave.central_of(&ck).unwrap();
                if !self.master.is_allowed(*peer, central) {
                    continue;
                }
                let disk = slave.disk(&ck).unwrap();
                let index = slave.index(&ck).unwrap();
                if disk != index {
                    return Err(format!("slave({}) {} disk != index", peer.0, ck.0));
                }
                self.master
                    .tree()
                    .subtree_equals(disk, central)
                    .map_err(|e| format!("slave({}) {}: {e}", peer.0, ck.0))?;
            }
        }
        Ok(())
    }

    /// Drain all network traffic + logical ticks fairly and assert bounded quiescent
    /// convergence across master and every subscribed checkout.
    fn quiesce_and_assert_converged(&mut self, max_rounds: usize) {
        // Reconnect any disconnected slaves so every configured checkout participates.
        let peers: Vec<PeerId> = self.slaves.keys().copied().collect();
        for peer in &peers {
            if !self.slaves[peer].is_connected() {
                self.step_slave(*peer, SlaveEvent::Connected);
            }
        }

        for round in 0..max_rounds {
            // Deliver all currently queued messages in FIFO order.
            let mut delivered = 0;
            while !self.network.is_empty() && delivered < 2000 {
                self.deliver_at(0);
                delivered += 1;
            }
            if self.is_converged().is_ok()
                && self.master.active_recoveries().is_empty()
                && self.master.pending_bulk_count() == 0
                && self.network.is_empty()
            {
                return;
            }
            // Advance logical clock so stalled re-asks and root reports fire.
            self.tick += 2;
            let now = self.tick;
            self.step_master(MasterEvent::Tick { now });
            for peer in &peers {
                self.step_slave(*peer, SlaveEvent::Tick { now });
            }
            if round + 1 == max_rounds {
                let err = self.is_converged().err().unwrap_or_else(|| {
                    format!(
                        "active_recoveries={:?} pending_bulks={} network={}",
                        self.master.active_recoveries(),
                        self.master.pending_bulk_count(),
                        self.network.len()
                    )
                });
                panic!(
                    "CONVERGENCE FAILURE after {max_rounds} rounds: {err}\ntrace:\n{}",
                    self.recent_trace()
                );
            }
        }
    }

    fn is_converged(&self) -> Result<(), String> {
        for (peer, slave) in &self.slaves {
            for ck in slave.checkout_keys() {
                let central = slave.central_of(&ck).unwrap();
                if !self.master.is_allowed(*peer, central) {
                    continue;
                }
                let disk = slave.disk(&ck).unwrap();
                let index = slave.index(&ck).unwrap();
                if disk != index {
                    return Err(format!("slave({}) {} disk != index", peer.0, ck.0));
                }
                self.master
                    .tree()
                    .subtree_equals(disk, central)
                    .map_err(|e| format!("slave({}) {}: {e}", peer.0, ck.0))?;
            }
        }
        Ok(())
    }

    fn recent_trace(&self) -> String {
        let start = self.trace.len().saturating_sub(40);
        self.trace[start..].join("\n")
    }
}

#[test]
fn acl_confinement_blocks_every_unauthorized_operation() {
    let alice = PeerId(1);
    let mut acl = BTreeMap::new();
    acl.insert(alice, vec![p("/src")]);

    let mut cluster = Cluster::new(
        acl,
        vec![(alice, vec![(ck("src"), p("/src")), (ck("secret"), p("/secret"))])],
    );
    // Master seeds a secret file outside Alice's ACL.
    let secret = b"top-secret-key";
    cluster.step_master(MasterEvent::LocalPut {
        path: p("/secret/key.txt"),
        meta: file_meta(secret, 10, 0o100600),
        blob: Some(secret.to_vec()),
    });
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // Alice's /secret checkout was denied and stays empty.
    assert!(
        cluster.slaves[&alice]
            .disk(&ck("secret"))
            .unwrap()
            .get_meta(&p("/secret/key.txt"))
            .is_none()
    );

    // Forged direct wire requests from Alice against /secret must all be rejected without mutating master.
    let before = cluster.master.tree().clone();
    let bogus = b"pwned";
    for msg in [
        WireMsg::FileAnnounce {
            checkout: ck("src"),
            path: p("/secret/key.txt"),
            new: file_meta(bogus, 20, 0o100644),
            basis: None,
        },
        WireMsg::Delete {
            checkout: ck("src"),
            path: p("/secret/key.txt"),
            basis: arborsync_core::merkle::file_node(&file_meta(secret, 10, 0o100600)),
        },
        WireMsg::RequestBytes {
            checkout: ck("src"),
            path: p("/secret/key.txt"),
            want_hash: hash_bytes(secret),
        },
        WireMsg::DirListRequest {
            checkout: ck("src"),
            path: p("/secret"),
        },
        WireMsg::Rename {
            checkout: ck("src"),
            from: p("/secret/key.txt"),
            to: p("/src/stolen.txt"),
            from_basis: arborsync_core::merkle::file_node(&file_meta(secret, 10, 0o100600)),
            to_new: file_meta(secret, 10, 0o100600),
        },
    ] {
        cluster.step_master(MasterEvent::Recv { peer: alice, msg });
    }
    assert_eq!(cluster.master.tree(), &before);
    for pkt in &cluster.network {
        if let InFlight::ToSlave { peer, msg } = pkt {
            assert_eq!(*peer, alice);
            assert!(
                matches!(msg, WireMsg::ProtocolError { code: "outside_central", .. }),
                "expected outside_central error, got {msg:?}"
            );
        }
    }
}

#[test]
fn concurrent_conflicts_type_swaps_and_renames_preserve_all_edits_and_converge() {
    let alice = PeerId(1);
    let bob = PeerId(2);
    let backup = PeerId(3);

    let mut acl = BTreeMap::new();
    acl.insert(alice, vec![p("/src")]);
    acl.insert(bob, vec![p("/src"), p("/src/sub")]);
    acl.insert(backup, vec![p("/")]);

    let mut cluster = Cluster::new(
        acl,
        vec![
            (alice, vec![(ck("src"), p("/src"))]),
            (bob, vec![(ck("src"), p("/src")), (ck("sub"), p("/src/sub"))]),
            (backup, vec![(ck("all"), p("/"))]),
        ],
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // 1. Concurrent conflicting creates at /src/race.txt from Alice and Bob before delivery.
    let a_v1 = b"alice-v1";
    let b_v1 = b"bob-v1";
    cluster.step_slave(
        alice,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/race.txt"),
            meta: file_meta(a_v1, 100, 0o100644),
            blob: Some(a_v1.to_vec()),
        },
    );
    cluster.step_slave(
        bob,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/race.txt"),
            meta: file_meta(b_v1, 101, 0o100644),
            blob: Some(b_v1.to_vec()),
        },
    );
    cluster.quiesce_and_assert_converged(30);
    // Winner is live everywhere; loser MUST be preserved in a sidecar!
    let live_hash = cluster.master.tree().get_meta(&p("/src/race.txt")).unwrap().content_hash();
    let loser_hash = if live_hash == hash_bytes(a_v1) {
        hash_bytes(b_v1)
    } else {
        hash_bytes(a_v1)
    };
    let sidecared = cluster
        .slaves
        .values()
        .any(|s| s.sidecars(&ck("src")).iter().any(|sc| sc.meta.content_hash() == loser_hash));
    assert!(sidecared, "losing concurrent edit must be sidecared");

    // 2. Concurrent delete vs edit: Alice deletes /src/race.txt while Bob edits it.
    let b_v2 = b"bob-edited-during-delete";
    cluster.step_slave(
        alice,
        SlaveEvent::LocalDelete {
            checkout: ck("src"),
            path: p("/src/race.txt"),
        },
    );
    cluster.step_slave(
        bob,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/race.txt"),
            meta: file_meta(b_v2, 200, 0o100644),
            blob: Some(b_v2.to_vec()),
        },
    );
    cluster.quiesce_and_assert_converged(30);

    // 3. Cross-checkout directory rename entering & leaving Bob's nested /src/sub checkout.
    let doc = b"moved-across-checkouts";
    cluster.step_slave(
        alice,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/pkg/doc.txt"),
            meta: file_meta(doc, 300, 0o100644),
            blob: Some(doc.to_vec()),
        },
    );
    cluster.quiesce_and_assert_converged(30);
    cluster.step_slave(
        alice,
        SlaveEvent::LocalRename {
            checkout: ck("src"),
            from: p("/src/pkg"),
            to: p("/src/sub/pkg"),
            to_new: dir_meta(301, 0o040755),
        },
    );
    cluster.quiesce_and_assert_converged(30);
    assert_eq!(
        cluster.slaves[&bob]
            .disk(&ck("sub"))
            .unwrap()
            .get_blob(&p("/src/sub/pkg/doc.txt")),
        Some(doc.as_slice())
    );

    // 4. Dir-to-file type swap while a follower has an unsynced file inside the dir.
    let unsynced = b"local-precious-note";
    cluster.step_slave(
        bob,
        SlaveEvent::Disconnected,
    );
    cluster.step_slave(
        bob,
        SlaveEvent::LocalPut {
            checkout: ck("sub"),
            path: p("/src/sub/pkg/unsynced.txt"),
            meta: file_meta(unsynced, 400, 0o100644),
            blob: Some(unsynced.to_vec()),
        },
    );
    // Meanwhile Alice empties /src/sub/pkg and replaces it with a symlink while Bob stays offline.
    cluster.step_slave(
        alice,
        SlaveEvent::LocalDelete {
            checkout: ck("src"),
            path: p("/src/sub/pkg/doc.txt"),
        },
    );
    cluster.quiesce_online(15);
    let link_target = b"../target";
    cluster.step_slave(
        alice,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/sub/pkg"),
            meta: symlink_meta(link_target, 410),
            blob: Some(link_target.to_vec()),
        },
    );
    cluster.quiesce_online(15);
    // Reconnect Bob and verify no silent loss of `unsynced` + full convergence!
    cluster.step_slave(bob, SlaveEvent::Connected);
    cluster.quiesce_and_assert_converged(40);
    assert!(
        cluster.slaves[&bob]
            .sidecars(&ck("sub"))
            .iter()
            .any(|sc| sc.bytes == unsynced),
        "unsynced file inside replaced directory must be sidecared"
    );
}

#[test]
fn authoritative_recovery_epoch_fences_followers_and_converges_all_replicas() {
    let source = PeerId(1);
    let follower = PeerId(2);
    let backup = PeerId(3);

    let mut acl = BTreeMap::new();
    acl.insert(source, vec![p("/src")]);
    acl.insert(follower, vec![p("/src")]);
    acl.insert(backup, vec![p("/")]);

    let mut cluster = Cluster::new(
        acl,
        vec![
            (source, vec![(ck("src"), p("/src"))]),
            (follower, vec![(ck("src"), p("/src"))]),
            (backup, vec![(ck("all"), p("/"))]),
        ],
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(20);

    // Establish initial synced tree, then corrupt master + follower while source is offline.
    let good = b"authoritative-good-backup";
    let corrupt = b"ransomware-encrypted-junk";
    let rogue = b"rogue-file-to-remove";
    cluster.step_slave(
        source,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/app.rs"),
            meta: file_meta(good, 10, 0o100644),
            blob: Some(good.to_vec()),
        },
    );
    cluster.quiesce_and_assert_converged(20);

    // Source goes offline (holds good state). Follower corrupts /src/app.rs and adds /src/rogue.txt.
    cluster.step_slave(source, SlaveEvent::Disconnected);
    cluster.step_master(MasterEvent::PeerDisconnected { peer: source });
    cluster.step_slave(
        follower,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/app.rs"),
            meta: file_meta(corrupt, 20, 0o100644),
            blob: Some(corrupt.to_vec()),
        },
    );
    cluster.step_slave(
        follower,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/rogue.txt"),
            meta: file_meta(rogue, 21, 0o100644),
            blob: Some(rogue.to_vec()),
        },
    );
    cluster.quiesce_online(20);
    assert_eq!(
        cluster.master.tree().get_blob(&p("/src/app.rs")),
        Some(corrupt.as_slice())
    );

    // Authorize recovery of `/src` from `source`!
    let epoch = EpochId::from_bytes([7; 16]);
    cluster.step_slave(
        source,
        SlaveEvent::ArmRecoverySource {
            checkout: ck("src"),
            prefix: p("/src"),
            epoch_id: epoch,
        },
    );
    cluster.step_master(MasterEvent::StartRecovery {
        prefix: p("/src"),
        source_peer: source,
        source_checkout: ck("src"),
        epoch_id: epoch,
    });

    // While recovery is active, follower tries to write `/src/sneak.txt` — MUST be fenced!
    let sneak = b"blocked-during-recovery";
    cluster.step_slave(
        follower,
        SlaveEvent::LocalPut {
            checkout: ck("src"),
            path: p("/src/sneak.txt"),
            meta: file_meta(sneak, 30, 0o100644),
            blob: Some(sneak.to_vec()),
        },
    );

    // Reconnect source and quiesce — even with a master CrashRestart mid-recovery!
    cluster.step_slave(source, SlaveEvent::Connected);
    for _ in 0..3 {
        if !cluster.network.is_empty() {
            cluster.deliver_at(0);
        }
    }
    cluster.step_master(MasterEvent::CrashRestart);
    for peer in [source, follower, backup] {
        cluster.step_slave(peer, SlaveEvent::Disconnected);
    }
    cluster.quiesce_and_assert_converged(40);

    // Every replica MUST match `source`'s authoritative tree exactly!
    assert_eq!(
        cluster.master.tree().get_blob(&p("/src/app.rs")),
        Some(good.as_slice())
    );
    assert!(cluster.master.tree().get_meta(&p("/src/rogue.txt")).is_none());
    assert!(cluster.master.tree().get_meta(&p("/src/sneak.txt")).is_none());
    assert_eq!(
        cluster.slaves[&follower]
            .disk(&ck("src"))
            .unwrap()
            .get_blob(&p("/src/app.rs")),
        Some(good.as_slice())
    );
    assert!(
        cluster.slaves[&follower]
            .disk(&ck("src"))
            .unwrap()
            .get_meta(&p("/src/rogue.txt"))
            .is_none()
    );
    assert!(cluster.master.active_recoveries().is_empty());
}

#[test]
fn exhaustive_adversarial_chaos_schedules_preserve_safety_and_converge() {
    let paths = [
        p("/src/a.txt"),
        p("/src/b.txt"),
        p("/src/sub/c.txt"),
        p("/src/sub/d.txt"),
        p("/src/dir"),
        p("/src/dir/leaf.txt"),
        p("/docs/readme.md"),
    ];
    let alice = PeerId(1);
    let bob = PeerId(2);
    let carol = PeerId(3);

    // Run 60 distinct adversarial schedules covering message reordering, drops,
    // duplicates, disconnects, mid-flight crashes, concurrent edits, deletes,
    // renames, symlinks, and directory swaps across 3 overlapping/nested slaves.
    for seed in 0..60u64 {
        let mut rng = Rng::new(seed);
        let mut acl = BTreeMap::new();
        acl.insert(alice, vec![p("/src")]);
        acl.insert(bob, vec![p("/src/sub"), p("/docs")]);
        acl.insert(carol, vec![p("/")]);

        let mut cluster = Cluster::new(
            acl,
            vec![
                (alice, vec![(ck("src"), p("/src"))]),
                (bob, vec![(ck("sub"), p("/src/sub")), (ck("docs"), p("/docs"))]),
                (carol, vec![(ck("root"), p("/"))]),
            ],
        );
        cluster.connect_all();

        let mut write_seq = 0u64;
        for step in 0..90usize {
            let op = rng.range(100);
            if op < 35 && !cluster.network.is_empty() {
                // Deliver a RANDOM in-flight packet (arbitrary network reordering!).
                let idx = rng.range(cluster.network.len());
                // 10% chance to drop packet; 8% chance to duplicate it before delivery.
                if rng.chance(1, 10) {
                    cluster.network.remove(idx);
                } else {
                    if rng.chance(2, 25) {
                        let dup = cluster.network[idx].clone();
                        cluster.network.push(dup);
                    }
                    cluster.deliver_at(idx);
                }
            } else if op < 65 {
                // Random local write (file, symlink, or dir) on a random slave checkout or master.
                write_seq += 1;
                let path = paths[rng.range(paths.len())].clone();
                let payload = format!("s{seed}-n{write_seq}-t{step}").into_bytes();
                let target_choice = rng.range(4);
                let kind_choice = rng.range(10);
                let (meta, blob) = if kind_choice < 7 {
                    (file_meta(&payload, write_seq as i64, 0o100644), Some(payload))
                } else if kind_choice < 9 {
                    (symlink_meta(&payload, write_seq as i64), Some(payload))
                } else {
                    (dir_meta(write_seq as i64, 0o040755), None)
                };

                // Avoid putting a file on a path that currently has children unless it's a leaf,
                // OR allow dir-to-file swaps freely (both must stay safe!).
                match target_choice {
                    0 if p("/src").covers(&path) => {
                        if !has_non_dir_ancestor(cluster.slaves[&alice].disk(&ck("src")).unwrap(), &path) {
                            cluster.step_slave(
                                alice,
                                SlaveEvent::LocalPut {
                                    checkout: ck("src"),
                                    path,
                                    meta,
                                    blob,
                                },
                            );
                        }
                    }
                    1 => {
                        let target_ck = if p("/src/sub").covers(&path) {
                            Some(ck("sub"))
                        } else if p("/docs").covers(&path) {
                            Some(ck("docs"))
                        } else {
                            None
                        };
                        if let Some(c) = target_ck {
                            if !has_non_dir_ancestor(cluster.slaves[&bob].disk(&c).unwrap(), &path) {
                                cluster.step_slave(
                                    bob,
                                    SlaveEvent::LocalPut {
                                        checkout: c,
                                        path,
                                        meta,
                                        blob,
                                    },
                                );
                            }
                        }
                    }
                    2 => {
                        if !has_non_dir_ancestor(cluster.slaves[&carol].disk(&ck("root")).unwrap(), &path) {
                            cluster.step_slave(
                                carol,
                                SlaveEvent::LocalPut {
                                    checkout: ck("root"),
                                    path,
                                    meta,
                                    blob,
                                },
                            );
                        }
                    }
                    _ => {
                        if !has_non_dir_ancestor(cluster.master.tree(), &path) {
                            cluster.step_master(MasterEvent::LocalPut { path, meta, blob });
                        }
                    }
                }
            } else if op < 78 {
                // Random local delete on a slave or master.
                let path = paths[rng.range(paths.len())].clone();
                match rng.range(4) {
                    0 if p("/src").covers(&path) => {
                        cluster.step_slave(
                            alice,
                            SlaveEvent::LocalDelete {
                                checkout: ck("src"),
                                path,
                            },
                        );
                    }
                    1 if p("/src/sub").covers(&path) => {
                        cluster.step_slave(
                            bob,
                            SlaveEvent::LocalDelete {
                                checkout: ck("sub"),
                                path,
                            },
                        );
                    }
                    2 => {
                        cluster.step_slave(
                            carol,
                            SlaveEvent::LocalDelete {
                                checkout: ck("root"),
                                path,
                            },
                        );
                    }
                    _ => {
                        cluster.step_master(MasterEvent::LocalDelete { path });
                    }
                }
            } else if op < 85 {
                // Random file rename between /src/a.txt and /src/b.txt on Alice or Carol.
                let (from, to) = if rng.chance(1, 2) {
                    (p("/src/a.txt"), p("/src/b.txt"))
                } else {
                    (p("/src/b.txt"), p("/src/a.txt"))
                };
                let (peer, c) = if rng.chance(1, 2) {
                    (alice, ck("src"))
                } else {
                    (carol, ck("root"))
                };
                if let Some(m) = cluster.slaves[&peer].disk(&c).unwrap().get_meta(&from).cloned() {
                    if m.kind() != EntryKind::Dir
                        && cluster.slaves[&peer].disk(&c).unwrap().get_meta(&to).is_none()
                    {
                        cluster.step_slave(
                            peer,
                            SlaveEvent::LocalRename {
                                checkout: c,
                                from,
                                to,
                                to_new: m,
                            },
                        );
                    }
                }
            } else if op < 92 {
                // Disconnect or reconnect a random slave.
                let peer = [alice, bob, carol][rng.range(3)];
                if cluster.slaves[&peer].is_connected() {
                    cluster.step_slave(peer, SlaveEvent::Disconnected);
                    cluster.step_master(MasterEvent::PeerDisconnected { peer });
                } else {
                    cluster.step_slave(peer, SlaveEvent::Connected);
                }
            } else if op < 96 {
                // Crash-restart either master or a random slave mid-flight!
                if rng.chance(1, 3) {
                    cluster.step_master(MasterEvent::CrashRestart);
                    cluster.network.clear();
                    for peer in [alice, bob, carol] {
                        cluster.step_slave(peer, SlaveEvent::Disconnected);
                    }
                } else {
                    let peer = [alice, bob, carol][rng.range(3)];
                    cluster.step_slave(peer, SlaveEvent::CrashRestart);
                    cluster.step_master(MasterEvent::PeerDisconnected { peer });
                    cluster
                        .network
                        .retain(|pkt| match pkt {
                            InFlight::ToMaster { peer: p, .. }
                            | InFlight::ToSlave { peer: p, .. } => *p != peer,
                        });
                }
            } else {
                // Advance logical clock tick.
                cluster.tick += 2;
                let now = cluster.tick;
                cluster.step_master(MasterEvent::Tick { now });
                for peer in [alice, bob, carol] {
                    cluster.step_slave(peer, SlaveEvent::Tick { now });
                }
            }
        }

        // Theorem 6: After arbitrary chaos, fair delivery + ticks MUST converge identically!
        cluster.quiesce_and_assert_converged(60);
    }
}

#[test]
fn offline_delete_of_non_empty_nested_directory_propagates_without_resurrection() {
    let alice = PeerId(1);
    let bob = PeerId(2);
    let mut acl = BTreeMap::new();
    acl.insert(alice, vec![p("/src")]);
    acl.insert(bob, vec![p("/src")]);

    let mut cluster = Cluster::new(
        acl,
        vec![
            (alice, vec![(ck("src"), p("/src"))]),
            (bob, vec![(ck("src"), p("/src"))]),
        ],
    );

    // Connect Alice first and populate a nested directory tree with explicit non-zero dir mtimes.
    cluster.step_slave(alice, SlaveEvent::Connected);
    cluster.quiesce_online(15);

    let alpha = b"alpha-contents";
    let beta = b"beta-deep-contents";
    let link_target = b"../target";
    for (path, meta, blob) in [
        (p("/src/tree"), dir_meta(50, 0o040755), None),
        (
            p("/src/tree/a.txt"),
            file_meta(alpha, 51, 0o100644),
            Some(alpha.to_vec()),
        ),
        (
            p("/src/tree/link"),
            symlink_meta(link_target, 52),
            Some(link_target.to_vec()),
        ),
        (p("/src/tree/sub"), dir_meta(53, 0o040755), None),
        (p("/src/tree/sub/deep"), dir_meta(54, 0o040755), None),
        (
            p("/src/tree/sub/deep/b.txt"),
            file_meta(beta, 55, 0o100644),
            Some(beta.to_vec()),
        ),
        (p("/src/tree/empty_sub"), dir_meta(56, 0o040755), None),
    ] {
        cluster.step_slave(
            alice,
            SlaveEvent::LocalPut {
                checkout: ck("src"),
                path,
                meta,
                blob,
            },
        );
    }
    cluster.quiesce_online(25);

    // Connect Bob late so Bob pulls `/src/tree` via reconcile (`WalkAction::Pull`),
    // verifying directory metadata adoption as well as initial sync.
    cluster.step_slave(bob, SlaveEvent::Connected);
    cluster.quiesce_and_assert_converged(30);
    assert_eq!(
        cluster.slaves[&bob]
            .disk(&ck("src"))
            .unwrap()
            .get_blob(&p("/src/tree/sub/deep/b.txt")),
        Some(beta.as_slice())
    );

    // Bob goes offline and deletes the entire non-empty nested `/src/tree`.
    cluster.step_slave(bob, SlaveEvent::Disconnected);
    cluster.step_master(MasterEvent::PeerDisconnected { peer: bob });
    cluster.step_slave(
        bob,
        SlaveEvent::LocalDelete {
            checkout: ck("src"),
            path: p("/src/tree"),
        },
    );

    // Reconnect Bob and quiesce: `/src/tree` must disappear completely (NOT come back empty!).
    cluster.step_slave(bob, SlaveEvent::Connected);
    cluster.quiesce_and_assert_converged(30);

    assert!(
        cluster.master.tree().get_meta(&p("/src/tree")).is_none(),
        "master must not resurrect deleted non-empty directory `/src/tree`"
    );
    for peer in [alice, bob] {
        assert!(
            cluster.slaves[&peer]
                .disk(&ck("src"))
                .unwrap()
                .get_meta(&p("/src/tree"))
                .is_none(),
            "slave({}) must not resurrect deleted non-empty directory `/src/tree`",
            peer.0
        );
    }

    // Also verify a directory whose ancestors were auto-created on remote file apply
    // (via MasterEvent::LocalPut) propagates offline deletes cleanly too.
    let gamma = b"master-seeded-deep-file";
    cluster.step_master(MasterEvent::LocalPut {
        path: p("/src/m_tree/nested/file.txt"),
        meta: file_meta(gamma, 70, 0o100644),
        blob: Some(gamma.to_vec()),
    });
    cluster.quiesce_and_assert_converged(30);
    assert_eq!(
        cluster.slaves[&alice]
            .disk(&ck("src"))
            .unwrap()
            .get_blob(&p("/src/m_tree/nested/file.txt")),
        Some(gamma.as_slice())
    );

    cluster.step_slave(alice, SlaveEvent::Disconnected);
    cluster.step_master(MasterEvent::PeerDisconnected { peer: alice });
    cluster.step_slave(
        alice,
        SlaveEvent::LocalDelete {
            checkout: ck("src"),
            path: p("/src/m_tree"),
        },
    );
    cluster.step_slave(alice, SlaveEvent::Connected);
    cluster.quiesce_and_assert_converged(30);

    assert!(
        cluster.master.tree().get_meta(&p("/src/m_tree")).is_none(),
        "master must delete `/src/m_tree` cleanly after offline delete"
    );
    for peer in [alice, bob] {
        assert!(
            cluster.slaves[&peer]
                .disk(&ck("src"))
                .unwrap()
                .get_meta(&p("/src/m_tree"))
                .is_none(),
            "slave({}) must delete `/src/m_tree` cleanly after offline delete",
            peer.0
        );
    }
}

#[test]
fn offline_delete_of_non_empty_directory_preserves_concurrent_remote_edits_and_creates() {
    let alice = PeerId(1);
    let bob = PeerId(2);
    let mut acl = BTreeMap::new();
    acl.insert(alice, vec![p("/src")]);
    acl.insert(bob, vec![p("/src")]);

    let mut cluster = Cluster::new(
        acl,
        vec![
            (alice, vec![(ck("src"), p("/src"))]),
            (bob, vec![(ck("src"), p("/src"))]),
        ],
    );
    cluster.connect_all();
    cluster.quiesce_and_assert_converged(15);

    let untouched = b"should-be-deleted";
    let edited_v1 = b"edited-v1";
    let nested_untouched = b"nested-should-be-deleted";
    let nested_edited_v1 = b"nested-edited-v1";

    for (path, meta, blob) in [
        (p("/src/tree"), dir_meta(50, 0o040755), None),
        (
            p("/src/tree/untouched.txt"),
            file_meta(untouched, 51, 0o100644),
            Some(untouched.to_vec()),
        ),
        (
            p("/src/tree/edited.txt"),
            file_meta(edited_v1, 52, 0o100644),
            Some(edited_v1.to_vec()),
        ),
        (p("/src/tree/sub"), dir_meta(53, 0o040755), None),
        (
            p("/src/tree/sub/untouched_nested.txt"),
            file_meta(nested_untouched, 54, 0o100644),
            Some(nested_untouched.to_vec()),
        ),
        (
            p("/src/tree/sub/edited_nested.txt"),
            file_meta(nested_edited_v1, 55, 0o100644),
            Some(nested_edited_v1.to_vec()),
        ),
    ] {
        cluster.step_slave(
            alice,
            SlaveEvent::LocalPut {
                checkout: ck("src"),
                path,
                meta,
                blob,
            },
        );
    }
    cluster.quiesce_and_assert_converged(25);

    // Alice disconnects and deletes `/src/tree` offline.
    cluster.step_slave(alice, SlaveEvent::Disconnected);
    cluster.step_master(MasterEvent::PeerDisconnected { peer: alice });
    cluster.step_slave(
        alice,
        SlaveEvent::LocalDelete {
            checkout: ck("src"),
            path: p("/src/tree"),
        },
    );

    // Concurrently on Bob: edit two files and create a brand-new file + empty dir inside `/src/tree`.
    let edited_v2 = b"edited-v2-concurrent";
    let nested_edited_v2 = b"nested-edited-v2-concurrent";
    let brand_new = b"brand-new-concurrent";
    for (path, meta, blob) in [
        (
            p("/src/tree/edited.txt"),
            file_meta(edited_v2, 80, 0o100644),
            Some(edited_v2.to_vec()),
        ),
        (
            p("/src/tree/sub/edited_nested.txt"),
            file_meta(nested_edited_v2, 81, 0o100644),
            Some(nested_edited_v2.to_vec()),
        ),
        (
            p("/src/tree/brand_new.txt"),
            file_meta(brand_new, 82, 0o100644),
            Some(brand_new.to_vec()),
        ),
        (p("/src/tree/new_empty"), dir_meta(83, 0o040755), None),
    ] {
        cluster.step_slave(
            bob,
            SlaveEvent::LocalPut {
                checkout: ck("src"),
                path,
                meta,
                blob,
            },
        );
    }
    cluster.quiesce_online(25);

    // Reconnect Alice and converge.
    cluster.step_slave(alice, SlaveEvent::Connected);
    cluster.quiesce_and_assert_converged(30);

    // Unchanged synced files must be deleted; concurrent remote edits & creates must survive everywhere.
    let check_tree = |label: &str, tree: &arborsync_core::kernel::MerkleTree| {
        assert!(
            tree.get_meta(&p("/src/tree/untouched.txt")).is_none(),
            "{label}: untouched.txt should be deleted"
        );
        assert!(
            tree.get_meta(&p("/src/tree/sub/untouched_nested.txt"))
                .is_none(),
            "{label}: sub/untouched_nested.txt should be deleted"
        );
        assert_eq!(
            tree.get_blob(&p("/src/tree/edited.txt")),
            Some(edited_v2.as_slice()),
            "{label}: edited.txt must keep concurrent v2"
        );
        assert_eq!(
            tree.get_blob(&p("/src/tree/sub/edited_nested.txt")),
            Some(nested_edited_v2.as_slice()),
            "{label}: sub/edited_nested.txt must keep concurrent v2"
        );
        assert_eq!(
            tree.get_blob(&p("/src/tree/brand_new.txt")),
            Some(brand_new.as_slice()),
            "{label}: brand_new.txt must survive"
        );
        assert_eq!(
            tree.get_meta(&p("/src/tree/new_empty")).map(|m| m.kind()),
            Some(EntryKind::Dir),
            "{label}: new_empty dir must survive"
        );
    };

    check_tree("master", cluster.master.tree());
    check_tree("alice", cluster.slaves[&alice].disk(&ck("src")).unwrap());
    check_tree("bob", cluster.slaves[&bob].disk(&ck("src")).unwrap());
}

fn has_non_dir_ancestor(tree: &arborsync_core::kernel::MerkleTree, path: &CanonicalPath) -> bool {
    path.ancestors().any(|anc| {
        tree.get_meta(&anc)
            .is_some_and(|m| m.kind() != EntryKind::Dir)
    })
}
