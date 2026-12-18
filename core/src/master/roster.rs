use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use tokio::sync::Notify;

use crate::path::CanonicalPath;
use crate::protocol::{ProtocolMessage, TransferFailure};

/// Checkout id on the wire. Distinct from [`crate::storage::CheckoutId`], the index namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckoutName(String);

impl CheckoutName {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlaveId(String);

impl SlaveId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct InterestKey {
    pub(super) slave: SlaveId,
    pub(super) checkout: CheckoutName,
}

#[derive(Clone, Debug)]
pub enum Origin {
    Slave {
        slave: SlaveId,
        checkout: CheckoutName,
    },
    Local,
}

impl Origin {
    pub(super) fn committed(&self, key: &InterestKey) -> bool {
        match self {
            Self::Slave { slave, checkout } => slave == &key.slave && checkout == &key.checkout,
            Self::Local => false,
        }
    }
}

pub(super) struct LiveSlave {
    pub(super) peer: [u8; 32],
    pub(super) session_id: Option<u64>,
    pub(super) checkouts: HashMap<CheckoutName, CanonicalPath>,
    pub(super) priority: Vec<ProtocolMessage>,
    pub(super) outbox: VecDeque<ProtocolMessage>,
    pub(super) writable: bool,
    pub(super) generation: u64,
    pub(super) outbox_notify: Arc<Notify>,
}

pub(super) struct Installed {
    pub(super) displaced_peer: Option<[u8; 32]>,
    pub(super) dropped_slave: Option<SlaveId>,
}

#[derive(Default)]
pub(super) struct Roster {
    pub(super) by_slave: HashMap<SlaveId, LiveSlave>,
    by_peer: HashMap<[u8; 32], SlaveId>,
    by_central: HashMap<CanonicalPath, HashSet<InterestKey>>,
    /// Known case-insensitive checkouts (persisted across temporary disconnects
    /// until the slave re-subscribes with a different checkout set or flag).
    known_case_insensitive: HashMap<InterestKey, CanonicalPath>,
    generations: HashMap<SlaveId, u64>,
}

impl Roster {
    pub(super) fn install(
        &mut self,
        peer: [u8; 32],
        slave: SlaveId,
        checkouts: HashMap<CheckoutName, CanonicalPath>,
        case_insensitive_checkouts: &HashSet<CheckoutName>,
        session_id: Option<u64>,
        outbox_notify: Option<Arc<Notify>>,
    ) -> Installed {
        let dropped_slave = self.by_peer.get(&peer).cloned().filter(|id| id != &slave);
        let mut generation = self
            .generations
            .get(&slave)
            .copied()
            .unwrap_or(0)
            .wrapping_add(1);
        if generation == 0 {
            generation = 1;
        }
        self.generations.insert(slave.clone(), generation);
        let reused = self
            .by_slave
            .get(&slave)
            .filter(|live| live.session_id == session_id)
            .map(|live| Arc::clone(&live.outbox_notify));
        let displaced_peer = self
            .by_slave
            .get(&slave)
            .map(|live| live.peer)
            .filter(|old| old != &peer);
        if let Some(previous) = self.by_peer.get(&peer).cloned() {
            self.forget(&previous);
        }
        self.forget(&slave);
        self.known_case_insensitive
            .retain(|key, _| key.slave != slave);
        for (checkout, central) in &checkouts {
            let key = InterestKey {
                slave: slave.clone(),
                checkout: checkout.clone(),
            };
            self.by_central
                .entry(central.clone())
                .or_default()
                .insert(key.clone());
            if case_insensitive_checkouts.contains(checkout) {
                self.known_case_insensitive.insert(key, central.clone());
            }
        }
        let outbox_notify = outbox_notify
            .or(reused)
            .unwrap_or_else(|| Arc::new(Notify::new()));
        self.by_peer.insert(peer, slave.clone());
        self.by_slave.insert(
            slave,
            LiveSlave {
                peer,
                session_id,
                checkouts,
                priority: Vec::new(),
                outbox: VecDeque::new(),
                writable: true,
                generation,
                outbox_notify,
            },
        );
        Installed {
            displaced_peer,
            dropped_slave,
        }
    }

    fn remove_interest(
        &mut self,
        central: &CanonicalPath,
        slave: &SlaveId,
        checkout: &CheckoutName,
    ) {
        let Some(keys) = self.by_central.get_mut(central) else {
            return;
        };
        keys.remove(&InterestKey {
            slave: slave.clone(),
            checkout: checkout.clone(),
        });
        if keys.is_empty() {
            self.by_central.remove(central);
        }
    }

    pub(super) fn forget(&mut self, slave: &SlaveId) {
        let Some(live) = self.by_slave.remove(slave) else {
            return;
        };
        self.by_peer.remove(&live.peer);
        for (checkout, central) in &live.checkouts {
            self.remove_interest(central, slave, checkout);
        }
    }

    pub(super) fn drop_checkout(&mut self, slave: &SlaveId, checkout: &CheckoutName) {
        let Some(central) = self
            .by_slave
            .get_mut(slave)
            .and_then(|live| live.checkouts.remove(checkout))
        else {
            return;
        };
        self.remove_interest(&central, slave, checkout);
    }

    pub(super) fn disconnect_peer(&mut self, peer: &[u8; 32]) {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return;
        };
        self.forget(&slave);
    }

    pub(super) fn slave_of(&self, peer: &[u8; 32]) -> Option<&SlaveId> {
        self.by_peer.get(peer)
    }

    pub(super) fn peer_of(&self, slave: &SlaveId) -> Option<[u8; 32]> {
        self.by_slave.get(slave).map(|live| live.peer)
    }

    pub(super) fn checkout_central(
        &self,
        peer: &[u8; 32],
        ck: &CheckoutName,
    ) -> Option<&CanonicalPath> {
        self.by_slave
            .get(self.by_peer.get(peer)?)?
            .checkouts
            .get(ck)
    }

    pub(super) fn has_case_insensitive_covering(&self, dir: &CanonicalPath) -> bool {
        self.known_case_insensitive
            .values()
            .any(|central| central.covers(dir))
    }

    pub(super) fn interested(&self, path: &CanonicalPath) -> Vec<InterestKey> {
        let mut out = Vec::new();
        for candidate in self_and_ancestors_str(path.as_str()) {
            if let Some(keys) = self.by_central.get(candidate) {
                out.extend(keys.iter().cloned());
            }
        }
        out
    }

    pub(super) fn interested_under(&self, prefix: &CanonicalPath) -> Vec<InterestKey> {
        let mut out = Vec::new();
        for (central, keys) in &self.by_central {
            if prefix.covers(central) {
                out.extend(keys.iter().cloned());
            }
        }
        out
    }

    pub(super) fn push(&mut self, key: &InterestKey, msg: ProtocolMessage) {
        let Some(live) = self.by_slave.get_mut(&key.slave) else {
            return;
        };
        live.outbox.push_back(msg);
        if live.writable {
            live.outbox_notify.notify_one();
        }
    }

    /// Enqueue a high-priority recovery control frame that is never dropped by
    /// fan-out backpressure (`set_writable(false)`).
    pub(super) fn push_priority(&mut self, slave: &SlaveId, msg: ProtocolMessage) {
        let Some(live) = self.by_slave.get_mut(slave) else {
            return;
        };
        live.priority.push(msg);
        live.outbox_notify.notify_one();
    }

    pub(super) fn take_priority(&mut self, peer: &[u8; 32]) -> Vec<ProtocolMessage> {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return Vec::new();
        };
        match self.by_slave.get_mut(&slave) {
            Some(live) => std::mem::take(&mut live.priority),
            None => Vec::new(),
        }
    }

    pub(super) fn central_of(&self, key: &InterestKey) -> Option<&CanonicalPath> {
        self.by_slave.get(&key.slave)?.checkouts.get(&key.checkout)
    }

    pub(super) fn take_outbox(&mut self, peer: &[u8; 32]) -> Vec<ProtocolMessage> {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return Vec::new();
        };
        match self.by_slave.get_mut(&slave) {
            Some(live) => {
                let mut msgs = std::mem::take(&mut live.priority);
                if live.writable {
                    msgs.extend(live.outbox.drain(..));
                }
                msgs
            }
            None => Vec::new(),
        }
    }

    pub(super) fn set_writable(&mut self, peer: &[u8; 32], writable: bool) -> u64 {
        let Some(slave) = self.by_peer.get(peer).cloned() else {
            return 0;
        };
        let Some(live) = self.by_slave.get_mut(&slave) else {
            return 0;
        };
        let was_writable = live.writable;
        live.writable = writable;
        if writable && !was_writable && (!live.outbox.is_empty() || !live.priority.is_empty()) {
            live.outbox_notify.notify_one();
        }
        0
    }

    pub(super) fn generation(&self, peer: &[u8; 32]) -> Option<u64> {
        let slave = self.by_peer.get(peer)?;
        Some(self.by_slave.get(slave)?.generation)
    }

    pub(super) fn session_id(&self, peer: &[u8; 32]) -> Option<u64> {
        let slave = self.by_peer.get(peer)?;
        self.by_slave.get(slave)?.session_id
    }
}

pub(super) struct Session {
    pub(super) slave: SlaveId,
    pub(super) central: CanonicalPath,
}

pub(super) enum NotSubscribed {
    NoSession,
    UnknownCheckout,
}

impl NotSubscribed {
    pub(super) fn into_failure(self) -> TransferFailure {
        match self {
            Self::NoSession => TransferFailure::NoSession,
            Self::UnknownCheckout => TransferFailure::UnknownCheckout,
        }
    }

    pub(super) fn into_error(self, checkout: &CheckoutName) -> ProtocolMessage {
        ProtocolMessage::error(
            "not_subscribed",
            match self {
                Self::NoSession => "no live session for this key".into(),
                Self::UnknownCheckout => {
                    format!("checkout {} is not in the live set", checkout.as_str())
                }
            },
        )
    }
}

fn self_and_ancestors_str(path: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(path);
    std::iter::from_fn(move || {
        let cur = next?;
        next = if cur == "/" {
            None
        } else {
            match cur.rsplit_once('/') {
                Some(("", _)) => Some("/"),
                Some((head, _)) => Some(head),
                None => None,
            }
        };
        Some(cur)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    fn install_checkout(roster: &mut Roster, peer: u8, slave: &str, ck: &str, central: &str) {
        let mut checkouts = HashMap::new();
        checkouts.insert(CheckoutName::new(ck), p(central));
        roster.install(
            [peer; 32],
            SlaveId::new(slave),
            checkouts,
            &HashSet::new(),
            None,
            None,
        );
    }

    #[test]
    fn interested_matches_root_nested_and_rejects_sibling_prefix_collisions() {
        let mut roster = Roster::default();
        install_checkout(&mut roster, 1, "root-slave", "all", "/");
        install_checkout(&mut roster, 2, "a-slave", "a", "/a");
        install_checkout(&mut roster, 3, "ab-slave", "ab", "/ab");
        install_checkout(&mut roster, 4, "nested-slave", "nested", "/a/sub");

        let names = |path: &str| {
            let mut ids: Vec<String> = roster
                .interested(&p(path))
                .into_iter()
                .map(|k| format!("{}:{}", k.slave.as_str(), k.checkout.as_str()))
                .collect();
            ids.sort();
            ids
        };

        assert_eq!(names("/"), vec!["root-slave:all"]);
        assert_eq!(names("/a"), vec!["a-slave:a", "root-slave:all"]);
        assert_eq!(names("/a/file.txt"), vec!["a-slave:a", "root-slave:all"]);
        assert_eq!(
            names("/a/sub/deep.txt"),
            vec!["a-slave:a", "nested-slave:nested", "root-slave:all"]
        );
        // Sibling prefix collision: `/ab` and `/ab/x` must NOT match `/a`.
        assert_eq!(names("/ab"), vec!["ab-slave:ab", "root-slave:all"]);
        assert_eq!(names("/ab/x"), vec!["ab-slave:ab", "root-slave:all"]);
        assert_eq!(names("/other"), vec!["root-slave:all"]);
    }
}
