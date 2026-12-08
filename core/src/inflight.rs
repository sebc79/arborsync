use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::hash::ContentHash;
use crate::path::CanonicalPath;

struct InflightEntry {
    hash: ContentHash,
    until: Instant,
    consumed: bool,
    generation: u64,
}

pub(crate) struct Inflight {
    window: Duration,
    next_generation: u64,
    entries: HashMap<CanonicalPath, InflightEntry>,
    expiries: VecDeque<(Instant, u64, CanonicalPath)>,
}

impl Inflight {
    pub(crate) fn new(debounce: Duration) -> Self {
        Self {
            window: debounce * 2,
            next_generation: 0,
            entries: HashMap::new(),
            expiries: VecDeque::new(),
        }
    }

    pub(crate) fn set_window(&mut self, debounce: Duration) {
        let next = debounce * 2;
        if next < self.window {
            let mut ordered: Vec<(Instant, u64, CanonicalPath)> = self
                .entries
                .iter()
                .map(|(path, entry)| (entry.until, entry.generation, path.clone()))
                .collect();
            ordered.sort_by_key(|(until, generation, _)| (*until, *generation));
            self.expiries = ordered.into();
        }
        self.window = next;
    }

    pub(crate) fn arm(&mut self, path: CanonicalPath, hash: ContentHash) {
        self.arm_at(path, hash, Instant::now());
    }

    fn arm_at(&mut self, path: CanonicalPath, hash: ContentHash, now: Instant) {
        self.prune(now);
        let until = now + self.window;
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.push_expiry(until, generation, path.clone());
        self.entries.insert(
            path,
            InflightEntry {
                hash,
                until,
                consumed: false,
                generation,
            },
        );
    }

    pub(crate) fn disarm(&mut self, path: &CanonicalPath) {
        self.entries.remove(path);
    }

    pub(crate) fn consume_if_echo(&mut self, path: &CanonicalPath, hash: &ContentHash) -> bool {
        self.consume_if_echo_at(path, hash, Instant::now())
    }

    fn consume_if_echo_at(
        &mut self,
        path: &CanonicalPath,
        hash: &ContentHash,
        now: Instant,
    ) -> bool {
        self.prune(now);
        let Some(entry) = self.entries.get_mut(path) else {
            return false;
        };
        if entry.until <= now || entry.consumed || &entry.hash != hash {
            return false;
        }
        entry.consumed = true;
        true
    }

    pub(crate) fn is_armed(&mut self, path: &CanonicalPath) -> bool {
        self.is_armed_at(path, Instant::now())
    }

    fn is_armed_at(&mut self, path: &CanonicalPath, now: Instant) -> bool {
        self.prune(now);
        self.entries.get(path).is_some_and(|entry| entry.until > now)
    }

    fn push_expiry(&mut self, until: Instant, generation: u64, path: CanonicalPath) {
        if self
            .expiries
            .back()
            .is_some_and(|(last_until, _, _)| until < *last_until)
        {
            let idx = self
                .expiries
                .partition_point(|(u, g, _)| (*u, *g) <= (until, generation));
            self.expiries.insert(idx, (until, generation, path));
        } else {
            self.expiries.push_back((until, generation, path));
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((until, _, _)) = self.expiries.front() {
            if *until > now {
                break;
            }
            let (_, generation, path) = self.expiries.pop_front().expect("checked front");
            if self
                .entries
                .get(&path)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.entries.remove(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    fn h(byte: u8) -> ContentHash {
        ContentHash::from_bytes([byte; 32])
    }

    #[test]
    fn arm_prunes_expired_entries_without_ever_checking_old_paths() {
        let mut inflight = Inflight::new(Duration::from_millis(50)); // window = 100ms
        let t0 = Instant::now();
        for i in 0..20 {
            inflight.arm_at(p(&format!("/old/{i}")), h(i as u8), t0);
        }
        assert_eq!(inflight.entries.len(), 20);
        assert_eq!(inflight.expiries.len(), 20);

        let after = t0 + Duration::from_millis(100);
        inflight.arm_at(p("/fresh"), h(99), after);
        assert_eq!(
            inflight.entries.len(),
            1,
            "expired entries must be pruned inside arm()"
        );
        assert_eq!(inflight.expiries.len(), 1);
        assert!(inflight.is_armed_at(&p("/fresh"), after));
        assert!(!inflight.is_armed_at(&p("/old/0"), after));
    }

    #[test]
    fn rearm_keeps_newer_generation_when_older_expiry_fires() {
        let mut inflight = Inflight::new(Duration::from_millis(50)); // window = 100ms
        let t0 = Instant::now();
        let path = p("/src/a.txt");
        inflight.arm_at(path.clone(), h(1), t0);
        inflight.arm_at(path.clone(), h(2), t0 + Duration::from_millis(60));

        // First expiry fires at t0 + 100ms, but second generation lives until t0 + 160ms.
        let t1 = t0 + Duration::from_millis(110);
        assert!(inflight.is_armed_at(&path, t1));
        assert!(!inflight.consume_if_echo_at(&path, &h(1), t1));
        assert!(inflight.consume_if_echo_at(&path, &h(2), t1));
        assert!(!inflight.consume_if_echo_at(&path, &h(2), t1));

        let t2 = t0 + Duration::from_millis(160);
        assert!(!inflight.is_armed_at(&path, t2));
        assert!(inflight.entries.is_empty());
    }

    #[test]
    fn shrinking_window_keeps_expiry_queue_ordered() {
        let mut inflight = Inflight::new(Duration::from_secs(5)); // window = 10s
        let t0 = Instant::now();
        inflight.arm_at(p("/long"), h(1), t0);
        inflight.set_window(Duration::from_millis(50)); // window = 100ms
        inflight.arm_at(p("/short"), h(2), t0 + Duration::from_millis(10));

        let t1 = t0 + Duration::from_millis(120);
        assert!(!inflight.is_armed_at(&p("/short"), t1));
        assert!(inflight.is_armed_at(&p("/long"), t1));
        assert_eq!(inflight.entries.len(), 1);

        let t2 = t0 + Duration::from_secs(10);
        assert!(!inflight.is_armed_at(&p("/long"), t2));
        assert!(inflight.entries.is_empty());
    }
}
