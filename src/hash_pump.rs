use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use arborsync_core::hashing::{HashDone, HashKey, HashNeed, HashOutcome};
use tokio::task::{JoinError, JoinSet};

pub const DEFAULT_BATCH_SIZE: usize = 64;

type Runner = Arc<dyn Fn(HashNeed) -> HashDone + Send + Sync>;

/// Bounded `spawn_blocking` hashing pump shared by master and slave daemons.
///
/// Limits in-flight hashing tasks to the configured worker cap, batches
/// completed hashes before index commits, and converts worker panics or join
/// failures into `HashOutcome::Io` outcomes so in-flight counts never leak.
pub struct HashPump {
    batch_size: usize,
    queued: VecDeque<HashNeed>,
    held: Vec<HashDone>,
    tasks: JoinSet<HashDone>,
    runner: Runner,
}

impl Default for HashPump {
    fn default() -> Self {
        Self::new()
    }
}

impl HashPump {
    pub fn new() -> Self {
        Self::with_batch_size(DEFAULT_BATCH_SIZE)
    }

    pub fn with_batch_size(batch_size: usize) -> Self {
        Self {
            batch_size: batch_size.max(1),
            queued: VecDeque::new(),
            held: Vec::new(),
            tasks: JoinSet::new(),
            runner: Arc::new(HashNeed::run),
        }
    }

    #[cfg(test)]
    pub fn with_runner(
        batch_size: usize,
        runner: impl Fn(HashNeed) -> HashDone + Send + Sync + 'static,
    ) -> Self {
        Self {
            batch_size: batch_size.max(1),
            queued: VecDeque::new(),
            held: Vec::new(),
            tasks: JoinSet::new(),
            runner: Arc::new(runner),
        }
    }

    pub fn offer(
        &mut self,
        needs: impl IntoIterator<Item = HashNeed>,
        cap: usize,
        on_start: impl FnMut(&HashKey),
    ) {
        self.queued.extend(needs);
        self.kick(cap, on_start);
    }

    pub fn kick(&mut self, cap: usize, mut on_start: impl FnMut(&HashKey)) {
        let cap = cap.max(1);
        while self.tasks.len() < cap {
            let Some(need) = self.queued.pop_front() else {
                break;
            };
            on_start(&need.key);
            let key = need.key.clone();
            let previous = need.previous.clone();
            let generation = need.generation;
            let root_identity = Some((
                need.target.root_handle().dev(),
                need.target.root_handle().ino(),
            ));
            let runner = Arc::clone(&self.runner);
            self.tasks.spawn(async move {
                match tokio::task::spawn_blocking(move || runner(need)).await {
                    Ok(done) => done,
                    Err(err) => {
                        log::warn!("hash worker failed for {key:?}: {err}");
                        HashDone {
                            key,
                            previous,
                            generation,
                            outcome: HashOutcome::Io(io::ErrorKind::Other),
                            snapshot: None,
                            root_identity,
                        }
                    }
                }
            });
        }
    }

    pub fn has_inflight(&self) -> bool {
        !self.tasks.is_empty()
    }

    #[cfg(test)]
    pub fn inflight_len(&self) -> usize {
        self.tasks.len()
    }

    pub fn queued_len(&self) -> usize {
        self.queued.len()
    }

    pub async fn next_done(&mut self) -> Option<Result<HashDone, JoinError>> {
        self.tasks.join_next().await
    }

    pub fn absorb_ready(&mut self, first: Result<HashDone, JoinError>) {
        self.record(first);
        while self.held.len() < self.batch_size {
            match self.tasks.try_join_next() {
                Some(more) => self.record(more),
                None => break,
            }
        }
    }

    pub fn take_ready_batch(&mut self) -> Option<Vec<HashDone>> {
        if !self.held.is_empty()
            && (self.held.len() >= self.batch_size
                || (self.tasks.is_empty() && self.queued.is_empty()))
        {
            Some(std::mem::take(&mut self.held))
        } else {
            None
        }
    }

    fn record(&mut self, joined: Result<HashDone, JoinError>) {
        match joined {
            Ok(done) => self.held.push(done),
            Err(err) => log::warn!("hash task join failed: {err}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use arborsync_core::CanonicalPath;
    use arborsync_core::hash::ContentHash;
    use arborsync_core::meta::{FileMetadata, RootHandle, RootedTarget};

    use super::*;

    fn need(name: &str) -> HashNeed {
        let path = CanonicalPath::parse(&format!("/src/{name}")).unwrap();
        let root = RootHandle::open(std::env::temp_dir().as_path()).unwrap();
        HashNeed {
            key: HashKey::Central(path.clone()),
            target: RootedTarget::new(root, path),
            previous: None,
            generation: 0,
        }
    }

    fn ok_done(need: HashNeed, byte: u8) -> HashDone {
        let root_identity = Some((
            need.target.root_handle().dev(),
            need.target.root_handle().ino(),
        ));
        HashDone {
            key: need.key,
            previous: need.previous,
            generation: need.generation,
            outcome: HashOutcome::File(FileMetadata::file(
                4,
                1,
                0o100644,
                ContentHash::from_bytes([byte; 32]),
            )),
            snapshot: None,
            root_identity,
        }
    }

    #[tokio::test]
    async fn bounded_concurrency_never_exceeds_worker_cap() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_bg = Arc::clone(&active);
        let peak_bg = Arc::clone(&peak);

        let mut pump = HashPump::with_runner(64, move |need| {
            let now = active_bg.fetch_add(1, Ordering::SeqCst) + 1;
            peak_bg.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(10));
            active_bg.fetch_sub(1, Ordering::SeqCst);
            ok_done(need, 1)
        });

        let needs: Vec<_> = (0..18).map(|i| need(&format!("f{i:02}"))).collect();
        let mut started = 0usize;
        pump.offer(needs, 3, |_| started += 1);
        assert_eq!(started, 3);
        assert_eq!(pump.inflight_len(), 3);
        assert_eq!(pump.queued_len(), 15);

        let mut completed = Vec::new();
        while pump.has_inflight() {
            let first = pump.next_done().await.expect("inflight task");
            pump.absorb_ready(first);
            pump.kick(3, |_| started += 1);
            if let Some(batch) = pump.take_ready_batch() {
                completed.extend(batch);
            }
        }
        assert_eq!(started, 18);
        assert_eq!(completed.len(), 18);
        assert_eq!(pump.inflight_len(), 0);
        assert_eq!(pump.queued_len(), 0);
        assert!(
            peak.load(Ordering::SeqCst) <= 3,
            "peak concurrency exceeded cap: {}",
            peak.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn batching_groups_results_and_flushes_final_remainder() {
        let mut pump = HashPump::with_runner(4, |need| ok_done(need, 2));
        let needs: Vec<_> = (0..10).map(|i| need(&format!("b{i:02}"))).collect();
        pump.offer(needs, 4, |_| {});

        let mut batch_sizes = Vec::new();
        let mut keys = HashSet::new();
        while pump.has_inflight() {
            let first = pump.next_done().await.expect("inflight task");
            pump.absorb_ready(first);
            pump.kick(4, |_| {});
            if let Some(batch) = pump.take_ready_batch() {
                assert!(batch.len() <= 4, "batch exceeded configured size: {}", batch.len());
                batch_sizes.push(batch.len());
                for done in batch {
                    keys.insert(done.key);
                }
            }
        }

        assert_eq!(keys.len(), 10);
        assert!(
            batch_sizes.len() >= 3,
            "expected at least 3 batches for 10 items with batch_size 4, got {batch_sizes:?}"
        );
        assert!(pump.take_ready_batch().is_none());
    }

    #[tokio::test]
    async fn worker_panic_recovers_without_leaking_inflight_slots() {
        let mut pump = HashPump::with_runner(4, |need| {
            if need.target.relative().name().starts_with("boom") {
                panic!("simulated blocking hash panic");
            }
            ok_done(need, 7)
        });

        let needs = vec![
            need("boom-1"),
            need("ok-1"),
            need("boom-2"),
            need("ok-2"),
            need("ok-3"),
        ];
        pump.offer(needs, 2, |_| {});

        let mut ok_count = 0usize;
        let mut io_err_keys = HashSet::new();
        while pump.has_inflight() {
            let first = pump.next_done().await.expect("inflight task");
            pump.absorb_ready(first);
            pump.kick(2, |_| {});
            if let Some(batch) = pump.take_ready_batch() {
                for done in batch {
                    match done.outcome {
                        HashOutcome::File(_) => ok_count += 1,
                        HashOutcome::Io(io::ErrorKind::Other) => {
                            io_err_keys.insert(done.key);
                        }
                        other => panic!("unexpected outcome {other:?}"),
                    }
                }
            }
        }

        assert_eq!(ok_count, 3);
        assert_eq!(io_err_keys.len(), 2);
        assert_eq!(pump.inflight_len(), 0);
        assert_eq!(pump.queued_len(), 0);

        // Subsequent work must still run cleanly with full capacity available.
        pump.offer([need("after-1"), need("after-2")], 2, |_| {});
        assert_eq!(pump.inflight_len(), 2);
        let mut after = 0usize;
        while pump.has_inflight() {
            let first = pump.next_done().await.expect("inflight task");
            pump.absorb_ready(first);
            pump.kick(2, |_| {});
            if let Some(batch) = pump.take_ready_batch() {
                after += batch.len();
            }
        }
        assert_eq!(after, 2);
    }
}
