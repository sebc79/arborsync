use std::thread::JoinHandle;

use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::sync::oneshot;

type Task<S> = Box<dyn FnOnce(&mut S) + Send + 'static>;

/// Cloneable handle to a single-owner state machine running on a dedicated OS
/// thread off the Tokio async executor. Eliminates `Arc<Mutex<State>>` lock
/// contention and guarantees synchronous `redb` / filesystem calls never starve
/// Tokio worker threads.
pub struct Actor<S> {
    tx: UnboundedSender<Task<S>>,
}

impl<S> Clone for Actor<S> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<S: Send + 'static> Actor<S> {
    pub fn spawn(name: impl Into<String>, mut state: S) -> (Self, JoinHandle<()>) {
        let (tx, mut rx) = unbounded_channel::<Task<S>>();
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while let Some(task) = rx.blocking_recv() {
                    task(&mut state);
                }
            })
            .expect("spawn actor thread");
        (Self { tx }, thread)
    }

    /// Run `f` exclusively on the actor thread and asynchronously await its result.
    /// Returns `None` if the actor thread has already shut down.
    pub async fn try_call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut S) -> R + Send + 'static,
    ) -> Option<R> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Box::new(move |state| {
                let _ = reply_tx.send(f(state));
            }))
            .ok()?;
        reply_rx.await.ok()
    }

    pub async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut S) -> R + Send + 'static,
    ) -> R {
        self.try_call(f).await.expect("actor thread stopped")
    }

    /// Blocking request-reply for dedicated OS threads (such as filesystem watcher loops).
    pub fn call_blocking<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut S) -> R + Send + 'static,
    ) -> Option<R> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Box::new(move |state| {
                let _ = reply_tx.send(f(state));
            }))
            .ok()?;
        reply_rx.blocking_recv().ok()
    }

    /// Fire-and-forget notification (non-blocking; safe inside `Drop`).
    pub fn send(&self, f: impl FnOnce(&mut S) + Send + 'static) {
        let _ = self.tx.send(Box::new(f));
    }
}
