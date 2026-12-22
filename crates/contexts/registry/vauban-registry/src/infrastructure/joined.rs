use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};

type Ending<V> = Shared<BoxFuture<'static, Option<V>>>;

/// Work in progress, each in a task of its own that whoever wants the same thing joins, and that
/// goes on when they leave.
pub(super) struct Joined<K, V> {
    running: Arc<Mutex<HashMap<K, Ending<V>>>>,
}

impl<K, V> Clone for Joined<K, V> {
    fn clone(&self) -> Self {
        Self {
            running: Arc::clone(&self.running),
        }
    }
}

impl<K, V> Default for Joined<K, V> {
    fn default() -> Self {
        Self {
            running: Arc::default(),
        }
    }
}

impl<K, V> Joined<K, V>
where
    K: Clone + Eq + Hash + Send + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// What the work under `key` comes to, started unless it is running; none if it panicked.
    pub(super) fn join<W>(&self, key: K, work: impl FnOnce() -> W) -> Ending<V>
    where
        W: Future<Output = V> + Send + 'static,
    {
        let mut running = lock(&self.running);
        if let Some(ending) = running.get(&key) {
            return ending.clone();
        }
        let (work, map, asked) = (work(), Arc::clone(&self.running), key.clone());
        let task = tokio::spawn(async move {
            // Made once it runs: a runtime that is stopping drops this at once, under the lock.
            let _ended = Ended {
                running: map,
                key: asked,
            };
            work.await
        });
        let ending = task.map(Result::ok).boxed().shared();
        running.insert(key, ending.clone());
        ending
    }
}

/// Forgets work once its task ends, however it does.
struct Ended<K: Eq + Hash, V> {
    running: Arc<Mutex<HashMap<K, Ending<V>>>>,
    key: K,
}

impl<K: Eq + Hash, V> Drop for Ended<K, V> {
    fn drop(&mut self) {
        lock(&self.running).remove(&self.key);
    }
}

fn lock<T>(running: &Mutex<T>) -> MutexGuard<'_, T> {
    running.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn lets_the_runtime_stop_while_work_is_started() {
        let (stopped, stops) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_time()
                .build()
                .expect("a runtime");
            runtime.spawn(async {
                std::thread::sleep(Duration::from_millis(300));
                drop(Joined::<u8, ()>::default().join(1, std::future::pending));
            });
            std::thread::sleep(Duration::from_millis(50));
            drop(runtime);
            let _ = stopped.send(());
        });

        let stop = stops.recv_timeout(Duration::from_secs(5));

        assert!(stop.is_ok(), "the runtime never stopped");
    }
}
