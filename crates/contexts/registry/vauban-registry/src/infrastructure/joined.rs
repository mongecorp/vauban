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
        let ended = Ended {
            running: Arc::clone(&self.running),
            key: key.clone(),
        };
        let work = work();
        let task = tokio::spawn(async move {
            let _ended = ended;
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
