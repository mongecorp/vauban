//! The memory a process lets its transfers take together, whatever they carry: each takes a share
//! of it first, and waits for its turn while the others hold it all.

mod container;
mod held_body;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use vauban_telemetry::{Kind, Sample};

use container::memory_limit;
pub use held_body::{BodyRefused, HeldBody};

pub const MIB: usize = 1024 * 1024;

/// What a container without a memory limit is taken to have.
const UNLIMITED: usize = 2 * 1024 * MIB;
/// How long a transfer waits for its turn before it is refused.
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct MemoryBudget {
    bytes: usize,
    left: Arc<Semaphore>,
    /// The half of it that what is held to be stored takes.
    left_to_store: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
}

/// Bytes of the budget, given back once dropped.
#[derive(Debug)]
pub struct Share(Vec<OwnedSemaphorePermit>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShareRefused {
    #[error("{asked} bytes are more than the {budget} of the whole memory budget")]
    LargerThanBudget { asked: usize, budget: usize },
    #[error("the memory budget stayed taken for {} s", PATIENCE.as_secs())]
    StillTaken,
}

impl MemoryBudget {
    pub fn of(bytes: usize) -> Self {
        Self {
            bytes,
            left: Arc::new(Semaphore::new(bytes)),
            left_to_store: Arc::new(Semaphore::new(bytes / 2)),
            waiting: Arc::default(),
        }
    }

    /// Half of what this container may take: the rest is for what no share covers.
    pub fn of_this_container() -> Self {
        Self::of(memory_limit().unwrap_or(UNLIMITED) / 2)
    }

    /// The most [`Self::share_to_store`] gives.
    pub fn largest_to_store(&self) -> usize {
        self.bytes / 2
    }

    pub async fn share(&self, bytes: usize) -> Result<Share, ShareRefused> {
        let taken = self.taken(&self.left, bytes, self.bytes).await?;
        Ok(Share(vec![taken]))
    }

    /// A share for what is held whole before it is stored. Such shares take half of the budget at
    /// most, so that storing never waits for what itself waits to be stored.
    pub async fn share_to_store(&self, bytes: usize) -> Result<Share, ShareRefused> {
        let most = self.largest_to_store();
        let to_store = self.taken(&self.left_to_store, bytes, most).await?;
        let taken = self.taken(&self.left, bytes, self.bytes).await?;
        Ok(Share(vec![to_store, taken]))
    }

    async fn taken(
        &self,
        left: &Arc<Semaphore>,
        bytes: usize,
        budget: usize,
    ) -> Result<OwnedSemaphorePermit, ShareRefused> {
        let larger = ShareRefused::LargerThanBudget {
            asked: bytes,
            budget,
        };
        if bytes > budget {
            return Err(larger);
        }
        let asked = u32::try_from(bytes).map_err(|_| larger)?;
        if let Ok(taken) = left.clone().try_acquire_many_owned(asked) {
            return Ok(taken);
        }
        let _waiting = Waiting::among(&self.waiting);
        match timeout(PATIENCE, left.clone().acquire_many_owned(asked)).await {
            Ok(taken) => Ok(taken.expect("the budget is never closed")),
            Err(_) => Err(ShareRefused::StillTaken),
        }
    }

    pub fn samples(&self) -> Vec<Sample> {
        [
            (
                "vauban_memory_budget_bytes",
                "Bytes of memory transfers may take together.",
                self.bytes,
            ),
            (
                "vauban_memory_budget_used_bytes",
                "Bytes of the memory budget transfers hold.",
                self.bytes - self.left.available_permits(),
            ),
            (
                "vauban_memory_budget_waiting",
                "Transfers waiting for their share of the memory budget.",
                self.waiting.load(Ordering::Relaxed),
            ),
        ]
        .map(|(name, help, value)| Sample {
            name,
            help,
            kind: Kind::Gauge,
            value: value as f64,
            labels: Vec::new(),
        })
        .into()
    }
}

impl Share {
    /// Gives back what is beyond `bytes`.
    pub fn shrink_to(&mut self, bytes: usize) {
        for taken in &mut self.0 {
            drop(taken.split(taken.num_permits().saturating_sub(bytes)));
        }
    }
}

/// One transfer counted among those waiting, until it is dropped.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    fn among(waiting: &'a AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::Relaxed);
        Self(waiting)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sampled(budget: &MemoryBudget) -> [f64; 3] {
        let samples = budget.samples();
        [samples[0].value, samples[1].value, samples[2].value]
    }

    #[tokio::test]
    async fn a_transfer_waits_while_the_others_hold_the_budget_and_goes_on_once_one_ends() {
        let budget = MemoryBudget::of(10);
        let first = budget.share(10).await.expect("the budget is free");
        let asking = budget.clone();
        let waiting = tokio::spawn(async move { asking.share(4).await.map(drop) });
        tokio::task::yield_now().await;
        assert_eq!(sampled(&budget), [10.0, 10.0, 1.0]);

        drop(first);

        assert_eq!(waiting.await.expect("it ends"), Ok(()));
        assert_eq!(sampled(&budget), [10.0, 0.0, 0.0]);
    }

    #[tokio::test]
    async fn a_transfer_larger_than_the_whole_budget_is_refused_at_once() {
        let refused = MemoryBudget::of(10).share(11).await.map(drop);

        assert_eq!(
            refused,
            Err(ShareRefused::LargerThanBudget {
                asked: 11,
                budget: 10
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_transfer_is_refused_once_it_waited_too_long() {
        let budget = MemoryBudget::of(10);
        let _held = budget.share(10).await.expect("the budget is free");

        assert_eq!(
            budget.share(1).await.map(drop),
            Err(ShareRefused::StillTaken)
        );
        assert_eq!(sampled(&budget), [10.0, 10.0, 0.0]);
    }

    #[tokio::test]
    async fn what_is_held_to_be_stored_leaves_half_the_budget_to_storing_it() {
        let budget = MemoryBudget::of(10);
        let _held = budget.share_to_store(5).await.expect("the half is free");
        let asking = budget.clone();
        tokio::spawn(async move { asking.share_to_store(1).await.map(drop) });
        tokio::task::yield_now().await;
        assert_eq!(sampled(&budget), [10.0, 5.0, 1.0]);

        assert!(budget.share(5).await.is_ok());
    }

    #[tokio::test]
    async fn a_share_gives_back_what_its_transfer_turns_out_not_to_need() {
        let budget = MemoryBudget::of(10);
        let mut share = budget.share(8).await.expect("the budget is free");

        share.shrink_to(3);
        share.shrink_to(5);

        assert_eq!(sampled(&budget), [10.0, 3.0, 0.0]);
    }
}
