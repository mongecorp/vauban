//! The places downloads take. One is kept for each of the first upstream registries that ask, so that
//! a slow one never holds up another; the upstreams beyond them share one more.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::select;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// How many downloads several upstreams run at once beyond what one alone may, the last of them
/// shared by the upstreams no place is kept for.
const BEYOND_ONE_UPSTREAM: usize = 4;

#[derive(Clone)]
pub(super) struct DownloadPlaces {
    /// For whichever upstream asks.
    shared: Arc<Semaphore>,
    /// Kept for each upstream downloading or waiting to.
    kept: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    /// For the upstreams no place is kept for.
    left_over: Arc<Semaphore>,
}

impl DownloadPlaces {
    /// `at_once` for one upstream alone, and [`BEYOND_ONE_UPSTREAM`] more however many ask.
    pub(super) fn new(at_once: usize) -> Self {
        Self {
            shared: Arc::new(Semaphore::new(at_once.saturating_sub(1))),
            kept: Arc::default(),
            left_over: Arc::new(Semaphore::new(1)),
        }
    }

    pub(super) async fn taken_for(
        &self,
        registry: &str,
    ) -> Result<OwnedSemaphorePermit, AcquireError> {
        let either = select(
            Box::pin(self.kept_for(registry).acquire_owned()),
            Box::pin(Arc::clone(&self.shared).acquire_owned()),
        );
        either.await.factor_first().0
    }

    fn kept_for(&self, registry: &str) -> Arc<Semaphore> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.retain(|_, place| Arc::strong_count(place) > 1);
        if let Some(place) = kept.get(registry) {
            return Arc::clone(place);
        }
        if kept.len() == BEYOND_ONE_UPSTREAM {
            return Arc::clone(&self.left_over);
        }
        let place = Arc::new(Semaphore::new(1));
        kept.insert(registry.to_owned(), Arc::clone(&place));
        place
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;

    /// Takes every place `registry` can have now.
    fn all_taken(places: &DownloadPlaces, registry: &str) -> Vec<OwnedSemaphorePermit> {
        std::iter::from_fn(|| places.taken_for(registry).now_or_never())
            .map(|place| place.expect("the places are never closed"))
            .collect()
    }

    /// Every place each of `upstreams` can have, one upstream after another.
    fn all_taken_by(places: &DownloadPlaces, upstreams: usize) -> Vec<Vec<OwnedSemaphorePermit>> {
        (0..upstreams)
            .map(|upstream| all_taken(places, &format!("{upstream}.test")))
            .collect()
    }

    #[test]
    fn one_upstream_alone_takes_as_many_as_it_may() {
        let places = DownloadPlaces::new(8);

        assert_eq!(all_taken(&places, "slow.test").len(), 8);
    }

    #[test]
    fn another_upstream_has_a_place_while_one_uses_all_it_may() {
        let places = DownloadPlaces::new(8);
        let _slow = all_taken(&places, "slow.test");

        assert_eq!(all_taken(&places, "fast.test").len(), 1);
    }

    #[test]
    fn upstreams_together_take_four_more_than_one_alone_and_no_more() {
        let places = DownloadPlaces::new(8);

        let taken = all_taken_by(&places, 20);

        assert_eq!(taken.iter().map(Vec::len).sum::<usize>(), 12);
    }

    #[test]
    fn an_upstream_no_place_is_left_for_has_one_once_another_is_released() {
        let places = DownloadPlaces::new(8);
        let mut taken = all_taken_by(&places, 20);
        assert!(all_taken(&places, "late.test").is_empty());

        taken[1].clear();

        assert_eq!(all_taken(&places, "late.test").len(), 1);
    }
}
