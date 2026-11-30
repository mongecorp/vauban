//! Single-flight fills: the first miss for a digest fetches it, later ones wait for that fetch.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::sync::watch;

use crate::contract::Digest;

#[derive(Default)]
pub(super) struct Flights {
    in_flight: Mutex<HashMap<Digest, watch::Receiver<bool>>>,
}

pub(super) enum Flight<'a> {
    Leading(Leading<'a>),
    Following(watch::Receiver<bool>),
}

/// The fill under way for one digest; followers are released when it is dropped.
pub(super) struct Leading<'a> {
    flights: &'a Flights,
    digest: Digest,
    landed: watch::Sender<bool>,
}

impl Flights {
    pub(super) fn join(&self, digest: &Digest) -> Flight<'_> {
        let mut in_flight = self.lock();
        if let Some(landing) = in_flight.get(digest) {
            return Flight::Following(landing.clone());
        }
        let (landed, landing) = watch::channel(false);
        in_flight.insert(digest.clone(), landing);
        Flight::Leading(Leading {
            flights: self,
            digest: digest.clone(),
            landed,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Digest, watch::Receiver<bool>>> {
        self.in_flight
            .lock()
            .expect("the flights are never left half-updated")
    }
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        self.flights.lock().remove(&self.digest);
        self.landed.send_replace(true);
    }
}

pub(super) async fn landed(mut landing: watch::Receiver<bool>) {
    let _ = landing.wait_for(|has_landed| *has_landed).await;
}
