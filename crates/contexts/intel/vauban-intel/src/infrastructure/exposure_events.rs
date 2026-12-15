//! The outbox handlers after which what an artefact counts toward is refreshed, behind exposure's
//! in-port: registry's `artefact.holdings_changed` and intel's own `findings.changed`.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::HoldingsChanged;

use crate::application::port::RefreshExposure;
use crate::contract::FindingsChanged;

pub struct HoldingsChangedHandler<R> {
    exposure: R,
}

impl<R> HoldingsChangedHandler<R> {
    pub fn new(exposure: R) -> Self {
        Self { exposure }
    }
}

impl<R: RefreshExposure> Handler for HoldingsChangedHandler<R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = HoldingsChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.holdings_changed event: {error}"))
            })?;
            self.exposure
                .refresh_exposure(&changed.digest)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}

pub struct FindingsChangedExposureHandler<R> {
    exposure: R,
}

impl<R> FindingsChangedExposureHandler<R> {
    pub fn new(exposure: R) -> Self {
        Self { exposure }
    }
}

impl<R: RefreshExposure> Handler for FindingsChangedExposureHandler<R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = FindingsChanged::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a findings.changed event: {error}")))?;
            for digest in &changed.artefacts {
                self.exposure
                    .refresh_exposure(digest)
                    .await
                    .map_err(|failure| Failure::new(failure.to_string()))?;
            }
            Ok(())
        })
    }
}
