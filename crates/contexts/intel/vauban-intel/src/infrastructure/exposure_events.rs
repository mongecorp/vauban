//! The outbox handlers after which what artefacts count toward is refreshed, behind exposure's
//! in-ports: registry's holdings changes, intel's own `findings.changed`, and the next page asked
//! for.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::{HoldingsChanged, RepositoryHoldingsChanged};

use crate::application::port::{RefreshExposure, RefreshExposurePages};
use crate::contract::{ExposureRebuildRequested, FindingsChanged, RepositoryExposurePage};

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

pub struct RepositoryHoldingsChangedHandler<P> {
    pages: P,
}

impl<P> RepositoryHoldingsChangedHandler<P> {
    pub fn new(pages: P) -> Self {
        Self { pages }
    }
}

impl<P: RefreshExposurePages> Handler for RepositoryHoldingsChangedHandler<P> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = RepositoryHoldingsChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a repository.holdings_changed event: {error}"))
            })?;
            let first = RepositoryExposurePage {
                repository: changed.repository,
                after: None,
            };
            self.pages
                .refresh_repository(&first)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}

pub struct RepositoryExposurePageHandler<P> {
    pages: P,
}

impl<P> RepositoryExposurePageHandler<P> {
    pub fn new(pages: P) -> Self {
        Self { pages }
    }
}

impl<P: RefreshExposurePages> Handler for RepositoryExposurePageHandler<P> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = RepositoryExposurePage::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an exposure.repository_page event: {error}"))
            })?;
            self.pages
                .refresh_repository(&page)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}

pub struct ExposureRebuildRequestedHandler<P> {
    pages: P,
}

impl<P> ExposureRebuildRequestedHandler<P> {
    pub fn new(pages: P) -> Self {
        Self { pages }
    }
}

impl<P: RefreshExposurePages> Handler for ExposureRebuildRequestedHandler<P> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = ExposureRebuildRequested::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an exposure.rebuild_requested event: {error}"))
            })?;
            self.pages
                .rebuild(&page)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
