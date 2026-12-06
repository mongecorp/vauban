//! What composition answers under `/api`.

mod lineage;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use utoipa::OpenApi;
use vauban_identity_contract::Sessions;
use vauban_registry::contract::ArtefactHoldings;

use crate::application::port::RepositoryReading;
use crate::contract::Lineage;

pub use lineage::{
    Affordance, HoldingView, LineageQuery, LineageView, PlacementView, Problem, ReleaseState,
};

/// What the lineage route needs: the lineage, who holds each artefact, who may read where, and
/// who is calling.
pub struct LineageApi<L, H, R, S> {
    lineage: L,
    holdings: H,
    reading: R,
    sessions: S,
}

impl<L, H, R, S> LineageApi<L, H, R, S> {
    pub fn new(lineage: L, holdings: H, reading: R, sessions: S) -> Self {
        Self {
            lineage,
            holdings,
            reading,
            sessions,
        }
    }
}

pub fn lineage_router<L, H, R, S>(api: LineageApi<L, H, R, S>) -> Router
where
    L: Lineage + 'static,
    H: ArtefactHoldings + 'static,
    R: RepositoryReading + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(lineage::PATH, get(lineage::lookup::<L, H, R, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(lineage::lookup),
    tags((name = "lineage", description = "Which artefacts contain a component, and where."))
)]
struct LineageDocument;

/// The composition routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    LineageDocument::openapi()
}
