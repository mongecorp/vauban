//! What composition answers under `/api`.

mod artefact_composition;
mod lineage;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use utoipa::OpenApi;
use vauban_identity_contract::Sessions;
use vauban_registry::contract::{ArtefactHoldings, ArtefactPlacements};

use crate::application::port::RepositoryReading;
use crate::contract::{ArtefactCompositions, AwaitedCompositions, Lineage};

pub use artefact_composition::{
    ArtefactCompositionView, ComponentView, UnknownCompositionView, UnreadRecordView,
};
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

/// What the composition route for one artefact needs: where the caller may read it, what it is
/// made of, and who is calling.
pub struct ArtefactCompositionApi<P, C, N, S> {
    placements: P,
    compositions: C,
    awaited: N,
    sessions: S,
}

impl<P, C, N, S> ArtefactCompositionApi<P, C, N, S> {
    pub fn new(placements: P, compositions: C, awaited: N, sessions: S) -> Self {
        Self {
            placements,
            compositions,
            awaited,
            sessions,
        }
    }
}

pub fn artefact_composition_router<P, C, N, S>(api: ArtefactCompositionApi<P, C, N, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    C: ArtefactCompositions + 'static,
    N: AwaitedCompositions + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(
            artefact_composition::PATH,
            get(artefact_composition::read::<P, C, N, S>),
        )
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(lineage::lookup, artefact_composition::read),
    tags((name = "lineage", description = "Which artefacts contain a component, and where."))
)]
struct LineageDocument;

/// The composition routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    LineageDocument::openapi()
}
