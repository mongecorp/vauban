//! Composition: how far it reads a layer, what it reacts to, and its screens.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use sqlx::PgPool;
use vauban_composition::contract::COMPOSITION_RECORDED;
use vauban_composition::domain::{Composer, Extractor, SbomAttachment, TraversalLimits};
use vauban_composition::infrastructure::http::LineageApi;
use vauban_composition::infrastructure::{
    ArtefactHeldAsHandler, ArtefactIngestedHandler, AuthorisedReading, COMPOSITION,
    CompositionRecordedHandler, MavenSbomSuppliedHandler, PostgresCompositionRecords,
    PostgresLineage, SbomHoldingsChangedHandler, SbomProvenanceChangedHandler,
    StoredAwaitedCompositions, StoredImageManifests, StoredLayerTraversal, SuppliedSbomSettling,
    TemporaryRpmSqlite, http as composition_http,
};
use vauban_identity::domain::SessionLifetime;
use vauban_identity::infrastructure::http::SessionCaller;
use vauban_identity::infrastructure::postgres::PostgresSessions;
use vauban_outbox::Worker;
use vauban_provenance::contract::PROVENANCE_CHANGED;
use vauban_registry::application::ReferrerAttachment;
use vauban_registry::contract::{
    ARTEFACT_HELD_AS, ARTEFACT_INGESTED, HOLDINGS_CHANGED, MAVEN_SBOM_SUPPLIED,
};
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresManifests, PostgresPlacements,
};

use crate::contexts::storage::DurableStore;
use crate::contexts::{Screens, authorising};

/// The hard limits on reading an image's layers; each unset one keeps its default.
#[derive(clap::Args)]
pub struct ExtractionSettings {
    #[arg(long, env = "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER")]
    extraction_inflated_bytes_per_layer: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_IMAGE")]
    extraction_inflated_bytes_per_image: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_ENTRIES")]
    extraction_entries: Option<usize>,
    #[arg(long, env = "VAUBAN_EXTRACTION_PATH_DEPTH")]
    extraction_path_depth: Option<usize>,
    #[arg(long, env = "VAUBAN_EXTRACTION_PACKAGE_DATABASE_BYTES")]
    extraction_package_database_bytes: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_EXECUTABLE_BYTES")]
    extraction_executable_bytes: Option<u64>,
    #[arg(long, env = "VAUBAN_EXTRACTION_DURATION_SECONDS")]
    extraction_duration_seconds: Option<u64>,
}

impl ExtractionSettings {
    fn limits(&self) -> TraversalLimits {
        let default = TraversalLimits::default();
        TraversalLimits {
            inflated_bytes_per_layer: self
                .extraction_inflated_bytes_per_layer
                .unwrap_or(default.inflated_bytes_per_layer),
            inflated_bytes_per_image: self
                .extraction_inflated_bytes_per_image
                .unwrap_or(default.inflated_bytes_per_image),
            entries: self.extraction_entries.unwrap_or(default.entries),
            path_depth: self.extraction_path_depth.unwrap_or(default.path_depth),
            package_database_bytes: self
                .extraction_package_database_bytes
                .unwrap_or(default.package_database_bytes),
            executable_bytes: self
                .extraction_executable_bytes
                .unwrap_or(default.executable_bytes),
            duration: self
                .extraction_duration_seconds
                .map_or(default.duration, Duration::from_secs),
        }
    }
}

pub const SUBSCRIPTION: (&str, &[&str]) = (
    COMPOSITION,
    &[
        ARTEFACT_HELD_AS,
        HOLDINGS_CHANGED,
        ARTEFACT_INGESTED,
        COMPOSITION_RECORDED,
        MAVEN_SBOM_SUPPLIED,
        PROVENANCE_CHANGED,
    ],
);

pub fn subscribed(
    worker: Worker,
    pool: &PgPool,
    custody: &Arc<DurableStore>,
    extraction: &ExtractionSettings,
) -> Worker {
    let composer = || composer(custody.clone(), pool.clone(), extraction.limits());
    worker
        .subscribe(
            ARTEFACT_INGESTED,
            COMPOSITION,
            SuppliedSbomSettling::new(
                ArtefactIngestedHandler::new(composer()),
                PostgresArtefactHoldings::new(pool.clone()),
                PostgresCompositionRecords::new(pool.clone()),
            ),
        )
        .subscribe(
            ARTEFACT_HELD_AS,
            COMPOSITION,
            ArtefactHeldAsHandler::new(composer()),
        )
        .subscribe(
            MAVEN_SBOM_SUPPLIED,
            COMPOSITION,
            MavenSbomSuppliedHandler::new(composer()),
        )
        .subscribe(
            COMPOSITION_RECORDED,
            COMPOSITION,
            CompositionRecordedHandler::new(sbom_attachment(custody.clone(), pool.clone())),
        )
        .subscribe(
            HOLDINGS_CHANGED,
            COMPOSITION,
            SbomHoldingsChangedHandler::new(
                PostgresArtefactHoldings::new(pool.clone()),
                PostgresCompositionRecords::new(pool.clone()),
            ),
        )
        .subscribe(
            PROVENANCE_CHANGED,
            COMPOSITION,
            SbomProvenanceChangedHandler::new(
                PostgresArtefactHoldings::new(pool.clone()),
                PostgresCompositionRecords::new(pool.clone()),
            ),
        )
}

/// Composition's reaction to an ingested artefact: its layers, read from the durable store.
fn composer(
    store: Arc<DurableStore>,
    pool: PgPool,
    limits: TraversalLimits,
) -> Composer<
    StoredImageManifests<DurableStore>,
    Extractor<StoredLayerTraversal<DurableStore>, TemporaryRpmSqlite>,
    PostgresCompositionRecords,
    PostgresPlacements,
> {
    let traversal = StoredLayerTraversal::new(store.clone(), limits);
    Composer::new(
        StoredImageManifests::new(store),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        PostgresPlacements::new(pool),
    )
}

/// Composition's reaction to its own outcome: the canonical SBOM, attached through the registry.
fn sbom_attachment(
    custody: Arc<DurableStore>,
    pool: PgPool,
) -> SbomAttachment<PostgresCompositionRecords, ReferrerAttachment<PostgresManifests, DurableStore>>
{
    SbomAttachment::new(
        PostgresCompositionRecords::new(pool.clone()),
        ReferrerAttachment::new(PostgresManifests::new(pool), custody),
    )
}

/// Which artefacts contain a component, answered to a signed-in caller as far as it may read.
pub fn lineage(pool: &PgPool, reads: &PgPool, lifetime: SessionLifetime) -> Router {
    composition_http::lineage_router(LineageApi::new(
        PostgresLineage::new(reads.clone()),
        PostgresArtefactHoldings::new(reads.clone()),
        AuthorisedReading::new(authorising(pool)),
        SessionCaller::new(PostgresSessions::new(pool.clone()), lifetime),
    ))
}

pub fn screens(screens: &Screens) -> Router {
    composition_http::artefact_composition_router(composition_http::ArtefactCompositionApi::new(
        screens.placements_through(&screens.reads),
        PostgresCompositionRecords::new(screens.reads.clone()),
        StoredAwaitedCompositions::new(
            PostgresPlacements::new(screens.pool.clone()),
            screens.manifests.clone(),
            PostgresCompositionRecords::new(screens.pool.clone()),
        ),
        screens.caller(),
    ))
}
