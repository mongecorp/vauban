//! Intel: the advisory feeds it syncs, what it reacts to, its screens and its upkeep.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use vauban_composition::contract::COMPONENTS_EXTRACTED;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::port::{AdvisorySets, Exposures};
use vauban_intel::application::{
    ADVISORIES_PER_PAGE, AffectedBy, ArtefactMatching, ComponentComparison, Dating, ExposurePages,
    ExposureRefresh, rebuild_findings, rematch_advisories, score_advisories_kept_before,
    sync_advisories,
};
use vauban_intel::contract::{
    EXPOSURE_REBUILD_REQUESTED, FINDINGS_CHANGED, REPOSITORY_EXPOSURE_PAGE,
};
use vauban_intel::domain::UnlistingLimit;
use vauban_intel::infrastructure::authorised_feeds_access::AuthorisedFeedsAccess;
use vauban_intel::infrastructure::components_extracted::{ComponentsExtractedHandler, INTEL};
use vauban_intel::infrastructure::exposure_events::{
    ExposureRebuildRequestedHandler, FindingsChangedExposureHandler, HoldingsChangedHandler,
    RepositoryExposurePageHandler, RepositoryHoldingsChangedHandler,
};
use vauban_intel::infrastructure::http as intel_http;
use vauban_intel::infrastructure::http::AdvisoryFeedsApi;
use vauban_intel::infrastructure::mirror::MirrorBundle;
use vauban_intel::infrastructure::osv_download::OsvDownload;
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisoryResolution, PostgresAdvisoryScoring,
    PostgresAdvisorySets, PostgresExposurePages, PostgresExposures, PostgresFindings,
    PostgresFindingsRebuilds, PostgresKnownAdvisories, PostgresMatchingTurns,
};
use vauban_outbox::Worker;
use vauban_policy::application::LiveWaivers;
use vauban_policy::infrastructure::postgres::{PostgresJudgedOnClaims, PostgresWaivers};
use vauban_registry::application::IndexedImages;
use vauban_registry::contract::{HOLDINGS_CHANGED, REPOSITORY_HOLDINGS_CHANGED};
use vauban_registry::infrastructure::postgres::{PostgresArtefactHoldings, PostgresPlacements};

use crate::connections;
use crate::contexts::Screens;
use crate::contexts::identity::AuditSettings;
use crate::contexts::policy::upkeep::reevaluate_released_artefacts;
use crate::contexts::storage::DurableSettings;
use crate::rebuild_room;

/// Advisory feeds, brought to the vintage of a mirror bundle.
#[derive(clap::Args)]
pub struct AdvisorySettings {
    /// The feeds to sync, as OSV names its ecosystems, comma-separated; unset or empty, none is.
    #[arg(long, env = "VAUBAN_ADVISORY_FEEDS", value_delimiter = ',')]
    advisory_feeds: Vec<String>,
    /// A bundle laid out as OSV publishes its data: `<ecosystem>/all.zip`.
    #[arg(long, env = "VAUBAN_ADVISORY_MIRROR")]
    advisory_mirror: Option<PathBuf>,
    /// Where OSV serves its data, to download the feeds into the mirror path before importing
    /// them; unset, the bundle already there is imported.
    #[arg(long, env = "VAUBAN_ADVISORY_SOURCE", hide_env_values = true)]
    advisory_source: Option<String>,
    /// The share of a feed's advisories, in percent, one complete sync may find it no longer lists,
    /// never fewer than ten, so 0 does not turn it off; a sync finding more drops none, and says so.
    #[arg(long, env = "VAUBAN_ADVISORY_UNLISTED_PERCENT", default_value_t = 10, value_parser = clap::value_parser!(u8).range(0..=100))]
    advisory_unlisted_percent: u8,
}

impl AdvisorySettings {
    /// The feeds the list names, without the empty names a stray comma or space leaves.
    fn named_feeds(&self) -> Vec<String> {
        self.advisory_feeds
            .iter()
            .map(|feed| feed.trim())
            .filter(|feed| !feed.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

pub const SUBSCRIPTION: (&str, &[&str]) = (
    INTEL,
    &[
        HOLDINGS_CHANGED,
        COMPONENTS_EXTRACTED,
        EXPOSURE_REBUILD_REQUESTED,
        REPOSITORY_EXPOSURE_PAGE,
        FINDINGS_CHANGED,
        REPOSITORY_HOLDINGS_CHANGED,
    ],
);

pub fn subscribed(worker: Worker, pool: &PgPool) -> Worker {
    let matching = ArtefactMatching {
        compositions: PostgresCompositionRecords::new(pool.clone()),
        ranges: PostgresAdvisoryRanges::new(pool.clone()),
        findings: PostgresFindings::new(pool.clone()),
        turns: PostgresMatchingTurns::new(pool.clone()),
    };
    worker
        .subscribe(
            COMPONENTS_EXTRACTED,
            INTEL,
            ComponentsExtractedHandler::new(matching),
        )
        .subscribe(
            FINDINGS_CHANGED,
            INTEL,
            FindingsChangedExposureHandler::new(exposure_refresh(pool.clone())),
        )
        .subscribe(
            HOLDINGS_CHANGED,
            INTEL,
            HoldingsChangedHandler::new(exposure_refresh(pool.clone())),
        )
        .subscribe(
            REPOSITORY_HOLDINGS_CHANGED,
            INTEL,
            RepositoryHoldingsChangedHandler::new(exposure_pages(pool.clone())),
        )
        .subscribe(
            REPOSITORY_EXPOSURE_PAGE,
            INTEL,
            RepositoryExposurePageHandler::new(exposure_pages(pool.clone())),
        )
        .subscribe(
            EXPOSURE_REBUILD_REQUESTED,
            INTEL,
            ExposureRebuildRequestedHandler::new(exposure_pages(pool.clone())),
        )
}

fn exposure_refresh(pool: PgPool) -> ExposureRefresh<PostgresArtefactHoldings, PostgresExposures> {
    ExposureRefresh {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        exposures: PostgresExposures::new(pool),
    }
}

type Exposing = ExposurePages<
    PostgresArtefactHoldings,
    ExposureRefresh<PostgresArtefactHoldings, PostgresExposures>,
    PostgresExposurePages,
    PostgresExposures,
>;

fn exposure_pages(pool: PgPool) -> Exposing {
    ExposurePages {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        exposure: exposure_refresh(pool.clone()),
        queue: PostgresExposurePages::new(pool.clone()),
        counts: PostgresExposures::new(pool),
    }
}

/// How often work checks that what each advisory is kept reaching is what the artefacts add up to.
const EXPOSURES_CHECK_PERIOD: Duration = Duration::from_secs(600);

/// Counts again what each advisory reaches whenever a previous release still running has changed it
/// without the severity or fix this one keeps.
pub async fn keep_exposures_counted(exposures: PostgresExposures) {
    loop {
        match exposures.recount_drifted().await {
            Ok(true) => tracing::info!("what each advisory reaches was counted again"),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "what each advisory reaches cannot be counted"),
        }
        tokio::time::sleep(EXPOSURES_CHECK_PERIOD).await;
    }
}

pub fn screens(screens: &Screens) -> Router {
    let reads = &screens.reads;
    intel_http::advisory_feeds_router(AdvisoryFeedsApi::new(
        PostgresAdvisorySets::new(screens.pool.clone()),
        AuthorisedFeedsAccess::new(screens.authorisation()),
        screens.caller(),
    ))
    .merge(intel_http::findings_register_router(
        intel_http::FindingsRegisterApi::new(
            AuthorisedFeedsAccess::new(screens.authorisation()),
            screens.reading(),
            PostgresFindings::new(reads.clone()),
            PostgresArtefactHoldings::new(reads.clone()),
            LiveWaivers::new(
                PostgresWaivers::new(reads.clone()),
                PostgresFindings::new(reads.clone()),
            ),
            PostgresAdvisorySets::new(reads.clone()),
            PostgresAdvisoryResolution::new(reads.clone()),
            screens.caller(),
        ),
    ))
    .merge(intel_http::known_advisories_router(
        intel_http::KnownAdvisoriesApi::new(
            AuthorisedFeedsAccess::new(screens.authorisation()),
            screens.reading(),
            PostgresKnownAdvisories::new(reads.clone()),
            PostgresAdvisorySets::new(reads.clone()),
            PostgresAdvisoryResolution::new(reads.clone()),
            screens.caller(),
        ),
    ))
    .merge(intel_http::affected_router(intel_http::AffectedApi::new(
        AffectedBy::new(
            AuthorisedFeedsAccess::new(screens.authorisation()),
            screens.reading(),
            PostgresAdvisoryResolution::new(reads.clone()),
            PostgresFindings::new(reads.clone()),
            PostgresCompositionRecords::new(reads.clone()),
            PostgresArtefactHoldings::new(reads.clone()),
            PostgresPlacements::new(reads.clone()),
            PostgresJudgedOnClaims::new(reads.clone()),
        ),
        screens.caller(),
    )))
    .merge(intel_http::artefact_findings_router(
        intel_http::ArtefactFindingsApi::new(
            screens.placements_through(reads),
            IndexedImages {
                placements: screens.placements_through(reads),
                holders: PostgresPlacements::new(reads.clone()),
                documents: screens.manifests.clone(),
            },
            PostgresFindings::new(reads.clone()),
            component_comparison(reads),
            PostgresAdvisoryResolution::new(reads.clone()),
            screens.caller(),
        ),
    ))
}

/// Scores the advisories kept before they were scored, once asked, as the migration role, which
/// alone may ask for the findings to be rebuilt with their scores.
pub async fn score_advisories_when_asked(
    audit: &AuditSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let migration = PgPoolOptions::new()
        .max_connections(1)
        .connect(&audit.migration_database_url)
        .await?;
    let scored = score_advisories_kept_before(&PostgresAdvisoryScoring::new(migration)).await?;
    println!("vauban maintain: scored {scored} advisories kept before");
    Ok(())
}

pub fn component_comparison(
    pool: &PgPool,
) -> ComponentComparison<PostgresCompositionRecords, PostgresAdvisoryRanges> {
    ComponentComparison {
        kinds: PostgresCompositionRecords::new(pool.clone()),
        ecosystems: PostgresAdvisoryRanges::new(pool.clone()),
    }
}

/// Answers a requested rebuild of the findings, as the migration role, which alone may swap a
/// table in.
pub async fn rebuild_findings_when_asked(
    durable: &DurableSettings,
    audit: &AuditSettings,
    database_storage: Option<NonZeroU64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let migration = PgPoolOptions::new()
        .max_connections(connections::TASK_MIGRATION)
        .connect(&audit.migration_database_url)
        .await?;
    let rebuilt = rebuild_findings(
        &PostgresFindingsRebuilds::new(migration.clone()),
        &PostgresAdvisoryRanges::new(pool.clone()),
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresMatchingTurns::new(pool),
        &rebuild_room::DeclaredStorage::new(migration, database_storage),
    )
    .await?;
    if let Some(rebuilt) = rebuilt {
        for phase in &rebuilt.phases {
            println!(
                "vauban maintain: findings rebuild {} in {:?}",
                phase.name, phase.took
            );
        }
        println!(
            "vauban maintain: findings rebuilt, {} found",
            rebuilt.findings
        );
    }
    Ok(())
}

/// Brings every configured advisory feed up to date, as one advisory set.
pub async fn sync_advisory_feeds(
    durable: &DurableSettings,
    settings: &AdvisorySettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = durable.task_pool().await?;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let feeds = settings.named_feeds();
    sets.sync_only(&feeds).await?;
    if feeds.is_empty() {
        return Ok(());
    }
    let mirror = settings
        .advisory_mirror
        .as_deref()
        .ok_or("VAUBAN_ADVISORY_MIRROR must be set when VAUBAN_ADVISORY_FEEDS is")?;
    if let Some(source) = &settings.advisory_source {
        OsvDownload::new(source.clone())
            .into_bundle(&feeds, mirror)
            .await?;
    }
    let dating = match settings.advisory_source {
        Some(_) => Dating::Downloaded,
        None => Dating::Carried,
    };
    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(mirror),
        &feeds,
        UnlistingLimit::new(settings.advisory_unlisted_percent),
        dating,
        OffsetDateTime::now_utc(),
    )
    .await?;
    println!(
        "vauban maintain: advisory set {} current, {} records were not OSV",
        report.advisory_set, report.rejected
    );
    let rematched = rematch_advisories(
        &sets,
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        ADVISORIES_PER_PAGE,
    )
    .await?;
    let mut touched = Vec::new();
    for set in rematched {
        println!(
            "vauban maintain: advisory set {} matched, findings changed for {} artefacts",
            set.advisory_set,
            set.touched.len()
        );
        touched.extend(set.touched);
    }
    reevaluate_released_artefacts(pool, durable.manifests(), &touched).await
}
