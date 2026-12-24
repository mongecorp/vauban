//! How the platform is working today, read from each context's contract and the outbox.

use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_api::{
    CHANGES_WINDOW, OverviewState, OverviewStateUnavailable, PlatformChanges, PlatformHealth,
};
use vauban_composition::contract::CompositionActivity;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::infrastructure::audit::PostgresAuditRecords;
use vauban_identity_contract::{AuditCode, AuditTally};
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::contract::{CurrentAdvisorySet, FindingsCount};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::contract::{
    ExpiringWaivers, NonComplianceActivity, UnavailablePullActivity, UnevaluatedPullActivity,
};
use vauban_policy::infrastructure::postgres::{
    PostgresReevaluations, PostgresUnavailablePulls, PostgresUnevaluatedPulls, PostgresWaivers,
};
use vauban_registry::contract::IngestActivity;
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

pub struct InstallOverview {
    pool: PgPool,
    audit: PostgresAuditRecords,
    subscribers: Vec<(&'static str, Vec<String>)>,
    feed_age_threshold: Duration,
}

impl InstallOverview {
    pub fn new(
        pool: PgPool,
        audit: PostgresAuditRecords,
        subscribers: Vec<(&'static str, Vec<String>)>,
        feed_age_threshold: Duration,
    ) -> Self {
        Self {
            pool,
            audit,
            subscribers,
            feed_age_threshold,
        }
    }

    /// How long the event waiting longest has waited, and the deliveries given up on, over every
    /// subscriber.
    async fn outbox(&self) -> Result<(Duration, u64), OverviewStateUnavailable> {
        let (mut oldest, mut parked) = (Duration::ZERO, 0);
        for (subscriber, topics) in &self.subscribers {
            let backlog = vauban_outbox::backlog(&self.pool, subscriber, topics)
                .await
                .map_err(unavailable)?;
            oldest = oldest.max(backlog.oldest_age);
            parked += u64::try_from(backlog.parked).unwrap_or(0);
        }
        Ok((oldest, parked))
    }
}

impl OverviewState for InstallOverview {
    async fn health(&self) -> Result<PlatformHealth, OverviewStateUnavailable> {
        let refreshed_at = PostgresAdvisorySets::new(self.pool.clone())
            .refreshed_at()
            .await
            .map_err(unavailable)?;
        let now = OffsetDateTime::now_utc();
        let (outbox_age, parked_deliveries) = self.outbox().await?;
        let pulls = PostgresUnevaluatedPulls::new(self.pool.clone());
        let unavailable_pulls = PostgresUnavailablePulls::new(self.pool.clone());
        Ok(PlatformHealth {
            feed_age: refreshed_at.map(|refreshed| (now - refreshed).unsigned_abs()),
            feed_age_threshold: self.feed_age_threshold,
            outbox_age,
            parked_deliveries,
            unevaluated_pulls: pulls
                .unevaluated_since(now - CHANGES_WINDOW)
                .await
                .map_err(unavailable)?,
            first_unevaluated_pull_age: pulls
                .first_unevaluated_since(now - CHANGES_WINDOW)
                .await
                .map_err(unavailable)?
                .map(|first| (now - first).unsigned_abs()),
            unavailable_pulls: unavailable_pulls
                .unavailable_since(now - CHANGES_WINDOW)
                .await
                .map_err(unavailable)?,
            first_unavailable_pull_age: unavailable_pulls
                .first_unavailable_since(now - CHANGES_WINDOW)
                .await
                .map_err(unavailable)?
                .map(|first| (now - first).unsigned_abs()),
        })
    }

    async fn changes_within(
        &self,
        window: Duration,
    ) -> Result<PlatformChanges, OverviewStateUnavailable> {
        let now = OffsetDateTime::now_utc();
        let since = now - window;
        let became = PostgresReevaluations::new(self.pool.clone())
            .became_non_compliant_since(since)
            .await
            .map_err(unavailable)?;
        let sets = PostgresAdvisorySets::new(self.pool.clone());
        let advisory_set = sets.version().await.map_err(unavailable)?;
        let committed_at = sets.current_committed_at().await.map_err(unavailable)?;
        Ok(PlatformChanges {
            advisory_set,
            advisory_set_age: committed_at.map(|committed| (now - committed).unsigned_abs()),
            new_advisories: PostgresFindings::new(self.pool.clone())
                .advisories_first_found_in(advisory_set)
                .await
                .map_err(unavailable)?,
            ingested: PostgresArtefactHoldings::new(self.pool.clone())
                .artefacts_ingested_since(since)
                .await
                .map_err(unavailable)?,
            composition_undetermined: PostgresCompositionRecords::new(self.pool.clone())
                .undetermined_since(since)
                .await
                .map_err(unavailable)?,
            waivers_expiring: PostgresWaivers::new(self.pool.clone())
                .waivers_expiring(now)
                .await
                .map_err(unavailable)?,
            became_non_compliant: became.artefacts,
            became_non_compliant_under: became.latest_advisory_set,
            promotions_refused: self
                .audit
                .count(AuditCode::PromotionRefused, since)
                .await
                .map_err(unavailable)?,
        })
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> OverviewStateUnavailable {
    OverviewStateUnavailable(Box::new(error))
}
