//! What the frame shows, read from each context's contract.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_api::{Attention, FrameState, FrameStateUnavailable, GettingStartedSteps};
use vauban_composition::contract::CompositionProgress;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::contract::{CurrentAdvisorySet, FindingsCount};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::contract::{ExpiringWaivers, PolicyState};
use vauban_policy::infrastructure::postgres::{PostgresPolicies, PostgresWaivers};
use vauban_registry::contract::RegistryProgress;
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

pub struct InstallFrame<A, F, W, P, R, C> {
    pub advisory_sets: A,
    pub findings: F,
    pub waivers: W,
    pub policies: P,
    pub registry: R,
    pub compositions: C,
}

impl
    InstallFrame<
        PostgresAdvisorySets,
        PostgresFindings,
        PostgresWaivers,
        PostgresPolicies,
        PostgresArtefactHoldings,
        PostgresCompositionRecords,
    >
{
    pub fn new(pool: PgPool) -> Self {
        Self {
            advisory_sets: PostgresAdvisorySets::new(pool.clone()),
            findings: PostgresFindings::new(pool.clone()),
            waivers: PostgresWaivers::new(pool.clone()),
            policies: PostgresPolicies::new(pool.clone()),
            registry: PostgresArtefactHoldings::new(pool.clone()),
            compositions: PostgresCompositionRecords::new(pool),
        }
    }
}

impl<A, F, W, P, R, C> FrameState for InstallFrame<A, F, W, P, R, C>
where
    A: CurrentAdvisorySet,
    F: FindingsCount,
    W: ExpiringWaivers,
    P: PolicyState,
    R: RegistryProgress,
    C: CompositionProgress,
{
    async fn advisory_set(&self) -> Result<i64, FrameStateUnavailable> {
        self.advisory_sets.version().await.map_err(unavailable)
    }

    async fn attention(&self) -> Result<Attention, FrameStateUnavailable> {
        let progress = self.registry.progress().await.map_err(unavailable)?;
        Ok(Attention {
            findings: self
                .findings
                .advisories_found()
                .await
                .map_err(unavailable)?,
            expiring_waivers: self
                .waivers
                .waivers_expiring(OffsetDateTime::now_utc())
                .await
                .map_err(unavailable)?,
            steps: GettingStartedSteps {
                is_repository_created: progress.has_declared_repository,
                is_artefact_pushed: progress.has_held_artefact,
                is_composition_reviewed: self
                    .compositions
                    .has_recorded_composition()
                    .await
                    .map_err(unavailable)?,
                is_policy_set: self.policies.is_policy_set().await.map_err(unavailable)?,
                is_enforcement_turned_on: progress.has_enforcing_repository,
            },
        })
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> FrameStateUnavailable {
    FrameStateUnavailable(Box::new(error))
}
