//! The verdict states of a page of held artefacts, from the verdicts already judged under each
//! one's current key: never judged here, so a page costs reads, not judgements.

use vauban_composition::contract::FactsVersions;
use vauban_intel::contract::CurrentAdvisorySet;
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};

use super::port::{CachedVerdictStates, Policies, Waivers};
use crate::domain::VerdictKey;

pub struct PageVerdicts<F, A, P, W, C> {
    facts: F,
    advisory_set: A,
    policies: P,
    waivers: W,
    cache: C,
}

impl<F, A, P, W, C> PageVerdicts<F, A, P, W, C> {
    pub fn new(facts: F, advisory_set: A, policies: P, waivers: W, cache: C) -> Self {
        Self {
            facts,
            advisory_set,
            policies,
            waivers,
            cache,
        }
    }
}

impl<F, A, P, W, C> VerdictStates for PageVerdicts<F, A, P, W, C>
where
    F: FactsVersions,
    A: CurrentAdvisorySet,
    P: Policies,
    W: Waivers,
    C: CachedVerdictStates,
{
    /// Pending where no verdict was judged under the inputs as they are now.
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        let policy_version = self.policies.current_version().await.map_err(unavailable)?;
        let advisory_set_version = self.advisory_set.version().await.map_err(unavailable)?;
        let waiver_set_version = self.waivers.current_version().await.map_err(unavailable)?;
        let digests: Vec<String> = held.iter().map(|held| held.digest.clone()).collect();
        let facts_versions = self
            .facts
            .facts_versions(&digests)
            .await
            .map_err(unavailable)?;
        let keys: Vec<VerdictKey> = held
            .iter()
            .zip(facts_versions)
            .map(|(held, artefact_facts_version)| VerdictKey {
                repository: held.repository.clone(),
                artefact_digest: held.digest.clone(),
                artefact_facts_version,
                policy_version,
                advisory_set_version,
                waiver_set_version,
            })
            .collect();
        Ok(self
            .cache
            .states(&keys)
            .await
            .map_err(unavailable)?
            .into_iter()
            .map(|state| state.unwrap_or(VerdictState::Pending))
            .collect())
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictStatesUnavailable {
    VerdictStatesUnavailable(Box::new(error))
}
