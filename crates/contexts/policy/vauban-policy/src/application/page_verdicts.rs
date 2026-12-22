//! The verdict states of a page of held artefacts, from the verdicts already judged under each
//! one's current key: never judged here, so a page costs reads, not judgements.

use vauban_composition::contract::FactsVersions;
use vauban_intel::contract::{CurrentAdvisorySet, MatchedFactsVersions};
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_provenance::contract::{HeldUnder, ProvenanceRevisions};

use super::port::{CachedVerdictStates, Policies, Waivers};
use crate::domain::VerdictKey;

pub struct PageVerdicts<F, M, R, A, P, W, C> {
    facts: F,
    matched: M,
    provenance: R,
    advisory_set: A,
    policies: P,
    waivers: W,
    cache: C,
}

impl<F, M, R, A, P, W, C> PageVerdicts<F, M, R, A, P, W, C> {
    pub fn new(
        facts: F,
        matched: M,
        provenance: R,
        advisory_set: A,
        policies: P,
        waivers: W,
        cache: C,
    ) -> Self {
        Self {
            facts,
            matched,
            provenance,
            advisory_set,
            policies,
            waivers,
            cache,
        }
    }
}

impl<F, M, R, A, P, W, C> VerdictStates for PageVerdicts<F, M, R, A, P, W, C>
where
    F: FactsVersions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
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
        let matched_versions = self
            .matched
            .matched_facts_versions(&digests)
            .await
            .map_err(unavailable)?;
        let under: Vec<HeldUnder> = held
            .iter()
            .map(|held| HeldUnder {
                artefact: held.digest.clone(),
                authority: held.authority,
            })
            .collect();
        let provenance_revisions = self
            .provenance
            .provenance_revisions(&under)
            .await
            .map_err(unavailable)?;
        let keys: Vec<VerdictKey> = held
            .iter()
            .zip(facts_versions.into_iter().zip(matched_versions))
            .zip(provenance_revisions)
            .map(
                |((held, (artefact_facts_version, matched_facts_version)), provenance_revision)| {
                    VerdictKey {
                        repository: held.repository.clone(),
                        artefact_digest: held.digest.clone(),
                        artefact_facts_version,
                        matched_facts_version,
                        provenance_revision,
                        policy_version,
                        advisory_set_version,
                        waiver_set_version,
                    }
                },
            )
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
