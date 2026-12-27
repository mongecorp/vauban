//! The verdict states of a page of held artefacts, from the verdicts already judged under each
//! one's current key: never judged here, so a page costs reads, not judgements.

use vauban_composition::contract::{CompositionsGivenUp, FactsVersions};
use vauban_intel::contract::{
    ArtefactFindings, CurrentAdvisorySet, MatchedFactsVersions, Matching,
};
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_provenance::contract::{HeldUnder, ProvenanceRevisions};

use vauban_registry::contract::ListingIndexes;

use super::port::{CachedVerdictStates, Policies, Waivers};
use super::verdict_keys::signing_indexes_of;
use crate::domain::VerdictKey;

pub struct PageVerdicts<F, M, R, L, A, P, W, C> {
    facts: F,
    matched: M,
    provenance: R,
    indexes: L,
    advisory_set: A,
    policies: P,
    waivers: W,
    cache: C,
}

impl<F, M, R, L, A, P, W, C> PageVerdicts<F, M, R, L, A, P, W, C> {
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one input of the verdict's key"
    )]
    pub fn new(
        facts: F,
        matched: M,
        provenance: R,
        indexes: L,
        advisory_set: A,
        policies: P,
        waivers: W,
        cache: C,
    ) -> Self {
        Self {
            facts,
            matched,
            provenance,
            indexes,
            advisory_set,
            policies,
            waivers,
            cache,
        }
    }
}

impl<F, M, R, L, A, P, W, C> VerdictStates for PageVerdicts<F, M, R, L, A, P, W, C>
where
    F: FactsVersions + CompositionsGivenUp,
    M: MatchedFactsVersions + ArtefactFindings,
    R: ProvenanceRevisions,
    L: ListingIndexes,
    A: CurrentAdvisorySet,
    P: Policies,
    W: Waivers,
    C: CachedVerdictStates,
{
    /// Pending where no verdict was judged under the inputs as they are now, but given up where none
    /// can be: composing or matching it was given up on.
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
        let repositories: Vec<String> = held.iter().map(|held| held.repository.clone()).collect();
        let signing = signing_indexes_of(&self.indexes, &self.provenance, &under, &repositories);
        let signing = signing.await.map_err(unavailable)?;
        let keys: Vec<VerdictKey> = held
            .iter()
            .zip(facts_versions.iter().copied().zip(matched_versions))
            .zip(provenance_revisions.into_iter().zip(signing))
            .map(
                |(
                    (held, (artefact_facts_version, matched_facts_version)),
                    (provenance_revision, signing_indexes),
                )| {
                    VerdictKey {
                        repository: held.repository.clone(),
                        artefact_digest: held.digest.clone(),
                        artefact_facts_version,
                        matched_facts_version,
                        provenance_revision,
                        signing_indexes,
                        policy_version,
                        advisory_set_version,
                        waiver_set_version,
                    }
                },
            )
            .collect();
        let states = self.cache.states(&keys).await.map_err(unavailable)?;
        let unjudged: Vec<(usize, &str, i64)> = states
            .iter()
            .zip(held.iter().zip(&facts_versions))
            .enumerate()
            .filter(|(_, (state, _))| state.is_none())
            .map(|(position, (_, (held, facts_version)))| {
                (position, held.digest.as_str(), *facts_version)
            })
            .collect();
        let given_up = self.never_evaluated(&unjudged).await?;
        Ok(states
            .into_iter()
            .enumerate()
            .map(|(position, state)| match state {
                Some(state) => state,
                None if given_up.contains(&position) => VerdictState::GivenUp,
                None => VerdictState::Pending,
            })
            .collect())
    }
}

impl<F, M, R, L, A, P, W, C> PageVerdicts<F, M, R, L, A, P, W, C>
where
    F: CompositionsGivenUp,
    M: ArtefactFindings,
{
    /// The positions among `unjudged` (position, digest, facts version) that no judging can
    /// evaluate until an operator acts.
    async fn never_evaluated(
        &self,
        unjudged: &[(usize, &str, i64)],
    ) -> Result<Vec<usize>, VerdictStatesUnavailable> {
        let (unrecorded, recorded): (Vec<_>, Vec<_>) = unjudged
            .iter()
            .partition(|(_, _, facts_version)| *facts_version == 0);
        let mut never = Vec::new();
        if !unrecorded.is_empty() {
            let digests: Vec<String> = unrecorded.iter().map(|(_, d, _)| (*d).to_owned()).collect();
            let given_up = self
                .facts
                .are_given_up(&digests)
                .await
                .map_err(unavailable)?;
            never.extend(
                unrecorded
                    .iter()
                    .zip(given_up)
                    .filter(|(_, is_given_up)| *is_given_up)
                    .map(|((position, _, _), _)| *position),
            );
        }
        if !recorded.is_empty() {
            let digests: Vec<String> = recorded.iter().map(|(_, d, _)| (*d).to_owned()).collect();
            let matching = self
                .matched
                .matching_among(&digests)
                .await
                .map_err(unavailable)?;
            never.extend(
                recorded
                    .iter()
                    .filter(|(_, digest, _)| matching.get(*digest) == Some(&Matching::GivenUp))
                    .map(|(position, _, _)| *position),
            );
        }
        Ok(never)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictStatesUnavailable {
    VerdictStatesUnavailable(Box::new(error))
}
