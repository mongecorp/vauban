use vauban_composition::contract::ArtefactCompositions;
use vauban_intel::contract::{CurrentAdvisorySet, MatchedFactsVersions};
use vauban_storage::contract::Digest;

use super::port::{Policies, VerdictKeys, VerdictKeysError, Waivers};
use crate::domain::VerdictKey;

/// The key of an artefact's verdict as every input stands now, each version read from its owner.
pub struct CurrentVerdictKeys<C, M, A, P, W> {
    compositions: C,
    matched: M,
    advisory_set: A,
    policies: P,
    waivers: W,
}

impl<C, M, A, P, W> CurrentVerdictKeys<C, M, A, P, W> {
    pub fn new(compositions: C, matched: M, advisory_set: A, policies: P, waivers: W) -> Self {
        Self {
            compositions,
            matched,
            advisory_set,
            policies,
            waivers,
        }
    }
}

impl<C, M, A, P, W> VerdictKeys for CurrentVerdictKeys<C, M, A, P, W>
where
    C: ArtefactCompositions,
    M: MatchedFactsVersions,
    A: CurrentAdvisorySet,
    P: Policies,
    W: Waivers,
{
    async fn current(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let artefact_digest = digest.to_string();
        Ok(VerdictKey {
            artefact_facts_version: self
                .compositions
                .facts_version(&artefact_digest)
                .await
                .map_err(unavailable)?,
            matched_facts_version: self
                .matched
                .matched_facts_versions(std::slice::from_ref(&artefact_digest))
                .await
                .map_err(unavailable)?
                .first()
                .copied()
                .unwrap_or(0),
            policy_version: self.policies.current_version().await.map_err(unavailable)?,
            advisory_set_version: self.advisory_set.version().await.map_err(unavailable)?,
            waiver_set_version: self.waivers.current_version().await.map_err(unavailable)?,
            repository: repository.to_owned(),
            artefact_digest,
        })
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictKeysError {
    VerdictKeysError::Unavailable(Box::new(error))
}
