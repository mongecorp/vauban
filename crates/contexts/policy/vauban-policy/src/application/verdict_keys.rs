use vauban_composition::contract::ArtefactCompositions;
use vauban_intel::contract::{CurrentAdvisorySet, MatchedFactsVersions};
use vauban_provenance::contract::ProvenanceRevisions;
use vauban_storage::contract::Digest;

use super::port::{InForce, VerdictKeys, VerdictKeysError, VersionsInForce};
use crate::domain::VerdictKey;

/// The key of an artefact's verdict as every input stands now, each version read from its owner.
pub struct CurrentVerdictKeys<C, M, R, A, V> {
    compositions: C,
    matched: M,
    provenance: R,
    advisory_set: A,
    versions: V,
}

impl<C, M, R, A, V> CurrentVerdictKeys<C, M, R, A, V> {
    pub fn new(compositions: C, matched: M, provenance: R, advisory_set: A, versions: V) -> Self {
        Self {
            compositions,
            matched,
            provenance,
            advisory_set,
            versions,
        }
    }
}

impl<C, M, R, A, V> VerdictKeys for CurrentVerdictKeys<C, M, R, A, V>
where
    C: ArtefactCompositions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
    A: CurrentAdvisorySet,
    V: VersionsInForce,
{
    async fn current(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let artefact_digest = digest.to_string();
        let InForce {
            policy_version,
            waiver_set_version,
        } = self.versions.in_force().await.map_err(unavailable)?;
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
            provenance_revision: self
                .provenance
                .provenance_revisions(std::slice::from_ref(&artefact_digest))
                .await
                .map_err(unavailable)?
                .first()
                .copied()
                .unwrap_or(0),
            policy_version,
            advisory_set_version: self.advisory_set.version().await.map_err(unavailable)?,
            waiver_set_version,
            repository: repository.to_owned(),
            artefact_digest,
        })
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictKeysError {
    VerdictKeysError::Unavailable(Box::new(error))
}
