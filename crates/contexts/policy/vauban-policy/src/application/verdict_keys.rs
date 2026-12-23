use vauban_composition::contract::FactsVersions;
use vauban_intel::contract::{CurrentAdvisorySet, MatchedFactsVersions};
use vauban_provenance::contract::{HeldUnder, ProvenanceRevisions};
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

use super::port::{VerdictKeys, VerdictKeysError, VersionsInForce};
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

impl<C, M, R, A, V> CurrentVerdictKeys<C, M, R, A, V>
where
    C: FactsVersions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
    A: CurrentAdvisorySet,
    V: VersionsInForce,
{
    /// One key per artefact held, in the order asked, each for the repository in its place.
    async fn keys<'a>(
        &self,
        held: Vec<HeldUnder>,
        repositories: impl Iterator<Item = &'a str> + Send,
    ) -> Result<Vec<VerdictKey>, VerdictKeysError> {
        let digests: Vec<String> = held.iter().map(|held| held.artefact.clone()).collect();
        let in_force = self.versions.in_force().await.map_err(unavailable)?;
        let facts = self.compositions.facts_versions(&digests);
        let facts = facts.await.map_err(unavailable)?;
        let matched = self.matched.matched_facts_versions(&digests);
        let matched = matched.await.map_err(unavailable)?;
        let provenance = self.provenance.provenance_revisions(&held);
        let provenance = provenance.await.map_err(unavailable)?;
        let advisory_set_version = self.advisory_set.version().await.map_err(unavailable)?;
        Ok(digests
            .into_iter()
            .zip(repositories)
            .zip(facts.into_iter().zip(matched).zip(provenance))
            .map(
                |((artefact_digest, repository), ((facts, matched), provenance_revision))| {
                    VerdictKey {
                        repository: repository.to_owned(),
                        artefact_digest,
                        artefact_facts_version: facts,
                        matched_facts_version: matched,
                        provenance_revision,
                        policy_version: in_force.policy_version,
                        advisory_set_version,
                        waiver_set_version: in_force.waiver_set_version,
                    }
                },
            )
            .collect())
    }
}

impl<C, M, R, A, V> VerdictKeys for CurrentVerdictKeys<C, M, R, A, V>
where
    C: FactsVersions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
    A: CurrentAdvisorySet,
    V: VersionsInForce,
{
    async fn current(
        &self,
        repository: &str,
        authority: uuid::Uuid,
        digest: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        let held = HeldUnder {
            artefact: digest.to_string(),
            authority,
        };
        let keys = self.keys(vec![held], std::iter::once(repository)).await?;
        Ok(keys.into_iter().next().expect("one key is read per digest"))
    }

    async fn current_among(
        &self,
        holdings: &[Holding],
    ) -> Result<Vec<VerdictKey>, VerdictKeysError> {
        let held = holdings
            .iter()
            .map(|holding| HeldUnder {
                artefact: holding.digest.to_string(),
                authority: holding.authority,
            })
            .collect();
        let repositories = holdings.iter().map(|holding| holding.repository.as_str());
        self.keys(held, repositories).await
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictKeysError {
    VerdictKeysError::Unavailable(Box::new(error))
}
