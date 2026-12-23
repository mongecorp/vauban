use vauban_composition::contract::FactsVersions;
use vauban_intel::contract::{CurrentAdvisorySet, MatchedFactsVersions};
use vauban_provenance::contract::{HeldUnder, ProvenanceRevisions};
use vauban_registry::contract::{Holding, ListingIndexes};
use vauban_storage::contract::Digest;

use super::port::{VerdictKeys, VerdictKeysError, VersionsInForce};
use crate::domain::{VerdictKey, signing_indexes};

/// The key of an artefact's verdict as every input stands now, each version read from its owner.
pub struct CurrentVerdictKeys<C, M, R, L, A, V> {
    compositions: C,
    matched: M,
    provenance: R,
    indexes: L,
    advisory_set: A,
    versions: V,
}

impl<C, M, R, L, A, V> CurrentVerdictKeys<C, M, R, L, A, V> {
    pub fn new(
        compositions: C,
        matched: M,
        provenance: R,
        indexes: L,
        advisory_set: A,
        versions: V,
    ) -> Self {
        Self {
            compositions,
            matched,
            provenance,
            indexes,
            advisory_set,
            versions,
        }
    }
}

/// The indexes listing an artefact could not be read, or their revisions.
#[derive(Debug, thiserror::Error)]
#[error("the indexes listing an artefact cannot be read: {0}")]
pub(crate) struct ListingIndexesUnreadable(Box<dyn std::error::Error + Send + Sync>);

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> ListingIndexesUnreadable {
    ListingIndexesUnreadable(Box::new(error))
}

/// For each artefact held in the repository in its place, what is judged of the indexes that
/// repository holds listing it, under the same authority.
pub(crate) async fn signing_indexes_of<L: ListingIndexes, R: ProvenanceRevisions>(
    indexes: &L,
    provenance: &R,
    held: &[HeldUnder],
    repositories: &[String],
) -> Result<Vec<String>, ListingIndexesUnreadable> {
    let asked: Vec<(String, String)> = held
        .iter()
        .zip(repositories)
        .map(|(held, repository)| (repository.clone(), held.artefact.clone()))
        .collect();
    let listing = indexes.listing(&asked).await.map_err(unreadable)?;
    let listed_under: Vec<HeldUnder> = held
        .iter()
        .zip(&listing)
        .flat_map(|(held, listing)| {
            listing.iter().map(|index| HeldUnder {
                artefact: index.to_string(),
                authority: held.authority,
            })
        })
        .collect();
    let mut revisions = if listed_under.is_empty() {
        Vec::new()
    } else {
        provenance
            .provenance_revisions(&listed_under)
            .await
            .map_err(unreadable)?
    }
    .into_iter();
    Ok(listing
        .iter()
        .map(|listing| {
            let judged: Vec<(String, i64)> = listing
                .iter()
                .map(|index| (index.to_string(), revisions.next().unwrap_or_default()))
                .collect();
            signing_indexes(&judged)
        })
        .collect())
}

impl<C, M, R, L, A, V> CurrentVerdictKeys<C, M, R, L, A, V>
where
    C: FactsVersions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
    L: ListingIndexes,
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
        let repositories: Vec<String> = repositories.map(str::to_owned).collect();
        let signing = signing_indexes_of(&self.indexes, &self.provenance, &held, &repositories);
        let signing = signing.await.map_err(unavailable)?;
        let advisory_set_version = self.advisory_set.version().await.map_err(unavailable)?;
        Ok(digests
            .into_iter()
            .zip(repositories)
            .zip(facts.into_iter().zip(matched).zip(provenance).zip(signing))
            .map(
                |(
                    (artefact_digest, repository),
                    (((facts, matched), provenance_revision), signing_indexes),
                )| {
                    VerdictKey {
                        repository,
                        artefact_digest,
                        artefact_facts_version: facts,
                        matched_facts_version: matched,
                        provenance_revision,
                        signing_indexes,
                        policy_version: in_force.policy_version,
                        advisory_set_version,
                        waiver_set_version: in_force.waiver_set_version,
                    }
                },
            )
            .collect())
    }
}

impl<C, M, R, L, A, V> VerdictKeys for CurrentVerdictKeys<C, M, R, L, A, V>
where
    C: FactsVersions,
    M: MatchedFactsVersions,
    R: ProvenanceRevisions,
    L: ListingIndexes,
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

    async fn signing_indexes(
        &self,
        repository: &str,
        authority: uuid::Uuid,
        digest: &Digest,
    ) -> Result<String, VerdictKeysError> {
        let held = [HeldUnder {
            artefact: digest.to_string(),
            authority,
        }];
        let repositories = [repository.to_owned()];
        let signing = signing_indexes_of(&self.indexes, &self.provenance, &held, &repositories);
        let signing = signing.await.map_err(unavailable)?;
        Ok(signing.into_iter().next().unwrap_or_default())
    }

    async fn signing_indexes_among(
        &self,
        holdings: &[Holding],
    ) -> Result<Vec<String>, VerdictKeysError> {
        let held: Vec<HeldUnder> = holdings
            .iter()
            .map(|holding| HeldUnder {
                artefact: holding.digest.to_string(),
                authority: holding.authority,
            })
            .collect();
        let repositories: Vec<String> = holdings
            .iter()
            .map(|holding| holding.repository.clone())
            .collect();
        let signing = signing_indexes_of(&self.indexes, &self.provenance, &held, &repositories);
        signing.await.map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictKeysError {
    VerdictKeysError::Unavailable(Box::new(error))
}
