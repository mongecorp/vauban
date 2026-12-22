use time::OffsetDateTime;
use vauban_composition::contract::{
    ArtefactCompositions, CompositionQuality, Occurrence, ReadModelError,
};
use vauban_intel::contract::{
    AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable, MatchedFactsVersions,
};
use vauban_policy::application::CurrentVerdictKeys;
use vauban_policy::application::port::{
    InForce, VerdictKeys, VersionsInForce, VersionsInForceError,
};
use vauban_policy::domain::VerdictKey;
use vauban_provenance::contract::ProvenanceRevisions;
use vauban_storage::contract::Digest;

const NEVER: &str = "the verdict key reads versions only";

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

struct Compositions;

impl ArtefactCompositions for Compositions {
    async fn quality(&self, _: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        unreachable!("{NEVER}")
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        unreachable!("{NEVER}")
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        Ok(3)
    }
    async fn quality_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, CompositionQuality>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<Occurrence>>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
}

/// Every artefact's findings matched against its facts at version 2.
struct Matched;

impl MatchedFactsVersions for Matched {
    async fn matched_facts_versions(
        &self,
        digests: &[String],
    ) -> Result<Vec<i64>, FindingsUnavailable> {
        Ok(vec![2; digests.len()])
    }
}

/// The advisory set at version 5, or unreachable.
struct AdvisorySet {
    is_available: bool,
}

impl CurrentAdvisorySet for AdvisorySet {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        if self.is_available {
            Ok(5)
        } else {
            Err(AdvisorySetUnavailable("down".into()))
        }
    }
    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        unreachable!("{NEVER}")
    }
}

/// Every artefact's provenance at revision 13.
struct Provenance;

impl ProvenanceRevisions for Provenance {
    async fn provenance_revisions(
        &self,
        digests: &[String],
    ) -> Result<Vec<i64>, vauban_provenance::contract::ReadModelError> {
        Ok(vec![13; digests.len()])
    }
}

/// The policy at version 7 and the waiver set at version 11.
struct Versions;

impl VersionsInForce for Versions {
    async fn in_force(&self) -> Result<InForce, VersionsInForceError> {
        Ok(InForce {
            policy_version: 7,
            waiver_set_version: 11,
        })
    }
}

#[tokio::test]
async fn the_key_names_the_repository_the_artefact_and_every_input_as_it_stands() {
    let keys = CurrentVerdictKeys::new(
        Compositions,
        Matched,
        Provenance,
        AdvisorySet { is_available: true },
        Versions,
    );
    assert_eq!(
        keys.current("team/app", &digest()).await.unwrap(),
        VerdictKey {
            repository: "team/app".to_owned(),
            artefact_digest: digest().to_string(),
            artefact_facts_version: 3,
            matched_facts_version: 2,
            provenance_revision: 13,
            policy_version: 7,
            advisory_set_version: 5,
            waiver_set_version: 11,
        }
    );
}

#[tokio::test]
async fn the_key_cannot_be_read_while_an_input_is_unavailable() {
    let keys = CurrentVerdictKeys::new(
        Compositions,
        Matched,
        Provenance,
        AdvisorySet {
            is_available: false,
        },
        Versions,
    );
    assert!(keys.current("team/app", &digest()).await.is_err());
}
