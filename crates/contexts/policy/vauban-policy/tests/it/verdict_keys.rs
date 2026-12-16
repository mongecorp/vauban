use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, CompositionQuality, Occurrence, ReadModelError,
};
use vauban_identity_contract::PrincipalId;
use vauban_intel::contract::{
    AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable, MatchedFactsVersions,
};
use vauban_policy::application::CurrentVerdictKeys;
use vauban_policy::application::port::{
    Policies, PoliciesError, VerdictKeys, Waivers, WaiversError,
};
use vauban_policy::domain::{Policy, VerdictKey, Waiver};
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

struct Versions;

impl Policies for Versions {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        unreachable!("{NEVER}")
    }
    async fn current_version(&self) -> Result<i64, PoliciesError> {
        Ok(7)
    }
    async fn supersede(&self, _: i64, _: &Policy) -> Result<i64, PoliciesError> {
        unreachable!("{NEVER}")
    }
}

impl Waivers for Versions {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        Ok(11)
    }
    async fn keep(&self, _: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn revoke(
        &self,
        _: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("only judging reads the waivers with their version")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn lapse(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("{NEVER}")
    }
    async fn expiring_within(
        &self,
        _: OffsetDateTime,
        _: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("{NEVER}")
    }
}

#[tokio::test]
async fn the_key_names_the_repository_the_artefact_and_every_input_as_it_stands() {
    let keys = CurrentVerdictKeys::new(
        Compositions,
        Matched,
        AdvisorySet { is_available: true },
        Versions,
        Versions,
    );
    assert_eq!(
        keys.current("team/app", &digest()).await.unwrap(),
        VerdictKey {
            repository: "team/app".to_owned(),
            artefact_digest: digest().to_string(),
            artefact_facts_version: 3,
            matched_facts_version: 2,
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
        AdvisorySet {
            is_available: false,
        },
        Versions,
        Versions,
    );
    assert!(keys.current("team/app", &digest()).await.is_err());
}
