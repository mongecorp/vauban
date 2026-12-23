use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use vauban_composition::contract::{FactsVersions, ReadModelError};
use vauban_intel::contract::{
    AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable, MatchedFactsVersions,
};
use vauban_policy::application::CurrentVerdictKeys;
use vauban_policy::application::port::{
    InForce, VerdictKeys, VersionsInForce, VersionsInForceError,
};
use vauban_policy::domain::{VerdictKey, signing_indexes};
use vauban_provenance::contract::ProvenanceRevisions;
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

use crate::no_indexes::NoIndexes;

const NEVER: &str = "the verdict key reads versions only";

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

/// The first artefact asked for at version 3, and each next one a version later.
struct Compositions;

impl FactsVersions for Compositions {
    async fn facts_versions(&self, digests: &[String]) -> Result<Vec<i64>, ReadModelError> {
        Ok((3..).take(digests.len()).collect())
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
        held: &[vauban_provenance::contract::HeldUnder],
    ) -> Result<Vec<i64>, vauban_provenance::contract::ReadModelError> {
        Ok(vec![13; held.len()])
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
        NoIndexes,
        AdvisorySet { is_available: true },
        Versions,
    );
    assert_eq!(
        keys.current("team/app", uuid::Uuid::nil(), &digest())
            .await
            .unwrap(),
        VerdictKey {
            repository: "team/app".to_owned(),
            artefact_digest: digest().to_string(),
            artefact_facts_version: 3,
            matched_facts_version: 2,
            provenance_revision: 13,
            policy_version: 7,
            advisory_set_version: 5,
            waiver_set_version: 11,
            signing_indexes: String::new(),
        }
    );
}

#[tokio::test]
async fn the_key_cannot_be_read_while_an_input_is_unavailable() {
    let keys = CurrentVerdictKeys::new(
        Compositions,
        Matched,
        Provenance,
        NoIndexes,
        AdvisorySet {
            is_available: false,
        },
        Versions,
    );
    assert!(
        keys.current("team/app", uuid::Uuid::nil(), &digest())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_page_of_holdings_has_the_key_of_each_in_its_order() {
    let keys = CurrentVerdictKeys::new(
        Compositions,
        Matched,
        Provenance,
        NoIndexes,
        AdvisorySet { is_available: true },
        Versions,
    );
    let page = ["team/app", "others/app"].map(|repository| Holding {
        digest: digest(),
        repository: repository.to_owned(),
        authority: uuid::Uuid::from_u128(42),
        is_released: false,
        aged_from: OffsetDateTime::UNIX_EPOCH,
    });

    let read = keys.current_among(&page).await.expect("every input is up");

    let named: Vec<(&str, i64)> = read
        .iter()
        .map(|key| (key.repository.as_str(), key.artefact_facts_version))
        .collect();
    assert_eq!(named, vec![("team/app", 3), ("others/app", 4)]);
}

#[test]
fn a_verdict_kept_when_only_an_index_s_signatures_counted_is_not_found_again() {
    let judged_on_signatures = Sha256::digest("sha256:aa@3")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    let judged_now = signing_indexes(&[("sha256:aa".to_owned(), 3)]);

    assert_ne!(judged_now, judged_on_signatures);
}
