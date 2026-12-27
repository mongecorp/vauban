//! The verdict states of a page of held artefacts, read at once from the verdicts already judged
//! under each artefact's current key.

use std::sync::Mutex;

use std::collections::HashMap;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use vauban_composition::contract::{CompositionsGivenUp, FactsVersions, ReadModelError};
use vauban_identity_contract::PrincipalId;
use vauban_intel::contract::{
    AdvisorySetUnavailable, ArtefactFindings, CurrentAdvisorySet, FindingsUnavailable,
    MatchedFactsVersions, Matching, PublishedFinding,
};
use vauban_policy::application::PageVerdicts;
use vauban_policy::application::port::{
    CachedVerdictStates, Policies, PoliciesError, VerdictCacheError, Waivers, WaiversError,
};
use vauban_policy::domain::{Policy, VerdictKey, Waiver};
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates};
use vauban_provenance::contract::ProvenanceRevisions;

use crate::no_indexes::NoIndexes;

const POLICY_VERSION: i64 = 7;
const ADVISORY_SET: i64 = 42;
const WAIVER_SET: i64 = 3;

fn held(repository: &str, digest: &str) -> HeldArtefact {
    HeldArtefact {
        repository: repository.to_owned(),
        authority: uuid::Uuid::nil(),
        digest: digest.to_owned(),
    }
}

fn key(repository: &str, digest: &str, facts_version: i64) -> VerdictKey {
    VerdictKey {
        repository: repository.to_owned(),
        artefact_digest: digest.to_owned(),
        artefact_facts_version: facts_version,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: POLICY_VERSION,
        advisory_set_version: ADVISORY_SET,
        waiver_set_version: WAIVER_SET,
        signing_indexes: String::new(),
    }
}

/// Every artefact's facts are at version 2; counts the times it is asked.
#[derive(Default)]
struct Facts(Mutex<usize>);

impl FactsVersions for &Facts {
    async fn facts_versions(&self, digests: &[String]) -> Result<Vec<i64>, ReadModelError> {
        *self.0.lock().expect("the count is not poisoned") += 1;
        Ok(vec![2; digests.len()])
    }
}

impl CompositionsGivenUp for &Facts {
    async fn are_given_up(&self, _: &[String]) -> Result<Vec<bool>, ReadModelError> {
        unreachable!("every artefact's composition is recorded")
    }
}

/// Nothing recorded of any artefact; composing each was given up on, or not.
struct Unrecorded {
    is_given_up: bool,
}

impl FactsVersions for Unrecorded {
    async fn facts_versions(&self, digests: &[String]) -> Result<Vec<i64>, ReadModelError> {
        Ok(vec![0; digests.len()])
    }
}

impl CompositionsGivenUp for Unrecorded {
    async fn are_given_up(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        Ok(vec![self.is_given_up; digests.len()])
    }
}

struct AdvisorySet;

impl CurrentAdvisorySet for AdvisorySet {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(ADVISORY_SET)
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        unreachable!("a verdict key reads no refresh")
    }
}

struct Install;

impl Policies for Install {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        unreachable!("a verdict key reads the policy version only")
    }

    async fn current_version(&self) -> Result<i64, PoliciesError> {
        Ok(POLICY_VERSION)
    }

    async fn supersede(&self, _: i64, _: &Policy) -> Result<i64, PoliciesError> {
        unreachable!("reading verdict states changes no policy")
    }
}

struct Register;

impl Waivers for Register {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        Ok(WAIVER_SET)
    }

    async fn keep(&self, _: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        unreachable!("reading verdict states grants no waiver")
    }

    async fn revoke(
        &self,
        _: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        unreachable!("reading verdict states revokes no waiver")
    }

    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("only judging reads the waivers with their version")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("a verdict key reads the waiver-set version only")
    }

    async fn lapse(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading verdict states lapses no waiver")
    }

    async fn expiring_within(
        &self,
        _: OffsetDateTime,
        _: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        unreachable!("reading verdict states surfaces no waiver")
    }
}

/// The verdicts judged, by key; records each batch it is asked.
#[derive(Default)]
struct Judged {
    states: Vec<(VerdictKey, VerdictState)>,
    asked: Mutex<Vec<usize>>,
}

impl CachedVerdictStates for &Judged {
    async fn states(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<VerdictState>>, VerdictCacheError> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .push(keys.len());
        Ok(keys
            .iter()
            .map(|wanted| {
                self.states
                    .iter()
                    .find(|(key, _)| key == wanted)
                    .map(|(_, state)| *state)
            })
            .collect())
    }
}

/// No artefact's findings matched yet; matching each stands so.
struct Unmatched(Matching);

impl MatchedFactsVersions for Unmatched {
    async fn matched_facts_versions(
        &self,
        digests: &[String],
    ) -> Result<Vec<i64>, FindingsUnavailable> {
        Ok(vec![0; digests.len()])
    }
}

impl ArtefactFindings for Unmatched {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        unreachable!("verdict states read no finding")
    }

    async fn of_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        unreachable!("verdict states read no finding")
    }

    async fn matching_of(&self, _: &str) -> Result<Matching, FindingsUnavailable> {
        unreachable!("verdict states read matching a page at once")
    }

    async fn matching_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Matching>, FindingsUnavailable> {
        Ok(digests
            .iter()
            .map(|digest| (digest.clone(), self.0))
            .collect())
    }
}

/// Each named artefact's provenance revision; 0 for any other.
#[derive(Default)]
struct Provenance(Vec<(&'static str, i64)>);

impl ProvenanceRevisions for &Provenance {
    async fn provenance_revisions(
        &self,
        held: &[vauban_provenance::contract::HeldUnder],
    ) -> Result<Vec<i64>, vauban_provenance::contract::ReadModelError> {
        Ok(held
            .iter()
            .map(|held| {
                self.0
                    .iter()
                    .find(|(changed, _)| *changed == held.artefact)
                    .map_or(0, |(_, revision)| *revision)
            })
            .collect())
    }
}

async fn states_of(facts: &Facts, judged: &Judged, held: &[HeldArtefact]) -> Vec<VerdictState> {
    states_with(&Provenance::default(), facts, judged, held).await
}

async fn states_with(
    provenance: &Provenance,
    facts: &Facts,
    judged: &Judged,
    held: &[HeldArtefact],
) -> Vec<VerdictState> {
    PageVerdicts::new(
        facts,
        Unmatched(Matching::Awaited),
        provenance,
        NoIndexes,
        AdvisorySet,
        Install,
        Register,
        judged,
    )
    .of(held)
    .await
    .expect("every input is readable")
}

#[tokio::test]
async fn answers_the_state_judged_under_each_artefact_s_current_key() {
    let judged = Judged {
        states: vec![
            (
                key("released/app", "sha256:a", 2),
                VerdictState::NonCompliant,
            ),
            (key("team/app", "sha256:a", 2), VerdictState::Compliant),
        ],
        ..Judged::default()
    };

    let states = states_of(
        &Facts::default(),
        &judged,
        &[
            held("released/app", "sha256:a"),
            held("team/app", "sha256:a"),
        ],
    )
    .await;

    assert_eq!(
        states,
        [VerdictState::NonCompliant, VerdictState::Compliant]
    );
}

#[tokio::test]
async fn answers_pending_for_the_one_artefact_whose_provenance_changed_since_it_was_judged() {
    let judged = Judged {
        states: vec![
            (key("team/app", "sha256:a", 2), VerdictState::Compliant),
            (key("team/app", "sha256:b", 2), VerdictState::Compliant),
        ],
        ..Judged::default()
    };

    let states = states_with(
        &Provenance(vec![("sha256:b", 1)]),
        &Facts::default(),
        &judged,
        &[held("team/app", "sha256:a"), held("team/app", "sha256:b")],
    )
    .await;

    assert_eq!(states, [VerdictState::Compliant, VerdictState::Pending]);
}

#[tokio::test]
async fn answers_pending_where_no_verdict_was_judged_under_the_current_key() {
    let judged = Judged {
        states: vec![(key("released/app", "sha256:a", 1), VerdictState::Compliant)],
        ..Judged::default()
    };

    let states = states_of(
        &Facts::default(),
        &judged,
        &[held("released/app", "sha256:a")],
    )
    .await;

    assert_eq!(states, [VerdictState::Pending]);
}

#[tokio::test]
async fn asks_once_for_a_whole_page() {
    let (facts, judged) = (Facts::default(), Judged::default());

    states_of(
        &facts,
        &judged,
        &[
            held("released/app", "sha256:a"),
            held("team/app", "sha256:b"),
        ],
    )
    .await;

    assert_eq!(
        (
            *facts.0.lock().expect("the count is not poisoned"),
            judged
                .asked
                .lock()
                .expect("the record is not poisoned")
                .clone()
        ),
        (1, vec![2])
    );
}

async fn states_unjudged(
    facts: impl FactsVersions + CompositionsGivenUp,
    matching: Matching,
) -> Vec<VerdictState> {
    PageVerdicts::new(
        facts,
        Unmatched(matching),
        &Provenance::default(),
        NoIndexes,
        AdvisorySet,
        Install,
        Register,
        &Judged::default(),
    )
    .of(&[held("team/app", "sha256:a")])
    .await
    .expect("every input is readable")
}

#[tokio::test]
async fn answers_given_up_where_composing_the_artefact_was_given_up_on() {
    let states = states_unjudged(Unrecorded { is_given_up: true }, Matching::Awaited).await;

    assert_eq!(states, [VerdictState::GivenUp]);
}

#[tokio::test]
async fn answers_pending_where_nothing_is_recorded_of_the_artefact_yet_or_ever() {
    let states = states_unjudged(Unrecorded { is_given_up: false }, Matching::Awaited).await;

    assert_eq!(states, [VerdictState::Pending]);
}

#[tokio::test]
async fn answers_given_up_where_matching_the_composition_was_given_up_on() {
    let states = states_unjudged(&Facts::default(), Matching::GivenUp).await;

    assert_eq!(states, [VerdictState::GivenUp]);
}

#[tokio::test]
async fn answers_pending_while_the_composition_is_being_matched() {
    let states = states_unjudged(&Facts::default(), Matching::Awaited).await;

    assert_eq!(states, [VerdictState::Pending]);
}
