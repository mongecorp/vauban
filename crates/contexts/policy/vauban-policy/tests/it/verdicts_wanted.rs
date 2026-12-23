//! A verdict a page asked for is judged in `work` as every input stands when it runs, kept, and
//! the request forgotten, so the next page reads it.

use std::sync::Mutex;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_outbox::Handler;
use vauban_policy::application::JudgingError;
use vauban_policy::application::port::{JudgeArtefact, VerdictRequests, VerdictsUnasked};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_policy::infrastructure::VerdictsWantedHandler;
use vauban_policy_contract::{HeldArtefact, WantedVerdict};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

const TEAM: Uuid = Uuid::from_u128(42);

fn digest(name: char) -> Digest {
    format!("sha256:{}", name.to_string().repeat(64))
        .parse()
        .expect("a well-formed digest")
}

fn holding(name: char, repository: &str) -> Holding {
    Holding {
        digest: digest(name),
        repository: repository.to_owned(),
        authority: TEAM,
        is_released: false,
        aged_from: OffsetDateTime::UNIX_EPOCH,
    }
}

/// Holds what it was given, wherever it was given.
struct Held(Vec<Holding>);

impl ArtefactHoldings for Held {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| digests.contains(&holding.digest))
            .cloned()
            .collect())
    }
}

/// Judges each holding it is asked to, but the one it cannot read; the one given up on, and the
/// one being composed, stay unevaluable for want of their composition.
#[derive(Default)]
struct Judge {
    judged: Mutex<Vec<(String, Uuid, Digest)>>,
    unreadable: Option<Digest>,
    given_up: Option<Digest>,
    being_composed: Option<Digest>,
}

impl JudgeArtefact for &Judge {
    async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        if self.unreadable.as_ref() == Some(digest) {
            return Err(JudgingError("down".into()));
        }
        self.judged
            .lock()
            .expect("the record is not poisoned")
            .push((repository.to_owned(), authority, digest.clone()));
        let reason = if self.given_up.as_ref() == Some(digest) {
            UnevaluableReason::CompositionGivenUp
        } else if self.being_composed.as_ref() == Some(digest) {
            UnevaluableReason::CompositionNotRecorded
        } else {
            UnevaluableReason::CompositionUnknown
        };
        Ok(Verdict::Unevaluable {
            key: VerdictKey {
                repository: repository.to_owned(),
                artefact_digest: digest.to_string(),
                artefact_facts_version: 1,
                matched_facts_version: 0,
                provenance_revision: 0,
                policy_version: 1,
                advisory_set_version: 1,
                waiver_set_version: 1,
                signing_indexes: String::new(),
            },
            reason,
        })
    }
}

/// The requests forgotten.
#[derive(Default)]
struct Requests(Mutex<Vec<WantedVerdict>>);

impl VerdictRequests for &Requests {
    async fn want(&self, _: &[HeldArtefact], _: usize) -> Result<(), VerdictsUnasked> {
        Ok(())
    }

    async fn forget(&self, answered: &[WantedVerdict]) -> Result<(), VerdictsUnasked> {
        self.0
            .lock()
            .expect("the record is not poisoned")
            .extend_from_slice(answered);
        Ok(())
    }
}

fn wanted(name: char, repository: &str) -> WantedVerdict {
    WantedVerdict {
        repository: repository.to_owned(),
        digest: digest(name).to_string(),
    }
}

async fn delivered(
    held: Held,
    judge: &Judge,
    requests: &Requests,
    wanted: &[WantedVerdict],
) -> bool {
    VerdictsWantedHandler::new(held, judge, requests)
        .handle(&json!({ "artefacts": wanted }))
        .await
        .is_ok()
}

#[tokio::test]
async fn judges_a_wanted_artefact_as_held_in_the_repository_asked_only() {
    let (judge, requests) = (Judge::default(), Requests::default());
    let held = Held(vec![holding('a', "team/app"), holding('a', "team/other")]);

    delivered(held, &judge, &requests, &[wanted('a', "team/app")]).await;

    assert_eq!(
        *judge.judged.lock().expect("the record is not poisoned"),
        [("team/app".to_owned(), TEAM, digest('a'))]
    );
}

#[tokio::test]
async fn forgets_the_request_once_the_artefact_is_judged() {
    let (judge, requests) = (Judge::default(), Requests::default());
    let held = Held(vec![holding('a', "team/app")]);

    delivered(held, &judge, &requests, &[wanted('a', "team/app")]).await;

    assert_eq!(
        *requests.0.lock().expect("the record is not poisoned"),
        [wanted('a', "team/app")]
    );
}

#[tokio::test]
async fn forgets_the_request_for_an_artefact_no_longer_held_judging_nothing() {
    let (judge, requests) = (Judge::default(), Requests::default());

    let is_delivered = delivered(
        Held(Vec::new()),
        &judge,
        &requests,
        &[wanted('a', "team/app")],
    )
    .await;

    assert_eq!(
        (
            is_delivered,
            judge
                .judged
                .lock()
                .expect("the record is not poisoned")
                .len(),
            requests
                .0
                .lock()
                .expect("the record is not poisoned")
                .clone(),
        ),
        (true, 0, vec![wanted('a', "team/app")])
    );
}

#[tokio::test]
async fn fails_the_delivery_keeping_the_request_it_could_not_judge() {
    let judge = Judge {
        unreadable: Some(digest('b')),
        ..Judge::default()
    };
    let requests = Requests::default();
    let held = Held(vec![holding('a', "team/app"), holding('b', "team/app")]);

    let is_delivered = delivered(
        held,
        &judge,
        &requests,
        &[wanted('a', "team/app"), wanted('b', "team/app")],
    )
    .await;

    assert_eq!(
        (
            is_delivered,
            requests
                .0
                .lock()
                .expect("the record is not poisoned")
                .clone()
        ),
        (false, vec![wanted('a', "team/app")])
    );
}

#[tokio::test]
async fn keeps_the_request_for_an_artefact_whose_evaluation_was_given_up_on() {
    let judge = Judge {
        given_up: Some(digest('b')),
        ..Judge::default()
    };
    let requests = Requests::default();
    let held = Held(vec![holding('a', "team/app"), holding('b', "team/app")]);

    let is_delivered = delivered(
        held,
        &judge,
        &requests,
        &[wanted('a', "team/app"), wanted('b', "team/app")],
    )
    .await;

    assert_eq!(
        (
            is_delivered,
            requests
                .0
                .lock()
                .expect("the record is not poisoned")
                .clone()
        ),
        (true, vec![wanted('a', "team/app")])
    );
}

#[tokio::test]
async fn forgets_the_request_for_an_artefact_still_being_evaluated() {
    let judge = Judge {
        being_composed: Some(digest('a')),
        ..Judge::default()
    };
    let requests = Requests::default();

    delivered(
        Held(vec![holding('a', "team/app")]),
        &judge,
        &requests,
        &[wanted('a', "team/app")],
    )
    .await;

    assert_eq!(
        *requests.0.lock().expect("the record is not poisoned"),
        [wanted('a', "team/app")]
    );
}
