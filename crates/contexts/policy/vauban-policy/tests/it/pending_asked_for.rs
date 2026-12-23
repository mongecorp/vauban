//! A page of verdict states asks for the verdicts it found pending, so that pending always ends.

use std::sync::Mutex;

use vauban_policy::application::port::{VerdictRequests, VerdictsUnasked};
use vauban_policy::application::{PendingAskedFor, VERDICTS_WANTED_AT_ONCE};
use vauban_policy_contract::WantedVerdict;
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};

/// The states of a page as already judged, by position.
struct Judged(Vec<VerdictState>);

impl VerdictStates for Judged {
    async fn of(&self, _: &[HeldArtefact]) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        Ok(self.0.clone())
    }
}

/// What was asked for, each time; failing every time when it is unreachable.
#[derive(Default)]
struct Asked {
    wanted: Mutex<Vec<Vec<String>>>,
    is_unreachable: bool,
}

impl VerdictRequests for &Asked {
    async fn want(&self, held: &[HeldArtefact]) -> Result<(), VerdictsUnasked> {
        if self.is_unreachable {
            return Err(VerdictsUnasked("the database is unreachable".into()));
        }
        self.wanted
            .lock()
            .expect("the record is not poisoned")
            .push(held.iter().map(|held| held.digest.clone()).collect());
        Ok(())
    }

    async fn forget(&self, _: &[WantedVerdict]) -> Result<(), VerdictsUnasked> {
        Ok(())
    }
}

fn held(n: usize) -> HeldArtefact {
    HeldArtefact {
        repository: "team/app".to_owned(),
        authority: uuid::Uuid::nil(),
        digest: format!("sha256:{n:064x}"),
    }
}

fn page(count: usize) -> Vec<HeldArtefact> {
    (0..count).map(held).collect()
}

fn asked_for(asked: &Asked) -> Vec<Vec<String>> {
    asked
        .wanted
        .lock()
        .expect("the record is not poisoned")
        .clone()
}

#[tokio::test]
async fn asks_for_the_verdicts_of_the_artefacts_it_finds_pending() {
    let asked = Asked::default();
    let states = PendingAskedFor {
        states: Judged(vec![
            VerdictState::Pending,
            VerdictState::Compliant,
            VerdictState::Pending,
        ]),
        requests: &asked,
    };

    states.of(&page(3)).await.expect("the states are readable");

    assert_eq!(asked_for(&asked), [[held(0).digest, held(2).digest]]);
}

#[tokio::test]
async fn asks_for_no_more_verdicts_at_once_than_its_cap() {
    let asked = Asked::default();
    let states = PendingAskedFor {
        states: Judged(vec![VerdictState::Pending; VERDICTS_WANTED_AT_ONCE + 5]),
        requests: &asked,
    };

    states
        .of(&page(VERDICTS_WANTED_AT_ONCE + 5))
        .await
        .expect("the states are readable");

    assert_eq!(asked_for(&asked).concat().len(), VERDICTS_WANTED_AT_ONCE);
}

#[tokio::test]
async fn asks_for_nothing_when_no_verdict_is_pending() {
    let asked = Asked::default();
    let states = PendingAskedFor {
        states: Judged(vec![VerdictState::Compliant, VerdictState::Attached]),
        requests: &asked,
    };

    states.of(&page(2)).await.expect("the states are readable");

    assert!(asked_for(&asked).is_empty());
}

#[tokio::test]
async fn answers_the_states_when_the_verdicts_cannot_be_asked_for() {
    let asked = Asked {
        is_unreachable: true,
        ..Asked::default()
    };
    let states = PendingAskedFor {
        states: Judged(vec![VerdictState::Pending]),
        requests: &asked,
    };

    let states = states.of(&page(1)).await.expect("the states are readable");

    assert_eq!(states, [VerdictState::Pending]);
}
