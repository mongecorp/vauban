//! After a waiver or policy change, what repositories that enforce policy hold is judged again,
//! a page at a time, each page naming where the next one starts.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{JudgeArtefact, RejudgeHeld, RejudgingPages};
use vauban_policy::application::{
    HOLDINGS_AT_A_TIME, HeldRejudging, JudgingError, Rejudged, RejudgingError,
};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{ChangedInput, JudgedUpTo, VerdictInputsChanged};
use vauban_registry::contract::{EnforcedHoldings, Holding, HoldingCursor, HoldingsError};
use vauban_storage::contract::Digest;

use crate::judged_later::{JudgedLater, NothingLeft};

const NOW: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);

fn holding(index: usize) -> Holding {
    Holding {
        digest: format!("sha256:{index:0>64}")
            .parse::<Digest>()
            .expect("a digest"),
        repository: "team/app".to_owned(),
        authority: Uuid::from_u128(7),
        is_released: false,
        pushed_at: PUSHED_AT,
    }
}

fn holdings(count: usize) -> Vec<Holding> {
    (0..count).map(holding).collect()
}

fn changed() -> VerdictInputsChanged {
    VerdictInputsChanged {
        input: ChangedInput::WaiverSet,
        version: 4,
        after: None,
    }
}

/// Holds `held`, in order, and reads it a page at a time.
struct Held(Vec<Holding>);

impl EnforcedHoldings for Held {
    async fn enforced_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| after.is_none_or(|cursor| HoldingCursor::from(*holding) > *cursor))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn enforced_in(
        &self,
        _: &str,
        _: Option<&HoldingCursor>,
        _: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(Vec::new())
    }

    async fn enforced_holding(&self, digest: &str) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| holding.digest.to_string() == digest)
            .cloned()
            .collect())
    }
}

/// Judges every artefact but `unreadable`, remembering what it was asked.
#[derive(Default)]
struct Judge {
    unreadable: Option<Digest>,
    asked: Mutex<Vec<Digest>>,
}

impl JudgeArtefact for Judge {
    async fn judge(
        &self,
        repository: &str,
        _: Uuid,
        digest: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.asked
            .lock()
            .expect("no test thread panics holding the judge")
            .push(digest.clone());
        if self.unreadable.as_ref() == Some(digest) {
            return Err(JudgingError("down".into()));
        }
        Ok(Verdict::Unevaluable {
            key: VerdictKey {
                repository: repository.to_owned(),
                artefact_digest: digest.to_string(),
                artefact_facts_version: 1,
                matched_facts_version: 0,
                provenance_revision: 0,
                policy_version: 1,
                advisory_set_version: 1,
                waiver_set_version: 4,
                signing_indexes: String::new(),
            },
            reason: UnevaluableReason::CompositionUnknown,
        })
    }
}

/// Remembers each page it was asked to continue with.
#[derive(Default)]
struct Pages(Mutex<Vec<VerdictInputsChanged>>);

impl RejudgingPages for Pages {
    async fn continue_after(&self, next: &VerdictInputsChanged) -> Result<(), RejudgingError> {
        self.0
            .lock()
            .expect("no test thread panics holding the pages")
            .push(next.clone());
        Ok(())
    }
}

fn rejudging(held: usize, judge: Judge) -> HeldRejudging<Held, Judge, JudgedLater, Pages> {
    HeldRejudging {
        holdings: Held(holdings(held)),
        judging: judge,
        unjudged: JudgedLater::default(),
        pages: Pages::default(),
    }
}

fn continued<U>(rejudging: &HeldRejudging<Held, Judge, U, Pages>) -> Vec<VerdictInputsChanged> {
    rejudging
        .pages
        .0
        .lock()
        .expect("no test thread panics holding the pages")
        .clone()
}

#[tokio::test]
async fn every_artefact_of_the_page_is_judged_again() {
    let rejudging = rejudging(3, Judge::default());

    let rejudged = rejudging.rejudge(&changed(), NOW).await;

    assert_eq!(
        rejudged.expect("the page is judged"),
        Rejudged {
            judged: 3,
            unjudged: 0
        }
    );
}

#[tokio::test]
async fn a_full_page_continues_after_its_last_artefact() {
    let rejudging = rejudging(HOLDINGS_AT_A_TIME + 1, Judge::default());

    rejudging
        .rejudge(&changed(), NOW)
        .await
        .expect("the page is judged");

    let last = holding(HOLDINGS_AT_A_TIME - 1);
    assert_eq!(
        continued(&rejudging),
        [VerdictInputsChanged {
            after: Some(JudgedUpTo {
                repository: last.repository,
                digest: last.digest.to_string(),
            }),
            ..changed()
        }]
    );
}

#[tokio::test]
async fn the_next_page_starts_where_the_last_one_ended() {
    let rejudging = rejudging(HOLDINGS_AT_A_TIME + 1, Judge::default());
    let last = holding(HOLDINGS_AT_A_TIME - 1);
    let next = VerdictInputsChanged {
        after: Some(JudgedUpTo {
            repository: last.repository,
            digest: last.digest.to_string(),
        }),
        ..changed()
    };

    rejudging
        .rejudge(&next, NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        *rejudging
            .judging
            .asked
            .lock()
            .expect("no test thread panics"),
        [holding(HOLDINGS_AT_A_TIME).digest]
    );
}

#[tokio::test]
async fn a_short_page_is_the_last() {
    let rejudging = rejudging(3, Judge::default());

    rejudging
        .rejudge(&changed(), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(continued(&rejudging), []);
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_leaves_the_rest_of_the_page_judged() {
    let judge = Judge {
        unreadable: Some(holding(1).digest),
        ..Judge::default()
    };
    let rejudging = rejudging(3, judge);

    let rejudged = rejudging.rejudge(&changed(), NOW).await;

    assert_eq!(
        rejudged.expect("the page is judged"),
        Rejudged {
            judged: 2,
            unjudged: 1
        }
    );
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_is_left_to_be_judged_later() {
    let judge = Judge {
        unreadable: Some(holding(1).digest),
        ..Judge::default()
    };
    let rejudging = rejudging(3, judge);

    rejudging
        .rejudge(&changed(), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        rejudging.unjudged.artefacts(),
        [holding(1).digest.to_string()]
    );
}

#[tokio::test]
async fn no_page_follows_one_whose_unjudged_artefacts_could_not_be_left_for_later() {
    let rejudging = HeldRejudging {
        holdings: Held(holdings(HOLDINGS_AT_A_TIME + 1)),
        judging: Judge {
            unreadable: Some(holding(1).digest),
            ..Judge::default()
        },
        unjudged: NothingLeft,
        pages: Pages::default(),
    };

    let rejudged = rejudging.rejudge(&changed(), NOW).await;

    assert!(rejudged.is_err());
    assert_eq!(continued(&rejudging), []);
}
