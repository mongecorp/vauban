//! Once a repository enforces policy, what it already holds is judged, a page at a time, each
//! page naming where the next one starts.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{
    EnforcedRepositoryPages, JudgeArtefact, JudgeEnforcedRepository,
};
use vauban_policy::application::{
    HOLDINGS_AT_A_TIME, JudgingError, NewlyEnforcedJudging, Rejudged, RejudgingError,
};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{EnforcedRepositoryJudging, JudgedUpTo};
use vauban_registry::contract::{EnforcedHoldings, Holding, HoldingCursor, HoldingsError};
use vauban_storage::contract::Digest;

use crate::judged_later::JudgedLater;

const NOW: OffsetDateTime = datetime!(2026-12-11 12:00 UTC);
const PUSHED_AT: OffsetDateTime = datetime!(2026-11-01 12:00 UTC);
const ENFORCING: &str = "team/app";
const REACHED_BELOW: &str = "team/app-upstream";

fn holding(index: usize) -> Holding {
    Holding {
        digest: format!("sha256:{index:0>64}")
            .parse::<Digest>()
            .expect("a digest"),
        repository: ENFORCING.to_owned(),
        authority: Uuid::from_u128(7),
        is_released: false,
        aged_from: PUSHED_AT,
    }
}

fn reached_below(index: usize) -> Holding {
    Holding {
        repository: REACHED_BELOW.to_owned(),
        ..holding(index)
    }
}

fn enforcing() -> EnforcedRepositoryJudging {
    EnforcedRepositoryJudging {
        repository: ENFORCING.to_owned(),
        after: None,
    }
}

fn after(last: &Holding) -> EnforcedRepositoryJudging {
    EnforcedRepositoryJudging {
        after: Some(JudgedUpTo {
            repository: last.repository.clone(),
            digest: last.digest.to_string(),
        }),
        ..enforcing()
    }
}

/// What the enforcing repository holds, in order, read a page at a time; nothing elsewhere.
struct Held(Vec<Holding>);

impl EnforcedHoldings for Held {
    async fn enforced_after(
        &self,
        _: Option<&HoldingCursor>,
        _: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(Vec::new())
    }

    async fn enforced_in(
        &self,
        repository: &str,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        if repository != ENFORCING {
            return Ok(Vec::new());
        }
        Ok(self
            .0
            .iter()
            .filter(|holding| after.is_none_or(|cursor| HoldingCursor::from(*holding) > *cursor))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn enforced_holding(&self, _: &str) -> Result<Vec<Holding>, HoldingsError> {
        Ok(Vec::new())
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
                waiver_set_version: 1,
                signing_indexes: String::new(),
            },
            reason: UnevaluableReason::CompositionUnknown,
        })
    }
}

/// Remembers each page it was asked to continue with.
#[derive(Default)]
struct Pages(Mutex<Vec<EnforcedRepositoryJudging>>);

impl EnforcedRepositoryPages for Pages {
    async fn continue_after(&self, next: &EnforcedRepositoryJudging) -> Result<(), RejudgingError> {
        self.0
            .lock()
            .expect("no test thread panics holding the pages")
            .push(next.clone());
        Ok(())
    }
}

type Judging = NewlyEnforcedJudging<Held, Judge, JudgedLater, Pages>;

fn judging(held: usize, judge: Judge) -> Judging {
    NewlyEnforcedJudging {
        holdings: Held((0..held).map(holding).collect()),
        judging: judge,
        unjudged: JudgedLater::default(),
        pages: Pages::default(),
    }
}

fn asked(judging: &Judging) -> Vec<Digest> {
    judging
        .judging
        .asked
        .lock()
        .expect("no test thread panics holding the judge")
        .clone()
}

fn continued(judging: &Judging) -> Vec<EnforcedRepositoryJudging> {
    judging
        .pages
        .0
        .lock()
        .expect("no test thread panics holding the pages")
        .clone()
}

#[tokio::test]
async fn every_artefact_the_repository_already_holds_is_judged() {
    let judging = judging(3, Judge::default());

    let judged = judging.judge_enforced(&enforcing(), NOW).await;

    assert_eq!(
        judged.expect("the page is judged"),
        Rejudged {
            judged: 3,
            unjudged: 0
        }
    );
}

#[tokio::test]
async fn what_another_repository_holds_is_not_judged() {
    let judging = judging(3, Judge::default());
    let elsewhere = EnforcedRepositoryJudging {
        repository: "team/other".to_owned(),
        after: None,
    };

    judging
        .judge_enforced(&elsewhere, NOW)
        .await
        .expect("the page is judged");

    assert_eq!(asked(&judging), []);
}

#[tokio::test]
async fn a_full_page_continues_after_its_last_artefact() {
    let judging = judging(HOLDINGS_AT_A_TIME + 1, Judge::default());

    judging
        .judge_enforced(&enforcing(), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        continued(&judging),
        [after(&holding(HOLDINGS_AT_A_TIME - 1))]
    );
}

#[tokio::test]
async fn the_next_page_is_of_the_enforcing_repository_when_the_last_was_reached_below_it() {
    let judging = NewlyEnforcedJudging {
        holdings: Held((0..HOLDINGS_AT_A_TIME).map(reached_below).collect()),
        judging: Judge::default(),
        unjudged: JudgedLater::default(),
        pages: Pages::default(),
    };

    judging
        .judge_enforced(&enforcing(), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        continued(&judging),
        [after(&reached_below(HOLDINGS_AT_A_TIME - 1))]
    );
}

#[tokio::test]
async fn the_next_page_starts_where_the_last_one_ended() {
    let judging = judging(HOLDINGS_AT_A_TIME + 1, Judge::default());

    judging
        .judge_enforced(&after(&holding(HOLDINGS_AT_A_TIME - 1)), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(asked(&judging), [holding(HOLDINGS_AT_A_TIME).digest]);
}

#[tokio::test]
async fn a_short_page_is_the_last() {
    let judging = judging(3, Judge::default());

    judging
        .judge_enforced(&enforcing(), NOW)
        .await
        .expect("the page is judged");

    assert_eq!(continued(&judging), []);
}

#[tokio::test]
async fn an_artefact_that_cannot_be_judged_leaves_the_rest_of_the_page_judged() {
    let judge = Judge {
        unreadable: Some(holding(1).digest),
        ..Judge::default()
    };
    let judging = judging(3, judge);

    let judged = judging.judge_enforced(&enforcing(), NOW).await;

    assert_eq!(
        judged.expect("the page is judged"),
        Rejudged {
            judged: 2,
            unjudged: 1
        }
    );
}
