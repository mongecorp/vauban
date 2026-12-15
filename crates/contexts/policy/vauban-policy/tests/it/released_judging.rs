//! Once the findings are rebuilt, every released artefact is judged again, a page at a time, each
//! page naming where the next one starts.

use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy::application::port::{
    BecameNonCompliant, JudgeArtefact, JudgeReleased, Reevaluations, ReevaluationsError,
    ReleasedJudgingPages,
};
use vauban_policy::application::{
    HOLDINGS_AT_A_TIME, JudgingError, RebuiltReleasedJudging, Rejudged, RejudgingError,
};
use vauban_policy::domain::{UnevaluableReason, Verdict, VerdictKey};
use vauban_policy_contract::{JudgedUpTo, ReleasedJudging};
use vauban_registry::contract::{Holding, HoldingCursor, HoldingsError, ReleasedHoldings};
use vauban_storage::contract::Digest;

const NOW: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

fn holding(index: usize) -> Holding {
    Holding {
        digest: format!("sha256:{index:0>64}")
            .parse::<Digest>()
            .expect("a digest"),
        repository: "releases/app".to_owned(),
        authority: Uuid::from_u128(7),
        is_released: true,
        pushed_at: datetime!(2026-11-01 12:00 UTC),
    }
}

/// What is released, in order, read a page at a time.
struct Released(Vec<Holding>);

impl ReleasedHoldings for Released {
    async fn released_after(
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
}

/// Judges every artefact, its composition unknown.
struct Judge;

impl JudgeArtefact for Judge {
    async fn judge(
        &self,
        repository: &str,
        _: Uuid,
        digest: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        Ok(Verdict::Unevaluable {
            key: VerdictKey {
                repository: repository.to_owned(),
                artefact_digest: digest.to_string(),
                artefact_facts_version: 1,
                matched_facts_version: 0,
                policy_version: 1,
                advisory_set_version: 1,
                waiver_set_version: 1,
            },
            reason: UnevaluableReason::CompositionUnknown,
        })
    }
}

/// Never asked: an artefact judged unevaluable did not become non-compliant.
struct NothingBecame;

impl Reevaluations for NothingBecame {
    async fn was_non_compliant_before(
        &self,
        _: &str,
        _: &str,
        _: i64,
    ) -> Result<Option<bool>, ReevaluationsError> {
        unreachable!("only a refusal asks what came before")
    }
    async fn became_non_compliant(&self, _: &BecameNonCompliant) -> Result<(), ReevaluationsError> {
        unreachable!("only a refusal becomes non-compliant")
    }
    async fn became_under(&self, _: i64) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        unreachable!("judging keeps the set, it does not read it")
    }
}

/// Remembers each page it was asked to continue with.
#[derive(Default)]
struct Pages(Mutex<Vec<ReleasedJudging>>);

impl ReleasedJudgingPages for Pages {
    async fn continue_after(&self, next: &ReleasedJudging) -> Result<(), RejudgingError> {
        self.0
            .lock()
            .expect("no test thread panics holding the pages")
            .push(next.clone());
        Ok(())
    }
}

type Judging = RebuiltReleasedJudging<Released, Judge, NothingBecame, Pages>;

fn judging(released: usize) -> Judging {
    RebuiltReleasedJudging {
        holdings: Released((0..released).map(holding).collect()),
        judging: Judge,
        reevaluations: NothingBecame,
        pages: Pages::default(),
    }
}

fn continued(judging: &Judging) -> Vec<ReleasedJudging> {
    judging
        .pages
        .0
        .lock()
        .expect("no test thread panics holding the pages")
        .clone()
}

#[tokio::test]
async fn a_full_page_is_judged_and_continues_after_its_last_holding() {
    let judging = judging(HOLDINGS_AT_A_TIME + 1);

    let judged = judging
        .judge_released(&ReleasedJudging { after: None }, NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        (judged, continued(&judging)),
        (
            Rejudged {
                judged: HOLDINGS_AT_A_TIME,
                unjudged: 0
            },
            vec![ReleasedJudging {
                after: Some(JudgedUpTo {
                    repository: "releases/app".to_owned(),
                    digest: holding(HOLDINGS_AT_A_TIME - 1).digest.to_string(),
                }),
            }]
        )
    );
}

#[tokio::test]
async fn the_last_page_asks_for_no_other() {
    let judging = judging(3);

    judging
        .judge_released(&ReleasedJudging { after: None }, NOW)
        .await
        .expect("the page is judged");

    assert!(continued(&judging).is_empty());
}
