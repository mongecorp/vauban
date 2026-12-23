//! Once the findings are rebuilt, every released artefact is judged again, a page at a time, each
//! page naming where the next one starts; a newer rebuild's walk stops an older one.

use std::sync::Mutex;

use sqlx::PgPool;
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
use vauban_policy::infrastructure::postgres::PostgresReleasedJudgingPages;
use vauban_policy_contract::{JudgedUpTo, ReleasedJudging};
use vauban_registry::contract::{Holding, HoldingCursor, HoldingsError, ReleasedHoldings};
use vauban_storage::contract::Digest;

use crate::judged_later::JudgedLater;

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

/// Never asked: an artefact judged unevaluable did not become non-compliant.
struct NothingBecame;

impl Reevaluations for NothingBecame {
    async fn were_non_compliant_before(
        &self,
        _: &[VerdictKey],
    ) -> Result<Vec<Option<bool>>, ReevaluationsError> {
        unreachable!("only a refusal asks what came before")
    }
    async fn became_non_compliant(
        &self,
        _: &[BecameNonCompliant],
    ) -> Result<(), ReevaluationsError> {
        unreachable!("only a refusal becomes non-compliant")
    }
    async fn became_under(&self, _: i64) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        unreachable!("judging keeps the set, it does not read it")
    }
}

/// A walk whose pages are due or not, remembering each it was told was judged.
struct Pages {
    is_due: bool,
    judged: Mutex<Vec<Judged>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Judged {
    page: ReleasedJudging,
    next: ReleasedJudging,
    is_last: bool,
}

impl ReleasedJudgingPages for Pages {
    async fn start(&self) -> Result<ReleasedJudging, RejudgingError> {
        unreachable!("these specs judge a page they are given")
    }
    async fn is_due(&self, _: &ReleasedJudging) -> Result<bool, RejudgingError> {
        Ok(self.is_due)
    }
    async fn judged(
        &self,
        page: &ReleasedJudging,
        next: &ReleasedJudging,
        is_last: bool,
    ) -> Result<(), RejudgingError> {
        self.judged
            .lock()
            .expect("no test thread panics holding the pages")
            .push(Judged {
                page: page.clone(),
                next: next.clone(),
                is_last,
            });
        Ok(())
    }
}

type Judging = RebuiltReleasedJudging<Released, Judge, JudgedLater, NothingBecame, Pages>;

fn judging(released: usize, is_due: bool) -> Judging {
    RebuiltReleasedJudging {
        holdings: Released((0..released).map(holding).collect()),
        judging: Judge,
        unjudged: JudgedLater::default(),
        reevaluations: NothingBecame,
        pages: Pages {
            is_due,
            judged: Mutex::default(),
        },
    }
}

fn judged(judging: &Judging) -> Vec<Judged> {
    judging
        .pages
        .judged
        .lock()
        .expect("no test thread panics holding the pages")
        .clone()
}

const FIRST_PAGE: ReleasedJudging = ReleasedJudging {
    walk: 7,
    after: None,
};

fn up_to(index: usize) -> ReleasedJudging {
    ReleasedJudging {
        walk: 7,
        after: Some(JudgedUpTo {
            repository: "releases/app".to_owned(),
            digest: holding(index).digest.to_string(),
        }),
    }
}

#[tokio::test]
async fn a_full_page_is_judged_and_continues_after_its_last_holding() {
    let judging = judging(HOLDINGS_AT_A_TIME + 1, true);

    let rejudged = judging
        .judge_released(&FIRST_PAGE, NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        (rejudged, judged(&judging)),
        (
            Rejudged {
                judged: HOLDINGS_AT_A_TIME,
                unjudged: 0
            },
            vec![Judged {
                page: FIRST_PAGE,
                next: up_to(HOLDINGS_AT_A_TIME - 1),
                is_last: false,
            }]
        )
    );
}

#[tokio::test]
async fn the_last_page_ends_the_walk() {
    let judging = judging(3, true);

    judging
        .judge_released(&FIRST_PAGE, NOW)
        .await
        .expect("the page is judged");

    assert_eq!(
        judged(&judging),
        vec![Judged {
            page: FIRST_PAGE,
            next: up_to(2),
            is_last: true,
        }]
    );
}

#[tokio::test]
async fn a_page_no_longer_due_judges_nothing() {
    let judging = judging(3, false);

    let rejudged = judging
        .judge_released(&FIRST_PAGE, NOW)
        .await
        .expect("the page is read");

    assert_eq!(
        (rejudged, judged(&judging)),
        (
            Rejudged {
                judged: 0,
                unjudged: 0
            },
            vec![]
        )
    );
}

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// The walk is one for the whole install: these specs take it in turn.
static ONE_WALK_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn pages() -> PostgresReleasedJudgingPages {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PostgresReleasedJudgingPages::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
}

/// Judges every artefact, its composition unknown, remembering each it judged.
#[derive(Default)]
struct CountingJudge(Mutex<Vec<String>>);

impl JudgeArtefact for CountingJudge {
    async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        self.0
            .lock()
            .expect("no test thread panics holding the judged")
            .push(digest.to_string());
        Judge
            .judge(repository, authority, digest, pushed_at, now)
            .await
    }
}

#[tokio::test]
async fn a_newer_walk_leaves_the_older_walks_page_no_longer_due() {
    let _turn = ONE_WALK_AT_A_TIME.lock().await;
    let pages = pages().await;
    let older = pages.start().await.expect("a walk starts");

    pages.start().await.expect("a newer walk starts");

    assert!(!pages.is_due(&older).await.expect("the walk is readable"));
}

#[tokio::test]
async fn a_page_judged_once_is_no_longer_due() {
    let _turn = ONE_WALK_AT_A_TIME.lock().await;
    let pages = pages().await;
    let page = pages.start().await.expect("a walk starts");

    pages
        .judged(&page, &up_to(2), true)
        .await
        .expect("the page is recorded");

    assert!(!pages.is_due(&page).await.expect("the walk is readable"));
}

#[tokio::test]
async fn two_rebuilds_close_together_judge_each_released_holding_once_for_the_newer_one() {
    let _turn = ONE_WALK_AT_A_TIME.lock().await;
    let judging = RebuiltReleasedJudging {
        holdings: Released((0..3).map(holding).collect()),
        judging: CountingJudge::default(),
        unjudged: JudgedLater::default(),
        reevaluations: NothingBecame,
        pages: pages().await,
    };
    let older = judging.pages.start().await.expect("a walk starts");
    let newer = judging.pages.start().await.expect("a newer walk starts");

    for page in [&older, &newer, &newer] {
        judging
            .judge_released(page, NOW)
            .await
            .expect("the page is read");
    }

    assert_eq!(
        *judging
            .judging
            .0
            .lock()
            .expect("no test thread panics holding the judged"),
        (0..3)
            .map(|index| holding(index).digest.to_string())
            .collect::<Vec<_>>()
    );
}
