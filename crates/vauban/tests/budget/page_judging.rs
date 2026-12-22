//! A page of held artefacts judged over the real stores, each input read once for them all.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::JudgingError;
use vauban_policy::application::port::JudgeArtefact;
use vauban_policy::domain::Verdict;
use vauban_registry::contract::Holding;

use crate::pull_enforcement::{an_artefact, judging, pool_through};
use crate::round_trips::CountingRelay;

/// `count` artefacts fully composed and never judged, as one repository holds them.
async fn a_page_of(pool: &PgPool, count: usize) -> Vec<Holding> {
    let authority = Uuid::now_v7();
    let mut page = Vec::with_capacity(count);
    for _ in 0..count {
        let digest = an_artefact(pool).await;
        sqlx::query(
            "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
             VALUES ($1, 'complete', '[]')",
        )
        .bind(digest.to_string())
        .execute(pool)
        .await
        .expect("the composition is kept");
        page.push(Holding {
            digest,
            repository: "budget/page-judging".to_owned(),
            authority,
            is_released: false,
            pushed_at: OffsetDateTime::now_utc(),
        });
    }
    page
}

/// The round trips judging `count` artefacts for the first time takes.
async fn round_trips_judging(relay: &CountingRelay, pool: &PgPool, count: usize) -> usize {
    let page = a_page_of(pool, count).await;
    let before = relay.round_trips().await;

    let judged = judging(pool)
        .judge_among(&page, OffsetDateTime::now_utc())
        .await;

    assert!(judged.iter().all(is_decided), "{judged:?}");
    relay.round_trips().await - before
}

/// Compliant or refused, by whichever policy the install has: one or the other is kept.
fn is_decided(judged: &Result<Verdict, JudgingError>) -> bool {
    matches!(
        judged,
        Ok(Verdict::Compliant { .. } | Verdict::NonCompliant { .. })
    )
}

#[tokio::test]
async fn a_page_of_twenty_takes_as_many_round_trips_as_one_artefact() {
    let relay = CountingRelay::start();
    let pool = pool_through(&relay).await;
    let _statements_prepared = round_trips_judging(&relay, &pool, 1).await;

    let alone = round_trips_judging(&relay, &pool, 1).await;
    let twenty = round_trips_judging(&relay, &pool, 20).await;

    assert_eq!(twenty, alone);
}
