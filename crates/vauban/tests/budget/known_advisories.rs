//! Paging through 1,000,000 advisories kept, a package 20,000 of them affect, and counting them,
//! each within the list's budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_intel::application::port::{KnownAdvisories, KnownCursor, KnownFilter, RegisterScope};
use vauban_intel::infrastructure::postgres::PostgresKnownAdvisories;

use crate::own_database::OwnDatabase;
use crate::percentile::p95;

const LIST_BUDGET: Duration = Duration::from_millis(300);
const PAGE: usize = 50;

/// 900,000 advisories in one feed and 100,000 in another, modified a second apart; 20,000 of the
/// first's affect `linux`.
async fn a_million_advisories(pool: &PgPool) {
    for step in [
        "INSERT INTO advisory_set (version, committed_at) VALUES (1, now())",
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set)
         SELECT CASE WHEN n % 10 = 0 THEN 'small' ELSE 'large' END, format('BUDGET-%s', n),
                now() - n * interval '1 second', '{}', '{}', 1
         FROM generate_series(1, 1000000) AS n",
        "INSERT INTO advisory_range (feed, advisory_id, ecosystem, package, introduced)
         SELECT feed, id, 'Debian:12',
                CASE WHEN row_number() OVER (ORDER BY id) <= 20000 THEN 'linux' ELSE id END, '0'
         FROM advisory WHERE feed = 'large'",
        "VACUUM ANALYZE advisory, advisory_range",
    ] {
        sqlx::query(step)
            .execute(pool)
            .await
            .expect("the advisories are kept");
    }
}

/// The p95 of reading 40 pages in a row through `filter`, each with the feeds it offers.
async fn p95_of_pages(known: &PostgresKnownAdvisories, filter: &KnownFilter) -> Duration {
    let mut took = Vec::new();
    let mut after: Option<KnownCursor> = None;
    for _ in 0..40 {
        let started = Instant::now();
        let (page, _) = tokio::try_join!(
            known.page(&RegisterScope::Install, filter, after.as_ref(), PAGE),
            known.feeds(),
        )
        .expect("the advisories are read");
        took.push(started.elapsed());
        assert_eq!(page.len(), PAGE);
        after = page.last().map(KnownCursor::from);
    }
    p95(took)
}

#[tokio::test]
async fn a_million_advisories_are_paged_through_and_counted_within_the_list_budget() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    a_million_advisories(&pool).await;
    let known = PostgresKnownAdvisories::new(pool);
    let of_a_feed = KnownFilter {
        feed: Some("small".to_owned()),
        named: None,
    };
    let of_a_package = KnownFilter {
        named: Some("linux".to_owned()),
        feed: None,
    };

    for filter in [KnownFilter::default(), of_a_feed, of_a_package] {
        let p95 = p95_of_pages(&known, &filter).await;
        assert!(p95 < LIST_BUDGET, "p95 {p95:?} through {filter:?}");
    }
    let started = Instant::now();
    let total = known
        .total(&KnownFilter::default())
        .await
        .expect("the advisories are counted");
    let took = started.elapsed();

    assert_eq!(total, 1_000_000);
    assert!(took < LIST_BUDGET, "counted in {took:?}");
}
