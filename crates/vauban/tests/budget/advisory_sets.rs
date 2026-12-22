//! Finding the advisory sets to match again among many already matched, within its budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_intel::application::port::AdvisorySetDeltas;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;

use crate::own_database::OwnDatabase;

const BUDGET: Duration = Duration::from_millis(15);
/// Rounds the question has to show it once: other work on the machine only ever adds time to one.
const ROUNDS: usize = 5;

/// 1,000 sets matched already, holding 200,000 advisories; and one of these, changed since.
async fn many_sets_matched(pool: &PgPool) {
    for step in [
        "INSERT INTO advisory_set (version, committed_at, rematched_at)
         SELECT version, now() - interval '2 days', now() - interval '1 day'
         FROM generate_series(1, 1000) AS version",
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set, changed_at)
         SELECT 'budget', format('BUDGET-%s', n), now(), '{}',
                jsonb_build_object('details', repeat(md5(n::text), 30)), 1 + n % 1000,
                now() - interval '36 hours' + n * interval '1 microsecond'
         FROM generate_series(1, 200000) AS n",
        "UPDATE advisory SET changed_at = now() WHERE feed = 'budget' AND id = 'BUDGET-41'",
    ] {
        sqlx::query(step)
            .execute(pool)
            .await
            .expect("the sets are kept");
    }
}

#[tokio::test]
async fn the_set_to_match_again_is_found_among_a_thousand_within_the_budget() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    many_sets_matched(&pool).await;
    let sets = PostgresAdvisorySets::new(pool);

    let mut fastest = Duration::MAX;
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let unmatched = sets.unmatched().await.expect("the sets are readable");
        fastest = fastest.min(started.elapsed());
        assert_eq!(unmatched, [42]);
    }

    assert!(fastest < BUDGET, "found in {fastest:?}");
}
