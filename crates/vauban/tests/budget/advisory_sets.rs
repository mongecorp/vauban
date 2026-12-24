//! Finding the advisory sets to match again among many already matched, and reading a large set's
//! first advisories after a larger one, each within its budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_intel::application::port::AdvisorySetDeltas;
use vauban_intel::contract::AdvisorySetChanges;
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

/// Set 1 holding 1,000,000 advisories in a feed named before set 2's, which holds 10,000.
async fn a_large_set_after_a_larger_one(pool: &PgPool) {
    for step in [
        "INSERT INTO advisory_set (version, committed_at) VALUES (1, now()), (2, now())",
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set)
         SELECT 'a-budget', format('BUDGET-%s', n), now(), '{}', '{}', 1
         FROM generate_series(1, 1000000) AS n",
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set)
         SELECT 'z-budget', format('BUDGET-%s', n), now(), '{}', '{}', 2
         FROM generate_series(1, 10000) AS n",
        "VACUUM ANALYZE advisory",
    ] {
        sqlx::query(step)
            .execute(pool)
            .await
            .expect("the sets are kept");
    }
}

#[tokio::test]
async fn a_large_set_s_first_advisories_are_read_after_a_larger_one_within_the_budget() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    a_large_set_after_a_larger_one(&pool).await;
    let sets = PostgresAdvisorySets::new(pool);

    let mut fastest = Duration::MAX;
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let changes = AdvisorySetChanges::of(&sets, 2)
            .await
            .expect("the set is readable")
            .expect("the set was committed");
        fastest = fastest.min(started.elapsed());
        assert_eq!(changes.changed_count, 10_000);
    }

    assert!(fastest < BUDGET, "read in {fastest:?}");
}
