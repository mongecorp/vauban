//! Which verdicts are removed from PostgreSQL once a newer one took their place, and which stay.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_policy::application::port::{Denials, Reevaluations, SupersededVerdicts, VerdictCache};
use vauban_policy::application::remove_superseded_verdicts;
use vauban_policy::domain::{Denial, Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{
    PostgresDenials, PostgresReevaluations, PostgresSupersededVerdicts, PostgresVerdictCache,
};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const JUST_NOW: Duration = Duration::ZERO;
const AN_HOUR: Duration = Duration::HOUR;
const TWO_DAYS: Duration = Duration::days(2);
const THREE_DAYS: Duration = Duration::days(3);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The first verdict's key on an artefact of this test's own.
async fn first_key(pool: &PgPool) -> VerdictKey {
    let artefact_id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", artefact_id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    VerdictKey {
        repository: "releases/app".to_owned(),
        artefact_digest: digest,
        artefact_facts_version: 1,
        matched_facts_version: 1,
        provenance_revision: 1,
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

fn under_policy(policy_version: i64, key: &VerdictKey) -> VerdictKey {
    VerdictKey {
        policy_version,
        ..key.clone()
    }
}

fn under_advisory_set(advisory_set_version: i64, key: &VerdictKey) -> VerdictKey {
    VerdictKey {
        advisory_set_version,
        matched_facts_version: advisory_set_version,
        ..key.clone()
    }
}

/// Keeps a compliant verdict under `key` as if `ago`.
async fn compliant(pool: &PgPool, key: &VerdictKey, ago: Duration) {
    compliant_until(pool, key, ago, None).await;
}

async fn compliant_until(
    pool: &PgPool,
    key: &VerdictKey,
    ago: Duration,
    valid_until: Option<OffsetDateTime>,
) {
    sqlx::query(
        "INSERT INTO verdict
           (repository, artefact_digest, artefact_facts_version, matched_facts_version,
            provenance_revision, policy_version, waiver_set_version, advisory_set_version,
            state, valid_until, kept_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'compliant', $9, $10)",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .bind(key.artefact_facts_version)
    .bind(key.matched_facts_version)
    .bind(key.provenance_revision)
    .bind(key.policy_version)
    .bind(key.waiver_set_version)
    .bind(key.advisory_set_version)
    .bind(valid_until)
    .bind(OffsetDateTime::now_utc() - ago)
    .execute(pool)
    .await
    .expect("the verdict is kept");
}

/// The removals of these specs, one at a time.
static REMOVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn superseded_are_removed(pool: &PgPool) {
    let _one_at_a_time = REMOVING.lock().await;
    remove_superseded_verdicts(
        &PostgresSupersededVerdicts::new(pool.clone()),
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("the verdicts are removable");
}

/// The policy versions of the verdicts still kept on the artefact of `key`.
async fn policies_kept(pool: &PgPool, key: &VerdictKey) -> Vec<i64> {
    sqlx::query_scalar(
        "SELECT policy_version FROM verdict WHERE repository = $1 AND artefact_digest = $2
          ORDER BY policy_version",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .fetch_all(pool)
    .await
    .expect("the verdicts are readable")
}

#[tokio::test]
async fn a_verdict_superseded_for_more_than_a_day_is_removed() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    compliant(&pool, &first, THREE_DAYS).await;
    compliant(&pool, &under_policy(2, &first), TWO_DAYS).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &first).await, [2]);
}

#[tokio::test]
async fn a_verdict_superseded_within_the_day_is_kept_for_the_release_that_may_still_read_it() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    compliant(&pool, &first, THREE_DAYS).await;
    compliant(&pool, &under_policy(2, &first), AN_HOUR).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &first).await, [1, 2]);
}

#[tokio::test]
async fn a_verdict_no_newer_one_supersedes_is_kept_however_old() {
    let pool = pool().await;
    let only = first_key(&pool).await;
    compliant(&pool, &only, Duration::days(400)).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &only).await, [1]);
}

#[tokio::test]
async fn verdicts_each_newer_on_one_input_are_both_kept() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    let newer_waivers = VerdictKey {
        waiver_set_version: 2,
        ..first.clone()
    };
    compliant(&pool, &newer_waivers, THREE_DAYS).await;
    compliant(&pool, &under_policy(2, &first), TWO_DAYS).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &first).await, [1, 2]);
}

#[tokio::test]
async fn a_verdict_kept_after_one_of_higher_versions_is_kept_as_the_current_one() {
    let pool = pool().await;
    let since_the_repository_was_declared_again = first_key(&pool).await;
    let before = under_policy(2, &since_the_repository_was_declared_again);
    compliant(&pool, &before, THREE_DAYS).await;
    compliant(&pool, &since_the_repository_was_declared_again, TWO_DAYS).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &before).await, [1, 2]);
}

#[tokio::test]
async fn the_same_artefact_s_verdict_in_another_repository_supersedes_nothing() {
    let pool = pool().await;
    let here = first_key(&pool).await;
    let elsewhere = VerdictKey {
        repository: "staging/app".to_owned(),
        ..under_policy(2, &here)
    };
    compliant(&pool, &here, THREE_DAYS).await;
    compliant(&pool, &elsewhere, TWO_DAYS).await;

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &here).await, [1]);
}

#[tokio::test]
async fn an_artefact_s_latest_verdict_from_before_an_advisory_set_is_still_found() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    let (before, matched_again) = (under_advisory_set(2, &first), under_advisory_set(3, &first));
    compliant(&pool, &first, THREE_DAYS).await;
    compliant(&pool, &before, THREE_DAYS).await;
    compliant(&pool, &matched_again, TWO_DAYS).await;

    superseded_are_removed(&pool).await;

    let earlier = PostgresReevaluations::new(pool.clone())
        .were_non_compliant_before(&[matched_again, before])
        .await
        .expect("the record is readable");
    assert_eq!(earlier, [Some(false), None]);
}

#[tokio::test]
async fn a_verdict_replaced_in_place_supersedes_the_older_ones_since_the_first_under_its_key() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    let ended = under_policy(2, &first);
    let an_hour_ago = OffsetDateTime::now_utc() - AN_HOUR;
    compliant(&pool, &first, THREE_DAYS).await;
    compliant_until(&pool, &ended, TWO_DAYS, Some(an_hour_ago)).await;
    let judged_again = Verdict::Compliant { key: ended.clone() };
    PostgresVerdictCache::new(pool.clone())
        .keep(&judged_again, None)
        .await
        .expect("the verdict is replaced");

    superseded_are_removed(&pool).await;

    assert_eq!(policies_kept(&pool, &first).await, [2]);
}

#[tokio::test]
async fn a_refusal_reads_as_before_once_its_verdict_is_removed() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    let denial = Denial::mint(
        "no-critical".to_owned(),
        "alice".to_owned(),
        OffsetDateTime::UNIX_EPOCH,
    );
    let refused = Verdict::NonCompliant {
        key: first.clone(),
        denial: Box::new(denial.clone()),
    };
    PostgresVerdictCache::new(pool.clone())
        .keep(&refused, None)
        .await
        .expect("the refusal is kept");
    compliant(&pool, &under_policy(2, &first), JUST_NOW).await;

    let one_at_a_time = REMOVING.lock().await;
    let removed = PostgresSupersededVerdicts::new(pool.clone())
        .remove_among(Some(&before_all_of(&first)), 2, a_moment_from_now())
        .await
        .expect("the verdicts are removable");
    drop(one_at_a_time);

    let recorded = PostgresDenials::new(pool)
        .find(denial.reference.as_str())
        .await;
    assert_eq!(removed.removed, 1);
    assert_eq!(recorded.expect("the denials are readable"), Some(denial));
}

#[tokio::test]
async fn a_page_reads_no_more_verdicts_than_asked_and_says_where_the_next_begins() {
    let pool = pool().await;
    let first = first_key(&pool).await;
    for policy_version in 1..=4 {
        compliant(&pool, &under_policy(policy_version, &first), JUST_NOW).await;
    }

    let one_at_a_time = REMOVING.lock().await;
    let page = PostgresSupersededVerdicts::new(pool.clone())
        .remove_among(Some(&before_all_of(&first)), 2, a_moment_from_now())
        .await
        .expect("the verdicts are removable");
    drop(one_at_a_time);

    assert_eq!(page.removed, 2);
    assert_eq!(page.last, Some(under_policy(2, &first)));
    assert_eq!(policies_kept(&pool, &first).await, [3, 4]);
}

fn before_all_of(key: &VerdictKey) -> VerdictKey {
    VerdictKey {
        artefact_facts_version: 0,
        ..key.clone()
    }
}

fn a_moment_from_now() -> OffsetDateTime {
    OffsetDateTime::now_utc() + Duration::MINUTE
}
