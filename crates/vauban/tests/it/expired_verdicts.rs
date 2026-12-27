//! `vauban maintain` has `vauban work` judge again the held artefacts whose verdicts have ended,
//! ahead of any pull, and asks for nothing where the answer would be the same.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const JUDGED_WITHIN: Duration = Duration::from_secs(60);
const WITHIN_30_DAYS: Rule = Rule::ArtefactStaleness {
    maximum_age_days: 30,
};
const ADVISORIES_WITHIN_A_DAY: Rule = Rule::AdvisoryDataStaleness {
    maximum_age_hours: 24,
};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn start_work(database: &OwnDatabase) -> Running {
    Running(
        database
            .vauban("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .stdout(shown_on_failure())
            .stderr(shown_on_failure())
            .spawn()
            .expect("the vauban binary starts"),
    )
}

/// Runs `maintain` over a Debian feed that names no advisory, which leaves it as old as it was.
fn maintained(database: &OwnDatabase) {
    let bundle = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(bundle.path().join("Debian")).expect("a feed directory");
    let archive = std::fs::File::create(bundle.path().join("Debian/all.zip"));
    let archive = zip::ZipWriter::new(archive.expect("an archive")).finish();
    archive.expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "Debian")
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// An artefact composed and held where policy is enforced, under a policy of `rule` alone, with
/// advisories refreshed an hour ago: answers its digest. The policy asks `work` to judge it.
async fn held_under(pool: &PgPool, rule: Rule) -> String {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, 'team/app', 'local', 'oci', false, true)",
        "INSERT INTO artefact (id, digest) VALUES ($1, $2)",
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ($1, $1, 'application/vnd.oci.image.manifest.v1+json')",
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         VALUES ($2, 'complete', '[]')",
        "INSERT INTO feed (name, last_refreshed_at) VALUES ('Debian', now() - interval '1 hour')",
    ] {
        let id = Uuid::from_u128(1);
        let statement = statement.replace("$1", &format!("'{id}'"));
        let statement = statement.replace("$2", &format!("'{digest}'"));
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
            .expect("the artefact is held");
    }
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let policy = Policy::new(vec![AuthoredRule {
        id: "the-rule".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule,
    }]);
    policies
        .supersede(version, &policy.expect("one rule"))
        .await
        .expect("the policy is in force");
    digest
}

/// The state of the verdict found for the one artefact held, if one still holds.
async fn state_that_holds(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT state FROM verdict WHERE valid_until IS NULL OR valid_until > now()")
        .fetch_optional(pool)
        .await
        .expect("the verdicts are readable")
}

/// Whether the artefact is judged so once `work` has nothing left to deliver.
async fn is_judged(pool: &PgPool, state: &str) -> bool {
    let started = Instant::now();
    while is_work_left(pool).await {
        assert!(started.elapsed() < JUDGED_WITHIN, "never all delivered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    state_that_holds(pool).await.as_deref() == Some(state)
}

async fn is_work_left(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM outbox WHERE available_at <= now())")
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

/// How many artefacts `maintain` left to `work` to judge.
async fn left_to_judge(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT coalesce(sum(jsonb_array_length(payload->'artefacts')), 0)::bigint
           FROM outbox WHERE topic = 'artefacts.unjudged'",
    )
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

/// Moves what was pushed, the feeds' last refresh and the verdicts' end `days` into the past.
async fn days_pass(database: &OwnDatabase, days: u32) {
    let past = format!("- interval '{days} days'");
    let statements = format!(
        "UPDATE vauban.manifest SET pushed_at = pushed_at {past};
         UPDATE vauban.feed SET last_refreshed_at = last_refreshed_at {past};
         UPDATE vauban.verdict SET valid_until = valid_until {past};"
    );
    database.as_superuser(&statements).await;
}

#[tokio::test]
async fn an_artefact_whose_verdict_ended_is_judged_again_before_any_pull() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, WITHIN_30_DAYS).await;
    let _work = start_work(&database);
    assert!(is_judged(&pool, "compliant").await);

    days_pass(&database, 31).await;
    maintained(&database);

    assert!(is_judged(&pool, "non_compliant").await);
}

#[tokio::test]
async fn a_second_run_asks_for_nothing_once_what_ended_is_judged_again() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, WITHIN_30_DAYS).await;
    let work = start_work(&database);
    assert!(is_judged(&pool, "compliant").await);
    days_pass(&database, 31).await;
    maintained(&database);
    assert!(is_judged(&pool, "non_compliant").await);
    drop(work);

    maintained(&database);

    assert_eq!(left_to_judge(&pool).await, 0);
}

#[tokio::test]
async fn what_an_earlier_run_asked_for_is_not_asked_again_while_it_waits() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, WITHIN_30_DAYS).await;
    let work = start_work(&database);
    assert!(is_judged(&pool, "compliant").await);
    drop(work);
    days_pass(&database, 31).await;

    maintained(&database);
    maintained(&database);

    assert_eq!(left_to_judge(&pool).await, 1);
}

#[tokio::test]
async fn a_refusal_for_old_advisory_data_is_judged_again_only_once_the_data_is_refreshed() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, ADVISORIES_WITHIN_A_DAY).await;
    days_pass(&database, 2).await;
    let work = start_work(&database);
    assert!(is_judged(&pool, "non_compliant").await);
    drop(work);
    days_pass(&database, 1).await;

    maintained(&database);
    let while_old = left_to_judge(&pool).await;
    sqlx::query("UPDATE feed SET last_refreshed_at = now()")
        .execute(&pool)
        .await
        .expect("the feed is refreshed");
    maintained(&database);

    assert_eq!((while_old, left_to_judge(&pool).await), (0, 1));
}

/// Keeps two verdicts of `digest`: one that has ended, kept `ended` hours ago, and one that still
/// holds, kept `holding` hours ago: within the day in which `maintain` removes neither.
async fn ended_and_holding(pool: &PgPool, digest: &str, ended: i32, holding: i32) {
    sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version,
                              matched_facts_version, provenance_revision, policy_version,
                              waiver_set_version, advisory_set_version, state, valid_until,
                              is_end_known, kept_at)
         VALUES ('team/app', $1, 1, 10 - $2, 0, 1, 0, 0, 'compliant', now() - interval '1 minute',
                 true, now() - make_interval(hours => $2)),
                ('team/app', $1, 1, 10 - $3, 0, 1, 0, 0, 'compliant', now() + interval '1 day',
                 true, now() - make_interval(hours => $3))",
    )
    .bind(digest)
    .bind(ended)
    .bind(holding)
    .execute(pool)
    .await
    .expect("the verdicts are kept");
}

#[tokio::test]
async fn an_ended_verdict_another_took_the_place_of_is_left_alone() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let digest = held_under(&pool, WITHIN_30_DAYS).await;
    ended_and_holding(&pool, &digest, 2, 1).await;

    maintained(&database);

    assert_eq!(left_to_judge(&pool).await, 0);
}

#[tokio::test]
async fn an_ended_verdict_is_judged_again_though_one_kept_before_it_still_holds() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let digest = held_under(&pool, WITHIN_30_DAYS).await;
    ended_and_holding(&pool, &digest, 1, 2).await;

    maintained(&database);

    assert_eq!(left_to_judge(&pool).await, 1);
}

/// Makes the verdict kept one that an earlier release kept: with no end, and nothing saying so.
async fn kept_by_an_earlier_release(database: &OwnDatabase) {
    let statement = "UPDATE vauban.verdict SET valid_until = NULL, is_end_known = false";
    database.as_superuser(statement).await;
}

#[tokio::test]
async fn an_artefact_past_its_age_is_judged_again_though_an_earlier_release_gave_its_verdict_no_end()
 {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, WITHIN_30_DAYS).await;
    let _work = start_work(&database);
    assert!(is_judged(&pool, "compliant").await);
    days_pass(&database, 31).await;
    kept_by_an_earlier_release(&database).await;

    maintained(&database);

    assert!(is_judged(&pool, "non_compliant").await);
}

#[tokio::test]
async fn what_an_earlier_release_judged_is_left_alone_where_time_changes_nothing() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    held_under(&pool, Rule::SignatureRequired).await;
    let work = start_work(&database);
    assert!(is_judged(&pool, "non_compliant").await);
    drop(work);
    kept_by_an_earlier_release(&database).await;

    maintained(&database);

    let still_holds = state_that_holds(&pool).await.is_some();
    assert_eq!((left_to_judge(&pool).await, still_holds), (0, true));
}
