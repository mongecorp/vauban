//! On a feed-sync commit, the changed advisories alone are matched again across every recorded
//! artefact, and nothing else is enqueued.

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactOccurrence, Component, Licence, Occurrence, PackageName, PackageOccurrences,
    ReadModelError,
};
use vauban_intel::application::port::{AdvisorySets, Findings};
use vauban_intel::application::rematch_advisories;
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn digest() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

/// Composition's record of the corpus: every occurrence it holds answers any package named.
struct Corpus(Vec<ArtefactOccurrence>);

impl PackageOccurrences for Corpus {
    async fn named(&self, _: &[PackageName]) -> Result<Vec<ArtefactOccurrence>, ReadModelError> {
        Ok(self.0.clone())
    }
}

/// An artefact holding the npm package `package` at 1.0.0, as composition records it.
fn holding(package: &str) -> (String, Corpus) {
    let artefact = digest();
    let occurrence = ArtefactOccurrence {
        artefact_digest: artefact.clone(),
        occurrence: Occurrence {
            component: Component {
                purl: format!("pkg:npm/{package}@1.0.0"),
                purl_type: "npm".to_owned(),
                namespace: None,
                name: package.to_owned(),
                version: "1.0.0".to_owned(),
                licence: Licence::Undetermined,
                source: None,
            },
            path: format!("/app/node_modules/{package}/package.json"),
            layer: digest(),
        },
    };
    (artefact, Corpus(vec![occurrence]))
}

/// `id` on `package`, affecting every version before `fixed`, as modified at `modified`.
fn advisory(id: &str, package: &str, fixed: &str, modified: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "{modified}",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "{fixed}" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

/// Commits `advisories` from `feed` as one advisory set, and answers its version.
async fn committed(pool: &PgPool, feed: &str, advisories: &[Advisory]) -> i64 {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, feed, advisories)
        .await
        .expect("advisories are kept");
    sets.commit(set).await.expect("the set commits")
}

async fn rematched(pool: &PgPool, corpus: &Corpus) -> Vec<(i64, Vec<String>)> {
    rematch_advisories(
        &PostgresAdvisorySets::new(pool.clone()),
        corpus,
        &PostgresFindings::new(pool.clone()),
    )
    .await
    .expect("every input is readable")
    .into_iter()
    .map(|rematched| (rematched.advisory_set, rematched.touched))
    .collect()
}

async fn findings_of(pool: &PgPool, artefact: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT advisory_id FROM finding WHERE artefact_digest = $1 ORDER BY advisory_id",
    )
    .bind(artefact)
    .fetch_all(pool)
    .await
    .expect("findings are readable")
}

#[tokio::test]
async fn a_new_advisory_finds_the_artefacts_already_recorded_with_its_package() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn an_advisory_that_no_longer_affects_the_version_takes_its_finding_away() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "0.9.0",
            "2026-12-02T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

#[tokio::test]
async fn answers_the_artefacts_whose_findings_changed_under_each_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    let answered = rematched(&pool, &corpus).await;

    assert!(answered.contains(&(set, vec![artefact])));
}

#[tokio::test]
async fn leaves_the_findings_of_advisories_the_set_did_not_change_alone() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    let kept = Finding {
        artefact_digest: artefact.clone(),
        component_purl: format!("pkg:npm/{package}@1.0.0"),
        path: format!("/app/node_modules/{package}/package.json"),
        feed: unique("other-feed"),
        advisory_id: "GHSA-KEPT".to_owned(),
        severity: None,
        fixed_version: None,
    };
    PostgresFindings::new(pool.clone())
        .replace(&artefact, &[kept])
        .await
        .expect("the finding is kept");
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(
        findings_of(&pool, &artefact).await,
        vec!["GHSA-1", "GHSA-KEPT"]
    );
}

#[tokio::test]
async fn a_delta_run_again_after_a_crash_changes_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    sqlx::query("UPDATE advisory_set SET rematched_at = NULL WHERE version = $1")
        .bind(set)
        .execute(&pool)
        .await
        .expect("the delta is forgotten, as a crash before its mark would leave it");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn a_delta_already_run_is_not_run_again() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (_, corpus) = holding(&package);
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;

    let again = rematched(&pool, &corpus).await;

    assert!(again.iter().all(|(version, _)| *version != set));
}

#[tokio::test]
async fn a_commit_whose_delta_never_ran_is_matched_by_the_next_run() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    committed(
        &pool,
        &unique("feed"),
        &[advisory(
            "GHSA-2",
            &unique("pkg"),
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn an_advisory_recorded_into_a_set_after_its_delta_ran_is_matched_by_the_next_run() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    let set = committed(
        &pool,
        &unique("feed"),
        &[advisory(
            "GHSA-0",
            &unique("pkg"),
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    PostgresAdvisorySets::new(pool.clone())
        .record(
            set,
            &feed,
            &[advisory(
                "GHSA-LATE",
                &package,
                "1.0.1",
                "2026-12-01T00:00:00Z",
            )],
        )
        .await
        .expect("a sync that opened the set before its commit still writes into it");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-LATE"]);
}

/// Waits until `waiting` connections of this database wait on a lock.
async fn until_waiting_on_a_lock(pool: &PgPool, waiting: i64) {
    for _ in 0..500 {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("activity is readable");
        if count >= waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// A set committed with GHSA-1 of `feed` on `package`, affecting nothing it holds, whose delta has
/// not run yet.
async fn a_set_holding_ghsa_1(pool: &PgPool, feed: &str, package: &str) -> i64 {
    committed(
        pool,
        feed,
        &[advisory("GHSA-1", package, "0.0.1", "2026-12-01T00:00:00Z")],
    )
    .await
}

/// Records GHSA-1 of `feed` again into `set`, now affecting 1.0.0 of `package`.
fn recording_again(
    pool: &PgPool,
    set: i64,
    feed: &str,
    package: &str,
) -> tokio::task::JoinHandle<()> {
    let (pool, feed) = (pool.clone(), feed.to_owned());
    let modified = advisory("GHSA-1", package, "1.0.1", "2026-12-02T00:00:00Z");
    tokio::spawn(async move {
        PostgresAdvisorySets::new(pool)
            .record(set, &feed, &[modified])
            .await
            .expect("the advisory is kept");
    })
}

fn delta(pool: &PgPool, corpus: &Corpus) -> tokio::task::JoinHandle<()> {
    let (pool, corpus) = (pool.clone(), Corpus(corpus.0.clone()));
    tokio::spawn(async move {
        rematched(&pool, &corpus).await;
    })
}

#[tokio::test]
async fn an_advisory_written_but_not_yet_committed_while_a_delta_runs_is_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&package);
    let set = a_set_holding_ghsa_1(&pool, &feed, &package).await;
    let mut ranges_held = pool.begin().await.expect("a transaction");
    sqlx::query("DELETE FROM advisory_range WHERE feed = $1 AND advisory_id = 'GHSA-1'")
        .bind(&feed)
        .execute(&mut *ranges_held)
        .await
        .expect("the advisory's ranges are held");
    let recording = recording_again(&pool, set, &feed, &package);
    until_waiting_on_a_lock(&pool, 1).await;
    let delta = delta(&pool, &corpus);
    until_waiting_on_a_lock(&pool, 2).await;
    ranges_held.commit().await.expect("the ranges are released");
    recording.await.expect("the recording runs");
    delta.await.expect("the delta runs");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}
