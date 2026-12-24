//! A read behind a screen that takes too long is stopped, whichever screen asks it. What is saved
//! from a screen, and what a client pulls, keep the time they need. A statement is made to last by
//! what another transaction holds.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::task::JoinHandle;
use vauban_identity_contract::Action;

use crate::affected_without_attachments::{CVE, the_advisory};
use crate::served_registry::{Answer, ServedRegistry};
use crate::signed_on_its_index::{APP, IMAGE, image};

/// Longer than a screen's read may take.
const HELD_FOR: Duration = Duration::from_secs(36);
/// What a statement waited, when nothing stopped it.
const WAITED: Duration = Duration::from_secs(31);

/// Holds what `statement` takes for [`HELD_FOR`].
async fn held(registry: &ServedRegistry, statement: &'static str) -> JoinHandle<()> {
    let pool = PgPool::connect(&registry.database.migration_url())
        .await
        .expect("the migration role connects");
    let mut holding = pool.begin().await.expect("a transaction opens");
    sqlx::raw_sql(statement)
        .execute(&mut *holding)
        .await
        .expect("the statement holds what it takes");
    tokio::spawn(async move {
        tokio::time::sleep(HELD_FOR).await;
        holding.rollback().await.expect("what was held is freed");
    })
}

/// What each of `paths` is answered, asked at once, and how long each took.
fn read_at_once(registry: &ServedRegistry, paths: &[String]) -> Vec<(Answer, Duration)> {
    std::thread::scope(|scope| {
        let asked: Vec<_> = paths
            .iter()
            .map(|path| {
                scope.spawn(move || {
                    let asked = Instant::now();
                    (registry.reads_signed_in(path), asked.elapsed())
                })
            })
            .collect();
        asked
            .into_iter()
            .map(|asking| asking.join().expect("the screen is answered"))
            .collect()
    })
}

/// Reads each of `paths` while `statement` holds what they read, and expects each to be stopped.
async fn each_is_stopped(registry: &ServedRegistry, statement: &'static str, paths: &[String]) {
    let held = held(registry, statement).await;

    let answers = tokio::task::block_in_place(|| read_at_once(registry, paths));

    held.await.expect("what was held is freed");
    for (path, (answer, took)) in paths.iter().zip(answers) {
        assert_eq!(answer.status, 503, "{path}: {}", answer.body);
        assert_eq!(
            answer.json()["type"],
            "urn:vauban:problem:read-stopped",
            "{path}"
        );
        assert!(took < HELD_FOR, "{path} was stopped after {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_artefact_s_screens_are_stopped_reading_where_it_is_held() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let image = image(&registry, APP);
    let of_the_artefact = |part: &str| format!("/api/artefacts/{image}/{part}");

    each_is_stopped(
        &registry,
        "LOCK TABLE manifest IN ACCESS EXCLUSIVE MODE",
        &[
            of_the_artefact("composition"),
            of_the_artefact("findings"),
            of_the_artefact("provenance"),
            of_the_artefact("signatures"),
            of_the_artefact("verdicts"),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lists_over_what_is_held_are_stopped_and_the_next_one_served() {
    let registry = ServedRegistry::holding(&[APP]).await;
    the_advisory(&registry).await;
    let image = image(&registry, APP);
    let lists = [
        "/api/artefacts".to_owned(),
        format!("/api/artefacts/{image}"),
        format!("/api/advisories/{CVE}/affected"),
    ];

    each_is_stopped(
        &registry,
        "LOCK TABLE manifest IN ACCESS EXCLUSIVE MODE",
        &lists,
    )
    .await;

    for (answer, _) in tokio::task::block_in_place(|| read_at_once(&registry, &lists)) {
        assert_eq!(answer.status, 200, "{}", answer.body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_screens_on_the_whole_install_are_stopped_reading_it() {
    let registry = ServedRegistry::holding(&[APP]).await;
    registry.lets_its_holder(Action::Administer).await;

    each_is_stopped(
        &registry,
        "LOCK TABLE advisory_set, component, audit_record IN ACCESS EXCLUSIVE MODE",
        &[
            "/api/overview".to_owned(),
            "/api/frame".to_owned(),
            "/api/findings".to_owned(),
            "/api/lineage?purl=pkg:npm/left-pad@1.0.0".to_owned(),
            "/api/audit".to_owned(),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_steps_and_what_an_advisory_set_changed_are_stopped_reading_them() {
    let registry = ServedRegistry::holding(&[APP]).await;
    registry.lets_its_holder(Action::Administer).await;

    each_is_stopped(
        &registry,
        "LOCK TABLE advisory_set, manifest IN ACCESS EXCLUSIVE MODE",
        &[
            "/api/getting-started".to_owned(),
            "/api/advisory-sets/1/changes".to_owned(),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_saved_from_a_screen_takes_the_time_it_needs() {
    let registry = ServedRegistry::holding(&[APP]).await;
    registry.lets_its_holder(Action::SetPolicy).await;
    let held = held(&registry, "SELECT 1 FROM repository FOR UPDATE").await;
    let asked = Instant::now();

    let path = format!("/api/repository-enforcement/{APP}");
    let saved = tokio::task::block_in_place(|| registry.changes_signed_in("PUT", &path));

    let took = asked.elapsed();
    held.await.expect("the repository is freed");
    assert_eq!(saved.status, 204, "{}", saved.body);
    assert!(took > WAITED, "saved after {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_takes_the_time_it_needs() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let image = image(&registry, APP);
    let held = held(&registry, "LOCK TABLE manifest IN ACCESS EXCLUSIVE MODE").await;
    let asked = Instant::now();

    let path = format!("/v2/{APP}/manifests/{image}");
    let served = tokio::task::block_in_place(|| registry.asks("GET", &path, IMAGE, b""));

    let took = asked.elapsed();
    held.await.expect("the manifests are freed");
    assert_eq!(served.status, 200, "{}", served.body);
    assert!(took > WAITED, "served after {took:?}");
}
