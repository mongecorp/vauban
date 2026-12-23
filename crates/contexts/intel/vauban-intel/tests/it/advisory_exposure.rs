//! Which holdings each advisory reaches, by the declared repository that decides who may read them,
//! kept in step with the findings and with what the registry holds.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_intel::application::ExposureRefresh;
use vauban_intel::application::port::{
    AdvisoryReference, Exposures, Findings, FindingsByAdvisory, RefreshExposure,
};
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::{PostgresExposures, PostgresFindings};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_digest() -> String {
    format!(
        "sha256:{}{}",
        Uuid::now_v7().simple(),
        Uuid::now_v7().simple()
    )
}

fn unique_advisory() -> String {
    format!("GHSA-{}", Uuid::now_v7().simple())
}

fn finding(digest: &str, advisory: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: "pkg:npm/lodash@4.17.20".to_owned(),
        path: "/app/node_modules/lodash/package.json".to_owned(),
        feed: "osv".to_owned(),
        advisory_id: advisory.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    }
}

fn fixed(finding: Finding) -> Finding {
    Finding {
        fixed_version: Some("4.17.21".to_owned()),
        ..finding
    }
}

fn holding(digest: &str, repository: &str, authority: Uuid, is_released: bool) -> Holding {
    Holding {
        digest: digest.parse().expect("a sha256 digest"),
        repository: repository.to_owned(),
        authority,
        is_released,
        aged_from: OffsetDateTime::UNIX_EPOCH,
    }
}

/// The registry, holding exactly these.
struct Held(Vec<Holding>);

impl ArtefactHoldings for Held {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| digests.contains(&holding.digest))
            .cloned()
            .collect())
    }
}

fn refreshing(pool: &PgPool, held: Vec<Holding>) -> impl RefreshExposure + use<> {
    ExposureRefresh {
        holdings: Held(held),
        exposures: PostgresExposures::new(pool.clone()),
    }
}

async fn found(pool: &PgPool, digest: &str, advisories: &[&str]) {
    let findings: Vec<Finding> = advisories
        .iter()
        .map(|advisory| finding(digest, advisory))
        .collect();
    PostgresFindings::new(pool.clone())
        .replace(digest, 1, &findings)
        .await
        .expect("the findings are kept");
}

/// The holdings and released holdings the advisory reaches under each authority, by authority.
async fn exposure(pool: &PgPool, advisory: &str) -> Vec<(Uuid, i64, i64)> {
    sqlx::query_as(
        "SELECT authority, affected, released FROM advisory_exposure
          WHERE feed = 'osv' AND advisory_id = $1 ORDER BY authority",
    )
    .bind(advisory)
    .fetch_all(pool)
    .await
    .expect("the exposure is readable")
}

/// The holdings and released holdings the advisory reaches under every authority.
async fn exposure_in_all(pool: &PgPool, advisory: &str) -> Option<(i64, i64)> {
    sqlx::query_as(
        "SELECT affected, released FROM advisory_exposure_total
          WHERE feed = 'osv' AND advisory_id = $1",
    )
    .bind(advisory)
    .fetch_optional(pool)
    .await
    .expect("the exposure is readable")
}

fn ordered(mut authorities: [Uuid; 2]) -> [Uuid; 2] {
    authorities.sort();
    authorities
}

#[tokio::test]
async fn an_advisory_reaches_each_holding_of_an_artefact_it_is_found_in_by_authority() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let [first, second] = ordered([Uuid::now_v7(), Uuid::now_v7()]);
    found(&pool, &digest, &[&advisory]).await;
    let held = vec![
        holding(&digest, "team/app", first, false),
        holding(&digest, "team/app-releases", first, true),
        holding(&digest, "mirror/app", second, false),
    ];

    refreshing(&pool, held)
        .refresh_exposure(&digest)
        .await
        .unwrap();

    assert_eq!(
        exposure(&pool, &advisory).await,
        [(first, 2, 1), (second, 1, 0)]
    );
    assert_eq!(exposure_in_all(&pool, &advisory).await, Some((3, 1)));
}

#[tokio::test]
async fn an_advisory_reaches_the_holdings_of_every_artefact_it_is_found_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (one, other, advisory) = (unique_digest(), unique_digest(), unique_advisory());
    let authority = Uuid::now_v7();
    found(&pool, &one, &[&advisory]).await;
    found(&pool, &other, &[&advisory]).await;
    let refresh = refreshing(
        &pool,
        vec![
            holding(&one, "team/app", authority, true),
            holding(&other, "team/app", authority, false),
        ],
    );

    refresh.refresh_exposure(&one).await.unwrap();
    refresh.refresh_exposure(&other).await.unwrap();

    assert_eq!(exposure(&pool, &advisory).await, [(authority, 2, 1)]);
}

#[tokio::test]
async fn an_artefact_no_longer_held_reaches_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    found(&pool, &digest, &[&advisory]).await;
    let held = vec![holding(&digest, "team/app", Uuid::now_v7(), true)];
    refreshing(&pool, held)
        .refresh_exposure(&digest)
        .await
        .unwrap();

    refreshing(&pool, Vec::new())
        .refresh_exposure(&digest)
        .await
        .unwrap();

    assert_eq!(exposure(&pool, &advisory).await, []);
    assert_eq!(exposure_in_all(&pool, &advisory).await, None);
}

#[tokio::test]
async fn an_advisory_no_longer_found_reaches_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let held = vec![holding(&digest, "team/app", Uuid::now_v7(), false)];
    found(&pool, &digest, &[&advisory]).await;
    refreshing(&pool, held.clone())
        .refresh_exposure(&digest)
        .await
        .unwrap();
    found(&pool, &digest, &[]).await;

    refreshing(&pool, held)
        .refresh_exposure(&digest)
        .await
        .unwrap();

    assert_eq!(exposure(&pool, &advisory).await, []);
    assert_eq!(exposure_in_all(&pool, &advisory).await, None);
}

#[tokio::test]
async fn refreshing_an_artefact_again_changes_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let authority = Uuid::now_v7();
    found(&pool, &digest, &[&advisory]).await;
    let refresh = refreshing(&pool, vec![holding(&digest, "team/app", authority, true)]);
    refresh.refresh_exposure(&digest).await.unwrap();

    refresh.refresh_exposure(&digest).await.unwrap();

    assert_eq!(exposure(&pool, &advisory).await, [(authority, 1, 1)]);
    assert_eq!(exposure_in_all(&pool, &advisory).await, Some((1, 1)));
}

#[tokio::test]
async fn a_refresh_waits_for_another_writer_of_an_advisory_it_changes() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let authority = Uuid::now_v7();
    found(&pool, &digest, &[&advisory]).await;
    let writer = writing(&pool, &advisory).await;
    let refresh = refreshing(&pool, vec![holding(&digest, "team/app", authority, true)]);

    let refreshed = tokio::spawn(async move { refresh.refresh_exposure(&digest).await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let while_written = exposure(&pool, &advisory).await;
    writer.commit().await.expect("the writer finishes");
    refreshed.await.expect("the refresh runs").unwrap();

    assert_eq!(while_written, []);
    assert_eq!(exposure(&pool, &advisory).await, [(authority, 1, 1)]);
}

/// Another transaction writing what the advisory reaches, until it commits.
async fn writing(pool: &PgPool, advisory: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut transaction = pool.begin().await.expect("a transaction begins");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('osv:' || $1, 0))")
        .bind(advisory)
        .execute(&mut *transaction)
        .await
        .expect("the advisory's lock is taken");
    transaction
}

/// An advisory, the authority it is kept under, the holdings it reaches there, those released, its
/// severity and those a fix is published for.
type KeptUnder = (String, Uuid, i64, i64, Option<String>, i64);
/// The same across every authority.
type KeptInAll = (String, i64, i64, Option<String>, i64);

/// What the advisories reach under each authority and in all, as kept.
async fn kept(pool: &PgPool, advisories: &[&str]) -> (Vec<KeptUnder>, Vec<KeptInAll>) {
    let by_authority = sqlx::query_as(
        "SELECT advisory_id, authority, affected, released, severity, fixed FROM advisory_exposure
          WHERE feed = 'osv' AND advisory_id = ANY($1) ORDER BY advisory_id, authority",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the exposure is readable");
    let in_all = sqlx::query_as(
        "SELECT advisory_id, affected, released, severity, fixed FROM advisory_exposure_total
          WHERE feed = 'osv' AND advisory_id = ANY($1) ORDER BY advisory_id",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the exposure is readable");
    (by_authority, in_all)
}

/// What the advisories reach, counted from scratch over the findings and the holdings last seen.
async fn counted_afresh(pool: &PgPool, advisories: &[&str]) -> (Vec<KeptUnder>, Vec<KeptInAll>) {
    let by_authority = sqlx::query_as(
        "SELECT found.advisory_id, held.authority, sum(held.holdings)::bigint,
                sum(held.released_holdings)::bigint, max(found.severity),
                coalesce(sum(held.holdings) FILTER (WHERE found.is_fixed), 0)::bigint
           FROM (SELECT artefact_digest, advisory_id, max(severity) AS severity,
                        bool_or(fixed_version IS NOT NULL) AS is_fixed
                   FROM finding WHERE feed = 'osv' AND advisory_id = ANY($1)
                  GROUP BY artefact_digest, advisory_id) AS found
           JOIN held_digest AS held ON held.digest = found.artefact_digest
          GROUP BY found.advisory_id, held.authority ORDER BY found.advisory_id, held.authority",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the findings are readable");
    let in_all = sqlx::query_as(
        "SELECT found.advisory_id, sum(held.holdings)::bigint, sum(held.released_holdings)::bigint,
                max(found.severity),
                coalesce(sum(held.holdings) FILTER (WHERE found.is_fixed), 0)::bigint
           FROM (SELECT artefact_digest, advisory_id, max(severity) AS severity,
                        bool_or(fixed_version IS NOT NULL) AS is_fixed
                   FROM finding WHERE feed = 'osv' AND advisory_id = ANY($1)
                  GROUP BY artefact_digest, advisory_id) AS found
           JOIN held_digest AS held ON held.digest = found.artefact_digest
          GROUP BY found.advisory_id ORDER BY found.advisory_id",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the findings are readable");
    (by_authority, in_all)
}

#[tokio::test]
async fn what_advisories_reach_stays_what_counting_afresh_gives_through_every_change() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (shared, other) = (unique_advisory(), unique_advisory());
    let (one, two, three) = (unique_digest(), unique_digest(), unique_digest());
    let [first, second] = ordered([Uuid::now_v7(), Uuid::now_v7()]);
    let unreleased = vec![
        holding(&one, "team/one", first, false),
        holding(&two, "team/two", first, false),
        holding(&two, "mirror/two", second, false),
    ];
    let released = vec![
        holding(&one, "team/one", first, false),
        holding(&two, "team/two", first, true),
        holding(&two, "mirror/two", second, false),
        holding(&three, "team/three", second, true),
    ];
    found(&pool, &one, &[&shared, &other]).await;
    found(&pool, &two, &[&shared]).await;
    refreshing(&pool, unreleased.clone())
        .refresh_exposure(&one)
        .await
        .unwrap();
    refreshing(&pool, unreleased.clone())
        .refresh_exposure(&two)
        .await
        .unwrap();
    found(&pool, &one, &[&other]).await;
    refreshing(&pool, unreleased)
        .refresh_exposure(&one)
        .await
        .unwrap();
    refreshing(&pool, released.clone())
        .refresh_exposure(&two)
        .await
        .unwrap();
    refreshing(&pool, Vec::new())
        .refresh_exposure(&one)
        .await
        .unwrap();
    found(&pool, &three, &[&shared, &other]).await;
    refreshing(&pool, released.clone())
        .refresh_exposure(&three)
        .await
        .unwrap();
    PostgresFindings::new(pool.clone())
        .replace_advisories(
            &[AdvisoryReference {
                feed: "osv".to_owned(),
                id: shared.clone(),
            }],
            &[fixed(finding(&one, &shared)), finding(&three, &shared)],
        )
        .await
        .expect("the advisory is matched again");
    refreshing(&pool, released.clone())
        .refresh_exposure(&one)
        .await
        .unwrap();
    refreshing(&pool, released)
        .refresh_exposure(&two)
        .await
        .unwrap();

    assert_eq!(
        kept(&pool, &[&shared, &other]).await,
        counted_afresh(&pool, &[&shared, &other]).await
    );
}

#[tokio::test]
async fn counting_again_repairs_what_an_advisory_was_kept_reaching() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let authority = Uuid::now_v7();
    found(&pool, &digest, &[&advisory]).await;
    refreshing(&pool, vec![holding(&digest, "team/app", authority, true)])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    drifted(&pool, &advisory).await;

    PostgresExposures::new(pool.clone())
        .recount()
        .await
        .unwrap();

    assert_eq!(exposure(&pool, &advisory).await, [(authority, 1, 1)]);
    assert_eq!(exposure_in_all(&pool, &advisory).await, Some((1, 1)));
}

/// What the advisory is kept reaching, five holdings too many.
async fn drifted(pool: &PgPool, advisory: &str) {
    for statement in [
        "UPDATE advisory_exposure SET affected = affected + 5
          WHERE feed = 'osv' AND advisory_id = $1",
        "UPDATE advisory_exposure_total SET affected = affected + 5
          WHERE feed = 'osv' AND advisory_id = $1",
    ] {
        sqlx::query(statement)
            .bind(advisory)
            .execute(pool)
            .await
            .expect("the drift is kept");
    }
}

/// The registry as it stood when first asked: it answers `held` only once let go.
struct HeldUntilLetGo {
    held: Vec<Holding>,
    asked: tokio::sync::Notify,
    let_go: tokio::sync::Notify,
}

impl ArtefactHoldings for &HeldUntilLetGo {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        self.asked.notify_one();
        self.let_go.notified().await;
        Held(self.held.clone()).held(digests).await
    }
}

#[tokio::test]
async fn a_refresh_that_read_the_holdings_earlier_does_not_overwrite_a_later_one() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory) = (unique_digest(), unique_advisory());
    let authority = Uuid::now_v7();
    found(&pool, &digest, &[&advisory]).await;
    let earlier = HeldUntilLetGo {
        held: vec![holding(&digest, "team/app", authority, false)],
        asked: tokio::sync::Notify::new(),
        let_go: tokio::sync::Notify::new(),
    };
    let later = vec![holding(&digest, "team/app", authority, true)];
    let reading_earlier = ExposureRefresh {
        holdings: &earlier,
        exposures: PostgresExposures::new(pool.clone()),
    };

    let (first, second) = tokio::join!(reading_earlier.refresh_exposure(&digest), async {
        earlier.asked.notified().await;
        let refreshed = tokio::spawn({
            let (pool, digest) = (pool.clone(), digest.clone());
            async move { refreshing(&pool, later).refresh_exposure(&digest).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        earlier.let_go.notify_one();
        refreshed.await.expect("the later refresh runs")
    });

    first.unwrap();
    second.unwrap();
    assert_eq!(exposure(&pool, &advisory).await, [(authority, 1, 1)]);
}

async fn found_as(pool: &PgPool, digest: &str, findings: &[Finding]) {
    PostgresFindings::new(pool.clone())
        .replace(digest, 1, findings)
        .await
        .expect("the findings are kept");
}

/// Matches the advisory again as `findings`, and names the artefacts whose findings changed.
async fn matched_again(pool: &PgPool, advisory: &str, findings: &[Finding]) -> Vec<String> {
    let reference = AdvisoryReference {
        feed: "osv".to_owned(),
        id: advisory.to_owned(),
    };
    PostgresFindings::new(pool.clone())
        .replace_advisories(&[reference], findings)
        .await
        .expect("the advisory is matched again")
}

fn high() -> Option<String> {
    Some("HIGH".to_owned())
}

#[tokio::test]
async fn an_advisory_keeps_its_severity_and_how_many_holdings_a_fix_is_published_for() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (with_a_fix, without) = (unique_digest(), unique_digest());
    let (advisory, authority) = (unique_advisory(), Uuid::now_v7());
    found_as(
        &pool,
        &with_a_fix,
        &[fixed(finding(&with_a_fix, &advisory))],
    )
    .await;
    found(&pool, &without, &[&advisory]).await;
    let refresh = refreshing(
        &pool,
        vec![
            holding(&with_a_fix, "team/one", authority, false),
            holding(&with_a_fix, "team/two", authority, true),
            holding(&without, "team/one", authority, false),
        ],
    );

    refresh.refresh_exposure(&with_a_fix).await.unwrap();
    refresh.refresh_exposure(&without).await.unwrap();

    assert_eq!(
        kept(&pool, &[&advisory]).await,
        (
            vec![(advisory.clone(), authority, 3, 1, high(), 2)],
            vec![(advisory, 3, 1, high(), 2)]
        )
    );
}

#[tokio::test]
async fn a_severity_change_leaves_one_row_with_its_counts_unchanged() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found(&pool, &digest, &[&advisory]).await;
    let refresh = refreshing(&pool, vec![holding(&digest, "team/app", authority, true)]);
    refresh.refresh_exposure(&digest).await.unwrap();
    let critical = Finding {
        severity: Some("CRITICAL".to_owned()),
        ..finding(&digest, &advisory)
    };

    let changed = matched_again(&pool, &advisory, &[critical]).await;
    refresh.refresh_exposure(&digest).await.unwrap();

    let stated = Some("CRITICAL".to_owned());
    assert_eq!(
        (changed, kept(&pool, &[&advisory]).await),
        (
            vec![digest],
            (
                vec![(advisory.clone(), authority, 1, 1, stated.clone(), 0)],
                vec![(advisory, 1, 1, stated, 0)]
            )
        )
    );
}

#[tokio::test]
async fn a_fix_published_then_withdrawn_is_all_it_takes_to_count_it_again() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found(&pool, &digest, &[&advisory]).await;
    let refresh = refreshing(&pool, vec![holding(&digest, "team/app", authority, false)]);
    refresh.refresh_exposure(&digest).await.unwrap();

    let published = matched_again(&pool, &advisory, &[fixed(finding(&digest, &advisory))]).await;
    refresh.refresh_exposure(&digest).await.unwrap();
    let once_published = kept(&pool, &[&advisory]).await.1;
    let withdrawn = matched_again(&pool, &advisory, &[finding(&digest, &advisory)]).await;
    refresh.refresh_exposure(&digest).await.unwrap();

    assert_eq!((published, withdrawn), (vec![digest.clone()], vec![digest]));
    assert_eq!(
        (once_published, kept(&pool, &[&advisory]).await.1),
        (
            vec![(advisory.clone(), 1, 0, high(), 1)],
            vec![(advisory, 1, 0, high(), 0)]
        )
    );
}

#[tokio::test]
async fn counting_again_gives_the_severity_and_fixes_already_kept() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found_as(&pool, &digest, &[fixed(finding(&digest, &advisory))]).await;
    refreshing(&pool, vec![holding(&digest, "team/app", authority, true)])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    let before = kept(&pool, &[&advisory]).await;

    PostgresExposures::new(pool.clone())
        .recount()
        .await
        .unwrap();

    assert_eq!(
        (before.1.clone(), kept(&pool, &[&advisory]).await),
        (vec![(advisory, 1, 1, high(), 1)], before)
    );
}

/// The artefact as the previous release leaves it once it counted it again: what it counted
/// toward rewritten without severity or fix, what its advisories are kept reaching untouched.
async fn counted_by_the_previous_release(pool: &PgPool, digest: &str) {
    sqlx::query("UPDATE exposed_advisory SET severity = NULL, is_fixed = NULL WHERE digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("the artefact is counted");
}

#[tokio::test]
async fn a_fix_the_previous_release_forgot_counting_is_counted_once() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found_as(&pool, &digest, &[fixed(finding(&digest, &advisory))]).await;
    let refresh = refreshing(&pool, vec![holding(&digest, "team/app", authority, true)]);
    refresh.refresh_exposure(&digest).await.unwrap();
    counted_by_the_previous_release(&pool, &digest).await;

    refresh.refresh_exposure(&digest).await.unwrap();

    assert_eq!(
        kept(&pool, &[&advisory]).await.1,
        [(advisory, 1, 1, high(), 1)]
    );
}

#[tokio::test]
async fn a_refresh_leaves_a_fix_the_previous_release_left_unknown_to_the_next_count() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found_as(&pool, &digest, &[fixed(finding(&digest, &advisory))]).await;
    let one = holding(&digest, "team/one", authority, false);
    let two = holding(&digest, "team/two", authority, false);
    refreshing(&pool, vec![one.clone()])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    counted_by_the_previous_release(&pool, &digest).await;

    refreshing(&pool, vec![one, two])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    let refreshed = kept(&pool, &[&advisory]).await.1;
    PostgresExposures::new(pool.clone())
        .recount_drifted()
        .await
        .unwrap();

    assert_eq!(
        (refreshed, kept(&pool, &[&advisory]).await.1),
        (
            vec![(advisory.clone(), 2, 0, high(), 1)],
            vec![(advisory, 2, 0, high(), 2)]
        )
    );
}

#[tokio::test]
async fn what_the_previous_release_left_unknown_is_counted_without_a_refresh() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found_as(&pool, &digest, &[fixed(finding(&digest, &advisory))]).await;
    refreshing(&pool, vec![holding(&digest, "team/app", authority, true)])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    counted_by_the_previous_release(&pool, &digest).await;
    for table in ["advisory_exposure", "advisory_exposure_total"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET severity = NULL, fixed = 0 WHERE advisory_id = $1"
        )))
        .bind(&advisory)
        .execute(&pool)
        .await
        .expect("the row is as the migration leaves it");
    }

    PostgresExposures::new(pool.clone())
        .recount_drifted()
        .await
        .unwrap();

    assert_eq!(
        kept(&pool, &[&advisory]).await.1,
        [(advisory, 1, 1, high(), 1)]
    );
}

/// The artefact as the previous release leaves it once it is no longer held: out of every count it
/// knows, still in the fixes it does not.
async fn taken_out_by_the_previous_release(pool: &PgPool, digest: &str, advisory: &str) {
    for table in ["exposed_advisory", "held_digest"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE digest = $1"
        )))
        .bind(digest)
        .execute(pool)
        .await
        .expect("the artefact counts toward nothing");
    }
    for table in ["advisory_exposure", "advisory_exposure_total"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET affected = affected - 1 WHERE advisory_id = $1"
        )))
        .bind(advisory)
        .execute(pool)
        .await
        .expect("the holding is counted out");
    }
}

#[tokio::test]
async fn a_fix_the_previous_release_left_counted_is_counted_out() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (gone, held) = (unique_digest(), unique_digest());
    let (advisory, authority) = (unique_advisory(), Uuid::now_v7());
    found_as(&pool, &gone, &[fixed(finding(&gone, &advisory))]).await;
    found(&pool, &held, &[&advisory]).await;
    let refresh = refreshing(
        &pool,
        vec![
            holding(&gone, "team/app", authority, false),
            holding(&held, "team/app", authority, false),
        ],
    );
    refresh.refresh_exposure(&gone).await.unwrap();
    refresh.refresh_exposure(&held).await.unwrap();
    taken_out_by_the_previous_release(&pool, &gone, &advisory).await;

    PostgresExposures::new(pool.clone())
        .recount_drifted()
        .await
        .unwrap();

    assert_eq!(
        kept(&pool, &[&advisory]).await.1,
        [(advisory, 1, 0, high(), 0)]
    );
}

#[tokio::test]
async fn two_that_meet_what_is_unknown_at_once_count_it_once() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (digest, advisory, authority) = (unique_digest(), unique_advisory(), Uuid::now_v7());
    found(&pool, &digest, &[&advisory]).await;
    refreshing(&pool, vec![holding(&digest, "team/app", authority, true)])
        .refresh_exposure(&digest)
        .await
        .unwrap();
    counted_by_the_previous_release(&pool, &digest).await;
    let mut refreshing_another = pool.begin().await.expect("a transaction begins");
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended('advisory_exposure', 0))")
        .execute(&mut *refreshing_another)
        .await
        .expect("a refresh is under way");
    let meeting = || {
        let exposures = PostgresExposures::new(pool.clone());
        tokio::spawn(async move { exposures.recount_drifted().await })
    };

    let (first, second) = (meeting(), meeting());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    refreshing_another.commit().await.expect("it ends");

    let recounted = [
        first.await.expect("it runs").unwrap(),
        second.await.expect("it runs").unwrap(),
    ];
    assert_eq!(recounted.iter().filter(|each| **each).count(), 1);
}
