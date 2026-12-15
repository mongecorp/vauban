//! Which holdings each advisory reaches, by the declared repository that decides who may read them,
//! kept in step with the findings and with what the registry holds.

use crate::THE_ADVISORY_SET;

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
        fixed_version: None,
    }
}

fn holding(digest: &str, repository: &str, authority: Uuid, is_released: bool) -> Holding {
    Holding {
        digest: digest.parse().expect("a sha256 digest"),
        repository: repository.to_owned(),
        authority,
        is_released,
        pushed_at: OffsetDateTime::UNIX_EPOCH,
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

/// What the advisories reach under each authority and in all, as kept.
async fn kept(
    pool: &PgPool,
    advisories: &[&str],
) -> (Vec<(String, Uuid, i64, i64)>, Vec<(String, i64, i64)>) {
    let by_authority = sqlx::query_as(
        "SELECT advisory_id, authority, affected, released FROM advisory_exposure
          WHERE feed = 'osv' AND advisory_id = ANY($1) ORDER BY advisory_id, authority",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the exposure is readable");
    let in_all = sqlx::query_as(
        "SELECT advisory_id, affected, released FROM advisory_exposure_total
          WHERE feed = 'osv' AND advisory_id = ANY($1) ORDER BY advisory_id",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the exposure is readable");
    (by_authority, in_all)
}

/// What the advisories reach, counted from scratch over the findings and the holdings last seen.
async fn counted_afresh(
    pool: &PgPool,
    advisories: &[&str],
) -> (Vec<(String, Uuid, i64, i64)>, Vec<(String, i64, i64)>) {
    let by_authority = sqlx::query_as(
        "SELECT found.advisory_id, held.authority, sum(held.holdings)::bigint,
                sum(held.released_holdings)::bigint
           FROM (SELECT DISTINCT artefact_digest, advisory_id FROM finding
                  WHERE feed = 'osv' AND advisory_id = ANY($1)) AS found
           JOIN held_digest AS held ON held.digest = found.artefact_digest
          GROUP BY found.advisory_id, held.authority ORDER BY found.advisory_id, held.authority",
    )
    .bind(advisories)
    .fetch_all(pool)
    .await
    .expect("the findings are readable");
    let in_all = sqlx::query_as(
        "SELECT found.advisory_id, sum(held.holdings)::bigint, sum(held.released_holdings)::bigint
           FROM (SELECT DISTINCT artefact_digest, advisory_id FROM finding
                  WHERE feed = 'osv' AND advisory_id = ANY($1)) AS found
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
            &[finding(&one, &shared), finding(&three, &shared)],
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
