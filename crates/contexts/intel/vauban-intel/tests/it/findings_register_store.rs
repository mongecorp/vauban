//! The findings register as PostgreSQL keeps it: advisories most released first, by the holdings
//! they reach across the install or under the authorities asked for, read a page at a time, and the
//! components each affects.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::{BaseScore, Scoring};

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_intel::application::ExposureRefresh;
use vauban_intel::application::port::{
    AffectedComponent, Exposures, Findings, FindingsRegister, FoundAdvisory, RefreshExposure,
    RegisterCursor, RegisterFilter, RegisterScope, RegisterTotal,
};
use vauban_intel::contract::FindingsCount;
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

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn finding(digest: &str, feed: &str, advisory: &str, component: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: component.to_owned(),
        path: format!("/app/node_modules/{component}/package.json"),
        feed: feed.to_owned(),
        advisory_id: advisory.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    }
}

fn unique_digest() -> String {
    format!(
        "sha256:{}{}",
        Uuid::now_v7().simple(),
        Uuid::now_v7().simple()
    )
}

/// Where a page of the register starts, just before every advisory of `feed` reaching `affected`
/// holdings, `released` of them released.
fn before(feed: &str, released: u64, affected: u64) -> RegisterCursor {
    RegisterCursor {
        released,
        affected,
        feed: feed.to_owned(),
        advisory: String::new(),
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

fn holding(digest: &str, repository: &str, authority: Uuid, is_released: bool) -> Holding {
    Holding {
        digest: digest.parse().expect("a sha256 digest"),
        repository: repository.to_owned(),
        authority,
        is_released,
        aged_from: OffsetDateTime::UNIX_EPOCH,
    }
}

/// The artefact's findings, and the holdings they count toward.
async fn held_with(pool: &PgPool, digest: &str, findings: &[Finding], held: Vec<Holding>) {
    PostgresFindings::new(pool.clone())
        .replace(digest, 1, findings)
        .await
        .expect("the findings are kept");
    ExposureRefresh {
        holdings: Held(held),
        exposures: PostgresExposures::new(pool.clone()),
    }
    .refresh_exposure(digest)
    .await
    .expect("what the artefact reaches is kept");
}

fn under(authority: Uuid) -> RegisterScope {
    RegisterScope::Authorities(vec![authority])
}

#[tokio::test]
async fn reads_an_advisory_with_the_holdings_it_reaches_its_severity_and_whether_a_fix_exists() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, advisory, app, authority) = (
        unique("feed"),
        unique("GHSA"),
        unique_digest(),
        Uuid::now_v7(),
    );
    let mut fixed = finding(&app, &feed, &advisory, "right-pad");
    fixed.fixed_version = Some("1.0.1".to_owned());
    let held = vec![
        holding(&app, "team/app", authority, false),
        holding(&app, "released/app", authority, true),
    ];
    let set = next_advisory_set(&pool).await;
    held_with(
        &pool,
        &app,
        &[finding(&app, &feed, &advisory, "left-pad"), fixed],
        held,
    )
    .await;

    let page = PostgresFindings::new(pool.clone())
        .page(&under(authority), &RegisterFilter::default(), None, 50)
        .await
        .unwrap();

    assert_eq!(
        page,
        vec![FoundAdvisory {
            feed,
            advisory,
            severity: Some("HIGH".to_owned()),
            is_fix_available: true,
            affected: 2,
            released: 1,
            first_found_in: Some(set),
            scoring: Scoring::NotScoredYet,
        }]
    );
}

#[tokio::test]
async fn reads_the_score_an_advisory_states_as_policy_judges_by() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, advisory, authority) = (unique("feed"), unique("GHSA"), Uuid::now_v7());
    let set = next_advisory_set(&pool).await;
    sqlx::query(
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set, changed_at,
                               is_scored, score)
         VALUES ($1, $2, now(), '{}', '{}', $3, clock_timestamp(), true, 9.1)",
    )
    .bind(&feed)
    .bind(&advisory)
    .bind(set)
    .execute(&pool)
    .await
    .expect("the advisory is kept with its score");
    reaching(&pool, &feed, &advisory, authority).await;

    let page = PostgresFindings::new(pool.clone())
        .page(&under(authority), &RegisterFilter::default(), None, 50)
        .await
        .expect("the register is read");

    assert_eq!(
        page[0].scoring,
        Scoring::Stated(BaseScore::new(9.1).expect("a base score"))
    );
}

#[tokio::test]
async fn reads_the_advisory_reaching_most_released_holdings_first() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed");
    let (widespread, released, authority) = (unique("GHSA"), unique("GHSA"), Uuid::now_v7());
    let (app, base) = (unique_digest(), unique_digest());
    let app_held = vec![
        holding(&app, "team/app", authority, false),
        holding(&app, "team/app-next", authority, false),
    ];
    held_with(
        &pool,
        &app,
        &[finding(&app, &feed, &widespread, "left-pad")],
        app_held,
    )
    .await;
    let base_held = vec![holding(&base, "released/base", authority, true)];
    held_with(
        &pool,
        &base,
        &[finding(&base, &feed, &released, "zlib")],
        base_held,
    )
    .await;

    let page = PostgresFindings::new(pool.clone())
        .page(&under(authority), &RegisterFilter::default(), None, 50)
        .await
        .unwrap();

    assert_eq!(
        page.into_iter()
            .map(|found| found.advisory)
            .collect::<Vec<_>>(),
        [released, widespread]
    );
}

#[tokio::test]
async fn reads_on_after_the_advisory_a_page_ended_on() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed");
    let (first, second, app, authority) = (
        unique("GHSA"),
        unique("GHSA"),
        unique_digest(),
        Uuid::now_v7(),
    );
    let found = [
        finding(&app, &feed, &first, "left-pad"),
        finding(&app, &feed, &second, "left-pad"),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, true)],
    )
    .await;
    let ended_on = RegisterCursor {
        released: 1,
        affected: 1,
        feed: feed.clone(),
        advisory: first.clone(),
    };

    let page = PostgresFindings::new(pool.clone())
        .page(
            &under(authority),
            &RegisterFilter::default(),
            Some(&ended_on),
            1,
        )
        .await
        .unwrap();

    assert_eq!(
        page.into_iter()
            .map(|found| found.advisory)
            .collect::<Vec<_>>(),
        [second]
    );
}

#[tokio::test]
async fn counts_only_the_holdings_under_the_authorities_asked_for() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, advisory, app) = (unique("feed"), unique("GHSA"), unique_digest());
    let (asked, elsewhere) = (Uuid::now_v7(), Uuid::now_v7());
    let held = vec![
        holding(&app, "team/app", asked, false),
        holding(&app, "elsewhere/app", elsewhere, true),
    ];
    held_with(
        &pool,
        &app,
        &[finding(&app, &feed, &advisory, "left-pad")],
        held,
    )
    .await;

    let page = PostgresFindings::new(pool.clone())
        .page(&under(asked), &RegisterFilter::default(), None, 50)
        .await
        .unwrap();

    assert_eq!(
        page.into_iter()
            .map(|found| (found.affected, found.released))
            .collect::<Vec<_>>(),
        [(1, 0)]
    );
}

#[tokio::test]
async fn counts_the_holdings_under_every_authority_across_the_install() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, advisory, app) = (unique("feed"), unique("GHSA"), unique_digest());
    let held = vec![
        holding(&app, "team/app", Uuid::now_v7(), false),
        holding(&app, "elsewhere/app", Uuid::now_v7(), true),
    ];
    held_with(
        &pool,
        &app,
        &[finding(&app, &feed, &advisory, "left-pad")],
        held,
    )
    .await;

    let page = PostgresFindings::new(pool.clone())
        .page(
            &RegisterScope::Install,
            &RegisterFilter::default(),
            Some(&before(&feed, 1, 2)),
            1,
        )
        .await
        .unwrap();

    assert_eq!(
        page.into_iter()
            .map(|found| (found.advisory, found.affected, found.released))
            .collect::<Vec<_>>(),
        [(advisory, 2, 1)]
    );
}

#[tokio::test]
async fn reads_each_component_of_each_artefact_an_advisory_affects() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let (app, base) = (
        "sha256:app-".to_owned() + &unique("a"),
        "sha256:base-".to_owned() + &unique("b"),
    );
    findings
        .replace(
            &app,
            1,
            &[
                finding(&app, &feed, &advisory, "left-pad"),
                finding(&app, &feed, &advisory, "right-pad"),
            ],
        )
        .await
        .unwrap();
    findings
        .replace(&base, 1, &[finding(&base, &feed, &advisory, "left-pad")])
        .await
        .unwrap();

    let affected = findings.affected(&feed, &advisory).await.unwrap();

    assert_eq!(
        affected,
        vec![
            AffectedComponent {
                digest: app.clone(),
                component: "left-pad".to_owned()
            },
            AffectedComponent {
                digest: app,
                component: "right-pad".to_owned()
            },
            AffectedComponent {
                digest: base,
                component: "left-pad".to_owned()
            },
        ]
    );
}

fn stated(severity: Option<&str>, finding: Finding) -> Finding {
    Finding {
        severity: severity.map(str::to_owned),
        ..finding
    }
}

fn fixed(finding: Finding) -> Finding {
    Finding {
        fixed_version: Some("1.0.1".to_owned()),
        ..finding
    }
}

/// The advisories read under `authority` through `filter`.
async fn read_under(pool: &PgPool, authority: Uuid, filter: &RegisterFilter) -> Vec<String> {
    PostgresFindings::new(pool.clone())
        .page(&under(authority), filter, None, 50)
        .await
        .unwrap()
        .into_iter()
        .map(|found| found.advisory)
        .collect()
}

async fn counted_under(pool: &PgPool, authority: Uuid, filter: &RegisterFilter) -> RegisterTotal {
    PostgresFindings::new(pool.clone())
        .total(&under(authority), filter)
        .await
        .unwrap()
}

#[tokio::test]
async fn reads_only_the_advisories_of_the_severity_asked_for() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, high, critical, app, authority) = (
        unique("feed"),
        unique("GHSA"),
        unique("GHSA"),
        unique_digest(),
        Uuid::now_v7(),
    );
    let found = [
        stated(Some("HIGH"), finding(&app, &feed, &high, "left-pad")),
        stated(
            Some("CRITICAL"),
            finding(&app, &feed, &critical, "right-pad"),
        ),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, false)],
    )
    .await;

    let read = read_under(
        &pool,
        authority,
        &RegisterFilter {
            severity: Some("CRITICAL".to_owned()),
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(read, [critical]);
}

#[tokio::test]
async fn reads_only_the_advisories_a_fix_is_published_for_when_asked() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, fixable, unfixed, app, authority) = (
        unique("feed"),
        unique("GHSA"),
        unique("GHSA"),
        unique_digest(),
        Uuid::now_v7(),
    );
    let found = [
        fixed(finding(&app, &feed, &fixable, "left-pad")),
        finding(&app, &feed, &unfixed, "right-pad"),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, false)],
    )
    .await;

    let read = read_under(
        &pool,
        authority,
        &RegisterFilter {
            is_fix_available: Some(true),
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(read, [fixable]);
}

#[tokio::test]
async fn reads_only_the_advisories_no_fix_is_published_for_when_asked() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, fixable, unfixed, app, authority) = (
        unique("feed"),
        unique("GHSA"),
        unique("GHSA"),
        unique_digest(),
        Uuid::now_v7(),
    );
    let found = [
        fixed(finding(&app, &feed, &fixable, "left-pad")),
        finding(&app, &feed, &unfixed, "right-pad"),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, false)],
    )
    .await;

    let read = read_under(
        &pool,
        authority,
        &RegisterFilter {
            is_fix_available: Some(false),
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(read, [unfixed]);
}

#[tokio::test]
async fn reads_only_the_advisories_reaching_a_released_holding_when_asked() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, in_released, in_held, released_app, held_app, authority) = (
        unique("feed"),
        unique("GHSA"),
        unique("GHSA"),
        unique_digest(),
        unique_digest(),
        Uuid::now_v7(),
    );
    held_with(
        &pool,
        &released_app,
        &[finding(&released_app, &feed, &in_released, "left-pad")],
        vec![holding(&released_app, "released/app", authority, true)],
    )
    .await;
    held_with(
        &pool,
        &held_app,
        &[finding(&held_app, &feed, &in_held, "left-pad")],
        vec![holding(&held_app, "team/app", authority, false)],
    )
    .await;

    let read = read_under(
        &pool,
        authority,
        &RegisterFilter {
            is_released_only: true,
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(read, [in_released]);
}

#[tokio::test]
async fn counts_every_advisory_passing_the_filter() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, app, authority) = (unique("feed"), unique_digest(), Uuid::now_v7());
    let found = [
        finding(&app, &feed, &unique("GHSA"), "left-pad"),
        finding(&app, &feed, &unique("GHSA"), "right-pad"),
        stated(Some("LOW"), finding(&app, &feed, &unique("GHSA"), "up-pad")),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, false)],
    )
    .await;

    let total = counted_under(
        &pool,
        authority,
        &RegisterFilter {
            severity: Some("HIGH".to_owned()),
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(total.advisories, 2);
}

#[tokio::test]
async fn counts_each_holding_an_advisory_reaches_once_however_many_reach_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, app, authority) = (unique("feed"), unique_digest(), Uuid::now_v7());
    let found = [
        finding(&app, &feed, &unique("GHSA"), "left-pad"),
        finding(&app, &feed, &unique("GHSA"), "right-pad"),
    ];
    let held = vec![
        holding(&app, "team/app", authority, false),
        holding(&app, "released/app", authority, true),
    ];
    held_with(&pool, &app, &found, held).await;

    let total = counted_under(&pool, authority, &RegisterFilter::default()).await;

    assert_eq!(total.holdings, 2);
}

#[tokio::test]
async fn counts_only_the_released_holdings_when_reading_advisories_reaching_one() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, app, authority) = (unique("feed"), unique_digest(), Uuid::now_v7());
    let held = vec![
        holding(&app, "team/app", authority, false),
        holding(&app, "released/app", authority, true),
    ];
    held_with(
        &pool,
        &app,
        &[finding(&app, &feed, &unique("GHSA"), "left-pad")],
        held,
    )
    .await;

    let total = counted_under(
        &pool,
        authority,
        &RegisterFilter {
            is_released_only: true,
            ..RegisterFilter::default()
        },
    )
    .await;

    assert_eq!(total.holdings, 1);
}

#[tokio::test]
async fn offers_each_severity_stated_of_an_advisory_reaching_the_scope_once_and_by_name() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, app, elsewhere) = (unique("feed"), unique_digest(), unique_digest());
    let (authority, other) = (Uuid::now_v7(), Uuid::now_v7());
    let found = [
        stated(
            Some("HIGH"),
            finding(&app, &feed, &unique("GHSA"), "left-pad"),
        ),
        stated(
            Some("CRITICAL"),
            finding(&app, &feed, &unique("GHSA"), "right-pad"),
        ),
        stated(
            Some("CRITICAL"),
            finding(&app, &feed, &unique("GHSA"), "up-pad"),
        ),
        stated(None, finding(&app, &feed, &unique("GHSA"), "down-pad")),
    ];
    held_with(
        &pool,
        &app,
        &found,
        vec![holding(&app, "team/app", authority, false)],
    )
    .await;
    let theirs = stated(
        Some("LOW"),
        finding(&elsewhere, &feed, &unique("GHSA"), "left-pad"),
    );
    held_with(
        &pool,
        &elsewhere,
        &[theirs],
        vec![holding(&elsewhere, "elsewhere/app", other, false)],
    )
    .await;

    let severities = PostgresFindings::new(pool.clone())
        .severities(&under(authority))
        .await
        .unwrap();

    assert_eq!(severities, ["CRITICAL", "HIGH"]);
}

/// An advisory found under `reader` in a component without a fix, and under another authority in
/// one a fix is published for.
async fn fixed_only_elsewhere(pool: &PgPool, reader: Uuid) -> String {
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let (theirs, elsewhere) = (unique_digest(), unique_digest());
    held_with(
        pool,
        &theirs,
        &[finding(&theirs, &feed, &advisory, "left-pad")],
        vec![holding(&theirs, "team/app", reader, false)],
    )
    .await;
    held_with(
        pool,
        &elsewhere,
        &[fixed(finding(&elsewhere, &feed, &advisory, "right-pad"))],
        vec![holding(&elsewhere, "elsewhere/app", Uuid::now_v7(), false)],
    )
    .await;
    advisory
}

fn with_a_fix_published(is_published: bool) -> RegisterFilter {
    RegisterFilter {
        is_fix_available: Some(is_published),
        ..RegisterFilter::default()
    }
}

#[tokio::test]
async fn says_no_fix_is_published_when_only_what_others_hold_has_one() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    fixed_only_elsewhere(&pool, reader).await;

    let page = PostgresFindings::new(pool.clone())
        .page(&under(reader), &RegisterFilter::default(), None, 50)
        .await
        .unwrap();

    assert!(!page[0].is_fix_available);
}

#[tokio::test]
async fn filters_by_the_fixes_of_what_the_reader_s_repositories_hold() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    let advisory = fixed_only_elsewhere(&pool, reader).await;

    let published = read_under(&pool, reader, &with_a_fix_published(true)).await;
    let none_published = read_under(&pool, reader, &with_a_fix_published(false)).await;

    assert_eq!((published, none_published), (vec![], vec![advisory]));
}

#[tokio::test]
async fn counts_by_the_fixes_of_what_the_reader_s_repositories_hold() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    fixed_only_elsewhere(&pool, reader).await;

    let total = counted_under(&pool, reader, &with_a_fix_published(true)).await;

    assert_eq!(total, RegisterTotal::default());
}

/// Commits an advisory set after every other, as a sync does, and returns its version.
async fn next_advisory_set(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO advisory_set (version, committed_at, rematched_at)
         SELECT coalesce(max(version), 0) + 1, now(), now() FROM advisory_set RETURNING version",
    )
    .fetch_one(pool)
    .await
    .expect("the set is committed")
}

/// An artefact `advisory` is found in, held once under `authority`.
async fn reaching(pool: &PgPool, feed: &str, advisory: &str, authority: Uuid) -> String {
    let digest = unique_digest();
    held_with(
        pool,
        &digest,
        &[finding(&digest, feed, advisory, "left-pad")],
        vec![holding(&digest, "team/app", authority, false)],
    )
    .await;
    digest
}

async fn first_found_under(pool: &PgPool, authorities: Vec<Uuid>) -> Option<i64> {
    PostgresFindings::new(pool.clone())
        .page(
            &RegisterScope::Authorities(authorities),
            &RegisterFilter::default(),
            None,
            50,
        )
        .await
        .expect("the register is read")[0]
        .first_found_in
}

#[tokio::test]
async fn says_the_advisory_set_in_force_when_an_advisory_first_reached_the_reader() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let first = next_advisory_set(&pool).await;
    reaching(&pool, &feed, &advisory, reader).await;
    next_advisory_set(&pool).await;

    reaching(&pool, &feed, &advisory, reader).await;

    assert_eq!(first_found_under(&pool, vec![reader]).await, Some(first));
}

#[tokio::test]
async fn says_when_an_advisory_reached_the_reader_not_that_it_had_reached_others_before() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, other, reader) = (pool().await, Uuid::now_v7(), Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let earlier = next_advisory_set(&pool).await;
    reaching(&pool, &feed, &advisory, other).await;
    let later = next_advisory_set(&pool).await;

    reaching(&pool, &feed, &advisory, reader).await;

    assert_eq!(
        (
            first_found_under(&pool, vec![reader]).await,
            first_found_under(&pool, vec![reader, other]).await
        ),
        (Some(later), Some(earlier))
    );
}

#[tokio::test]
async fn an_advisory_that_goes_away_and_comes_back_keeps_the_set_it_was_first_found_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let first = next_advisory_set(&pool).await;
    let digest = reaching(&pool, &feed, &advisory, reader).await;
    held_with(&pool, &digest, &[], vec![]).await;
    next_advisory_set(&pool).await;

    reaching(&pool, &feed, &advisory, reader).await;

    assert_eq!(first_found_under(&pool, vec![reader]).await, Some(first));
}

#[tokio::test]
async fn an_artefact_moved_under_the_same_authority_keeps_the_set_even_when_its_removal_comes_first()
 {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let first = next_advisory_set(&pool).await;
    let digest = reaching(&pool, &feed, &advisory, reader).await;
    next_advisory_set(&pool).await;
    let findings = [finding(&digest, &feed, &advisory, "left-pad")];

    held_with(&pool, &digest, &findings, vec![]).await;
    let moved = holding(&digest, "team/moved", reader, false);
    held_with(&pool, &digest, &findings, vec![moved]).await;

    assert_eq!(first_found_under(&pool, vec![reader]).await, Some(first));
}

#[tokio::test]
async fn counting_again_keeps_the_set_an_advisory_was_first_found_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, reader) = (pool().await, Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    let first = next_advisory_set(&pool).await;
    reaching(&pool, &feed, &advisory, reader).await;
    next_advisory_set(&pool).await;

    PostgresExposures::new(pool.clone())
        .recount()
        .await
        .unwrap();

    assert_eq!(first_found_under(&pool, vec![reader]).await, Some(first));
}

#[tokio::test]
async fn an_advisory_found_before_this_was_kept_says_no_set_wherever_it_spreads() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, before, since) = (pool().await, Uuid::now_v7(), Uuid::now_v7());
    let (feed, advisory) = (unique("feed"), unique("GHSA"));
    sqlx::query("INSERT INTO advisory_first_found VALUES ($1, $2, $3, 0)")
        .bind(&feed)
        .bind(&advisory)
        .bind(before)
        .execute(&pool)
        .await
        .expect("the row is as the migration leaves it");
    let set = next_advisory_set(&pool).await;
    reaching(&pool, &feed, &advisory, before).await;
    reaching(&pool, &feed, &advisory, since).await;

    let found = [
        first_found_under(&pool, vec![since]).await,
        first_found_under(&pool, vec![since, before]).await,
    ];

    assert_eq!(found, [Some(set), None]);
}

#[tokio::test]
async fn counts_the_advisories_that_reached_no_one_before_the_advisory_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (pool, one, two) = (pool().await, Uuid::now_v7(), Uuid::now_v7());
    let (feed, known) = (unique("feed"), unique("GHSA"));
    next_advisory_set(&pool).await;
    reaching(&pool, &feed, &known, one).await;
    let set = next_advisory_set(&pool).await;
    let (new, withdrawn) = (unique("GHSA"), unique("GHSA"));
    reaching(&pool, &feed, &known, two).await;
    reaching(&pool, &feed, &new, one).await;
    reaching(&pool, &feed, &new, two).await;
    let digest = reaching(&pool, &feed, &withdrawn, one).await;
    held_with(&pool, &digest, &[], vec![]).await;

    let count = PostgresFindings::new(pool.clone())
        .advisories_first_found_in(set)
        .await
        .unwrap();

    assert_eq!(count, 1);
}
