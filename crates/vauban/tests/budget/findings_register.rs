//! The findings register over the real store, at 50,000 artefacts held three times each under 200
//! authorities and found in 1,000,000 findings: its pages most released first, read from an index,
//! across the install and for a reader of ten authorities, within the list's budget; and an
//! artefact found in 500 advisories refreshed within the refresh budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{
    Exposures, FindingsRegister, RegisterCursor, RegisterFilter, RegisterScope,
};
use vauban_intel::infrastructure::postgres::{PostgresExposures, PostgresFindings};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

use crate::percentile::p95;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const LIST_BUDGET: Duration = Duration::from_millis(300);
const REFRESH_BUDGET: Duration = Duration::from_secs(1);
const PAGE: usize = 50;
const HOT: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000ba5";

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The authority numbered `n` of the corpus.
fn authority(n: u32) -> Uuid {
    format!("e0000000-0000-0000-0000-{n:012}")
        .parse()
        .expect("a uuid")
}

/// Generated once: 50,000 artefacts found in 20 advisories each among 20,000, two of them among 50
/// found nearly everywhere, and a fix published for every other one; each held three times, once
/// released, under three of 200 authorities, as a release that kept no severity or fix counted
/// them, then counted again; every advisory first found in set 1; and one artefact found in 500 of
/// the advisories, held nowhere yet.
async fn a_large_register() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM advisory_exposure_total WHERE feed = 'exposure-budget')",
    )
    .fetch_one(&migration)
    .await
    .expect("the register is readable");
    if kept {
        return;
    }
    for statement in [
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              fixed_version)
         SELECT 'sha256:exposure-budget-' || a, 'pkg:npm/budget@1.0.0', '/app/' || f,
                'exposure-budget', 'EXPOSURE-' || n, 'HIGH',
                CASE WHEN n % 2 = 0 THEN '1.0.1' END
           FROM generate_series(1, 50000) AS a, generate_series(1, 20) AS f,
                LATERAL (SELECT CASE WHEN f <= 2 THEN (a * f) % 50
                                     ELSE (a::bigint * 7919 + f * 104729) % 20000 END AS n) AS found
         ON CONFLICT DO NOTHING",
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              fixed_version)
         SELECT 'sha256:0000000000000000000000000000000000000000000000000000000000000ba5', 'pkg:npm/budget@1.0.0', '/hot/' || n,
                'exposure-budget', 'EXPOSURE-' || n, 'HIGH', NULL
           FROM generate_series(0, 499) AS n
         ON CONFLICT DO NOTHING",
        "INSERT INTO held_digest (digest, authority, holdings, released_holdings)
         SELECT 'sha256:exposure-budget-' || a,
                ('e0000000-0000-0000-0000-' || lpad((slot.authority % 200)::text, 12, '0'))::uuid,
                count(*), count(*) FILTER (WHERE slot.is_released)
           FROM generate_series(1, 50000) AS a,
                LATERAL (VALUES (a, true), (a * 7 + 1, false), (a * 13 + 2, false))
                    AS slot (authority, is_released)
          GROUP BY 1, 2",
        "INSERT INTO exposed_advisory (digest, feed, advisory_id)
         SELECT DISTINCT artefact_digest, feed, advisory_id FROM finding
          WHERE feed = 'exposure-budget' AND artefact_digest <> 'sha256:0000000000000000000000000000000000000000000000000000000000000ba5'",
        "ANALYZE finding, held_digest, exposed_advisory",
    ] {
        sqlx::query(statement)
            .execute(&migration)
            .await
            .expect("the large register is kept");
    }
    PostgresExposures::new(connected("DATABASE_URL", APP).await)
        .recount_drifted()
        .await
        .expect("what each advisory reaches is counted");
    sqlx::query(
        "INSERT INTO advisory_first_found (feed, advisory_id, authority, first_found_in)
         SELECT feed, advisory_id, authority, 1 FROM advisory_exposure
          WHERE feed = 'exposure-budget'",
    )
    .execute(&migration)
    .await
    .expect("the set each advisory was first found in is kept");
    sqlx::query(
        "VACUUM ANALYZE finding, held_digest, exposed_advisory, advisory_exposure,
                        advisory_exposure_total, advisory_first_found",
    )
    .execute(&migration)
    .await
    .expect("the large register is analysed");
    sqlx::query("CHECKPOINT")
        .execute(&migration)
        .await
        .expect("what was loaded is written out before anything is measured");
}

/// The ten authorities a reader may read.
fn a_reader_s() -> Vec<Uuid> {
    (0..10).map(authority).collect()
}

#[tokio::test]
async fn the_register_across_the_install_is_read_most_released_first_from_an_index_without_sorting()
{
    a_large_register().await;
    let app = connected("DATABASE_URL", APP).await;

    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (FORMAT JSON) SELECT feed, advisory_id, severity, fixed FROM advisory_exposure_total
          ORDER BY released DESC, affected DESC, feed, advisory_id LIMIT 51",
    )
    .fetch_one(&app)
    .await
    .expect("the plan is explained");

    assert!(
        !plan.to_string().contains(r#""Node Type":"Sort""#),
        "{plan}"
    );
}

#[tokio::test]
async fn the_register_for_a_reader_is_read_from_the_index_alone() {
    a_large_register().await;
    let app = connected("DATABASE_URL", APP).await;

    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (FORMAT JSON) SELECT feed, advisory_id, sum(affected), sum(released),
                max(severity), sum(fixed)
           FROM advisory_exposure WHERE authority = ANY($1) GROUP BY feed, advisory_id",
    )
    .bind(a_reader_s())
    .fetch_one(&app)
    .await
    .expect("the plan is explained");

    assert!(
        plan.to_string()
            .contains(r#""Node Type":"Index Only Scan""#),
        "{plan}"
    );
}

/// The p95 of reading 40 pages in a row in `scope` through `filter`, each with the severities it
/// offers, as a request reads them together.
async fn p95_of_pages(scope: &RegisterScope, filter: &RegisterFilter) -> Duration {
    let findings = PostgresFindings::new(connected("DATABASE_URL", APP).await);
    let mut took = Vec::new();
    let mut after: Option<RegisterCursor> = None;
    for _ in 0..40 {
        let started = Instant::now();
        let (page, _) = tokio::try_join!(
            findings.page(scope, filter, after.as_ref(), PAGE),
            findings.severities(scope),
        )
        .expect("the register is read");
        took.push(started.elapsed());
        after = page.last().map(RegisterCursor::from);
    }
    p95(took)
}

#[tokio::test]
async fn pages_of_the_register_across_the_install_are_read_within_the_list_budget() {
    a_large_register().await;

    let p95 = p95_of_pages(&RegisterScope::Install, &RegisterFilter::default()).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn pages_of_the_register_for_a_reader_are_read_within_the_list_budget() {
    a_large_register().await;

    let p95 = p95_of_pages(
        &RegisterScope::Authorities(a_reader_s()),
        &RegisterFilter::default(),
    )
    .await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

/// Passed by no advisory of the corpus, so a page reads every one of them.
fn passed_by_none() -> RegisterFilter {
    RegisterFilter {
        severity: Some("LOW".to_owned()),
        is_fix_available: Some(true),
        is_released_only: true,
    }
}

#[tokio::test]
async fn filtered_pages_of_the_register_across_the_install_are_read_within_the_list_budget() {
    a_large_register().await;

    let p95 = p95_of_pages(&RegisterScope::Install, &passed_by_none()).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn filtered_pages_of_the_register_for_a_reader_are_read_within_the_list_budget() {
    a_large_register().await;

    let p95 = p95_of_pages(&RegisterScope::Authorities(a_reader_s()), &passed_by_none()).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

/// Passed by the half of the corpus no fix is published for.
fn passed_by_half() -> RegisterFilter {
    RegisterFilter {
        severity: Some("HIGH".to_owned()),
        is_fix_available: Some(false),
        is_released_only: false,
    }
}

#[tokio::test]
async fn pages_half_the_register_passes_are_read_for_a_reader_within_the_list_budget() {
    a_large_register().await;

    let p95 = p95_of_pages(&RegisterScope::Authorities(a_reader_s()), &passed_by_half()).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

/// The registry, holding the artefact once, or once more under another authority.
struct Hot {
    is_held_twice: bool,
}

impl ArtefactHoldings for Hot {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        let holding = |n: u32| Holding {
            digest: digests[0].clone(),
            repository: format!("budget/hot-{n}"),
            authority: authority(n),
            is_released: true,
            aged_from: time::OffsetDateTime::UNIX_EPOCH,
        };
        Ok(if self.is_held_twice {
            vec![holding(0), holding(1)]
        } else {
            vec![holding(0)]
        })
    }
}

#[tokio::test]
async fn an_artefact_found_in_500_advisories_is_refreshed_within_the_refresh_budget() {
    a_large_register().await;
    let exposures = PostgresExposures::new(connected("DATABASE_URL", APP).await);
    let hot: Digest = HOT.parse().expect("a sha256 digest");
    let mut took = Vec::new();
    for change in 0..20 {
        let started = Instant::now();
        exposures
            .refresh(
                &hot,
                &Hot {
                    is_held_twice: change % 2 == 0,
                },
            )
            .await
            .expect("the artefact is refreshed");
        took.push(started.elapsed());
    }
    let p95 = p95(took);
    assert!(p95 < REFRESH_BUDGET, "p95 {p95:?}");
}
