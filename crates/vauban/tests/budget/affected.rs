//! What an advisory affects, over the real store: the whole answer for an advisory found in
//! [`WIDELY_AFFECTED`] artefacts, among [`HELD`] held, within the question's budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_intel::application::port::{AdvisorySets, AffectedAccess, FeedsAccessError};
use vauban_intel::application::{AffectedBy, FindAffected, Pages};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryResolution, PostgresAdvisorySets, PostgresFindings,
};
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const ANSWER_BUDGET: Duration = Duration::from_secs(2);
const CVE: &str = "CVE-2099-0095";
const FEED: &str = "budget-affected";
const HELD: i64 = 100_000;
const WIDELY_AFFECTED: i64 = 20_000;
const RELEASED_ONE_IN: i64 = 10;
const INCOMPLETE_ONE_IN: i64 = 10;

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The feed's record of [`CVE`], kept in a committed advisory set.
async fn the_advisory(app: &PgPool) {
    let json = serde_json::json!({
        "id": "BUDGET-AFFECTED",
        "modified": "2026-12-01T00:00:00Z",
        "aliases": [CVE],
        "affected": [],
    });
    let advisory = Advisory::from_osv(json.to_string().as_bytes()).expect("an OSV record");
    let sets = PostgresAdvisorySets::new(app.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, FEED, &[advisory])
        .await
        .expect("the record is kept");
    sets.commit(set).await.expect("the set commits");
}

/// [`HELD`] artefacts in one repository, one in [`RELEASED_ONE_IN`] also in a repository declared
/// immutable; one in [`INCOMPLETE_ONE_IN`] of partial or unknown composition, for one of three
/// causes, and as many not yet analysed, the rest of complete composition; the advisory found
/// in two components of each of the first [`WIDELY_AFFECTED`]. Kept once, and kept again after a
/// findings rebuild drops its findings.
async fn a_widely_found_advisory() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let (has_record, has_findings): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM advisory WHERE feed = $1),
                EXISTS (SELECT 1 FROM finding WHERE feed = $1)",
    )
    .bind(FEED)
    .fetch_one(&migration)
    .await
    .expect("the advisories are readable");
    if has_findings {
        return;
    }
    if !has_record {
        the_advisory(&connected("DATABASE_URL", APP).await).await;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable) VALUES
           ('0190e000-0000-7000-8000-0000000af095', 'budget/affected-team', 'local', 'oci', false),
           ('0190e000-0000-7000-8000-0000000bf095', 'budget/affected-released', 'local', 'oci', true)
         ON CONFLICT DO NOTHING",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:af95%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $1) AS n
         ON CONFLICT DO NOTHING",
        "INSERT INTO manifest (repository_id, artefact_id, media_type, pushed_at)
         SELECT '0190e000-0000-7000-8000-0000000af095', id,
                'application/vnd.oci.image.manifest.v1+json', now()
         FROM artefact WHERE digest LIKE 'sha256:af95%'
         ON CONFLICT DO NOTHING",
        "INSERT INTO manifest (repository_id, artefact_id, media_type, pushed_at)
         SELECT '0190e000-0000-7000-8000-0000000bf095', id,
                'application/vnd.oci.image.manifest.v1+json', now()
         FROM artefact
         WHERE digest LIKE 'sha256:af95%' AND ('x' || right(digest, 8))::bit(32)::int % $3 = 0
         ON CONFLICT DO NOTHING",
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         SELECT digest,
                CASE n % ($4 * 3) WHEN 0 THEN 'partial' ELSE 'unknown' END,
                CASE n % ($4 * 3)
                  WHEN 0 THEN
                    '[{\"path\": \"/var/lib/rpm/rpmdb.sqlite\", \"detail\": \"unreadable\"}]'
                  WHEN $4 THEN '{\"reason\": \"no_package_database\"}'
                  ELSE '{\"reason\": \"limit_crossed\", \"layer\": \"sha256:0\", \"limit\": \"duration\"}'
                END::jsonb
         FROM (SELECT digest, ('x' || right(digest, 8))::bit(32)::int AS n
               FROM artefact WHERE digest LIKE 'sha256:af95%') AS held
         WHERE n % $4 = 0
         ON CONFLICT DO NOTHING",
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         SELECT digest, 'complete', '[]'
         FROM (SELECT digest, ('x' || right(digest, 8))::bit(32)::int AS n
               FROM artefact WHERE digest LIKE 'sha256:af95%') AS held
         WHERE n % $4 <> 0 AND n % $4 <> $4 / 2
         ON CONFLICT DO NOTHING",
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              fixed_version)
         SELECT format('sha256:af95%s', lpad(to_hex(n), 60, '0')), component, '/app/' || component,
                'budget-affected', 'BUDGET-AFFECTED', 'CRITICAL', '2.0.0'
         FROM generate_series(1, $2) AS n,
              unnest(ARRAY['pkg:npm/wide@1.0.0', 'pkg:npm/wider@1.0.0']) AS component",
    ] {
        sqlx::query(statement)
            .bind(HELD)
            .bind(WIDELY_AFFECTED)
            .bind(RELEASED_ONE_IN)
            .bind(INCOMPLETE_ONE_IN)
            .execute(&mut *transaction)
            .await
            .expect("the widely found advisory is kept");
    }
    transaction
        .commit()
        .await
        .expect("the widely found advisory is kept");
    sqlx::query("ANALYZE artefact, manifest, finding, artefact_composition, advisory")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

struct Administering;

impl AffectedAccess for Administering {
    async fn may_ask(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(true)
    }
}

#[tokio::test]
async fn what_a_widely_found_advisory_affects_is_answered_within_the_budget() {
    a_widely_found_advisory().await;
    let app = connected("DATABASE_URL", APP).await;
    let question = AffectedBy::new(
        Administering,
        PostgresAdvisoryResolution::new(app.clone()),
        PostgresFindings::new(app.clone()),
        PostgresCompositionRecords::new(app.clone()),
        PostgresArtefactHoldings::new(app),
    );
    let caller = Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)));
    let mut took = Vec::new();
    for _ in 0..20 {
        let started = Instant::now();
        let answer = question
            .answer(&caller, CVE, Pages::default())
            .await
            .expect("the install is readable")
            .expect("the advisory is known");
        took.push(started.elapsed());
        assert_eq!(answer.affected.count, WIDELY_AFFECTED as u64);
        assert!(!answer.undetermined.artefacts.is_empty());
        assert!(answer.affected.artefacts[0].is_released);
    }
    took.sort();
    let p95 = took[took.len() * 95 / 100];
    assert!(p95 < ANSWER_BUDGET, "p95 {p95:?}");
}
