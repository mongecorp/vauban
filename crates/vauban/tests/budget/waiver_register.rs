//! The waiver register over the real store and authorisation, beside 3,000 waivers each in a
//! repository of its own: granting a waiver within an interactive write's budget, and listing the
//! register within the same budget.

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::decision_cache::{CachedAuthorisation, DEFAULT_LIFETIME};
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{
    Action, Audit, AuditError, AuditEvent, Caller, Decision, IdentityError, PrincipalId, Resource,
    Sessions,
};
use vauban_intel::contract::{
    AdvisoryRecords, ArtefactFindings, FindingsUnavailable, NamedRecord, PublishedFinding,
};
use vauban_policy::application::port::{RepositoryNames, RepositoryNamesError};
use vauban_policy::infrastructure::AuthorisedWaiverAccess;
use vauban_policy::infrastructure::http::{WaiversApi, waivers_router};
use vauban_policy::infrastructure::postgres::PostgresWaivers;

use crate::percentile::p95;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const GRANT_BUDGET: Duration = Duration::from_secs(1);
const LIST_BUDGET: Duration = Duration::from_secs(1);
const REGISTERED: i64 = 3_000;
const MARK: &str = "budget: a register of its own";

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// [`REGISTERED`] waivers in force, each in a repository of its own.
async fn a_large_register(migration: &PgPool) {
    sqlx::query(
        "INSERT INTO waiver (id, advisory, scope, repository, authority, justification,
                             granted_by, granted_at, expires_at)
         SELECT gen_random_uuid(), 'CVE-2026-0001', 'repository', 'budget/' || n,
                gen_random_uuid(), $2, gen_random_uuid(), now() - n * interval '1 second',
                now() + interval '30 days'
         FROM generate_series(1, $1) AS n",
    )
    .bind(REGISTERED)
    .bind(MARK)
    .execute(migration)
    .await
    .expect("the register is kept");
}

/// The large register and the waivers granted beside it, taken out so no other suite reads them.
async fn taken_out(migration: &PgPool, authority: Uuid) {
    sqlx::query("DELETE FROM waiver WHERE justification = $1 OR authority = $2")
        .bind(MARK)
        .bind(authority)
        .execute(migration)
        .await
        .expect("the budget's waivers are taken out");
}

async fn database_now(pool: &PgPool) -> OffsetDateTime {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .expect("the database tells the time")
}

/// The waiver-set changes the budget's grants announced: no other budget reads them.
async fn announced_since(pool: &PgPool, since: OffsetDateTime) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = 'verdict_inputs.changed'
         AND payload->>'input' = 'waiver_set' AND enqueued_at >= $1",
    )
    .bind(since)
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

async fn announcements_taken_out(pool: &PgPool, since: OffsetDateTime) {
    sqlx::query(
        "DELETE FROM outbox WHERE topic = 'verdict_inputs.changed'
         AND payload->>'input' = 'waiver_set' AND enqueued_at >= $1",
    )
    .bind(since)
    .execute(pool)
    .await
    .expect("the budget's announcements are taken out");
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok(cookie_header
            .strip_prefix("vauban_session=")
            .and_then(|principal| principal.parse().ok())
            .map(|principal| Caller::unscoped(PrincipalId::from_uuid(principal))))
    }
}

struct Declared(Vec<(Uuid, String)>);

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

struct Unfound;

impl ArtefactFindings for Unfound {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        Ok(Vec::new())
    }
    async fn of_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        unreachable!("a page of artefacts is not judged here")
    }

    async fn matching_of(
        &self,
        _: &str,
    ) -> Result<vauban_intel::contract::Matching, FindingsUnavailable> {
        Ok(vauban_intel::contract::Matching::Settled)
    }

    async fn matching_among(
        &self,
        _: &[String],
    ) -> Result<
        std::collections::HashMap<String, vauban_intel::contract::Matching>,
        FindingsUnavailable,
    > {
        unreachable!("a page of artefacts is not matched here")
    }
}

/// Every advisory id names its own record and nothing else.
impl AdvisoryRecords for Unfound {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        Ok(vec![NamedRecord {
            id: id.to_owned(),
            aliases: Vec::new(),
            upstream: Vec::new(),
        }])
    }

    async fn recorded(&self, _: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("no artefact is judged here")
    }
}

struct Unrecorded;

impl Audit for Unrecorded {
    async fn record(&self, _: &Decision, _: AuditEvent) -> Result<(), AuditError> {
        Ok(())
    }
}

/// The waivers API as `serve` assembles it, and an author who may read and waive in one
/// repository of their own.
async fn waivers_api(pool: &PgPool, authority: Uuid) -> (Router, PrincipalId, String) {
    let repository = format!("waiver-grant/{}", authority.simple());
    let author = PrincipalId::from_uuid(Uuid::now_v7());
    let grants = PostgresGrants::new(pool.clone());
    for action in [Action::Read, Action::Waive] {
        let grant = Grant::new(author, action, Resource::repository(authority))
            .expect("read and waive can be granted");
        grants.give(&grant).await.expect("the grant is kept");
    }
    let authorisation = || {
        CachedAuthorisation::new(
            LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
            DEFAULT_LIFETIME,
        )
    };
    let api = WaiversApi::new(
        PostgresWaivers::new(pool.clone()),
        AuthorisedWaiverAccess::new(authorisation()),
        Declared(vec![(authority, repository.clone())]),
        Unfound,
        authorisation(),
        Unrecorded,
        Session,
    );
    (waivers_router(api), author, repository)
}

fn a_grant(author: PrincipalId, repository: &str, component: usize) -> Request<Body> {
    let expires_at = (OffsetDateTime::now_utc() + time::Duration::days(30))
        .format(&Rfc3339)
        .expect("an instant renders as RFC 3339");
    let waiver = json!({
        "advisory": "CVE-2026-0002",
        "scope": { "kind": "component", "component": format!("pkg:npm/budget-{component}@1.0.0") },
        "repository": repository,
        "justification": "Not reachable from the service",
        "expiresAt": expires_at,
    });
    Request::builder()
        .method(Method::POST)
        .uri("/api/waivers")
        .header(
            header::COOKIE,
            format!("vauban_session={}", author.as_uuid()),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(waiver.to_string()))
        .expect("a request")
}

fn a_listing(caller: PrincipalId) -> Request<Body> {
    Request::builder()
        .uri("/api/waivers")
        .header(
            header::COOKIE,
            format!("vauban_session={}", caller.as_uuid()),
        )
        .body(Body::empty())
        .expect("a request")
}

#[tokio::test]
async fn a_waiver_is_granted_within_the_interactive_write_budget_beside_a_large_register() {
    let pool = connected("DATABASE_URL", APP).await;
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let authority = Uuid::now_v7();
    let since = database_now(&pool).await;
    a_large_register(&migration).await;
    let (app, author, repository) = waivers_api(&pool, authority).await;
    let mut granted = Vec::new();
    for component in 0..20 {
        let started = Instant::now();
        let response = app
            .clone()
            .oneshot(a_grant(author, &repository, component))
            .await
            .expect("a response");
        granted.push((started.elapsed(), response.status()));
    }
    taken_out(&migration, authority).await;
    announcements_taken_out(&pool, since).await;
    let p95 = p95(granted.iter().map(|(took, _)| *took).collect());
    assert!(
        granted
            .iter()
            .all(|(_, status)| *status == StatusCode::CREATED),
        "{granted:?}"
    );
    assert!(p95 < GRANT_BUDGET, "p95 {p95:?}");
    assert_eq!(announced_since(&pool, since).await, 0);
}

#[tokio::test]
async fn the_register_is_listed_within_the_interactive_budget_beside_a_large_register() {
    let pool = connected("DATABASE_URL", APP).await;
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let authority = Uuid::now_v7();
    a_large_register(&migration).await;
    let (app, author, _) = waivers_api(&pool, authority).await;
    let mut listed = Vec::new();
    for _ in 0..20 {
        let started = Instant::now();
        let response = app
            .clone()
            .oneshot(a_listing(author))
            .await
            .expect("a response");
        listed.push((started.elapsed(), response.status()));
    }
    taken_out(&migration, authority).await;
    let p95 = p95(listed.iter().map(|(took, _)| *took).collect());
    assert!(
        listed.iter().all(|(_, status)| *status == StatusCode::OK),
        "{listed:?}"
    );
    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}
