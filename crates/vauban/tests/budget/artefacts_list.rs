//! The artefacts list over the real store: four pages read in a row, what a list narrowed by
//! verdict reads at most, within the list's budget at 100,000 placements in one repository among
//! hundreds of small ones, with a tag for each, and with as many npm versions and Maven releases
//! beside them.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_registry::application::port::{ArtefactQuery, ListCursor, Placements};
use vauban_registry::infrastructure::postgres::PostgresPlacements;

use crate::percentile::p95;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const LIST_BUDGET: Duration = Duration::from_millis(300);
/// What a request over one ecosystem may take beside others its reader may read nothing of.
const LIST_BUDGET_BESIDE_UNREAD: Duration = Duration::from_millis(100);
const PLACEMENTS: i64 = 100_000;
const PAGE: u32 = 51;
const PAGES_A_REQUEST_READS: usize = 4;
const REPOSITORY: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_b1d6);
const PACKAGES: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_b1d7);
const RELEASES: Uuid = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_b1d8);
const SMALL_REPOSITORIES: i64 = 2_500;
const SMALL_PLACEMENTS: i64 = 1;

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A repository holding [`PLACEMENTS`] artefacts, one pushed a second before the next; kept
/// once, so every run after the first finds it.
async fn a_crowded_repository() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repository WHERE id = $1)")
        .bind(REPOSITORY)
        .fetch_one(&migration)
        .await
        .expect("the repositories are readable");
    if kept {
        return;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, 'budget/listed', 'local', 'oci', false)",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:b1d6%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $2) AS n",
        "INSERT INTO manifest (repository_id, artefact_id, media_type, pushed_at)
         SELECT $1, id, 'application/vnd.oci.image.manifest.v1+json',
                now() - (row_number() OVER (ORDER BY digest)) * interval '1 second'
         FROM artefact WHERE digest LIKE 'sha256:b1d6%'",
    ] {
        sqlx::query(statement)
            .bind(REPOSITORY)
            .bind(PLACEMENTS)
            .execute(&mut *transaction)
            .await
            .expect("the crowded repository is kept");
    }
    transaction
        .commit()
        .await
        .expect("the crowded repository is kept");
    sqlx::query("ANALYZE manifest")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// An npm repository holding [`PLACEMENTS`] versions of one package, one published a second
/// after the next, between the crowded repository's pushes; kept once, as it is.
async fn a_crowded_package_repository() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repository WHERE id = $1)")
        .bind(PACKAGES)
        .fetch_one(&migration)
        .await
        .expect("the repositories are readable");
    if kept {
        return;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, 'budget/packages', 'local', 'npm', false)",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:b1d7%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $2) AS n",
        "INSERT INTO package_version (repository_id, package, version, artefact_id, integrity,
                                      metadata, published_by, published_at)
         SELECT $1, 'left-pad', format('1.0.%s', n), id, 'sha512-budget', '{}', $1,
                now() - n * interval '1 second' - interval '500 milliseconds'
         FROM (SELECT id, row_number() OVER (ORDER BY digest) AS n
                 FROM artefact WHERE digest LIKE 'sha256:b1d7%') a",
    ] {
        sqlx::query(statement)
            .bind(PACKAGES)
            .bind(PLACEMENTS)
            .execute(&mut *transaction)
            .await
            .expect("the crowded package repository is kept");
    }
    transaction
        .commit()
        .await
        .expect("the crowded package repository is kept");
    sqlx::query("ANALYZE package_version")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// A Maven repository holding the main jar and the pom of [`PLACEMENTS`] releases, one deployed a
/// second after the next, between the crowded repository's pushes; kept once, as it is.
async fn a_crowded_maven_repository() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repository WHERE id = $1)")
        .bind(RELEASES)
        .fetch_one(&migration)
        .await
        .expect("the repositories are readable");
    if kept {
        return;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, 'budget/releases', 'local', 'maven', false)",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:b1d8%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $2) AS n",
        "INSERT INTO maven_file (repository_id, group_id, artifact_id, version, extension,
                                 artefact_id, size, sha1, md5, sha512, deployed_by, deployed_at,
                                 may_stand_for_release)
         SELECT $1, 'com.acme', 'app', format('1.0.%s', n), extension, id, 1, '', '', '', $1,
                now() - n * interval '1 second' - interval '250 milliseconds', false
         FROM (SELECT id, row_number() OVER (ORDER BY digest) AS n
                 FROM artefact WHERE digest LIKE 'sha256:b1d8%') a,
              unnest(ARRAY['jar', 'pom']) AS extension",
    ] {
        sqlx::query(statement)
            .bind(RELEASES)
            .bind(PLACEMENTS)
            .execute(&mut *transaction)
            .await
            .expect("the crowded Maven repository is kept");
    }
    transaction
        .commit()
        .await
        .expect("the crowded Maven repository is kept");
    sqlx::query("ANALYZE maven_file")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// A tag for each artefact of the crowded repository; kept once, so every run after the first finds
/// them.
async fn a_tag_for_each_artefact_of_the_crowded_repository() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "INSERT INTO tag (repository_id, name, artefact_id)
         SELECT repository_id, right(digest, 60), artefact_id
         FROM manifest JOIN artefact ON artefact.id = artefact_id WHERE repository_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(REPOSITORY)
    .execute(&migration)
    .await
    .expect("the tags are kept");
    sqlx::query("ANALYZE tag")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// [`SMALL_REPOSITORIES`] repositories of [`SMALL_PLACEMENTS`] artefacts each, as an install with
/// many teams holds; kept once, so every run after the first finds them.
async fn many_small_repositories() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM repository WHERE name = 'budget/small/1')",
    )
    .fetch_one(&migration)
    .await
    .expect("the repositories are readable");
    if kept {
        return;
    }
    let mut transaction = migration.begin().await.expect("a transaction");
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         SELECT gen_random_uuid(), format('budget/small/%s', n), 'local', 'oci', false
         FROM generate_series(1, $1) AS n",
        "INSERT INTO artefact (id, digest)
         SELECT gen_random_uuid(), format('sha256:5a11%s', lpad(to_hex(n), 60, '0'))
         FROM generate_series(1, $1 * $2) AS n",
        "INSERT INTO manifest (repository_id, artefact_id, media_type, pushed_at)
         SELECT r.id, a.id, 'application/vnd.oci.image.manifest.v1+json', now()
         FROM (SELECT id, row_number() OVER (ORDER BY name) - 1 AS n
                 FROM repository WHERE name LIKE 'budget/small/%') r
         JOIN (SELECT id, (row_number() OVER (ORDER BY digest) - 1) / $2 AS n
                 FROM artefact WHERE digest LIKE 'sha256:5a11%') a USING (n)",
    ] {
        sqlx::query(statement)
            .bind(SMALL_REPOSITORIES)
            .bind(SMALL_PLACEMENTS)
            .execute(&mut *transaction)
            .await
            .expect("the small repositories are kept");
    }
    transaction
        .commit()
        .await
        .expect("the small repositories are kept");
    sqlx::query("ANALYZE repository, manifest")
        .execute(&migration)
        .await
        .expect("the planner learns the new rows");
}

/// Reads [`PAGES_A_REQUEST_READS`] pages in a row from `after`, as one narrowed request does.
async fn one_request(
    placements: &PostgresPlacements,
    authorities: &[Uuid],
    after: Option<ListCursor>,
) -> ListCursor {
    let mut after = after;
    for _ in 0..PAGES_A_REQUEST_READS {
        let page = placements
            .listed(authorities, &ArtefactQuery::default(), after.as_ref(), PAGE)
            .await
            .expect("the placements read");
        after = page.last().map(ListCursor::after);
    }
    after.expect("a crowded repository has more than a request reads")
}

/// The p95 of 40 requests in a row over `authorities`, each reading after the last.
async fn p95_of_requests_over(authorities: &[Uuid]) -> Duration {
    let placements = PostgresPlacements::new(connected("DATABASE_URL", APP).await);
    let mut took = Vec::new();
    let mut after = None;
    for _ in 0..40 {
        let started = Instant::now();
        after = Some(one_request(&placements, authorities, after).await);
        took.push(started.elapsed());
    }
    p95(took)
}

#[tokio::test]
async fn a_list_request_reads_its_pages_within_the_list_budget_at_a_hundred_thousand_placements() {
    a_crowded_repository().await;
    many_small_repositories().await;

    let p95 = p95_of_requests_over(&[REPOSITORY]).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn a_list_request_over_tagged_images_reads_its_pages_within_the_list_budget() {
    a_crowded_repository().await;
    a_tag_for_each_artefact_of_the_crowded_repository().await;
    many_small_repositories().await;

    let p95 = p95_of_requests_over(&[REPOSITORY]).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn a_list_request_over_images_and_npm_versions_reads_its_pages_within_the_list_budget() {
    a_crowded_repository().await;
    a_crowded_package_repository().await;
    many_small_repositories().await;

    let p95 = p95_of_requests_over(&[REPOSITORY, PACKAGES]).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn a_list_request_over_images_and_maven_releases_reads_its_pages_within_the_list_budget() {
    a_crowded_repository().await;
    a_crowded_maven_repository().await;
    many_small_repositories().await;

    let p95 = p95_of_requests_over(&[REPOSITORY, RELEASES]).await;

    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}

#[tokio::test]
async fn a_list_request_over_images_alone_walks_nothing_held_in_other_ecosystems() {
    a_crowded_repository().await;
    a_crowded_package_repository().await;
    a_crowded_maven_repository().await;
    many_small_repositories().await;

    let p95 = p95_of_requests_over(&[REPOSITORY]).await;

    assert!(p95 < LIST_BUDGET_BESIDE_UNREAD, "p95 {p95:?}");
}
