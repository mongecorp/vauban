//! A version that meets a repository of an ecosystem it does not know, as one declared by a later
//! version during a rolling upgrade: it leaves that repository out and keeps answering for the rest.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_registry::application::port::{ArtefactQuery, Placements, Repositories};
use vauban_registry::infrastructure::postgres::{PostgresPlacements, PostgresRepositories};

use crate::own_database::OwnDatabase;

/// The ecosystem check of a later version, which admits one this version does not know.
const LATER_CHECK: &str =
    "ALTER TABLE vauban.repository DROP CONSTRAINT repository_ecosystem_check";

/// `name`, of `ecosystem`, kept seven days, holding one image; its id.
async fn kept(pool: &PgPool, name: &str, ecosystem: &str) -> Uuid {
    let (repository, artefact) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, keep_days)
         VALUES ($1, $2, 'local', $3, false, 7)",
    )
    .bind(repository)
    .bind(name)
    .bind(ecosystem)
    .execute(pool)
    .await
    .expect("a repository is insertable");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact)
        .bind(format!("sha256:{}{}", artefact.simple(), artefact.simple()))
        .execute(pool)
        .await
        .expect("an artefact is insertable");
    sqlx::query(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ($1, $2, 'application/vnd.oci.image.manifest.v1+json')",
    )
    .bind(repository)
    .bind(artefact)
    .execute(pool)
    .await
    .expect("a manifest is insertable");
    repository
}

/// An own database holding `team/app`, an OCI repository, and `team/py`, of an ecosystem this
/// version does not know; their ids.
async fn upgrading() -> (OwnDatabase, PgPool, Vec<Uuid>) {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(LATER_CHECK).await;
    let pool = database.pool().await;
    let ids = vec![
        kept(&pool, "team/app", "oci").await,
        kept(&pool, "team/py", "pypi").await,
    ];
    (database, pool, ids)
}

fn names(repositories: &[vauban_registry::domain::Repository]) -> Vec<String> {
    repositories
        .iter()
        .map(|repository| repository.name().to_string())
        .collect()
}

#[tokio::test]
async fn lists_every_repository_but_one_of_an_ecosystem_this_version_does_not_know() {
    let (_database, pool, _) = upgrading().await;

    let listed = PostgresRepositories::new(pool)
        .listed()
        .await
        .expect("the others are listed");

    assert_eq!(names(&listed), vec!["team/app"]);
}

#[tokio::test]
async fn retains_every_repository_but_one_of_an_ecosystem_this_version_does_not_know() {
    let (_database, pool, _) = upgrading().await;

    let retained = PostgresRepositories::new(pool)
        .retained()
        .await
        .expect("the others are retained");

    assert_eq!(names(&retained), vec!["team/app"]);
}

#[tokio::test]
async fn refuses_a_repository_of_an_ecosystem_this_version_does_not_know() {
    let (_database, pool, _) = upgrading().await;

    let found = PostgresRepositories::new(pool)
        .find(&"team/py".parse().expect("a name"))
        .await;

    assert!(found.is_err());
}

#[tokio::test]
async fn lists_every_placement_but_those_of_an_ecosystem_this_version_does_not_know() {
    let (_database, pool, ids) = upgrading().await;
    let query = ArtefactQuery {
        text: None,
        repository: None,
        ecosystem: None,
    };

    let listed = PostgresPlacements::new(pool)
        .listed(&ids, &query, None, 10)
        .await
        .expect("the others are listed");

    assert_eq!(
        listed
            .iter()
            .map(|listed| listed.placement.repository.clone())
            .collect::<Vec<_>>(),
        vec!["team/app"]
    );
}
