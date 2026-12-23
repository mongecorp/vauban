//! The findings register counts the npm versions a repository holds as it counts images: an
//! advisory found in a published version's tarball reaches that holding.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::ExposureRefresh;
use vauban_intel::application::port::{
    Findings, FindingsRegister, RefreshExposure, RegisterFilter, RegisterScope,
};
use vauban_intel::contract::Scoring;
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::{PostgresExposures, PostgresFindings};
use vauban_registry::infrastructure::postgres::PostgresArtefactHoldings;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// `left-pad@1.0.0` published into an npm repository of its own; answers the repository's id and
/// the tarball's digest.
async fn a_published_npm_version(pool: &PgPool) -> (Uuid, String) {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, format('npm/%s', $1), 'local', 'npm', false)",
        "INSERT INTO artefact (id, digest) VALUES ($2, $3)",
        "INSERT INTO package_version (repository_id, package, version, artefact_id, integrity,
                                      metadata, published_by)
         VALUES ($1, 'left-pad', '1.0.0', $2, 'sha512-of-1.0.0', '{}', $1)",
    ] {
        sqlx::query(statement)
            .bind(repository_id)
            .bind(artefact_id)
            .bind(&digest)
            .execute(pool)
            .await
            .expect("the version is published");
    }
    (repository_id, digest)
}

#[tokio::test]
async fn an_advisory_found_in_a_published_npm_version_reaches_the_repository_holding_it() {
    let pool = pool().await;
    let (repository, digest) = a_published_npm_version(&pool).await;
    let feed = format!("feed-{}", Uuid::now_v7().simple());
    let finding = Finding {
        artefact_digest: digest.clone(),
        component_purl: "pkg:npm/left-pad@1.0.0".to_owned(),
        path: "/package/package.json".to_owned(),
        feed: feed.clone(),
        advisory_id: "GHSA-LEFT-PAD".to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    };
    let findings = PostgresFindings::new(pool.clone());
    findings
        .replace(&digest, 1, &[finding])
        .await
        .expect("the finding is kept");

    ExposureRefresh {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        exposures: PostgresExposures::new(pool.clone()),
    }
    .refresh_exposure(&digest)
    .await
    .expect("what the version reaches is kept");

    let page = findings
        .page(
            &RegisterScope::Authorities(vec![repository]),
            &RegisterFilter::default(),
            None,
            50,
        )
        .await
        .expect("the register is readable");
    assert_eq!(
        page.into_iter()
            .map(|found| (found.feed, found.affected, found.released))
            .collect::<Vec<_>>(),
        [(feed, 1, 0)]
    );
}
