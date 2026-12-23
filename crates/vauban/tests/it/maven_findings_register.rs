//! The findings register counts the Maven releases a repository holds as it counts images: an
//! advisory found in a deployed release's main jar reaches that holding.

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

/// The main jar of `com.acme:app:1.0` deployed into a Maven repository of its own; answers the
/// repository's id and the jar's digest.
async fn a_deployed_maven_release(pool: &PgPool) -> (Uuid, String) {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    for statement in [
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, format('java/%s', $1), 'local', 'maven', false)",
        "INSERT INTO artefact (id, digest) VALUES ($2, $3)",
        "INSERT INTO maven_file (repository_id, group_id, artifact_id, version, extension,
                                 artefact_id, size, sha1, md5, sha512, deployed_by)
         VALUES ($1, 'com.acme', 'app', '1.0', 'jar', $2, 1, 'sha1', 'md5', 'sha512', $1)",
    ] {
        sqlx::query(statement)
            .bind(repository_id)
            .bind(artefact_id)
            .bind(&digest)
            .execute(pool)
            .await
            .expect("the release is deployed");
    }
    (repository_id, digest)
}

#[tokio::test]
async fn an_advisory_found_in_a_deployed_maven_release_reaches_the_repository_holding_it() {
    let pool = pool().await;
    let (repository, digest) = a_deployed_maven_release(&pool).await;
    let feed = format!("feed-{}", Uuid::now_v7().simple());
    let finding = Finding {
        artefact_digest: digest.clone(),
        component_purl: "pkg:maven/com.acme/app@1.0".to_owned(),
        path: digest.clone(),
        feed: feed.clone(),
        advisory_id: "GHSA-ACME-APP".to_owned(),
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
    .expect("what the release reaches is kept");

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
