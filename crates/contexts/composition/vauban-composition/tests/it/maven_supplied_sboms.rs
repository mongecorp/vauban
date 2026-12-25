//! A CycloneDX SBOM deployed beside a release's main archive is recorded as supplied for the
//! archive, attributed to whoever deployed it, and reconciled against what was read of the archive.

use crate::support;

use std::sync::Arc;

use serde_json::json;
use sqlx::PgPool;
use support::{Held, MemoryStore, jar, pom_properties};
use vauban_composition::contract::{Divergence, SuppliedSboms};
use vauban_composition::domain::{Composer, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{
    ArtefactIngestedHandler, MavenSbomSuppliedHandler, PostgresCompositionRecords,
    StoredImageManifests, StoredLayerTraversal, TemporaryRpmSqlite,
};
use vauban_outbox::Handler;
use vauban_registry::contract::{ArtefactIngested, MAVEN_JAR, MavenSbomSupplied};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const DEPLOYER: &str = "0192a6b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b";
const VAUBAN: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff";
const APP: &str = "pkg:maven/com.acme/app@1.0";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A release's main archive and the SBOM deployed beside it, in one store.
struct Deployed {
    store: Arc<MemoryStore>,
    archive: Digest,
    sbom: Digest,
}

fn cyclonedx(purls: &[&str]) -> Vec<u8> {
    let components: Vec<_> = purls
        .iter()
        .map(|purl| json!({ "type": "library", "name": "x", "purl": purl }))
        .collect();
    serde_json::to_vec(
        &json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": components }),
    )
    .expect("a JSON document")
}

fn deployed(document: Vec<u8>) -> Deployed {
    let store = MemoryStore::default();
    let properties = pom_properties("com.acme", "app", "1.0");
    let archive = store.hold_manifest(jar(&[(
        "META-INF/maven/com.acme/app/pom.properties",
        properties.as_bytes(),
    )]));
    let sbom = store.hold_manifest(document);
    Deployed {
        store: Arc::new(store),
        archive,
        sbom,
    }
}

/// A release whose SBOM never ends.
fn deployed_endless() -> Deployed {
    let (store, endless) = MemoryStore::endless();
    let archive = store.hold_manifest(jar(&[]));
    Deployed {
        store: Arc::new(store),
        archive,
        sbom: endless[0].clone(),
    }
}

fn composer(
    deployed: &Deployed,
    pool: &PgPool,
) -> Composer<
    StoredImageManifests<MemoryStore>,
    Extractor<StoredLayerTraversal<MemoryStore>, TemporaryRpmSqlite>,
    PostgresCompositionRecords,
    Held,
> {
    let traversal = StoredLayerTraversal::new(deployed.store.clone(), TraversalLimits::default());
    Composer::new(
        StoredImageManifests::new(deployed.store.clone()),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        Held::As(MAVEN_JAR),
    )
}

async fn archive_ingested(deployed: &Deployed, pool: &PgPool) {
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "maven-releases".to_owned(),
        digest: deployed.archive.to_string(),
        media_type: MAVEN_JAR.to_owned(),
        pushed_by: Some(DEPLOYER.to_owned()),
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(composer(deployed, pool))
        .handle(&ingested)
        .await
        .expect("the delivery is handled");
}

async fn sbom_supplied(deployed: &Deployed, pool: &PgPool, supplied_by: &str) {
    let supplied = serde_json::to_value(MavenSbomSupplied {
        repository: "maven-releases".to_owned(),
        subject: deployed.archive.to_string(),
        sbom: deployed.sbom.to_string(),
        supplied_by: supplied_by.to_owned(),
    })
    .expect("a serialisable event");
    MavenSbomSuppliedHandler::new(composer(deployed, pool))
        .handle(&supplied)
        .await
        .expect("the delivery is handled");
}

async fn supplied(
    pool: &PgPool,
    deployed: &Deployed,
) -> Vec<vauban_composition::contract::SuppliedSbom> {
    PostgresCompositionRecords::new(pool.clone())
        .supplied(&deployed.archive.to_string())
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn an_sbom_deployed_beside_a_main_archive_is_attributed_to_whoever_deployed_it() {
    let pool = pool().await;
    let deployed = deployed(cyclonedx(&[APP]));
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    let supplied = supplied(&pool, &deployed).await;
    assert_eq!(
        (
            supplied.len(),
            supplied[0].supplier.as_str(),
            supplied[0].sbom_digest.clone()
        ),
        (1, DEPLOYER, deployed.sbom.to_string())
    );
}

#[tokio::test]
async fn an_sbom_deployed_beside_a_main_archive_keeps_the_purls_it_claims() {
    let pool = pool().await;
    let deployed = deployed(cyclonedx(&[APP]));
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    assert_eq!(
        supplied(&pool, &deployed).await[0].claimed,
        vec![APP.to_owned()]
    );
}

#[tokio::test]
async fn an_sbom_deployed_beside_a_main_archive_is_reconciled_with_what_was_read_of_it() {
    let pool = pool().await;
    let deployed = deployed(cyclonedx(&[]));
    archive_ingested(&deployed, &pool).await;
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    assert_eq!(
        supplied(&pool, &deployed).await[0].divergence,
        Some(Divergence::SuppliedSubset {
            only_extracted: vec![APP.to_owned()]
        })
    );
}

#[tokio::test]
async fn replaying_a_supplied_maven_sbom_delivery_changes_nothing() {
    let pool = pool().await;
    let deployed = deployed(cyclonedx(&[APP]));
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    assert_eq!(supplied(&pool, &deployed).await.len(), 1);
}

#[tokio::test]
async fn an_sbom_vauban_deployed_itself_supplies_nothing() {
    let pool = pool().await;
    let deployed = deployed(cyclonedx(&[APP]));
    sbom_supplied(&deployed, &pool, VAUBAN).await;
    assert!(supplied(&pool, &deployed).await.is_empty());
}

#[tokio::test]
async fn an_sbom_past_the_largest_read_claims_nothing() {
    let pool = pool().await;
    let deployed = deployed_endless();
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    assert!(supplied(&pool, &deployed).await.is_empty());
}

#[tokio::test]
async fn an_sbom_gone_from_the_store_supplies_nothing() {
    let pool = pool().await;
    let mut deployed = deployed(cyclonedx(&[APP]));
    deployed.sbom = MemoryStore::default().hold_manifest(Vec::new());
    sbom_supplied(&deployed, &pool, DEPLOYER).await;
    assert!(supplied(&pool, &deployed).await.is_empty());
}
