//! Which repositories hold an artefact, and whether each holds it as released: read by another
//! context through the registry's contract.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry};
use vauban_registry::contract::{ArtefactHoldings, Holding, RegistryProgress};
use vauban_storage::contract::Digest;

fn digest(text: &str) -> Digest {
    text.parse().expect("a digest")
}

async fn pushed_again(registry: &Registry, repository: &str, manifest: Vec<u8>) {
    let uri = format!("/v2/{repository}/manifests/1.0");
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
}

async fn holdings(registry: &Registry, digests: &[Digest]) -> Vec<(Digest, String, bool)> {
    registry
        .holdings()
        .held(digests)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.digest, holding.repository, holding.is_released))
        .collect()
}

#[tokio::test]
async fn an_artefact_is_held_by_each_repository_that_holds_it() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let other = format!("{name}-other");
    let registry = Registry::declaring_all(&[name.clone(), other.clone()]).await;
    let (manifest, pushed) = registry.pushed_manifest("1.0").await;
    pushed_again(&registry, &other, manifest).await;
    assert_eq!(
        holdings(&registry, &[digest(&pushed)]).await,
        [
            (digest(&pushed), name, false),
            (digest(&pushed), other, false)
        ]
    );
}

#[tokio::test]
async fn a_repository_declared_immutable_holds_its_artefacts_as_released() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};immutable")]).await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    assert_eq!(
        holdings(&registry, &[digest(&pushed)]).await,
        [(digest(&pushed), name, true)]
    );
}

#[tokio::test]
async fn a_declared_repository_is_the_authority_over_what_it_holds() {
    let registry = Registry::start().await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    let held = registry
        .holdings()
        .held(&[digest(&pushed)])
        .await
        .expect("the holdings are readable");
    let kept = registry
        .kept(&registry.name)
        .await
        .expect("a declared repository");
    assert_eq!(held[0].authority, kept.id().as_uuid());
}

#[tokio::test]
async fn an_image_reached_below_a_remote_is_under_the_remote_s_authority() {
    let upstream = Registry::start().await;
    let (_, pushed) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.registry_url()).await;
    mirror.manifest_below(&upstream.name, "v1").await;
    let below = format!("{}/{}", mirror.name, upstream.name);
    let held = mirror
        .holdings()
        .held(&[digest(&pushed)])
        .await
        .expect("the holdings are readable");
    let declared = mirror
        .kept(&mirror.name)
        .await
        .expect("the declared remote");
    let authority = held
        .iter()
        .find(|holding| holding.repository == below)
        .map(|holding| holding.authority);
    assert_eq!(authority, Some(declared.id().as_uuid()));
}

#[tokio::test]
async fn an_artefact_no_repository_holds_has_no_holding() {
    let registry = Registry::start().await;
    let unheld = digest(&format!("sha256:{}", "0".repeat(64)));
    assert_eq!(holdings(&registry, &[unheld]).await, []);
}

#[tokio::test]
async fn once_an_image_is_pushed_a_repository_is_declared_and_an_artefact_held() {
    let registry =
        Registry::declaring_all(&[format!("progress/{}", uuid::Uuid::now_v7().simple())]).await;

    registry.pushed_manifest("1.0").await;

    let progress = registry
        .holdings()
        .progress()
        .await
        .expect("the progress is readable");
    assert_eq!(
        (progress.has_declared_repository, progress.has_held_artefact),
        (true, true)
    );
}

#[tokio::test]
async fn once_a_repository_enforces_policy_the_install_is_enforcing() {
    let name = format!("progress/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(std::slice::from_ref(&name)).await;

    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://vauban_app:app_pw@localhost:5432/vauban".to_owned());
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(&name)
        .execute(
            &sqlx::PgPool::connect(&url)
                .await
                .expect("the migrated database"),
        )
        .await
        .expect("the repository enforces policy");

    let progress = registry
        .holdings()
        .progress()
        .await
        .expect("the progress is readable");
    assert!(progress.has_enforcing_repository);
}
