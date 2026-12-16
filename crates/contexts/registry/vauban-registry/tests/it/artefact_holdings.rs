//! Which repositories hold an artefact, and whether each holds it as released: read by another
//! context through the registry's contract.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry};
use vauban_registry::application::port::Placements;
use vauban_registry::contract::{
    ArtefactHoldings, EnforcedHoldings, Holding, HoldingCursor, HoldingsByRepository,
    RegistryProgress, RepositoryHoldings,
};
use vauban_storage::contract::Digest;

fn digest(text: &str) -> Digest {
    text.parse().expect("a digest")
}

async fn pushed_again(registry: &Registry, repository: &str, manifest: Vec<u8>) {
    registry.holding_blobs_of(repository, &manifest).await;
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
async fn a_holding_says_when_its_repository_received_the_artefact() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(std::slice::from_ref(&name)).await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    registry.backdate(&pushed, 40).await;

    let held = registry
        .holdings()
        .held(&[digest(&pushed)])
        .await
        .expect("the holdings are readable");

    let age = time::OffsetDateTime::now_utc() - held[0].pushed_at;
    assert_eq!(age.whole_days(), 40);
}

async fn held_under(registry: &Registry, authority: &str) -> Vec<(String, String)> {
    let mut held: Vec<_> = registry
        .holdings()
        .held_under(authority)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.repository, holding.digest.to_string()))
        .collect();
    held.sort();
    held
}

/// The page of holdings under declared repositories after `after`, as (repository, digest).
async fn held_after(
    registry: &Registry,
    after: &HoldingCursor,
    limit: usize,
) -> Vec<(String, String)> {
    registry
        .holdings()
        .held_after(Some(after), limit)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.repository, holding.digest.to_string()))
        .collect()
}

#[tokio::test]
async fn what_the_declared_repositories_hold_is_read_a_page_at_a_time_each_once() {
    let registry = Registry::start().await;
    let mut pushed = Vec::new();
    for tag in ["1.0", "2.0", "3.0"] {
        pushed.push(registry.pushed_manifest(tag).await.1);
    }
    pushed.sort();
    let just_before = HoldingCursor {
        repository: registry.name[..registry.name.len() - 1].to_owned(),
        digest: String::new(),
    };

    let first = held_after(&registry, &just_before, 2).await;
    let (repository, digest) = first.last().expect("a full page").clone();
    let next = held_after(&registry, &HoldingCursor { repository, digest }, 1).await;

    let mut read = [first, next].concat();
    read.sort();
    let name = registry.name.clone();
    assert_eq!(
        read,
        [
            (name.clone(), pushed[0].clone()),
            (name.clone(), pushed[1].clone()),
            (name, pushed[2].clone())
        ]
    );
}

#[tokio::test]
async fn a_declared_repository_holds_what_was_pushed_into_it() {
    let registry = Registry::start().await;
    let (_, first) = registry.pushed_manifest("1.0").await;
    let (_, second) = registry.pushed_manifest("2.0").await;

    let mut expected = vec![
        (registry.name.clone(), first),
        (registry.name.clone(), second),
    ];
    expected.sort();
    assert_eq!(held_under(&registry, &registry.name).await, expected);
}

#[tokio::test]
async fn what_was_pulled_through_below_a_remote_is_held_under_the_remote() {
    let upstream = Registry::start().await;
    let (_, pulled) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let image = upstream.name.strip_prefix("push/").expect("below push/");
    let remote = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let mirror =
        Registry::declaring_all(&[format!("{remote}={}/push", served.registry_url())]).await;
    mirror
        .send(
            Method::GET,
            &format!("/v2/{remote}/{image}/manifests/v1"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(
        held_under(&mirror, &remote).await,
        [(format!("{remote}/{image}"), pulled)]
    );
}

#[tokio::test]
async fn another_repository_s_holdings_are_not_held_under_this_one() {
    let name = format!("holdings/{}", uuid::Uuid::now_v7().simple());
    let other = format!("{name}-other");
    let registry = Registry::declaring_all(&[name.clone(), other.clone()]).await;
    let (manifest, _) = registry.pushed_manifest("1.0").await;
    pushed_again(&registry, &other, manifest).await;

    assert_eq!(held_under(&registry, &name).await.len(), 1);
}

#[tokio::test]
async fn a_name_nothing_is_declared_under_holds_nothing() {
    let registry = Registry::start().await;

    assert_eq!(held_under(&registry, "nowhere/declared").await, Vec::new());
}

#[tokio::test]
async fn a_holding_under_a_declared_repository_says_when_it_received_the_artefact() {
    let registry = Registry::start().await;
    let (_, pushed) = registry.pushed_manifest("1.0").await;
    registry.backdate(&pushed, 40).await;

    let held = registry
        .holdings()
        .held_under(&registry.name)
        .await
        .expect("the holdings are readable");

    let age = time::OffsetDateTime::now_utc() - held[0].pushed_at;
    assert_eq!(age.whole_days(), 40);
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

#[tokio::test]
async fn places_a_pushed_artefact_in_its_repository_with_its_tags() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;

    let placed = registry
        .placements()
        .of(&digest.parse().expect("a digest"))
        .await
        .expect("the placements read");

    assert_eq!(
        placed
            .iter()
            .map(|placement| (placement.repository.as_str(), placement.tags.clone()))
            .collect::<Vec<_>>(),
        [(registry.name.as_str(), vec!["v1".to_owned()])]
    );
}

async fn enforcing(registry: &Registry) {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://vauban_app:app_pw@localhost:5432/vauban".to_owned());
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(&registry.name)
        .execute(
            &sqlx::PgPool::connect(&url)
                .await
                .expect("the migrated database"),
        )
        .await
        .expect("the repository enforces policy");
}

/// The page of enforced holdings from the start of `repository`, as (repository, digest).
async fn enforced_from(
    registry: &Registry,
    repository: &str,
    limit: usize,
) -> Vec<(String, String)> {
    let from = HoldingCursor {
        repository: repository.to_owned(),
        digest: String::new(),
    };
    enforced_after(registry, &from, limit).await
}

async fn enforced_after(
    registry: &Registry,
    after: &HoldingCursor,
    limit: usize,
) -> Vec<(String, String)> {
    registry
        .holdings()
        .enforced_after(Some(after), limit)
        .await
        .expect("the enforced holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.repository, holding.digest.to_string()))
        .collect()
}

#[tokio::test]
async fn what_an_enforcing_repository_holds_is_read_a_page_at_a_time_in_order() {
    let registry = Registry::start().await;
    let mut pushed = Vec::new();
    for tag in ["1.0", "2.0", "3.0"] {
        pushed.push(registry.pushed_manifest(tag).await.1);
    }
    pushed.sort();
    enforcing(&registry).await;

    let first = enforced_from(&registry, &registry.name, 2).await;
    let (repository, digest) = first.last().expect("a full page").clone();
    let next = enforced_after(&registry, &HoldingCursor { repository, digest }, 1).await;

    let name = registry.name.clone();
    assert_eq!(
        [first, next].concat(),
        [
            (name.clone(), pushed[0].clone()),
            (name.clone(), pushed[1].clone()),
            (name, pushed[2].clone())
        ]
    );
}

#[tokio::test]
async fn what_a_repository_that_does_not_enforce_policy_holds_is_not_read() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0").await;

    let read = enforced_from(&registry, &registry.name, 1).await;

    assert!(
        read.iter()
            .all(|(repository, _)| *repository != registry.name)
    );
}

async fn enforced_holdings_of(registry: &Registry, digest: &str) -> Vec<String> {
    registry
        .holdings()
        .enforced_holding(digest)
        .await
        .expect("the enforced holdings are readable")
        .into_iter()
        .map(|holding: Holding| holding.repository)
        .collect()
}

#[tokio::test]
async fn an_artefact_is_read_where_a_repository_that_enforces_policy_holds_it() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0").await;
    enforcing(&registry).await;

    assert_eq!(
        enforced_holdings_of(&registry, &digest).await,
        vec![registry.name.clone()]
    );
}

#[tokio::test]
async fn an_artefact_held_where_no_repository_enforces_policy_is_not_read() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0").await;

    assert!(enforced_holdings_of(&registry, &digest).await.is_empty());
}

async fn enforced_in(
    registry: &Registry,
    repository: &str,
    after: Option<&HoldingCursor>,
    limit: usize,
) -> Vec<(String, String)> {
    registry
        .holdings()
        .enforced_in(repository, after, limit)
        .await
        .expect("the enforced holdings are readable")
        .into_iter()
        .map(|holding: Holding| (holding.repository, holding.digest.to_string()))
        .collect()
}

#[tokio::test]
async fn what_one_enforcing_repository_holds_is_read_a_page_at_a_time_in_order() {
    let registry = Registry::start().await;
    let mut pushed = Vec::new();
    for tag in ["1.0", "2.0", "3.0"] {
        pushed.push(registry.pushed_manifest(tag).await.1);
    }
    pushed.sort();
    enforcing(&registry).await;

    let first = enforced_in(&registry, &registry.name, None, 2).await;
    let (repository, digest) = first.last().expect("a full page").clone();
    let after = HoldingCursor { repository, digest };
    let next = enforced_in(&registry, &registry.name, Some(&after), 2).await;

    let name = registry.name.clone();
    assert_eq!(
        [first, next].concat(),
        [
            (name.clone(), pushed[0].clone()),
            (name.clone(), pushed[1].clone()),
            (name, pushed[2].clone())
        ]
    );
}

#[tokio::test]
async fn what_another_enforcing_repository_holds_is_not_read_with_it() {
    let registry = Registry::start().await;
    let other = Registry::start().await;
    other.pushed_manifest("1.0").await;
    enforcing(&registry).await;
    enforcing(&other).await;

    assert_eq!(enforced_in(&registry, &registry.name, None, 10).await, []);
}

#[tokio::test]
async fn what_a_repository_holds_is_not_read_while_it_does_not_enforce_policy() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0").await;

    assert_eq!(enforced_in(&registry, &registry.name, None, 10).await, []);
}

/// The page of what `repository` holds after the artefact `after`, by digest.
async fn held_in(
    registry: &Registry,
    repository: &str,
    after: Option<&str>,
    limit: usize,
) -> Vec<String> {
    registry
        .holdings()
        .held_in(repository, after, limit)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| holding.digest.to_string())
        .collect()
}

#[tokio::test]
async fn what_one_repository_holds_is_read_a_page_at_a_time_each_once() {
    let registry = Registry::start().await;
    let mut pushed = Vec::new();
    for tag in ["1.0", "2.0", "3.0"] {
        pushed.push(registry.pushed_manifest(tag).await.1);
    }
    pushed.sort();

    let first = held_in(&registry, &registry.name, None, 2).await;
    let last = first.last().expect("a full page").clone();
    let next = held_in(&registry, &registry.name, Some(&last), 2).await;

    let mut read = [first, next].concat();
    read.sort();
    assert_eq!(read, pushed);
}

#[tokio::test]
async fn another_repository_s_holdings_are_not_read_in_this_one() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0").await;
    let elsewhere = format!("{}-elsewhere", registry.name);

    assert_eq!(
        held_in(&registry, &elsewhere, None, 10).await,
        Vec::<String>::new()
    );
}
