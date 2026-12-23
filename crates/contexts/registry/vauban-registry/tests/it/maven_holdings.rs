//! A deployed Maven release is held by its main jar, as another context reads what is held through
//! the registry's contract.

use crate::oci::Registry;

use sha2::{Digest as _, Sha256};
use vauban_registry::contract::{
    ArtefactHoldings, EnforcedHoldings, HeldArtefacts, Holding, HoldingsByRepository,
    RepositoryHoldings,
};
use vauban_registry::domain::MavenCoordinates;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn file(classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    release_file("1.0", classifier, extension)
}

fn release_file(version: &str, classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: version.to_owned(),
        classifier: classifier.map(str::to_owned),
        extension: extension.to_owned(),
    }
}

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A registry whose Maven repository holds a release's jar, sources jar and pom: the registry,
/// and the digests of the jar, the sources jar and the pom.
async fn holding_a_release() -> (Registry, [String; 3]) {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await;
    let mut digests = Vec::new();
    for (classifier, extension) in [(None, "jar"), (Some("sources"), "jar"), (None, "pom")] {
        let bytes = format!("a {extension} {}", uuid::Uuid::now_v7()).into_bytes();
        registry
            .deployed(None, file(classifier, extension), &bytes)
            .await
            .expect("the file is deployed");
        digests.push(digest_of(&bytes));
    }
    let digests = digests.try_into().expect("three files");
    (registry, digests)
}

async fn holders(registry: &Registry, digest: &str) -> Vec<String> {
    registry
        .holdings()
        .held(&[digest.parse().expect("a digest")])
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding: Holding| holding.repository)
        .collect()
}

#[tokio::test]
async fn a_deployed_release_is_held_by_its_main_jar() {
    let (registry, [jar, _, _]) = holding_a_release().await;

    assert_eq!(holders(&registry, &jar).await, [registry.name.as_str()]);
}

#[tokio::test]
async fn the_pom_and_classified_jars_of_a_deployed_release_are_held_through_its_main_jar_only() {
    let (registry, [_, sources, pom]) = holding_a_release().await;

    assert_eq!(
        (
            holders(&registry, &sources).await,
            holders(&registry, &pom).await
        ),
        (Vec::new(), Vec::new())
    );
}

#[tokio::test]
async fn a_deployed_release_is_read_among_what_its_repository_holds() {
    let (registry, [jar, _, _]) = holding_a_release().await;

    let held: Vec<String> = registry
        .holdings()
        .held_in(&registry.name, None, 10)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding| holding.digest.to_string())
        .collect();

    assert_eq!(held, [jar]);
}

#[tokio::test]
async fn a_deployed_release_is_read_under_the_repository_declared_over_it() {
    let (registry, [jar, _, _]) = holding_a_release().await;

    let held: Vec<String> = registry
        .holdings()
        .held_under(&registry.name)
        .await
        .expect("the holdings are readable")
        .into_iter()
        .map(|holding| holding.digest.to_string())
        .collect();

    assert_eq!(held, [jar]);
}

#[tokio::test]
async fn a_deployed_release_is_read_where_its_repository_enforces_policy() {
    let (registry, [jar, _, _]) = holding_a_release().await;
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(&registry.name)
        .execute(
            &sqlx::PgPool::connect(&url)
                .await
                .expect("the migrated database"),
        )
        .await
        .expect("the repository enforces policy");

    let enforced: Vec<String> = registry
        .holdings()
        .enforced_holding(&jar)
        .await
        .expect("the enforced holdings are readable")
        .into_iter()
        .map(|holding| holding.repository)
        .collect();

    assert_eq!(enforced, [registry.name.as_str()]);
}

#[tokio::test]
async fn a_deployed_release_s_main_jar_is_held() {
    let (registry, [jar, _, _]) = holding_a_release().await;

    let held = registry
        .holdings()
        .held_artefacts(None)
        .await
        .expect("the held artefacts are readable");

    assert!(held.iter().any(|artefact| artefact.digest == jar));
}

/// The digests of `repository`'s holdings, read `limit` at a time from the first page to the last.
async fn read_page_by_page(registry: &Registry, limit: usize) -> Vec<String> {
    let mut read = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page: Vec<String> = registry
            .holdings()
            .held_in(&registry.name, after.as_deref(), limit)
            .await
            .expect("the holdings are readable")
            .into_iter()
            .map(|holding| holding.digest.to_string())
            .collect();
        read.extend(page.iter().cloned());
        if page.len() < limit {
            return read;
        }
        after = page.last().cloned();
    }
}

#[tokio::test]
async fn a_repository_s_jars_are_read_a_page_at_a_time_each_once_however_many_other_files_it_holds()
{
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await;
    let mut jars = Vec::new();
    for version in ["1.0", "2.0", "3.0"] {
        for (classifier, extension) in [(None, "jar"), (Some("sources"), "jar"), (None, "pom")] {
            let bytes = format!("a {extension} {}", uuid::Uuid::now_v7()).into_bytes();
            registry
                .deployed(None, release_file(version, classifier, extension), &bytes)
                .await
                .expect("the file is deployed");
            if classifier.is_none() && extension == "jar" {
                jars.push(digest_of(&bytes));
            }
        }
    }
    jars.sort();

    let mut read = read_page_by_page(&registry, 2).await;
    read.sort();

    assert_eq!(read, jars);
}

#[tokio::test]
async fn a_release_of_a_pom_alone_is_neither_held_nor_read_in_its_repository() {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await;
    let bytes = format!("a pom {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .deployed(None, file(None, "pom"), &bytes)
        .await
        .expect("the pom is deployed");

    assert_eq!(
        (
            holders(&registry, &digest_of(&bytes)).await,
            read_page_by_page(&registry, 10).await
        ),
        (Vec::new(), Vec::new())
    );
}

#[tokio::test]
async fn the_database_takes_for_a_release_s_main_archive_what_the_registry_takes_for_it() {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await;
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = sqlx::PgPool::connect(&url)
        .await
        .expect("the migrated database");
    let files = [
        "jar", "war", "ear", "aar", "pom", "zip", "jar.asc", "pom.asc",
    ]
    .map(|extension| file(None, extension))
    .into_iter()
    .chain([file(Some("sources"), "jar"), file(Some("classes"), "war")]);
    let mut disagreements = Vec::new();
    for coordinates in files {
        let bytes = format!("a {coordinates:?} {}", uuid::Uuid::now_v7()).into_bytes();
        registry
            .deployed(None, coordinates.clone(), &bytes)
            .await
            .expect("the file is deployed");
        let is_held_by_the_database: bool = sqlx::query_scalar(
            "SELECT f.held_artefact_id IS NOT NULL
               FROM maven_file f JOIN repository r ON r.id = f.repository_id
              WHERE r.name = $1 AND f.classifier = $2 AND f.extension = $3",
        )
        .bind(&name)
        .bind(coordinates.classifier.as_deref().unwrap_or_default())
        .bind(&coordinates.extension)
        .fetch_one(&pool)
        .await
        .expect("the file is held");
        if is_held_by_the_database != coordinates.is_main_archive() {
            disagreements.push(coordinates);
        }
    }

    assert_eq!(disagreements, Vec::<MavenCoordinates>::new());
}
