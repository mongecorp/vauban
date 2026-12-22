//! Where named packages occur across every recorded artefact: re-matching's candidates.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    ARTEFACT_OCCURRENCE_VIEW, ComponentsNamed, CompositionQuality, Licence, PackageName,
    PackageOccurrences,
};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn records() -> PostgresCompositionRecords {
    PostgresCompositionRecords::new(pool().await)
}

fn digest() -> Digest {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest")
}

/// A name no other test uses, so the database's other artefacts never answer for it.
fn unique(name: &str) -> String {
    format!("{name}-{}", Uuid::now_v7().simple())
}

fn component(
    package_type: PackageType,
    namespace: Option<&str>,
    name: &str,
    source: Option<&str>,
) -> Component {
    Component {
        package_type,
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        version: "1.0".to_owned(),
        architecture: None,
        distro: None,
        licence: Licence::Undetermined,
        source: source.map(str::to_owned),
    }
}

/// Records an artefact holding `component` at `/var/lib/dpkg/status`.
async fn recorded_with(records: &PostgresCompositionRecords, component: Component) -> Digest {
    let artefact = digest();
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component,
            path: "/var/lib/dpkg/status".to_owned(),
            layer: digest(),
        }],
    };
    records
        .record(
            "team/app",
            crate::support::IMAGE_MANIFEST,
            &artefact,
            &composition,
            None,
        )
        .await
        .expect("the composition is recorded");
    artefact
}

fn package(purl_type: &str, namespace: Option<&str>, name: &str) -> PackageName {
    PackageName {
        purl_type: purl_type.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
    }
}

async fn artefacts_naming(records: &PostgresCompositionRecords, named: PackageName) -> Vec<String> {
    records
        .named(&[named])
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|found| found.artefact_digest)
        .collect()
}

#[tokio::test]
async fn finds_every_artefact_holding_a_package_by_its_name() {
    let records = records().await;
    let name = unique("openssl");
    let artefact = recorded_with(
        &records,
        component(PackageType::Deb, Some("debian"), &name, None),
    )
    .await;

    let found = artefacts_naming(&records, package("deb", None, &name)).await;

    assert_eq!(found, vec![artefact.to_string()]);
}

#[tokio::test]
async fn finds_a_distribution_binary_by_the_source_package_it_was_built_from() {
    let records = records().await;
    let source = unique("openssl");
    let artefact = recorded_with(
        &records,
        component(
            PackageType::Deb,
            Some("debian"),
            &unique("libssl3"),
            Some(&source),
        ),
    )
    .await;

    let found = artefacts_naming(&records, package("deb", None, &source)).await;

    assert_eq!(found, vec![artefact.to_string()]);
}

#[tokio::test]
async fn finds_a_package_by_its_namespace_and_name() {
    let records = records().await;
    let name = unique("core");
    let artefact = recorded_with(
        &records,
        component(PackageType::Npm, Some("@angular"), &name, None),
    )
    .await;

    let found = artefacts_naming(&records, package("npm", Some("@angular"), &name)).await;

    assert_eq!(found, vec![artefact.to_string()]);
}

#[tokio::test]
async fn does_not_find_a_package_of_the_same_name_in_another_namespace() {
    let records = records().await;
    let name = unique("core");
    recorded_with(
        &records,
        component(PackageType::Npm, Some("@angular"), &name, None),
    )
    .await;

    let found = artefacts_naming(&records, package("npm", Some("@other"), &name)).await;

    assert!(found.is_empty());
}

#[tokio::test]
async fn does_not_find_a_package_of_the_same_name_of_another_type() {
    let records = records().await;
    let name = unique("zlib");
    recorded_with(
        &records,
        component(PackageType::Apk, Some("alpine"), &name, None),
    )
    .await;

    let found = artefacts_naming(&records, package("deb", None, &name)).await;

    assert!(found.is_empty());
}

#[tokio::test]
async fn answers_the_occurrence_with_its_component_and_path() {
    let records = records().await;
    let name = unique("openssl");
    recorded_with(
        &records,
        component(PackageType::Deb, Some("debian"), &name, None),
    )
    .await;

    let found = records
        .named(&[package("deb", None, &name)])
        .await
        .expect("the read model is readable");

    let occurrence = &found[0].occurrence;
    assert_eq!(
        (occurrence.component.purl.as_str(), occurrence.path.as_str()),
        (
            format!("pkg:deb/debian/{name}@1.0").as_str(),
            "/var/lib/dpkg/status"
        )
    );
}

/// Each component version `named` names, by purl, and where `named` says it occurs.
async fn occurrences_of(
    records: &PostgresCompositionRecords,
    named: PackageName,
) -> Vec<(String, String, String)> {
    let mut found: Vec<_> = records
        .named(&[named])
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|found| {
            (
                found.artefact_digest,
                found.occurrence.path,
                found.occurrence.component.purl,
            )
        })
        .collect();
    found.sort();
    found
}

/// Where each component version `components_named` names occurs, as the published view says.
async fn published_occurrences_of(
    records: &PostgresCompositionRecords,
    named: PackageName,
) -> Vec<(String, String, String)> {
    let handles: Vec<i64> = records
        .components_named(&[named])
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|component| component.handle)
        .collect();
    let mut found: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT artefact_digest, path, purl FROM artefact_occurrence WHERE component_id = ANY($1)",
    )
    .bind(&handles)
    .fetch_all(&pool().await)
    .await
    .expect("the view is readable");
    found.sort();
    found
}

#[tokio::test]
async fn names_a_distribution_binary_by_its_source_package_as_its_occurrences_are_found() {
    let records = records().await;
    let source = unique("openssl");
    recorded_with(
        &records,
        component(
            PackageType::Deb,
            Some("debian"),
            &unique("libssl3"),
            Some(&source),
        ),
    )
    .await;

    assert_eq!(
        published_occurrences_of(&records, package("deb", None, &source)).await,
        occurrences_of(&records, package("deb", None, &source)).await
    );
}

#[tokio::test]
async fn names_a_package_of_any_namespace_when_none_is_asked_as_its_occurrences_are_found() {
    let records = records().await;
    let name = unique("core");
    recorded_with(
        &records,
        component(PackageType::Npm, Some("@angular"), &name, None),
    )
    .await;
    recorded_with(&records, component(PackageType::Npm, None, &name, None)).await;

    assert_eq!(
        published_occurrences_of(&records, package("npm", None, &name)).await,
        occurrences_of(&records, package("npm", None, &name)).await
    );
}

#[tokio::test]
async fn publishes_where_components_occur_under_the_name_its_contract_gives() {
    let is_published: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(ARTEFACT_OCCURRENCE_VIEW)
        .fetch_one(&pool().await)
        .await
        .expect("the catalogue is readable");

    assert!(is_published);
}
