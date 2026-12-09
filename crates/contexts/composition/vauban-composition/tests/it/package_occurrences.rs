//! Where named packages occur across every recorded artefact: re-matching's candidates.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence, PackageName, PackageOccurrences};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn records() -> PostgresCompositionRecords {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresCompositionRecords::new(pool)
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
        .record("team/app", &artefact, &composition)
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
