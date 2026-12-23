//! What kinds of package an artefact is made of, as the store counts them.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence, PackageKind, PackageKinds};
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

fn at(package_type: PackageType, distro: Option<&str>, path: &str) -> Occurrence {
    Occurrence {
        component: Component {
            package_type,
            namespace: None,
            name: format!("package-{}", Uuid::now_v7().simple()),
            version: "1.0.0".to_owned(),
            architecture: Some("amd64".to_owned()),
            distro: distro.map(str::to_owned),
            licence: Licence::Undetermined,
            source: None,
        },
        path: path.to_owned(),
        layer: digest(),
    }
}

fn kind(purl_type: &str, distro: Option<&str>, components: u64) -> PackageKind {
    PackageKind {
        purl_type: purl_type.to_owned(),
        distro: distro.map(str::to_owned),
        components,
    }
}

#[tokio::test]
async fn an_artefact_s_packages_are_counted_by_type_and_distribution_release() {
    let records = records().await;
    let artefact = digest();
    let vendored = at(PackageType::Golang, None, "/usr/bin/server");
    let vendored_again = Occurrence {
        path: "/usr/bin/worker".to_owned(),
        ..vendored.clone()
    };
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![
            at(
                PackageType::Deb,
                Some("ubuntu-22.04"),
                "/var/lib/dpkg/status",
            ),
            at(
                PackageType::Deb,
                Some("ubuntu-22.04"),
                "/var/lib/dpkg/status",
            ),
            vendored,
            vendored_again,
        ],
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

    assert_eq!(
        records
            .kinds_of(&artefact.to_string())
            .await
            .expect("the kinds are readable"),
        [
            kind("deb", Some("ubuntu-22.04"), 2),
            kind("golang", None, 2)
        ]
    );
}

#[tokio::test]
async fn an_artefact_never_composed_has_no_kind_of_package() {
    let kinds = records().await.kinds_of(&digest().to_string()).await;

    assert_eq!(kinds.expect("the kinds are readable"), []);
}
