//! Which artefacts contain a component, or any version of a package, and where inside each it
//! sits: a component at several paths is reported at each, never merged.

use sqlx::PgPool;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence, Lineage, LineageError, Placement};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
use vauban_composition::infrastructure::{PostgresCompositionRecords, PostgresLineage};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A package name no other test records, so each test reads only what it wrote.
fn unique_package() -> String {
    format!("lineage-{}", uuid::Uuid::now_v7().simple())
}

fn digest() -> Digest {
    format!("sha256:{:064x}", uuid::Uuid::now_v7().as_u128())
        .parse()
        .expect("a digest")
}

fn npm(name: &str, version: &str) -> Component {
    Component {
        package_type: PackageType::Npm,
        namespace: None,
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: None,
        distro: None,
        licence: Licence::Undetermined,
        source: None,
    }
}

fn deb(name: &str, version: &str, architecture: &str) -> Component {
    Component {
        package_type: PackageType::Deb,
        namespace: Some("debian".to_owned()),
        architecture: Some(architecture.to_owned()),
        ..npm(name, version)
    }
}

/// Records an artefact holding each component at its path, and returns its digest.
async fn artefact(pool: &PgPool, placed: &[(&Component, &str)]) -> Digest {
    let artefact = digest();
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: placed
            .iter()
            .map(|(component, path)| Occurrence {
                component: (*component).clone(),
                path: (*path).to_owned(),
                layer: digest(),
            })
            .collect(),
    };
    PostgresCompositionRecords::new(pool.clone())
        .record(
            "library/app",
            crate::support::IMAGE_MANIFEST,
            &artefact,
            &composition,
            None,
        )
        .await
        .expect("the composition is recorded");
    artefact
}

const EVERY: u32 = 1000;

async fn containing(pool: &PgPool, purl: &str) -> Vec<Placement> {
    page(pool, purl, None, EVERY).await
}

async fn page(pool: &PgPool, purl: &str, after: Option<&Placement>, limit: u32) -> Vec<Placement> {
    PostgresLineage::new(pool.clone())
        .containing(purl, after, limit)
        .await
        .expect("the lineage is readable")
}

fn placed(artefact: &Digest, component: &Component, path: &str) -> Placement {
    Placement {
        artefact: artefact.to_string(),
        component: component.purl(),
        path: path.to_owned(),
    }
}

#[tokio::test]
async fn an_artefact_containing_a_component_is_found_by_its_purl_with_the_path_it_sits_at() {
    let pool = pool().await;
    let rxjs = npm(&unique_package(), "7.8.1");
    let image = artefact(&pool, &[(&rxjs, "app/node_modules/rxjs/package.json")]).await;
    assert_eq!(
        containing(&pool, &rxjs.purl()).await,
        [placed(&image, &rxjs, "app/node_modules/rxjs/package.json")]
    );
}

#[tokio::test]
async fn a_component_at_several_paths_is_reported_at_each_not_merged() {
    let pool = pool().await;
    let tslib = npm(&unique_package(), "2.6.2");
    let image = artefact(
        &pool,
        &[
            (&tslib, "app/node_modules/tslib/package.json"),
            (
                &tslib,
                "app/node_modules/rxjs/node_modules/tslib/package.json",
            ),
        ],
    )
    .await;
    assert_eq!(
        containing(&pool, &tslib.purl()).await,
        [
            placed(
                &image,
                &tslib,
                "app/node_modules/rxjs/node_modules/tslib/package.json"
            ),
            placed(&image, &tslib, "app/node_modules/tslib/package.json"),
        ]
    );
}

#[tokio::test]
async fn a_component_lookup_leaves_out_the_packages_other_versions() {
    let pool = pool().await;
    let name = unique_package();
    let wanted = npm(&name, "7.8.1");
    let image = artefact(&pool, &[(&wanted, "a/package.json")]).await;
    artefact(&pool, &[(&npm(&name, "7.8.0"), "b/package.json")]).await;
    assert_eq!(
        containing(&pool, &wanted.purl()).await,
        [placed(&image, &wanted, "a/package.json")]
    );
}

#[tokio::test]
async fn a_package_without_a_version_finds_every_version_it_was_found_at() {
    let pool = pool().await;
    let name = unique_package();
    let older = npm(&name, "7.8.0");
    let newer = npm(&name, "7.8.1");
    let first = artefact(&pool, &[(&older, "a/package.json")]).await;
    let second = artefact(&pool, &[(&newer, "b/package.json")]).await;
    let mut expected = vec![
        placed(&first, &older, "a/package.json"),
        placed(&second, &newer, "b/package.json"),
    ];
    expected.sort_by(|left, right| left.artefact.cmp(&right.artefact));
    assert_eq!(
        containing(&pool, &format!("pkg:npm/{name}")).await,
        expected
    );
}

#[tokio::test]
async fn qualifiers_the_purl_leaves_out_do_not_hide_the_component() {
    let pool = pool().await;
    let zlib = deb(&unique_package(), "1.3", "amd64");
    let image = artefact(&pool, &[(&zlib, "var/lib/dpkg/status")]).await;
    assert_eq!(
        containing(&pool, &format!("pkg:deb/debian/{}@1.3", zlib.name)).await,
        [placed(&image, &zlib, "var/lib/dpkg/status")]
    );
}

#[tokio::test]
async fn a_component_no_artefact_contains_finds_nothing() {
    let pool = pool().await;
    let purl = format!("pkg:npm/{}@1.0.0", unique_package());
    assert_eq!(containing(&pool, &purl).await, []);
}

#[tokio::test]
async fn a_lookup_by_something_that_is_not_a_purl_is_refused() {
    let pool = pool().await;
    let refused = PostgresLineage::new(pool)
        .containing("rxjs@7.8.1", None, EVERY)
        .await;
    assert!(matches!(refused, Err(LineageError::NotAPurl(_))));
}

#[tokio::test]
async fn a_page_holds_at_most_its_limit_of_placements() {
    let pool = pool().await;
    let tslib = npm(&unique_package(), "2.6.2");
    artefact(
        &pool,
        &[(&tslib, "a/package.json"), (&tslib, "b/package.json")],
    )
    .await;
    assert_eq!(page(&pool, &tslib.purl(), None, 1).await.len(), 1);
}

#[tokio::test]
async fn a_page_continues_after_the_placement_it_follows() {
    let pool = pool().await;
    let tslib = npm(&unique_package(), "2.6.2");
    let image = artefact(
        &pool,
        &[(&tslib, "a/package.json"), (&tslib, "b/package.json")],
    )
    .await;
    let first = placed(&image, &tslib, "a/package.json");
    assert_eq!(
        page(&pool, &tslib.purl(), Some(&first), EVERY).await,
        [placed(&image, &tslib, "b/package.json")]
    );
}
