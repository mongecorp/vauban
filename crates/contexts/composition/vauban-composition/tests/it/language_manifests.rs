//! An image's application dependencies: npm packages under `node_modules` and Maven artefacts
//! inside jars, each reported at every path it appears.

use crate::support;

use std::sync::Arc;

use support::{DPKG_STATUS, Entry, MemoryStore, jar, layer, pom_properties};
use vauban_composition::application::port::ExtractComposition;
use vauban_composition::contract::{CompositionQuality, Limit, PartialReason, UnknownReason};
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

const EXPRESS: &[u8] = br#"{"name":"express","version":"4.18.2","license":"MIT"}"#;
const ONE_PACKAGE: &[u8] = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";

async fn composition_of(layers: &[Vec<u8>], limits: TraversalLimits) -> Composition {
    let (store, digests) = MemoryStore::of(layers);
    let traversal = StoredLayerTraversal::new(Arc::new(store), limits);
    Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&digests)
        .await
        .expect("the layers are in the store")
}

async fn composition_of_image(entries: &[Entry<'_>]) -> Composition {
    composition_of(&[layer(entries)], TraversalLimits::default()).await
}

fn found(composition: &Composition) -> Vec<(String, &str)> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| (occurrence.component.purl(), occurrence.path.as_str()))
        .collect()
}

fn partial(path: &str, detail: &str) -> CompositionQuality {
    CompositionQuality::Partial {
        reasons: vec![PartialReason {
            path: path.to_owned(),
            detail: detail.to_owned(),
        }],
    }
}

#[tokio::test]
async fn an_installed_npm_package_is_a_component_at_its_package_json() {
    let path = "app/node_modules/express/package.json";
    let composition = composition_of_image(&[Entry::File(path, EXPRESS)]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(
        found(&composition),
        [("pkg:npm/express@4.18.2".to_owned(), path)]
    );
}

#[tokio::test]
async fn a_scoped_npm_package_is_named_by_its_scope() {
    let path = "app/node_modules/@babel/core/package.json";
    let manifest = br#"{"name":"@babel/core","version":"7.24.0"}"#;
    let composition = composition_of_image(&[Entry::File(path, manifest)]).await;
    assert_eq!(
        found(&composition),
        [("pkg:npm/%40babel/core@7.24.0".to_owned(), path)]
    );
}

#[tokio::test]
async fn a_package_installed_at_two_paths_is_reported_once_per_path() {
    let nested = "app/node_modules/a/node_modules/express/package.json";
    let top = "app/node_modules/express/package.json";
    let composition =
        composition_of_image(&[Entry::File(top, EXPRESS), Entry::File(nested, EXPRESS)]).await;
    assert_eq!(
        found(&composition),
        [
            ("pkg:npm/express@4.18.2".to_owned(), nested),
            ("pkg:npm/express@4.18.2".to_owned(), top),
        ]
    );
}

#[tokio::test]
async fn an_applications_own_package_json_is_not_an_installed_package() {
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app/package.json", br#"{"name":"shop","version":"1.0.0"}"#),
    ])
    .await;
    assert_eq!(composition.occurrences.len(), 1);
}

#[tokio::test]
async fn an_unreadable_package_json_makes_the_composition_partial_naming_it() {
    let path = "app/node_modules/broken/package.json";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File(path, b"{ not json"),
    ])
    .await;
    assert_eq!(composition.quality, partial(path, "not a package.json"));
}

#[tokio::test]
async fn a_package_json_without_a_version_is_named_in_a_partial_composition() {
    let path = "app/node_modules/nameless/package.json";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File(path, br#"{"name":"nameless"}"#),
    ])
    .await;
    assert_eq!(
        composition.quality,
        partial(
            path,
            "a package.json without a name and version is not identified"
        )
    );
}

#[tokio::test]
async fn a_jar_is_identified_by_its_maven_coordinates() {
    let properties = pom_properties("org.apache.commons", "commons-lang3", "3.12.0");
    let library = jar(&[(
        "META-INF/maven/org.apache.commons/commons-lang3/pom.properties",
        properties.as_bytes(),
    )]);
    let composition = composition_of_image(&[Entry::File("app/lib/lang.jar", &library)]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(
        found(&composition),
        [(
            "pkg:maven/org.apache.commons/commons-lang3@3.12.0".to_owned(),
            "app/lib/lang.jar"
        )]
    );
}

#[tokio::test]
async fn a_shaded_jar_reports_every_artefact_it_carries() {
    let shop = pom_properties("com.acme", "shop", "2.0.0");
    let gson = pom_properties("com.google.code.gson", "gson", "2.10.1");
    let shaded = jar(&[
        (
            "META-INF/maven/com.acme/shop/pom.properties",
            shop.as_bytes(),
        ),
        (
            "META-INF/maven/com.google.code.gson/gson/pom.properties",
            gson.as_bytes(),
        ),
    ]);
    let composition = composition_of_image(&[Entry::File("app.jar", &shaded)]).await;
    assert_eq!(
        found(&composition),
        [
            ("pkg:maven/com.acme/shop@2.0.0".to_owned(), "app.jar"),
            (
                "pkg:maven/com.google.code.gson/gson@2.10.1".to_owned(),
                "app.jar"
            ),
        ]
    );
}

#[tokio::test]
async fn a_jar_nested_in_a_fat_jar_is_reported_at_its_nested_path() {
    let gson = pom_properties("com.google.code.gson", "gson", "2.10.1");
    let library = jar(&[(
        "META-INF/maven/com.google.code.gson/gson/pom.properties",
        gson.as_bytes(),
    )]);
    let shop = pom_properties("com.acme", "shop", "2.0.0");
    let fat = jar(&[
        (
            "META-INF/maven/com.acme/shop/pom.properties",
            shop.as_bytes(),
        ),
        ("BOOT-INF/lib/gson-2.10.1.jar", &library),
    ]);
    let composition = composition_of_image(&[Entry::File("app.jar", &fat)]).await;
    assert_eq!(
        found(&composition),
        [
            ("pkg:maven/com.acme/shop@2.0.0".to_owned(), "app.jar"),
            (
                "pkg:maven/com.google.code.gson/gson@2.10.1".to_owned(),
                "app.jar!/BOOT-INF/lib/gson-2.10.1.jar"
            ),
        ]
    );
}

#[tokio::test]
async fn a_jar_a_war_packs_is_reported_at_its_nested_path() {
    let gson = pom_properties("com.google.code.gson", "gson", "2.10.1");
    let library = jar(&[(
        "META-INF/maven/com.google.code.gson/gson/pom.properties",
        gson.as_bytes(),
    )]);
    let shop = pom_properties("com.acme", "shop", "2.0.0");
    let web_application = jar(&[
        (
            "META-INF/maven/com.acme/shop/pom.properties",
            shop.as_bytes(),
        ),
        ("WEB-INF/lib/gson-2.10.1.jar", &library),
    ]);
    let composition = composition_of_image(&[Entry::File(
        "usr/local/tomcat/webapps/shop.war",
        &web_application,
    )])
    .await;
    assert_eq!(
        found(&composition),
        [
            (
                "pkg:maven/com.acme/shop@2.0.0".to_owned(),
                "usr/local/tomcat/webapps/shop.war"
            ),
            (
                "pkg:maven/com.google.code.gson/gson@2.10.1".to_owned(),
                "usr/local/tomcat/webapps/shop.war!/WEB-INF/lib/gson-2.10.1.jar"
            ),
        ]
    );
}

#[tokio::test]
async fn a_jar_an_android_archive_packs_is_reported_at_its_nested_path() {
    let okio = pom_properties("com.squareup.okio", "okio", "3.6.0");
    let library = jar(&[(
        "META-INF/maven/com.squareup.okio/okio/pom.properties",
        okio.as_bytes(),
    )]);
    let android_archive = jar(&[
        (
            "AndroidManifest.xml",
            b"<manifest package=\"com.acme.ui\"/>",
        ),
        ("libs/okio-3.6.0.jar", &library),
    ]);
    let composition =
        composition_of_image(&[Entry::File("app/libs/ui-1.0.aar", &android_archive)]).await;
    assert_eq!(
        found(&composition),
        [(
            "pkg:maven/com.squareup.okio/okio@3.6.0".to_owned(),
            "app/libs/ui-1.0.aar!/libs/okio-3.6.0.jar"
        )]
    );
}

#[tokio::test]
async fn a_jar_without_maven_coordinates_is_named_in_a_partial_composition() {
    let anonymous = jar(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")]);
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", &anonymous),
    ])
    .await;
    assert_eq!(
        composition.quality,
        partial(
            "app.jar",
            "a jar without Maven coordinates is not identified"
        )
    );
}

const SHOP_MANIFEST: &[u8] = b"Manifest-Version: 1.0\r\nImplementation-Vendor-Id: com.acme\r\n\
Implementation-Title: shop\r\nImplementation-Version: 2.0.0\r\n\r\n";

#[tokio::test]
async fn a_jar_whose_manifest_states_its_coordinates_is_identified_by_them() {
    let library = jar(&[("META-INF/MANIFEST.MF", SHOP_MANIFEST)]);
    let composition = composition_of_image(&[Entry::File("app.jar", &library)]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(
        found(&composition),
        [("pkg:maven/com.acme/shop@2.0.0".to_owned(), "app.jar")]
    );
}

#[tokio::test]
async fn a_jar_carrying_pom_properties_and_a_manifest_is_identified_by_its_pom_properties_alone() {
    let gson = pom_properties("com.google.code.gson", "gson", "2.10.1");
    let library = jar(&[
        ("META-INF/MANIFEST.MF", SHOP_MANIFEST),
        (
            "META-INF/maven/com.google.code.gson/gson/pom.properties",
            gson.as_bytes(),
        ),
    ]);
    let composition = composition_of_image(&[Entry::File("app.jar", &library)]).await;
    assert_eq!(
        found(&composition),
        [(
            "pkg:maven/com.google.code.gson/gson@2.10.1".to_owned(),
            "app.jar"
        )]
    );
}

#[tokio::test]
async fn a_jar_whose_manifest_title_is_not_an_artifact_id_is_named_in_a_partial_composition() {
    let library = jar(&[(
        "META-INF/MANIFEST.MF",
        b"Implementation-Vendor-Id: com.acme\nImplementation-Title: Acme Shop\n\
Implementation-Version: 2.0.0\n",
    )]);
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", &library),
    ])
    .await;
    assert_eq!(
        composition.quality,
        partial(
            "app.jar",
            "a jar without Maven coordinates is not identified"
        )
    );
}

#[tokio::test]
async fn a_corrupt_jar_makes_the_composition_partial_never_a_crash() {
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", b"PK\x03\x04 truncated"),
    ])
    .await;
    assert_eq!(
        composition.quality,
        partial("app.jar", "not a readable jar")
    );
}

#[tokio::test]
async fn a_jar_larger_than_the_limit_is_named_in_a_partial_composition() {
    let properties = pom_properties("com.acme", "shop", "2.0.0");
    let padding = vec![7u8; 2 << 20];
    let large = jar(&[
        (
            "META-INF/maven/com.acme/shop/pom.properties",
            properties.as_bytes(),
        ),
        ("padding.bin", &padding),
    ]);
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let stored = jar_stored_uncompressed(&large);
    let layers = [layer(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", &stored),
    ])];
    let composition = composition_of(&layers, limits).await;
    assert_eq!(
        composition.quality,
        partial(
            "app.jar",
            "a jar larger than the Java archive size limit is not read"
        )
    );
}

#[tokio::test]
async fn a_jar_inside_a_jar_is_read_under_the_java_archive_limit() {
    let nested = vec![0u8; (129 << 20) as usize];
    let library = jar(&[("lib/large.jar", &nested)]);
    let layers = [layer(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", &library),
    ])];

    let composition = composition_of(&layers, TraversalLimits::default()).await;

    assert_eq!(
        composition.quality,
        partial(
            "app.jar",
            "an entry inflates past the Java archive size limit"
        )
    );
}

#[tokio::test]
async fn the_rest_of_an_image_is_read_past_a_jar_larger_than_the_limit() {
    let large = jar_stored_uncompressed(&jar(&[]));
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[
        Entry::File("app.jar", &large),
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
    ])];

    let composition = composition_of(&layers, limits).await;

    assert_eq!(found(&composition).len(), 1);
}

#[tokio::test]
async fn the_next_image_is_composed_after_one_whose_jar_is_larger_than_the_limit() {
    let large = jar_stored_uncompressed(&jar(&[]));
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let (store, digests) = MemoryStore::of(&[
        layer(&[Entry::File("app.jar", &large)]),
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
    ]);
    let extractor = Extractor::new(
        StoredLayerTraversal::new(Arc::new(store), limits),
        TemporaryRpmSqlite::default(),
    );
    extractor
        .extract(&digests[..1])
        .await
        .expect("the first image's layers are in the store");

    let next = extractor
        .extract(&digests[1..])
        .await
        .expect("the next image's layers are in the store");

    assert_eq!(next.quality, CompositionQuality::Complete);
}

/// Pads a jar past a size without making it compressible.
fn jar_stored_uncompressed(jar: &[u8]) -> Vec<u8> {
    let mut padded = jar.to_vec();
    padded.extend((0..(2u32 << 20)).map(|index| (index.wrapping_mul(2_654_435_761) >> 24) as u8));
    padded
}

#[tokio::test]
async fn a_jar_entry_that_inflates_past_the_limit_is_named_in_a_partial_composition() {
    let bomb = vec![0u8; 4 << 20];
    let library = jar(&[("META-INF/maven/com.acme/shop/pom.properties", &bomb)]);
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
        Entry::File("app.jar", &library),
    ])];
    let composition = composition_of(&layers, limits).await;
    assert_eq!(
        composition.quality,
        partial(
            "app.jar",
            "an entry inflates past the Java archive size limit"
        )
    );
}

#[tokio::test]
async fn an_image_with_only_installed_npm_packages_is_complete() {
    let composition = composition_of_image(&[Entry::File(
        "usr/lib/node_modules/npm/package.json",
        br#"{"name":"npm","version":"10.5.0"}"#,
    )])
    .await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
}

#[tokio::test]
async fn node_modules_whited_out_by_an_upper_layer_contribute_nothing() {
    let layers = [
        layer(&[
            Entry::File(DPKG_STATUS, ONE_PACKAGE),
            Entry::File("app/node_modules/express/package.json", EXPRESS),
        ]),
        layer(&[Entry::File("app/.wh.node_modules", b"")]),
    ];
    let composition = composition_of(&layers, TraversalLimits::default()).await;
    assert_eq!(composition.occurrences.len(), 1);
}

#[tokio::test]
async fn an_npm_manifest_larger_than_is_read_is_named_in_a_partial_composition() {
    let mut manifest = br#"{"name":"express","version":"4.18.2"}"#.to_vec();
    manifest.resize(5 << 20, b' ');
    let path = "app/node_modules/express/package.json";
    let composition = composition_of_image(&[Entry::File(path, &manifest)]).await;
    assert_eq!(
        composition.quality,
        partial(path, "a package.json larger than is read")
    );
}

#[tokio::test]
async fn a_deployed_jar_that_names_more_than_a_composition_holds_is_unknown() {
    let properties = pom_properties("com.acme", "shop", &"9".repeat(100 << 10));
    let paths: Vec<String> = (0..1_500)
        .map(|index| format!("META-INF/maven/com.acme/{index}/pom.properties"))
        .collect();
    let entries: Vec<(&str, &[u8])> = paths
        .iter()
        .map(|path| (path.as_str(), properties.as_bytes()))
        .collect();
    let (store, digests) = MemoryStore::of(&[jar(&entries)]);
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    let composition = Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract_java_archive(&digests[0])
        .await
        .expect("the jar is in the store");
    assert_eq!(
        composition.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::LimitCrossed {
                layer: digests[0].to_string(),
                limit: Limit::CompositionBytes,
            }
        }
    );
}
