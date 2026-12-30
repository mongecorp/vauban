//! Composition reacts to `artefact.ingested`: it records what the image contains, how much of it
//! that accounts for, bumps the artefact's facts version, and publishes the outcome — once, however
//! often the outbox delivers.

use crate::support;
use time::{Duration, OffsetDateTime};

use std::sync::Arc;

use serde_json::Value;
use sqlx::PgPool;
use support::{
    DPKG_STATUS, Entry, Held, IMAGE_INDEX, IMAGE_MANIFEST, MemoryStore, NO_ROOT_FILESYSTEM,
    image_manifest, jar, layer, manifest_with_config, position_digest,
};
use vauban_composition::application::port::{
    CompositionRecords, ExtractComposition, LearntComposability,
};
use vauban_composition::contract::{
    ArtefactCompositions, COMPONENTS_EXTRACTED, COMPOSITION_RECORDED, COMPOSITION_UNDETERMINED,
    CompositionActivity, CompositionProgress, CompositionQuality, FactsVersions, Licence, Limit,
    PartialReason, UnknownReason,
};
use vauban_composition::domain::{Composer, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{
    ArtefactHeldAsHandler, ArtefactIngestedHandler, PostgresCompositionRecords,
    StoredImageManifests, StoredLayerTraversal, TemporaryRpmSqlite,
};
use vauban_outbox::Handler;
use vauban_registry::contract::{
    ArtefactHeldAs, ArtefactIngested, CARGO_CRATE, HeldAs, MAVEN_JAR, NPM_TARBALL,
};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const ONE_PACKAGE: &[u8] =
    b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.3\n";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Pushed {
    store: Arc<MemoryStore>,
    payload: Value,
    digest: String,
}

fn pushed_image(layers: &[Vec<u8>]) -> Pushed {
    let (store, layer_digests) = MemoryStore::of(layers);
    let digest = store.hold_manifest(image_manifest(&layer_digests));
    ingested(store, digest.to_string(), IMAGE_MANIFEST)
}

/// An npm tarball of `left-pad@1.0.0` bundling `pad-core@1.2.0`, as npm packs it.
fn published_tarball() -> Pushed {
    let tarball = layer(&[
        Entry::File(
            "package/package.json",
            br#"{"name":"left-pad","version":"1.0.0","bundleDependencies":["pad-core"]}"#,
        ),
        Entry::File(
            "package/node_modules/pad-core/package.json",
            br#"{"name":"pad-core","version":"1.2.0"}"#,
        ),
        Entry::File("package/index.js", b"module.exports = pad;"),
    ]);
    let store = MemoryStore::default();
    let digest = store.hold_manifest(tarball);
    ingested(store, digest.to_string(), NPM_TARBALL)
}

/// A tarball of this spec's own holding `files`, ingested as `left-pad@1.0.0`.
fn tarball_held_as_left_pad(files: &[(&str, &str)]) -> Pushed {
    let marker = format!("// {}", uuid::Uuid::now_v7());
    let mut entries: Vec<Entry> = files
        .iter()
        .map(|(path, contents)| Entry::File(path, contents.as_bytes()))
        .collect();
    entries.push(Entry::File("package/marker.js", marker.as_bytes()));
    let store = MemoryStore::default();
    let digest = store.hold_manifest(layer(&entries));
    held_as(store, digest.to_string(), "left-pad")
}

fn held_as(store: MemoryStore, digest: String, package: &str) -> Pushed {
    let payload = serde_json::to_value(ArtefactIngested {
        repository: "npm/team".to_owned(),
        digest: digest.clone(),
        media_type: NPM_TARBALL.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: Some(HeldAs::npm(package, "1.0.0")),
    })
    .expect("a serialisable event");
    Pushed {
        store: Arc::new(store),
        payload,
        digest,
    }
}

/// The same bytes, ingested again as `package@1.0.0`.
fn again_as(pushed: &Pushed, package: &str) -> Pushed {
    let mut payload = pushed.payload.clone();
    payload["held_as"] = serde_json::to_value(HeldAs::npm(package, "1.0.0")).expect("a value");
    Pushed {
        store: pushed.store.clone(),
        payload,
        digest: pushed.digest.clone(),
    }
}

async fn found(pool: &PgPool, digest: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = compositions(pool)
        .occurrences(digest)
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|occurrence| (occurrence.component.purl, occurrence.path))
        .collect();
    found.sort();
    found
}

/// A jar deployed to a Maven repository as its release's main jar.
fn deployed_jar(bytes: Vec<u8>) -> Pushed {
    let store = MemoryStore::default();
    let digest = store.hold_manifest(bytes);
    ingested(store, digest.to_string(), MAVEN_JAR)
}

fn identified_jar() -> Vec<u8> {
    jar(&[(
        "META-INF/maven/com.acme/app/pom.properties",
        b"groupId=com.acme\nartifactId=app\nversion=1.0\n",
    )])
}

fn ingested(store: MemoryStore, digest: String, media_type: &str) -> Pushed {
    let payload = serde_json::to_value(ArtefactIngested {
        repository: "library/debian".to_owned(),
        digest: digest.clone(),
        media_type: media_type.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    Pushed {
        store: Arc::new(store),
        payload,
        digest,
    }
}

fn handler(store: Arc<MemoryStore>, pool: PgPool) -> impl Handler {
    handler_within(store, pool, TraversalLimits::default())
}

fn handler_within(store: Arc<MemoryStore>, pool: PgPool, limits: TraversalLimits) -> impl Handler {
    composing(store, pool, limits, Held::As(IMAGE_MANIFEST))
}

/// The handler, with `held` answering which repositories still hold each artefact.
fn holding(store: Arc<MemoryStore>, pool: PgPool, held: Held) -> impl Handler {
    composing(store, pool, TraversalLimits::default(), held)
}

fn composing(
    store: Arc<MemoryStore>,
    pool: PgPool,
    limits: TraversalLimits,
    held: Held,
) -> impl Handler {
    let traversal = StoredLayerTraversal::new(store.clone(), limits);
    let extractor = Extractor::new(traversal, TemporaryRpmSqlite::default());
    let composer = Composer::new(
        StoredImageManifests::new(store),
        extractor,
        PostgresCompositionRecords::new(pool),
        held,
    );
    ArtefactIngestedHandler::new(composer)
}

async fn deliver(pushed: &Pushed, pool: &PgPool) {
    handler(pushed.store.clone(), pool.clone())
        .handle(&pushed.payload)
        .await
        .expect("the delivery is handled");
}

async fn published(pool: &PgPool, topic: &str, digest: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM outbox WHERE topic = $1 AND payload->>'digest' = $2")
        .bind(topic)
        .bind(digest)
        .fetch_all(pool)
        .await
        .expect("the outbox is readable")
}

fn compositions(pool: &PgPool) -> PostgresCompositionRecords {
    PostgresCompositionRecords::new(pool.clone())
}

#[tokio::test]
async fn an_ingested_image_has_its_components_recorded_with_purl_path_and_layer() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    let occurrences = compositions(&pool)
        .occurrences(&pushed.digest)
        .await
        .expect("the read model is readable");
    let found: Vec<(&str, &str, &str)> = occurrences
        .iter()
        .map(|occurrence| {
            (
                occurrence.component.purl.as_str(),
                occurrence.path.as_str(),
                occurrence.layer.as_str(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [(
            "pkg:deb/zlib1g@1.3?arch=amd64",
            DPKG_STATUS,
            position_digest(0).to_string().as_str()
        )]
    );
}

#[tokio::test]
async fn an_ingested_image_has_its_composition_quality_recorded() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Complete)
    );
}

#[tokio::test]
async fn an_image_without_a_package_database_is_recorded_unknown_with_that_reason() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File("hello", b"\x7fELF")])]);
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase
        })
    );
}

#[tokio::test]
async fn an_image_whose_manifest_cannot_be_read_is_recorded_unknown_with_that_reason() {
    let pool = pool().await;
    let (store, _) = MemoryStore::of(&[]);
    let digest = store.hold_manifest(br#"{"schemaVersion":2,"config":{}}"#.to_vec());
    let pushed = ingested(store, digest.to_string(), IMAGE_MANIFEST);
    deliver(&pushed, &pool).await;
    assert!(matches!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Unknown {
            reason: UnknownReason::UnreadableManifest { .. }
        })
    ));
}

#[tokio::test]
async fn recording_a_composition_bumps_the_artefact_facts_version() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .facts_version(&pushed.digest)
            .await
            .expect("readable"),
        1
    );
}

#[tokio::test]
async fn reads_many_artefacts_facts_versions_at_once_in_the_order_asked() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    let never_recorded = format!("sha256:{}", "0".repeat(64));

    let versions = compositions(&pool)
        .facts_versions(&[never_recorded, pushed.digest.clone()])
        .await
        .expect("readable");

    assert_eq!(versions, [0, 1]);
}

#[tokio::test]
async fn replaying_the_delivery_changes_nothing() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    deliver(&pushed, &pool).await;
    let records = compositions(&pool);
    assert_eq!(
        records
            .facts_version(&pushed.digest)
            .await
            .expect("readable"),
        1
    );
    assert_eq!(
        records
            .occurrences(&pushed.digest)
            .await
            .expect("readable")
            .len(),
        1
    );
    assert_eq!(
        published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn a_complete_composition_publishes_components_extracted_with_its_facts_version() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    let events = published(&pool, COMPONENTS_EXTRACTED, &pushed.digest).await;
    assert_eq!(
        events,
        [serde_json::json!({
            "repository": "library/debian",
            "digest": pushed.digest,
            "facts_version": 1,
        })]
    );
    assert!(
        published(&pool, COMPOSITION_UNDETERMINED, &pushed.digest)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn an_unknown_composition_publishes_composition_undetermined_with_its_reason() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File("hello", b"\x7fELF")])]);
    deliver(&pushed, &pool).await;
    let events = published(&pool, COMPOSITION_UNDETERMINED, &pushed.digest).await;
    assert_eq!(
        events,
        [serde_json::json!({
            "repository": "library/debian",
            "digest": pushed.digest,
            "facts_version": 1,
            "quality": {"quality": "unknown", "reason": {"reason": "no_package_database"}},
        })]
    );
    assert!(
        published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_recorded_component_keeps_the_source_package_it_was_built_from() {
    let pool = pool().await;
    let status =
        b"Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1\n";
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, status)])]);
    deliver(&pushed, &pool).await;
    let occurrences = PostgresCompositionRecords::new(pool)
        .occurrences(&pushed.digest)
        .await
        .expect("the read model is readable");
    assert_eq!(occurrences[0].component.source.as_deref(), Some("openssl"));
}

#[tokio::test]
async fn a_component_recorded_without_its_source_gains_it_when_seen_again_with_one() {
    let pool = pool().await;
    let version = uuid::Uuid::now_v7().simple().to_string();
    let without = format!("Package: libssl3\nStatus: install ok installed\nVersion: {version}\n");
    let with = format!("{without}Source: openssl\n");
    let earlier = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, without.as_bytes())])]);
    deliver(&earlier, &pool).await;
    deliver(
        &pushed_image(&[layer(&[Entry::File(DPKG_STATUS, with.as_bytes())])]),
        &pool,
    )
    .await;
    let occurrences = PostgresCompositionRecords::new(pool)
        .occurrences(&earlier.digest)
        .await
        .expect("the read model is readable");
    assert_eq!(occurrences[0].component.source.as_deref(), Some("openssl"));
}

#[tokio::test]
async fn a_complete_composition_publishes_composition_recorded() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    assert_eq!(
        published(&pool, COMPOSITION_RECORDED, &pushed.digest).await,
        [serde_json::json!({
            "repository": "library/debian",
            "digest": pushed.digest,
            "facts_version": 1,
            "media_type": IMAGE_MANIFEST,
        })]
    );
}

#[tokio::test]
async fn an_unknown_composition_publishes_composition_recorded_too() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File("hello", b"\x7fELF")])]);
    deliver(&pushed, &pool).await;
    assert_eq!(
        published(&pool, COMPOSITION_RECORDED, &pushed.digest)
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn an_image_index_is_not_composed_itself() {
    let pool = pool().await;
    let store = MemoryStore::default();
    let digest = store.hold_manifest(br#"{"schemaVersion":2,"manifests":[]}"#.to_vec());
    let pushed = ingested(store, digest.to_string(), IMAGE_INDEX);
    deliver(&pushed, &pool).await;
    let records = compositions(&pool);
    assert_eq!(
        records.quality(&pushed.digest).await.expect("readable"),
        None
    );
    assert_eq!(
        records
            .facts_version(&pushed.digest)
            .await
            .expect("readable"),
        0
    );
}

#[tokio::test]
async fn an_image_has_its_components_recorded_whatever_its_config_declares() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    let config = store.hold_manifest(
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#
            .to_vec(),
    );
    let image = manifest_with_config("application/vnd.example.settings+json", &config, &layers);
    let digest = store.hold_manifest(image);
    let pushed = ingested(store, digest.to_string(), IMAGE_MANIFEST);
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Complete)
    );
}

#[tokio::test]
async fn an_artefact_that_is_not_an_image_is_not_composed() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[b"{\"bomFormat\":\"CycloneDX\"}".to_vec()]);
    let config = store.hold_manifest(NO_ROOT_FILESYSTEM.to_vec());
    let sbom = manifest_with_config("application/vnd.cyclonedx+json", &config, &layers);
    let digest = store.hold_manifest(sbom);
    let pushed = ingested(store, digest.to_string(), IMAGE_MANIFEST);
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        None
    );
}

#[tokio::test]
async fn an_artefact_that_is_not_an_image_is_learnt_to_be_composed_by_nothing() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[b"{\"bomFormat\":\"CycloneDX\"}".to_vec()]);
    let config = store.hold_manifest(NO_ROOT_FILESYSTEM.to_vec());
    let sbom = manifest_with_config("application/vnd.cyclonedx+json", &config, &layers);
    let digest = store.hold_manifest(sbom);
    let pushed = ingested(store, digest.to_string(), IMAGE_MANIFEST);
    deliver(&pushed, &pool).await;
    let learnt = compositions(&pool)
        .is_composable(&digest, IMAGE_MANIFEST)
        .await;
    assert_eq!(learnt.expect("readable"), Some(false));
}

#[tokio::test]
async fn an_ingested_image_is_learnt_to_be_composed() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    deliver(&pushed, &pool).await;
    let digest = pushed.digest.parse().expect("a well-formed digest");
    let learnt = compositions(&pool)
        .is_composable(&digest, IMAGE_MANIFEST)
        .await;
    assert_eq!(learnt.expect("readable"), Some(true));
}

#[tokio::test]
async fn a_layer_missing_from_the_store_fails_the_delivery_and_records_nothing() {
    let pool = pool().await;
    let store = MemoryStore::default();
    let digest = store.hold_manifest(image_manifest(&[position_digest(5)]));
    let pushed = ingested(store, digest.to_string(), IMAGE_MANIFEST);
    let handled = handler(pushed.store.clone(), pool.clone())
        .handle(&pushed.payload)
        .await;
    assert!(handled.is_err());
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        None
    );
}

#[tokio::test]
async fn two_deliveries_that_race_record_the_composition_once() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    let digest = store.hold_manifest(image_manifest(&layers));
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    let composition = Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&layers)
        .await
        .expect("the layers are in the store");
    let records = compositions(&pool);
    for _ in 0..2 {
        records
            .record(
                "library/debian",
                crate::support::IMAGE_MANIFEST,
                &digest,
                &composition,
                None,
            )
            .await
            .expect("the records are writable");
    }
    assert_eq!(
        records
            .facts_version(&digest.to_string())
            .await
            .expect("readable"),
        1
    );
    assert_eq!(
        published(&pool, COMPONENTS_EXTRACTED, &digest.to_string())
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn a_composition_recorded_after_another_fact_bumps_the_facts_version_past_it() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    sqlx::query("INSERT INTO artefact_facts (digest, facts_version) VALUES ($1, 3)")
        .bind(&pushed.digest)
        .execute(&pool)
        .await
        .expect("a provenance fact is recorded first");
    deliver(&pushed, &pool).await;
    assert_eq!(
        compositions(&pool)
            .facts_version(&pushed.digest)
            .await
            .expect("readable"),
        4
    );
}

#[tokio::test]
async fn a_component_first_recorded_undetermined_takes_the_licence_a_later_artefact_declares() {
    let pool = pool().await;
    let package = format!("zlib-{}", uuid::Uuid::now_v7().simple());
    let undeclared = format!("P:{package}\nV:1.3.1-r2\n");
    let declared = format!("P:{package}\nV:1.3.1-r2\nL:Zlib\n");
    let first = pushed_image(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        undeclared.as_bytes(),
    )])]);
    let later = pushed_image(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        declared.as_bytes(),
    )])]);
    deliver(&first, &pool).await;
    deliver(&later, &pool).await;
    let occurrences = compositions(&pool)
        .occurrences(&first.digest)
        .await
        .expect("readable");
    assert_eq!(
        occurrences[0].component.licence,
        Licence::Expression("Zlib".to_owned())
    );
}

#[tokio::test]
async fn once_an_image_has_its_composition_recorded_a_composition_is_recorded() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);

    deliver(&pushed, &pool).await;

    assert!(
        compositions(&pool)
            .has_recorded_composition()
            .await
            .expect("readable")
    );
}

#[tokio::test]
async fn an_image_recorded_undetermined_after_the_moment_is_counted() {
    let pool = pool().await;
    let since = OffsetDateTime::now_utc() - Duration::minutes(1);
    let before = compositions(&pool)
        .undetermined_since(since)
        .await
        .expect("readable");
    let pushed = pushed_image(&[layer(&[Entry::File("hello", b"\x7fELF")])]);

    deliver(&pushed, &pool).await;

    let after = compositions(&pool)
        .undetermined_since(since)
        .await
        .expect("readable");
    assert!(after > before, "{after} after, {before} before");
}

#[tokio::test]
async fn no_undetermined_composition_is_counted_from_a_moment_still_to_come() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File("hello", b"\x7fELF")])]);
    deliver(&pushed, &pool).await;

    let later = OffsetDateTime::now_utc() + Duration::days(1);

    assert_eq!(
        compositions(&pool)
            .undetermined_since(later)
            .await
            .expect("readable"),
        0
    );
}

/// Enqueues `payload` under `topic`, due now.
async fn enqueued(pool: &PgPool, topic: &str, payload: &Value) {
    let mut connection = pool.acquire().await.expect("a connection");
    vauban_outbox::enqueue(&mut connection, topic, payload)
        .await
        .expect("the event is enqueued");
}

#[tokio::test]
async fn a_held_artefact_whose_manifest_is_gone_is_parked_and_later_events_are_delivered() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    let kept = store.hold_manifest(image_manifest(&layers));
    let store = Arc::new(store);
    let gone = ingested(
        MemoryStore::default(),
        position_digest(9).to_string(),
        IMAGE_MANIFEST,
    );
    let later = ingested(MemoryStore::default(), kept.to_string(), IMAGE_MANIFEST);
    let topic = format!("test.{}", uuid::Uuid::now_v7().simple());
    let worker = vauban_outbox::Worker::new(pool.clone(), std::time::Duration::from_secs(30))
        .subscribe(&topic, "composition", handler(store, pool.clone()));
    enqueued(&pool, &topic, &gone.payload).await;
    enqueued(&pool, &topic, &later.payload).await;

    let delivered = [
        worker
            .deliver_next()
            .await
            .expect("the outbox is reachable"),
        worker
            .deliver_next()
            .await
            .expect("the outbox is reachable"),
    ];

    assert_eq!(
        delivered,
        [
            Some(vauban_outbox::Delivered::Parked),
            Some(vauban_outbox::Delivered::Handled)
        ]
    );
}

#[tokio::test]
async fn a_held_artefact_whose_layer_is_gone_is_parked_and_later_events_are_delivered() {
    let pool = pool().await;
    let (store, layers) = MemoryStore::of(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    let kept = store.hold_manifest(image_manifest(&layers));
    let layerless = store.hold_manifest(image_manifest(&[position_digest(11)]));
    let store = Arc::new(store);
    let gone = ingested(
        MemoryStore::default(),
        layerless.to_string(),
        IMAGE_MANIFEST,
    );
    let later = ingested(MemoryStore::default(), kept.to_string(), IMAGE_MANIFEST);
    let topic = format!("test.{}", uuid::Uuid::now_v7().simple());
    let worker = vauban_outbox::Worker::new(pool.clone(), std::time::Duration::from_secs(30))
        .subscribe(&topic, "composition", handler(store, pool.clone()));
    enqueued(&pool, &topic, &gone.payload).await;
    enqueued(&pool, &topic, &later.payload).await;

    let delivered = [
        worker
            .deliver_next()
            .await
            .expect("the outbox is reachable"),
        worker
            .deliver_next()
            .await
            .expect("the outbox is reachable"),
    ];

    assert_eq!(
        delivered,
        [
            Some(vauban_outbox::Delivered::Parked),
            Some(vauban_outbox::Delivered::Handled)
        ]
    );
}

#[tokio::test]
async fn an_artefact_no_repository_holds_any_longer_whose_manifest_is_gone_is_handled() {
    let pool = pool().await;
    let gone = ingested(
        MemoryStore::default(),
        position_digest(13).to_string(),
        IMAGE_MANIFEST,
    );

    let handled = holding(gone.store.clone(), pool.clone(), Held::Nowhere)
        .handle(&gone.payload)
        .await;

    assert!(handled.is_ok());
}

#[tokio::test]
async fn an_artefact_no_repository_holds_any_longer_whose_layer_is_gone_records_nothing() {
    let pool = pool().await;
    let store = MemoryStore::default();
    let digest = store.hold_manifest(image_manifest(&[position_digest(15)]));
    let gone = ingested(store, digest.to_string(), IMAGE_MANIFEST);

    holding(gone.store.clone(), pool.clone(), Held::Nowhere)
        .handle(&gone.payload)
        .await
        .expect("the delivery is handled");

    assert_eq!(
        compositions(&pool)
            .quality(&gone.digest)
            .await
            .expect("readable"),
        None
    );
}

#[tokio::test]
async fn an_artefact_deleted_from_one_repository_and_held_in_another_is_composed() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);

    holding(pushed.store.clone(), pool.clone(), Held::As(IMAGE_MANIFEST))
        .handle(&pushed.payload)
        .await
        .expect("the delivery is handled");

    assert!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable")
            .is_some()
    );
}

#[tokio::test]
async fn an_artefact_pushed_again_after_its_deletion_left_nothing_recorded_is_composed() {
    let pool = pool().await;
    let pushed = pushed_image(&[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]);
    holding(
        Arc::new(MemoryStore::default()),
        pool.clone(),
        Held::Nowhere,
    )
    .handle(&pushed.payload)
    .await
    .expect("the deleted artefact's delivery is handled");

    deliver(&pushed, &pool).await;

    assert!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable")
            .is_some()
    );
}

#[tokio::test]
async fn an_ingested_npm_tarball_has_its_package_and_its_bundled_dependencies_recorded() {
    let pool = pool().await;
    let pushed = published_tarball();

    deliver(&pushed, &pool).await;

    let occurrences = compositions(&pool)
        .occurrences(&pushed.digest)
        .await
        .expect("the read model is readable");
    let mut found: Vec<(&str, &str)> = occurrences
        .iter()
        .map(|occurrence| (occurrence.component.purl.as_str(), occurrence.path.as_str()))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            ("pkg:npm/left-pad@1.0.0", "package/package.json"),
            (
                "pkg:npm/pad-core@1.2.0",
                "package/node_modules/pad-core/package.json"
            ),
        ]
    );
}

#[tokio::test]
async fn an_ingested_npm_tarball_read_whole_is_recorded_complete() {
    let pool = pool().await;
    let pushed = published_tarball();

    deliver(&pushed, &pool).await;

    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Complete)
    );
}

#[tokio::test]
async fn a_tarball_held_as_a_package_has_that_package_recorded_beside_what_it_holds() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[(
        "package/package.json",
        r#"{"name":"right-pad","version":"2.0.0"}"#,
    )]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [
            (
                "pkg:npm/left-pad@1.0.0".to_owned(),
                "left-pad/-/left-pad-1.0.0.tgz".to_owned()
            ),
            (
                "pkg:npm/right-pad@2.0.0".to_owned(),
                "package/package.json".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn a_tarball_naming_the_package_it_is_held_as_has_it_recorded_once() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[(
        "package/package.json",
        r#"{"name":"left-pad","version":"1.0.0"}"#,
    )]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [(
            "pkg:npm/left-pad@1.0.0".to_owned(),
            "package/package.json".to_owned()
        )]
    );
}

#[tokio::test]
async fn a_tarball_naming_no_package_has_the_one_it_is_held_as_recorded_and_matched() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        (
            found(&pool, &pushed.digest).await,
            published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
                .await
                .len()
        ),
        (
            vec![(
                "pkg:npm/left-pad@1.0.0".to_owned(),
                "left-pad/-/left-pad-1.0.0.tgz".to_owned()
            )],
            1
        )
    );
}

#[tokio::test]
async fn bytes_already_composed_held_as_another_package_have_it_recorded_and_matched() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[(
        "package/package.json",
        r#"{"name":"left-pad","version":"1.0.0"}"#,
    )]);
    deliver(&pushed, &pool).await;

    deliver(&again_as(&pushed, "pad-fork"), &pool).await;

    assert_eq!(
        (
            found(&pool, &pushed.digest).await,
            published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
                .await
                .len()
        ),
        (
            vec![
                (
                    "pkg:npm/left-pad@1.0.0".to_owned(),
                    "package/package.json".to_owned()
                ),
                (
                    "pkg:npm/pad-fork@1.0.0".to_owned(),
                    "pad-fork/-/pad-fork-1.0.0.tgz".to_owned()
                ),
            ],
            2
        )
    );
}

#[tokio::test]
async fn ingesting_bytes_as_the_same_package_again_changes_and_publishes_nothing() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[]);
    deliver(&pushed, &pool).await;

    deliver(&pushed, &pool).await;

    assert_eq!(
        (
            compositions(&pool)
                .facts_version(&pushed.digest)
                .await
                .expect("readable"),
            published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
                .await
                .len()
        ),
        (1, 1)
    );
}

#[tokio::test]
async fn bytes_ingested_under_two_names_at_once_are_composed_once_holding_both() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[]);
    let other = again_as(&pushed, "pad-fork");

    tokio::join!(deliver(&pushed, &pool), deliver(&other, &pool));

    assert_eq!(
        (
            found(&pool, &pushed.digest).await,
            published(&pool, COMPOSITION_RECORDED, &pushed.digest)
                .await
                .len()
        ),
        (
            vec![
                (
                    "pkg:npm/left-pad@1.0.0".to_owned(),
                    "left-pad/-/left-pad-1.0.0.tgz".to_owned()
                ),
                (
                    "pkg:npm/pad-fork@1.0.0".to_owned(),
                    "pad-fork/-/pad-fork-1.0.0.tgz".to_owned()
                ),
            ],
            2
        )
    );
}

#[tokio::test]
async fn the_package_bytes_are_held_as_leaves_their_composition_s_quality_as_read() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[]);

    deliver(&pushed, &pool).await;

    let quality = compositions(&pool)
        .quality(&pushed.digest)
        .await
        .expect("readable");
    assert!(
        matches!(quality, Some(CompositionQuality::Unknown { .. })),
        "{quality:?}"
    );
}

#[tokio::test]
async fn a_scoped_package_is_held_under_its_scope_at_the_path_the_registry_serves_it_at() {
    let pool = pool().await;
    let pushed = again_as(&tarball_held_as_left_pad(&[]), "@acme/left-pad");

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [(
            "pkg:npm/%40acme/left-pad@1.0.0".to_owned(),
            "@acme/left-pad/-/left-pad-1.0.0.tgz".to_owned()
        )]
    );
}

/// What `maintain` publishes for bytes held as `package@1.0.0`, delivered once.
async fn held_as_delivered(pushed: &Pushed, pool: &PgPool, package: &str) -> Result<(), String> {
    held_as_delivered_where(pushed, pool, package, Held::As(NPM_TARBALL)).await
}

/// The same, with `held` answering which repositories still hold the bytes.
async fn held_as_delivered_where(
    pushed: &Pushed,
    pool: &PgPool,
    package: &str,
    held: Held,
) -> Result<(), String> {
    let payload = serde_json::to_value(ArtefactHeldAs {
        repository: "npm/team".to_owned(),
        digest: pushed.digest.clone(),
        media_type: NPM_TARBALL.to_owned(),
        held_as: HeldAs::npm(package, "1.0.0"),
    })
    .expect("a serialisable event");
    let traversal = StoredLayerTraversal::new(pushed.store.clone(), TraversalLimits::default());
    let composer = Composer::new(
        StoredImageManifests::new(pushed.store.clone()),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        held,
    );
    ArtefactHeldAsHandler::new(composer)
        .handle(&payload)
        .await
        .map_err(|failure| format!("{failure:?}"))
}

#[tokio::test]
async fn a_name_held_before_its_bytes_are_composed_is_added_once_they_are() {
    let pool = pool().await;
    let unnamed = tarball_held_as_left_pad(&[]);
    let mut pushed = again_as(&unnamed, "left-pad");
    pushed.payload["held_as"] = serde_json::Value::Null;

    let early = held_as_delivered(&pushed, &pool, "left-pad").await;
    deliver(&pushed, &pool).await;
    let retried = held_as_delivered(&pushed, &pool, "left-pad").await;

    assert_eq!(
        (
            early.is_err(),
            retried,
            found(&pool, &pushed.digest).await,
            published(&pool, COMPONENTS_EXTRACTED, &pushed.digest)
                .await
                .len()
        ),
        (
            true,
            Ok(()),
            vec![(
                "pkg:npm/left-pad@1.0.0".to_owned(),
                "left-pad/-/left-pad-1.0.0.tgz".to_owned()
            )],
            1
        )
    );
}

#[tokio::test]
async fn a_name_held_for_bytes_no_repository_holds_any_longer_is_handled() {
    let pool = pool().await;
    let pushed = tarball_held_as_left_pad(&[]);

    let delivered = held_as_delivered_where(&pushed, &pool, "left-pad", Held::Nowhere).await;

    assert_eq!(delivered, Ok(()));
}

#[tokio::test]
async fn a_deployed_jar_has_its_coordinates_recorded_at_its_own_digest() {
    let pool = pool().await;
    let pushed = deployed_jar(identified_jar());

    deliver(&pushed, &pool).await;

    let occurrences = compositions(&pool)
        .occurrences(&pushed.digest)
        .await
        .expect("the read model is readable");
    let found: Vec<(&str, &str)> = occurrences
        .iter()
        .map(|occurrence| (occurrence.component.purl.as_str(), occurrence.path.as_str()))
        .collect();
    assert_eq!(
        found,
        [("pkg:maven/com.acme/app@1.0", pushed.digest.as_str())]
    );
}

#[tokio::test]
async fn a_jar_deployed_at_the_coordinates_it_names_has_them_recorded_once() {
    let pool = pool().await;
    let mut pushed = deployed_jar(identified_jar());
    pushed.payload["held_as"] =
        serde_json::to_value(HeldAs::maven("com.acme", "app", "1.0")).expect("a value");

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [(
            "pkg:maven/com.acme/app@1.0".to_owned(),
            pushed.digest.clone()
        )]
    );
}

#[tokio::test]
async fn a_jar_deployed_at_coordinates_it_does_not_name_has_both_recorded_each_where_it_was_read() {
    let pool = pool().await;
    let mut pushed = deployed_jar(identified_jar());
    pushed.payload["held_as"] =
        serde_json::to_value(HeldAs::maven("com.acme", "other", "1.0")).expect("a value");

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [
            (
                "pkg:maven/com.acme/app@1.0".to_owned(),
                pushed.digest.clone()
            ),
            (
                "pkg:maven/com.acme/other@1.0".to_owned(),
                "com/acme/other/1.0/other-1.0.jar".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn a_deployed_jar_that_names_its_coordinates_is_recorded_complete() {
    let pool = pool().await;
    let pushed = deployed_jar(identified_jar());

    deliver(&pushed, &pool).await;

    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Complete)
    );
}

#[tokio::test]
async fn a_deployed_jar_that_names_no_coordinates_is_recorded_partial() {
    let pool = pool().await;
    let pushed = deployed_jar(jar(&[("com/acme/App.class", b"class")]));

    deliver(&pushed, &pool).await;

    let quality = compositions(&pool)
        .quality(&pushed.digest)
        .await
        .expect("readable");
    assert!(
        matches!(quality, Some(CompositionQuality::Partial { .. })),
        "{quality:?}"
    );
}

#[tokio::test]
async fn a_deployed_jar_that_is_no_archive_is_recorded_unknown_as_unreadable() {
    let pool = pool().await;
    let pushed = deployed_jar(b"not a zip".to_vec());

    deliver(&pushed, &pool).await;

    let quality = compositions(&pool)
        .quality(&pushed.digest)
        .await
        .expect("readable");
    assert!(
        matches!(
            quality,
            Some(CompositionQuality::Unknown {
                reason: UnknownReason::UnreadableLayer { .. }
            })
        ),
        "{quality:?}"
    );
}

#[tokio::test]
async fn a_deployed_jar_larger_than_is_read_is_recorded_unknown_past_that_limit() {
    let pool = pool().await;
    let pushed = deployed_jar(identified_jar());
    let limits = TraversalLimits {
        package_database_bytes: 16,
        ..TraversalLimits::default()
    };

    handler_within(pushed.store.clone(), pool.clone(), limits)
        .handle(&pushed.payload)
        .await
        .expect("the delivery is handled");

    let quality = compositions(&pool)
        .quality(&pushed.digest)
        .await
        .expect("readable");
    assert!(
        matches!(
            quality,
            Some(CompositionQuality::Unknown {
                reason: UnknownReason::LimitCrossed {
                    limit: Limit::PackageDatabaseBytes,
                    ..
                }
            })
        ),
        "{quality:?}"
    );
}

/// An npm tarball of this spec's own, holding `files` by the paths it packs them at.
fn packed_tarball(files: &[(&str, &str)]) -> Pushed {
    let marker = format!("// {}", uuid::Uuid::now_v7());
    let mut entries: Vec<Entry> = files
        .iter()
        .map(|(path, contents)| Entry::File(path, contents.as_bytes()))
        .collect();
    entries.push(Entry::File("node/marker.js", marker.as_bytes()));
    let store = MemoryStore::default();
    let digest = store.hold_manifest(layer(&entries));
    ingested(store, digest.to_string(), NPM_TARBALL)
}

#[tokio::test]
async fn a_package_packed_under_a_root_folder_of_another_name_is_read_whole() {
    let pool = pool().await;
    let pushed = packed_tarball(&[
        (
            "node/package.json",
            r#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
        (
            "node/node_modules/pad-core/package.json",
            r#"{"name":"pad-core","version":"1.2.0"}"#,
        ),
    ]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        (
            found(&pool, &pushed.digest).await,
            compositions(&pool)
                .quality(&pushed.digest)
                .await
                .expect("readable")
        ),
        (
            vec![
                (
                    "pkg:npm/left-pad@1.0.0".to_owned(),
                    "package/package.json".to_owned()
                ),
                (
                    "pkg:npm/pad-core@1.2.0".to_owned(),
                    "package/node_modules/pad-core/package.json".to_owned()
                ),
            ],
            Some(CompositionQuality::Complete)
        )
    );
}

#[tokio::test]
async fn a_package_packed_under_two_root_folders_is_read_as_one_as_npm_installs_it() {
    let pool = pool().await;
    let pushed = packed_tarball(&[
        ("a/package.json", r#"{"name":"left-pad","version":"1.0.0"}"#),
        ("b/index.js", "module.exports = pad;"),
    ]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [(
            "pkg:npm/left-pad@1.0.0".to_owned(),
            "package/package.json".to_owned()
        )]
    );
}

#[tokio::test]
async fn a_tarball_holding_the_same_file_under_two_root_folders_is_partial() {
    let pool = pool().await;
    let pushed = packed_tarball(&[
        ("a/package.json", r#"{"name":"left-pad","version":"1.0.0"}"#),
        (
            "b/package.json",
            r#"{"name":"right-pad","version":"1.0.0"}"#,
        ),
    ]);

    deliver(&pushed, &pool).await;

    assert_eq!(found(&pool, &pushed.digest).await, Vec::new());
    assert_eq!(
        compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable"),
        Some(CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "package/package.json".to_owned(),
                detail: "the tarball holds the same file twice".to_owned(),
            }]
        })
    );
}

#[tokio::test]
async fn a_file_at_a_tarball_s_top_is_skipped_as_npm_skips_it() {
    let pool = pool().await;
    let pushed = packed_tarball(&[
        ("package.json", r#"{"name":"right-pad","version":"1.0.0"}"#),
        (
            "node/package.json",
            r#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
    ]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        found(&pool, &pushed.digest).await,
        [(
            "pkg:npm/left-pad@1.0.0".to_owned(),
            "package/package.json".to_owned()
        )]
    );
}

/// `pad-tools@1.0.0` as Cargo packs it, holding `files` besides a file of this spec's own.
fn crate_held_as_pad_tools(files: &[(&str, &str)]) -> Pushed {
    let mut pushed = tarball_held_as_left_pad(files);
    pushed.payload["media_type"] = CARGO_CRATE.into();
    pushed.payload["held_as"] =
        serde_json::to_value(HeldAs::cargo("pad-tools", "1.0.0")).expect("a value");
    pushed
}

/// Each component of `digest`, where it was found, and its licence.
async fn licensed(pool: &PgPool, digest: &str) -> Vec<(String, String, Licence)> {
    compositions(pool)
        .occurrences(digest)
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|found| (found.component.purl, found.path, found.component.licence))
        .collect()
}

#[tokio::test]
async fn an_ingested_crate_has_its_name_version_and_licence_recorded_from_its_own_manifest_alone() {
    let pool = pool().await;
    let pushed = crate_held_as_pad_tools(&[
        (
            "pad-tools-1.0.0/tests/fixture/Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"9.0.0\"\n",
        ),
        (
            "pad-tools-1.0.0/node_modules/pad/package.json",
            r#"{"name":"pad","version":"1.0.0"}"#,
        ),
        (
            "pad-tools-1.0.0/Cargo.toml",
            "[package]\nname = \"pad-tools\"\nversion = \"1.0.0\"\nlicense = \"MIT OR Apache-2.0\"\n",
        ),
    ]);

    deliver(&pushed, &pool).await;

    assert_eq!(
        (
            licensed(&pool, &pushed.digest).await,
            compositions(&pool)
                .quality(&pushed.digest)
                .await
                .expect("readable")
        ),
        (
            vec![(
                "pkg:cargo/pad-tools@1.0.0".to_owned(),
                "pad-tools-1.0.0/Cargo.toml".to_owned(),
                Licence::Expression("MIT OR Apache-2.0".to_owned())
            )],
            Some(CompositionQuality::Complete)
        )
    );
}

#[tokio::test]
async fn a_crate_whose_manifest_cannot_be_read_is_undetermined_though_held_as_what_it_is() {
    let pool = pool().await;
    let unreadable = crate_held_as_pad_tools(&[("pad-tools-1.0.0/Cargo.toml", "[package\n")]);
    let missing = crate_held_as_pad_tools(&[]);

    for pushed in [unreadable, missing] {
        deliver(&pushed, &pool).await;

        let quality = compositions(&pool)
            .quality(&pushed.digest)
            .await
            .expect("readable");
        assert!(
            matches!(quality, Some(CompositionQuality::Unknown { .. })),
            "{quality:?}"
        );
        assert_eq!(
            found(&pool, &pushed.digest).await,
            [(
                "pkg:cargo/pad-tools@1.0.0".to_owned(),
                "pad-tools/1.0.0/download".to_owned()
            )]
        );
    }
}
