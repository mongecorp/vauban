//! A CycloneDX or SPDX document a publisher pushes as a referrer of an image is recorded as a
//! supplied SBOM, attributed to whoever pushed it, and reconciled against the image's extracted
//! composition, whichever arrives first; never merged into it.

use crate::logged::Logged;
use crate::support;

use std::sync::Arc;

use serde_json::json;
use sqlx::PgPool;
use support::{
    DPKG_STATUS, Entry, Held, IMAGE_MANIFEST, MemoryStore, image_manifest, layer, referrer_manifest,
};
use vauban_composition::contract::{CompositionSource, Divergence, SuppliedSboms};
use vauban_composition::domain::{Composer, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{
    ArtefactIngestedHandler, LARGEST_SUPPLIED_SBOM_READ, PostgresCompositionRecords,
    StoredImageManifests, StoredLayerTraversal, TemporaryRpmSqlite,
};
use vauban_outbox::Handler;
use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
const PUBLISHER: &str = "0192a6b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b";
const VAUBAN: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff";
const ZLIB: &str = "pkg:deb/zlib1g@1.3?arch=amd64";
const ZLIB_PACKAGE: &[u8] =
    b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.3\n";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// An image and the referrer a publisher pushed for it, in one store.
struct Pushed {
    store: Arc<MemoryStore>,
    image: Digest,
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

fn pushed(image_layers: &[Vec<u8>], document: Vec<u8>) -> Pushed {
    pushed_as(image_layers, document, CYCLONEDX)
}

fn pushed_as(image_layers: &[Vec<u8>], document: Vec<u8>, media_type: &str) -> Pushed {
    let (store, layer_digests) = MemoryStore::of(image_layers);
    let image = store.hold_manifest(image_manifest(&layer_digests));
    let document = store.hold_manifest(document);
    let sbom = store.hold_manifest(referrer_manifest(&store, &image, &document, media_type));
    Pushed {
        store: Arc::new(store),
        image,
        sbom,
    }
}

async fn deliver(pushed: &Pushed, pool: &PgPool, digest: &Digest, pushed_by: &str) {
    arrive(pushed, pool, digest, pushed_by, false).await;
}

async fn pulled_through(pushed: &Pushed, pool: &PgPool, digest: &Digest) {
    arrive(pushed, pool, digest, VAUBAN, true).await;
}

async fn arrive(
    pushed: &Pushed,
    pool: &PgPool,
    digest: &Digest,
    pushed_by: &str,
    is_pulled_through: bool,
) {
    let traversal = StoredLayerTraversal::new(pushed.store.clone(), TraversalLimits::default());
    let composer = Composer::new(
        StoredImageManifests::new(pushed.store.clone()),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        Held::As(IMAGE_MANIFEST),
    );
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/debian".to_owned(),
        digest: digest.to_string(),
        media_type: IMAGE_MANIFEST.to_owned(),
        pushed_by: Some(pushed_by.to_owned()),
        is_pulled_through,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(composer)
        .handle(&ingested)
        .await
        .expect("the delivery is handled");
}

async fn image_then_sbom(pushed: &Pushed, pool: &PgPool) {
    deliver(pushed, pool, &pushed.image, PUBLISHER).await;
    deliver(pushed, pool, &pushed.sbom, PUBLISHER).await;
}

fn records(pool: &PgPool) -> PostgresCompositionRecords {
    PostgresCompositionRecords::new(pool.clone())
}

async fn divergence_of(pool: &PgPool, pushed: &Pushed) -> Option<Divergence> {
    let supplied = records(pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    supplied.first().and_then(|sbom| sbom.divergence.clone())
}

fn owned(purls: &[&str]) -> Vec<String> {
    purls.iter().map(|purl| (*purl).to_owned()).collect()
}

#[tokio::test]
async fn a_supplied_sbom_is_attributed_to_whoever_pushed_it() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(
        (
            supplied.len(),
            supplied[0].supplier.as_str(),
            supplied[0].sbom_digest.clone()
        ),
        (1, PUBLISHER, pushed.sbom.to_string())
    );
}

#[tokio::test]
async fn a_supplied_sbom_keeps_the_purls_it_claims() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(supplied[0].claimed, owned(&[ZLIB]));
}

#[tokio::test]
async fn a_supplied_sbom_pushed_after_its_image_is_reconciled_with_the_extracted_composition() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[]),
    );
    image_then_sbom(&pushed, &pool).await;
    assert_eq!(
        divergence_of(&pool, &pushed).await,
        Some(Divergence::SuppliedSubset {
            only_extracted: owned(&[ZLIB])
        })
    );
}

#[tokio::test]
async fn a_supplied_sbom_pushed_before_its_image_is_reconciled_once_the_image_is_composed() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[]),
    );
    deliver(&pushed, &pool, &pushed.sbom, PUBLISHER).await;
    deliver(&pushed, &pool, &pushed.image, PUBLISHER).await;
    assert_eq!(
        divergence_of(&pool, &pushed).await,
        Some(Divergence::SuppliedSubset {
            only_extracted: owned(&[ZLIB])
        })
    );
}

#[tokio::test]
async fn a_supplied_sbom_waits_unreconciled_until_its_image_is_composed() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    deliver(&pushed, &pool, &pushed.sbom, PUBLISHER).await;
    assert_eq!(divergence_of(&pool, &pushed).await, None);
}

#[tokio::test]
async fn a_supplied_sbom_that_agrees_with_extraction_does_not_diverge() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    assert_eq!(divergence_of(&pool, &pushed).await, Some(Divergence::None));
}

#[tokio::test]
async fn replaying_a_supplied_sbom_delivery_changes_nothing() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    deliver(&pushed, &pool, &pushed.sbom, PUBLISHER).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(supplied.len(), 1);
}

#[tokio::test]
async fn replaying_the_delivery_of_an_sbom_pulled_through_changes_nothing() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    pulled_through(&pushed, &pool, &pushed.image).await;
    pulled_through(&pushed, &pool, &pushed.sbom).await;
    pulled_through(&pushed, &pool, &pushed.sbom).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(supplied.len(), 1);
}

#[tokio::test]
async fn an_sbom_vauban_attached_itself_is_not_a_supplied_one() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    deliver(&pushed, &pool, &pushed.image, PUBLISHER).await;
    deliver(&pushed, &pool, &pushed.sbom, VAUBAN).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert!(supplied.is_empty());
}

#[tokio::test]
async fn an_sbom_pulled_through_from_an_upstream_is_a_supplied_one() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    pulled_through(&pushed, &pool, &pushed.image).await;
    pulled_through(&pushed, &pool, &pushed.sbom).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(supplied.len(), 1);
}

#[tokio::test]
async fn a_supplied_sbom_never_adds_to_the_extracted_components() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB, "pkg:npm/rxjs@7.8.1"]),
    );
    image_then_sbom(&pushed, &pool).await;
    let occurrences = vauban_composition::contract::ArtefactCompositions::occurrences(
        &records(&pool),
        &pushed.image.to_string(),
    )
    .await
    .expect("the read model is readable");
    assert_eq!(occurrences.len(), 1);
}

#[tokio::test]
async fn a_scratch_image_with_a_supplied_sbom_takes_its_composition_from_the_supplier() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File("hello", b"\x7fELF")])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    assert_eq!(
        records(&pool)
            .source(&pushed.image.to_string())
            .await
            .expect("the read model is readable"),
        Some(CompositionSource::Supplied {
            supplier: PUBLISHER.to_owned()
        })
    );
}

#[tokio::test]
async fn an_image_whose_packages_were_read_keeps_extracted_as_its_source() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        cyclonedx(&[ZLIB]),
    );
    image_then_sbom(&pushed, &pool).await;
    assert_eq!(
        records(&pool)
            .source(&pushed.image.to_string())
            .await
            .expect("the read model is readable"),
        Some(CompositionSource::Extracted)
    );
}

#[tokio::test]
async fn an_spdx_document_is_a_supplied_sbom_too() {
    let pool = pool().await;
    let spdx = serde_json::to_vec(&json!({
        "spdxVersion": "SPDX-2.3",
        "packages": [{ "externalRefs": [{ "referenceType": "purl", "referenceLocator": ZLIB }] }],
    }))
    .expect("a JSON document");
    let pushed = pushed_as(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        spdx,
        "application/spdx+json",
    );
    image_then_sbom(&pushed, &pool).await;
    assert_eq!(divergence_of(&pool, &pushed).await, Some(Divergence::None));
}

#[tokio::test]
async fn an_unreadable_supplied_document_claims_nothing_and_is_not_recorded() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        b"<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>".to_vec(),
    );
    image_then_sbom(&pushed, &pool).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert!(supplied.is_empty());
}

/// A CycloneDX document claiming zlib, padded to one byte past the largest read.
fn one_byte_past_the_largest_read() -> Vec<u8> {
    let mut document = cyclonedx(&[ZLIB]);
    let largest = usize::try_from(LARGEST_SUPPLIED_SBOM_READ).expect("the limit fits in memory");
    document.resize(largest + 1, b' ');
    document
}

#[tokio::test]
async fn a_supplied_document_past_the_largest_read_claims_nothing_and_is_not_recorded() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        one_byte_past_the_largest_read(),
    );
    image_then_sbom(&pushed, &pool).await;
    let supplied = records(&pool)
        .supplied(&pushed.image.to_string())
        .await
        .expect("the read model is readable");
    assert!(supplied.is_empty());
}

#[tokio::test]
async fn a_supplied_document_past_the_largest_read_is_logged_as_not_read() {
    let pool = pool().await;
    let pushed = pushed(
        &[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])],
        one_byte_past_the_largest_read(),
    );
    let logged = Logged::listening();
    image_then_sbom(&pushed, &pool).await;
    assert!(
        logged.text().contains("supplied SBOM not read"),
        "{}",
        logged.text()
    );
}
