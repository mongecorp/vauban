//! An artefact Vauban could not read is announced undetermined again when an SBOM is supplied for
//! it, signed or deleted, so policy judges it again; once for each change, and never for an
//! artefact whose composition is known.

use crate::support;

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use support::{
    DPKG_STATUS, Entry, Held, IMAGE_MANIFEST, MemoryStore, NO_ROOT_FILESYSTEM, image_manifest,
    layer, manifest_with_config, referrer_manifest,
};
use vauban_composition::application::port::LearntComposability;
use vauban_composition::contract::{ArtefactCompositions, COMPOSITION_UNDETERMINED, SuppliedSboms};
use vauban_composition::domain::{Composer, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{
    ArtefactIngestedHandler, PostgresCompositionRecords, SbomHoldingsChangedHandler,
    SbomProvenanceChangedHandler, StoredImageManifests, StoredLayerTraversal, SuppliedSbomSettling,
    TemporaryRpmSqlite,
};
use vauban_outbox::Handler;
use vauban_registry::contract::{ArtefactHoldings, ArtefactIngested, Holding, HoldingsError};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
const IMAGE_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const HELM_CONFIG: &str = "application/vnd.cncf.helm.config.v1+json";
const PUBLISHER: &str = "0192a6b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b";
const ZLIB: &str = "pkg:deb/zlib1g@1.3?arch=amd64";
const ZLIB_PACKAGE: &[u8] =
    b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.3\n";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Pushed {
    store: Arc<MemoryStore>,
    image: Digest,
    sbom: Digest,
}

/// An image of `image_layers`, and an SBOM claiming zlib pushed as its referrer, in one store.
fn pushed(image_layers: &[Vec<u8>]) -> Pushed {
    let (store, layer_digests) = MemoryStore::of(image_layers);
    let image = store.hold_manifest(image_manifest(&layer_digests));
    with_its_sbom(store, image)
}

/// A Helm chart, of a type nothing composes, and an SBOM pushed as its referrer.
fn chart() -> Pushed {
    let (store, layer_digests) = MemoryStore::of(&[]);
    let config = store.hold_manifest(NO_ROOT_FILESYSTEM.to_vec());
    let chart = manifest_with_config(HELM_CONFIG, &config, &layer_digests);
    let chart = store.hold_manifest(chart);
    with_its_sbom(store, chart)
}

/// An image index listing no image, and an SBOM pushed as its referrer.
fn index() -> Pushed {
    let (store, _) = MemoryStore::of(&[]);
    let index = json!({
        "schemaVersion": 2, "mediaType": IMAGE_INDEX, "manifests": [],
        "annotations": { "marked": uuid::Uuid::now_v7().to_string() },
    });
    let index = store.hold_manifest(index.to_string().into_bytes());
    with_its_sbom(store, index)
}

fn with_its_sbom(store: MemoryStore, image: Digest) -> Pushed {
    let document = serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{ "type": "library", "name": "zlib1g", "purl": ZLIB }],
    }))
    .expect("a JSON document");
    let document = store.hold_manifest(document);
    let sbom = store.hold_manifest(referrer_manifest(&store, &image, &document, CYCLONEDX));
    Pushed {
        store: Arc::new(store),
        image,
        sbom,
    }
}

/// An image Vauban cannot read anything in, so its composition is recorded unknown.
fn unreadable() -> Pushed {
    pushed(&[layer(&[Entry::File("hello", b"\x7fELF")])])
}

fn readable() -> Pushed {
    pushed(&[layer(&[Entry::File(DPKG_STATUS, ZLIB_PACKAGE)])])
}

/// The registry's `artefact.ingested` of `digest` delivered, both still held.
async fn delivered(pushed: &Pushed, pool: &PgPool, digest: &Digest) {
    delivered_as(IMAGE_MANIFEST, pushed, pool, digest).await;
}

/// The registry's `artefact.ingested` of `digest`, of `media_type`, delivered, both still held.
async fn delivered_as(media_type: &'static str, pushed: &Pushed, pool: &PgPool, digest: &Digest) {
    ingested_while(both_held(pushed), media_type, pushed, pool, digest).await;
}

/// The registry's `artefact.ingested` of `digest` delivered while `holdings` stand.
async fn delivered_while(
    holdings: impl ArtefactHoldings + 'static,
    pushed: &Pushed,
    pool: &PgPool,
    digest: &Digest,
) {
    ingested_while(holdings, IMAGE_MANIFEST, pushed, pool, digest).await;
}

async fn ingested_while(
    holdings: impl ArtefactHoldings + 'static,
    media_type: &'static str,
    pushed: &Pushed,
    pool: &PgPool,
    digest: &Digest,
) {
    let traversal = StoredLayerTraversal::new(pushed.store.clone(), TraversalLimits::default());
    let composer = Composer::new(
        StoredImageManifests::new(pushed.store.clone()),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        Held::As(media_type),
    );
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/app".to_owned(),
        digest: digest.to_string(),
        media_type: media_type.to_owned(),
        pushed_by: Some(PUBLISHER.to_owned()),
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    SuppliedSbomSettling::new(
        ArtefactIngestedHandler::new(composer),
        holdings,
        PostgresCompositionRecords::new(pool.clone()),
    )
    .handle(&ingested)
    .await
    .expect("the delivery is handled");
}

/// Holds the digests named, each in one repository, and nothing else.
#[derive(Clone)]
struct HeldOnly(Vec<Digest>);

impl ArtefactHoldings for HeldOnly {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(digests
            .iter()
            .filter(|digest| self.0.contains(digest))
            .map(|digest| Holding {
                digest: digest.clone(),
                repository: "library/app".to_owned(),
                authority: uuid::Uuid::nil(),
                is_released: false,
                aged_from: time::OffsetDateTime::UNIX_EPOCH,
            })
            .collect())
    }
}

/// The SBOM deleted from every repository, its image still held.
fn sbom_deleted(pushed: &Pushed) -> HeldOnly {
    HeldOnly(vec![pushed.image.clone()])
}

/// Both still held, the SBOM deleted from another repository only.
fn both_held(pushed: &Pushed) -> HeldOnly {
    HeldOnly(vec![pushed.image.clone(), pushed.sbom.clone()])
}

/// The registry telling composition that the holdings of `digest` changed.
async fn holdings_changed(
    holdings: impl ArtefactHoldings + 'static,
    pool: &PgPool,
    digest: &Digest,
) {
    SbomHoldingsChangedHandler::new(holdings, PostgresCompositionRecords::new(pool.clone()))
        .handle(&json!({ "digest": digest.to_string() }))
        .await
        .expect("the delivery is handled");
}

/// Provenance telling composition that it kept something of `digest`'s provenance, at `revision`.
async fn provenance_changed(
    holdings: impl ArtefactHoldings + 'static,
    pool: &PgPool,
    digest: &Digest,
    revision: i64,
) {
    provenance_announced(
        holdings,
        pool,
        json!({ "artefact": digest.to_string(), "revision": revision }),
    )
    .await;
}

async fn provenance_announced(
    holdings: impl ArtefactHoldings + 'static,
    pool: &PgPool,
    payload: Value,
) {
    SbomProvenanceChangedHandler::new(holdings, PostgresCompositionRecords::new(pool.clone()))
        .handle(&payload)
        .await
        .expect("the delivery is handled");
}

async fn undetermined(pool: &PgPool, digest: &Digest) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM outbox WHERE topic = $1 AND payload->>'digest' = $2 ORDER BY id",
    )
    .bind(COMPOSITION_UNDETERMINED)
    .bind(digest.to_string())
    .fetch_all(pool)
    .await
    .expect("the outbox is readable")
}

async fn facts_version(pool: &PgPool, digest: &Digest) -> i64 {
    PostgresCompositionRecords::new(pool.clone())
        .facts_version(&digest.to_string())
        .await
        .expect("the read model is readable")
}

async fn supplied(pool: &PgPool, digest: &Digest) -> Vec<String> {
    PostgresCompositionRecords::new(pool.clone())
        .supplied(&digest.to_string())
        .await
        .expect("the read model is readable")
        .into_iter()
        .map(|sbom| sbom.sbom_digest)
        .collect()
}

#[tokio::test]
async fn an_sbom_supplied_for_an_artefact_recorded_unknown_announces_it_undetermined_again() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    let before = facts_version(&pool, &pushed.image).await;

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 2);
    assert!(facts_version(&pool, &pushed.image).await > before);
}

#[tokio::test]
async fn an_sbom_supplied_again_announces_nothing_more() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            facts_version(&pool, &pushed.image).await
        ),
        (2, before)
    );
}

#[tokio::test]
async fn an_sbom_supplied_before_its_artefact_is_recorded_is_announced_once_with_it() {
    let pool = pool().await;
    let pushed = unreadable();

    delivered(&pushed, &pool, &pushed.sbom).await;
    delivered(&pushed, &pool, &pushed.image).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 1);
}

#[tokio::test]
async fn an_sbom_supplied_for_an_artefact_whose_composition_is_known_announces_nothing() {
    let pool = pool().await;
    let pushed = readable();
    delivered(&pushed, &pool, &pushed.image).await;
    let before = facts_version(&pool, &pushed.image).await;

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            facts_version(&pool, &pushed.image).await
        ),
        (0, before)
    );
}

#[tokio::test]
async fn an_sbom_deleted_from_every_repository_announces_its_artefact_undetermined_again() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 3);
    assert!(facts_version(&pool, &pushed.image).await > before);
}

#[tokio::test]
async fn an_sbom_deleted_is_no_longer_among_those_supplied() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(supplied(&pool, &pushed.image).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_sbom_deleted_twice_announces_its_artefact_once() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            facts_version(&pool, &pushed.image).await
        ),
        (3, before)
    );
}

#[tokio::test]
async fn an_sbom_deleted_from_one_repository_but_held_in_another_stays_supplied() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    holdings_changed(both_held(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            supplied(&pool, &pushed.image).await
        ),
        (2, vec![pushed.sbom.to_string()])
    );
}

#[tokio::test]
async fn an_sbom_deleted_for_an_artefact_whose_composition_is_known_announces_nothing() {
    let pool = pool().await;
    let pushed = readable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 0);
}

#[tokio::test]
async fn an_sbom_pushed_again_once_deleted_is_supplied_and_announced_again() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            supplied(&pool, &pushed.image).await
        ),
        (4, vec![pushed.sbom.to_string()])
    );
}

#[tokio::test]
async fn an_sbom_deleted_once_its_artefact_is_held_nowhere_announces_nothing() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    holdings_changed(HeldOnly(Vec::new()), &pool, &pushed.sbom).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            supplied(&pool, &pushed.image).await
        ),
        (2, Vec::<String>::new())
    );
}

#[tokio::test]
async fn an_artefact_deleted_and_pushed_again_keeps_the_sbom_never_deleted() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    holdings_changed(HeldOnly(vec![pushed.sbom.clone()]), &pool, &pushed.image).await;

    delivered(&pushed, &pool, &pushed.image).await;

    assert_eq!(
        supplied(&pool, &pushed.image).await,
        vec![pushed.sbom.to_string()]
    );
}

#[tokio::test]
async fn an_sbom_deleted_before_its_supply_is_delivered_is_never_supplied() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    delivered_while(sbom_deleted(&pushed), &pushed, &pool, &pushed.sbom).await;

    assert_eq!(supplied(&pool, &pushed.image).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_sbom_deleted_before_its_supply_is_delivered_leaves_its_artefact_judged_without_it() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    delivered_while(sbom_deleted(&pushed), &pushed, &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 3);
}

/// Holds nothing when first asked, and pushes the SBOM again before it answers.
struct PushedAgainWhileAsked {
    pushed: Arc<Pushed>,
    pool: PgPool,
    again: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PushedAgainWhileAsked {
    async fn pushed_again(&self) {
        let handle = self.again.lock().await.take();
        if let Some(handle) = handle {
            handle.await.expect("the push again is delivered");
        }
    }
}

impl ArtefactHoldings for PushedAgainWhileAsked {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        let mut again = self.again.lock().await;
        if again.is_none() {
            let (pushed, pool) = (self.pushed.clone(), self.pool.clone());
            *again = Some(tokio::spawn(async move {
                delivered(&pushed, &pool, &pushed.sbom).await;
            }));
            drop(again);
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            return HeldOnly(vec![self.pushed.image.clone()])
                .held(digests)
                .await;
        }
        drop(again);
        both_held(&self.pushed).held(digests).await
    }
}

#[tokio::test]
async fn an_sbom_pushed_again_while_its_deletion_is_handled_stays_supplied() {
    let pool = pool().await;
    let pushed = Arc::new(unreadable());
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let holdings = Arc::new(PushedAgainWhileAsked {
        pushed: pushed.clone(),
        pool: pool.clone(),
        again: tokio::sync::Mutex::new(None),
    });

    holdings_changed(SharedHoldings(holdings.clone()), &pool, &pushed.sbom).await;
    holdings.pushed_again().await;

    assert_eq!(
        supplied(&pool, &pushed.image).await,
        vec![pushed.sbom.to_string()]
    );
}

/// One holdings answered from several deliveries.
struct SharedHoldings(Arc<PushedAgainWhileAsked>);

impl ArtefactHoldings for SharedHoldings {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        self.0.held(digests).await
    }
}

#[tokio::test]
async fn an_sbom_deleted_while_its_artefact_is_held_nowhere_moves_the_artefact_s_facts() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    holdings_changed(HeldOnly(Vec::new()), &pool, &pushed.sbom).await;

    assert!(facts_version(&pool, &pushed.image).await > before);
}

#[tokio::test]
async fn an_sbom_signed_once_supplied_announces_its_artefact_undetermined_again() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 3);
    assert!(facts_version(&pool, &pushed.image).await > before);
}

#[tokio::test]
async fn an_sbom_s_signature_announced_twice_announces_its_artefact_once() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;
    let before = facts_version(&pool, &pushed.image).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(
        (
            undetermined(&pool, &pushed.image).await.len(),
            facts_version(&pool, &pushed.image).await
        ),
        (3, before)
    );
}

#[tokio::test]
async fn a_signature_withdrawn_from_an_sbom_after_it_counted_announces_its_artefact_again() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 11).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 4);
}

#[tokio::test]
async fn an_sbom_signed_for_an_artefact_whose_composition_is_known_announces_nothing() {
    let pool = pool().await;
    let pushed = readable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 0);
}

#[tokio::test]
async fn an_sbom_signed_once_deleted_announces_nothing() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    provenance_changed(sbom_deleted(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 3);
}

#[tokio::test]
async fn an_artefact_s_own_signature_announces_nothing_of_it() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.image, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 2);
}

#[tokio::test]
async fn an_sbom_s_signature_announced_without_its_revision_announces_its_artefact() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    provenance_announced(
        both_held(&pushed),
        &pool,
        json!({ "artefact": pushed.sbom.to_string() }),
    )
    .await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 3);
}

#[tokio::test]
async fn an_sbom_signed_before_its_supply_is_delivered_is_announced_by_its_supply() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 2);
}

#[tokio::test]
async fn a_signature_replayed_after_one_announced_without_its_revision_announces_nothing_more() {
    let pool = pool().await;
    let pushed = unreadable();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;
    provenance_announced(
        both_held(&pushed),
        &pool,
        json!({ "artefact": pushed.sbom.to_string() }),
    )
    .await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 4);
}

/// How often the chart was announced, and whether its facts moved past `before`.
async fn announced_since(pool: &PgPool, chart: &Digest, before: i64) -> (usize, bool) {
    (
        undetermined(pool, chart).await.len(),
        facts_version(pool, chart).await > before,
    )
}

#[tokio::test]
async fn an_sbom_supplied_for_a_chart_announces_it_though_nothing_composes_it() {
    let pool = pool().await;
    let pushed = chart();
    delivered(&pushed, &pool, &pushed.image).await;
    let before = facts_version(&pool, &pushed.image).await;

    delivered(&pushed, &pool, &pushed.sbom).await;
    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(
        announced_since(&pool, &pushed.image, before).await,
        (1, true)
    );
}

#[tokio::test]
async fn an_sbom_signed_for_a_chart_announces_it_once() {
    let pool = pool().await;
    let pushed = chart();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(
        announced_since(&pool, &pushed.image, before).await,
        (2, true)
    );
}

#[tokio::test]
async fn an_sbom_of_a_chart_deleted_announces_the_chart() {
    let pool = pool().await;
    let pushed = chart();
    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.sbom).await;
    let before = facts_version(&pool, &pushed.image).await;

    holdings_changed(sbom_deleted(&pushed), &pool, &pushed.sbom).await;

    assert_eq!(
        announced_since(&pool, &pushed.image, before).await,
        (2, true)
    );
}

#[tokio::test]
async fn an_sbom_supplied_before_its_image_is_composed_announces_nothing_of_it_yet() {
    let pool = pool().await;
    let pushed = unreadable();

    delivered(&pushed, &pool, &pushed.sbom).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 0);
}

#[tokio::test]
async fn an_sbom_supplied_and_signed_before_its_chart_announces_the_chart_once_it_arrives() {
    let pool = pool().await;
    let pushed = chart();
    delivered(&pushed, &pool, &pushed.sbom).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.image).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 1);
}

/// Nothing is announced of a chart whose facts moved already: whatever moved them had it judged.
#[tokio::test]
async fn a_chart_looked_at_as_it_arrives_is_announced_once_for_the_sbom_supplied_before_it() {
    let pool = pool().await;
    let pushed = chart();
    delivered(&pushed, &pool, &pushed.sbom).await;
    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;
    PostgresCompositionRecords::new(pool.clone())
        .learn(&pushed.image, IMAGE_MANIFEST, false)
        .await
        .expect("a page learns that nothing composes the chart");

    delivered(&pushed, &pool, &pushed.image).await;
    delivered(&pushed, &pool, &pushed.image).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 1);
}

#[tokio::test]
async fn a_chart_no_sbom_is_supplied_for_is_not_announced() {
    let pool = pool().await;
    let pushed = chart();

    delivered(&pushed, &pool, &pushed.image).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 0);
}

#[tokio::test]
async fn an_sbom_supplied_for_an_image_index_announces_nothing_of_it() {
    let pool = pool().await;
    let pushed = index();
    delivered(&pushed, &pool, &pushed.sbom).await;
    delivered_as(IMAGE_INDEX, &pushed, &pool, &pushed.image).await;

    provenance_changed(both_held(&pushed), &pool, &pushed.sbom, 10).await;

    assert_eq!(undetermined(&pool, &pushed.image).await.len(), 0);
}
