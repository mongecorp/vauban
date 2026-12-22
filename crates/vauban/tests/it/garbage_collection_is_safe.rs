//! Property: collecting garbage while pushes and deletes race never loses a reachable blob.

use crate::unaccounted::Unaccounted;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::time::SystemTime;

use crate::registry_references::RegistryReferences;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::sync::Mutex;
use tower::ServiceExt;
use vauban_identity_contract::{Action, Caller};
use vauban_registry::application::declare_repositories;
use vauban_registry::application::port::{Access, Asking, RepositoryAccess};
use vauban_registry::domain::Repository;
use vauban_registry::infrastructure::http::{Oci, router};
use vauban_registry::infrastructure::postgres::{
    PostgresManifests, PostgresReferencedBlobs, PostgresRepositories,
};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::application::port::{BlobLedger, BlobLedgerError};
use vauban_storage::contract::{BlobStore, Digest};
use vauban_storage::domain::collect_garbage;
use vauban_storage::infrastructure::blob_ledger::PostgresBlobLedger;
use vauban_storage::infrastructure::custody::Custody;
use vauban_storage::infrastructure::filesystem::FilesystemBlobStore;

/// Access is not what this test is about: anyone may do anything.
struct OpenAccess;

impl RepositoryAccess for OpenAccess {
    async fn caller(&self, _: Option<&str>) -> Asking {
        Asking::As(Caller::anonymous())
    }

    async fn decide(&self, _: &Caller, _: Action, _: &Repository) -> Access {
        Access::Granted
    }
}

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const WORKERS: u64 = 6;
const ROUNDS: u64 = 25;
const LAYERS: usize = 5;
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

type Store = Custody<FilesystemBlobStore>;

struct World {
    name: String,
    router: Router,
    store: Arc<Store>,
    pool: PgPool,
    layers: Vec<(String, Vec<u8>)>,
    pushed: Mutex<Vec<Pushed>>,
}

#[derive(Clone)]
struct Pushed {
    digest: String,
    blobs: Vec<String>,
}

fn digest_of(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The real ledger, slowed where a collection races a push: after listing and after claiming.
struct SlowLedger(PostgresBlobLedger);

const PAUSE: Duration = Duration::from_millis(5);

impl BlobLedger for SlowLedger {
    async fn collectable(&self, cutoff: SystemTime) -> Result<Vec<Digest>, BlobLedgerError> {
        let candidates = self.0.collectable(cutoff).await;
        tokio::time::sleep(PAUSE).await;
        candidates
    }

    async fn claim(&self, digest: &Digest, cutoff: SystemTime) -> Result<bool, BlobLedgerError> {
        let claimed = self.0.claim(digest, cutoff).await;
        tokio::time::sleep(PAUSE).await;
        claimed
    }

    async fn forget(&self, digest: &Digest) -> Result<(), BlobLedgerError> {
        self.0.forget(digest).await
    }

    async fn claimed_yet_counted(&self) -> Result<Vec<Digest>, BlobLedgerError> {
        self.0.claimed_yet_counted().await
    }

    async fn release(&self, digest: &Digest) -> Result<(), BlobLedgerError> {
        self.0.release(digest).await
    }
}

/// A small deterministic generator, so a failing interleaving can be replayed by its seed.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

impl World {
    async fn start(root: &TempDir) -> Self {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        let name = format!("gc/{}", uuid::Uuid::now_v7().simple());
        let repositories = PostgresRepositories::new(pool.clone());
        declare_repositories(
            &repositories,
            &Unaccounted,
            &[name.parse().expect("a repository declaration")],
        )
        .await
        .expect("declared");
        let durable = FilesystemBlobStore::open(root.path(), 1)
            .await
            .expect("one replica");
        let store = Arc::new(Custody::new(durable, pool.clone()));
        let oci = Oci::new(
            repositories,
            PostgresManifests::new(pool.clone()),
            store.clone(),
            vauban_registry::infrastructure::http::UpstreamDownloads::new(HttpUpstream::new(), 1),
            Unaccounted,
            OpenAccess,
        );
        let layers = (0..LAYERS)
            .map(|layer| {
                let content = format!("{name} layer {layer}").into_bytes();
                (digest_of(&content), content)
            })
            .collect();
        Self {
            name,
            router: router(oci),
            store,
            pool,
            layers,
            pushed: Mutex::default(),
        }
    }

    fn references(&self) -> RegistryReferences {
        RegistryReferences(PostgresReferencedBlobs::new(self.pool.clone()))
    }

    async fn put_blob(&self, digest: &str, content: &[u8]) -> bool {
        let uri = format!("/v2/{}/blobs/uploads/?digest={digest}", self.name);
        self.send(Method::POST, &uri, content.to_vec()).await == StatusCode::CREATED
    }

    async fn send(&self, method: Method, uri: &str, body: Vec<u8>) -> StatusCode {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", MANIFEST)
            .body(Body::from(body))
            .expect("a request");
        self.router
            .clone()
            .oneshot(request)
            .await
            .expect("a response")
            .status()
    }

    /// Pushes a manifest over some shared layers, re-uploading what a collection took, as a client does.
    async fn push(&self, seed: &mut u64) {
        let config = format!("{} config {}", self.name, next(seed)).into_bytes();
        let config_digest = digest_of(&config);
        let chosen: Vec<&(String, Vec<u8>)> = self
            .layers
            .iter()
            .filter(|_| next(seed).is_multiple_of(2))
            .collect();
        let descriptor = |digest: &str| serde_json::json!({ "mediaType": MANIFEST, "digest": digest, "size": 1 });
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor(&config_digest),
            "layers": chosen.iter().map(|(digest, _)| descriptor(digest)).collect::<Vec<_>>(),
        }))
        .expect("a manifest");
        let digest = digest_of(&manifest);
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        for _ in 0..5 {
            let mut is_uploaded = self.put_blob(&config_digest, &config).await;
            for (layer, content) in &chosen {
                is_uploaded &= self.put_blob(layer, content).await;
            }
            if is_uploaded
                && self.send(Method::PUT, &uri, manifest.clone()).await == StatusCode::CREATED
            {
                let mut blobs: Vec<String> =
                    chosen.iter().map(|(layer, _)| layer.clone()).collect();
                blobs.extend([config_digest, digest.clone()]);
                self.pushed.lock().await.push(Pushed { digest, blobs });
                return;
            }
        }
    }

    async fn delete_one(&self, seed: &mut u64) {
        let pushed = self.pushed.lock().await.clone();
        if pushed.is_empty() {
            return;
        }
        let victim = &pushed[next(seed) as usize % pushed.len()];
        let uri = format!("/v2/{}/manifests/{}", self.name, victim.digest);
        self.send(Method::DELETE, &uri, Vec::new()).await;
    }

    async fn is_kept(&self, digest: &str) -> bool {
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        self.send(Method::HEAD, &uri, Vec::new()).await == StatusCode::OK
    }

    async fn holds(&self, digest: &str) -> bool {
        let digest: Digest = digest.parse().expect("a digest");
        self.store.exists(&digest).await.expect("the store answers")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn collecting_while_pushes_and_deletes_race_never_loses_a_reachable_blob() {
    let root = TempDir::new().expect("a temporary directory");
    let world = Arc::new(World::start(&root).await);
    let ledger = Arc::new(SlowLedger(PostgresBlobLedger::new(world.pool.clone())));
    let is_done = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (1..=WORKERS)
        .map(|worker| {
            let world = world.clone();
            tokio::spawn(async move {
                let mut seed = 0x9E37_79B9_7F4A_7C15 ^ worker;
                for _ in 0..ROUNDS {
                    match next(&mut seed) % 3 {
                        0 => world.delete_one(&mut seed).await,
                        _ => world.push(&mut seed).await,
                    }
                }
            })
        })
        .collect();
    let collector = {
        let (world, ledger, is_done) = (world.clone(), ledger.clone(), is_done.clone());
        tokio::spawn(async move {
            while !is_done.load(Ordering::SeqCst) {
                collect_garbage(&*ledger, &world.references(), &*world.store, Duration::ZERO).await;
            }
        })
    };
    for worker in workers {
        worker.await.expect("a worker finishes");
    }
    is_done.store(true, Ordering::SeqCst);
    collector.await.expect("the collector finishes");
    collect_garbage(&*ledger, &world.references(), &*world.store, Duration::ZERO).await;

    let pushed = world.pushed.lock().await.clone();
    assert!(!pushed.is_empty(), "the race pushed something");
    for manifest in &pushed {
        if !world.is_kept(&manifest.digest).await {
            continue;
        }
        for blob in &manifest.blobs {
            assert!(world.holds(blob).await, "{} lost {blob}", manifest.digest);
        }
    }
    let ours: Vec<String> = pushed
        .iter()
        .flat_map(|manifest| manifest.blobs.clone())
        .collect();
    let miscounted: Vec<String> = sqlx::query_scalar(
        "SELECT blob.digest FROM blob
         WHERE blob.digest = ANY($1)
           AND blob.reference_count <> (SELECT count(*) FROM manifest_reference
                                        WHERE manifest_reference.blob_digest = blob.digest)",
    )
    .bind(&ours)
    .fetch_all(&world.pool)
    .await
    .expect("the ledger is readable");
    assert!(miscounted.is_empty(), "counts drifted: {miscounted:?}");
}
