#![allow(dead_code, reason = "each test binary uses part of the fixture")]

//! A registry over a real database and an in-memory store, and a client to talk to it.

mod memory_store;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_registry::application::declare_repositories;
use vauban_registry::domain::{RepositoryDeclaration, RepositoryName};
use vauban_registry::infrastructure::http::{Oci, router};
use vauban_registry::infrastructure::postgres::{PostgresManifests, PostgresRepositories};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::contract::{BlobStore, Digest};

use memory_store::MemoryStore;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// A registry served over TCP, as an upstream is.
pub struct Served {
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Served {
    /// The upstream address of one of its repositories, as a remote is declared with it.
    pub fn repository_url(&self, repository: &str) -> String {
        format!("http://{}/{repository}", self.address)
    }

    /// The upstream address of the whole registry.
    pub fn registry_url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";

pub struct Registry {
    pub name: String,
    router: Router,
    store: std::sync::Arc<MemoryStore>,
    pool: PgPool,
}

/// An OCI image manifest over a config and layers, as its bytes.
pub fn image_manifest(config: &str, layers: &[&str]) -> Vec<u8> {
    let descriptor = |digest: &str, media_type: &str| serde_json::json!({ "mediaType": media_type, "digest": digest, "size": 1 });
    let layers: Vec<_> = layers
        .iter()
        .map(|digest| descriptor(digest, "application/vnd.oci.image.layer.v1.tar"))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": descriptor(config, "application/vnd.oci.image.config.v1+json"),
        "layers": layers,
    }))
    .expect("a manifest serialises")
}

pub struct Response {
    pub status: StatusCode,
    headers: axum::http::HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    pub fn error_code(&self) -> Option<String> {
        let errors: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        errors["errors"][0]["code"].as_str().map(str::to_owned)
    }
}

/// Content and its digest, written as the specification spells it.
pub fn blob(size: usize) -> (String, Vec<u8>) {
    let seed = uuid::Uuid::now_v7().into_bytes();
    let content: Vec<u8> = seed.iter().copied().cycle().take(size).collect();
    (blob_digest(&content), content)
}

pub fn blob_digest(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// An image index over platform manifests, each given as its bytes and digest.
pub fn image_index(manifests: &[(&[u8], &str)]) -> Vec<u8> {
    let listed: Vec<_> = manifests
        .iter()
        .map(|(bytes, digest)| {
            serde_json::json!({
                "mediaType": OCI_MANIFEST,
                "digest": digest,
                "size": bytes.len(),
                "platform": { "architecture": "amd64", "os": "linux" },
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": listed,
    }))
    .expect("an index serialises")
}

/// An artifact manifest that refers to `subject`, typed `artifact_type`, over the empty config.
pub fn referrer_manifest(
    subject: &[u8],
    subject_digest: &str,
    artifact_type: &str,
    empty_config: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": artifact_type,
        "config": { "mediaType": OCI_EMPTY, "digest": empty_config, "size": 2 },
        "layers": [{ "mediaType": OCI_EMPTY, "digest": empty_config, "size": 2 }],
        "subject": { "mediaType": OCI_MANIFEST, "digest": subject_digest, "size": subject.len() },
        "annotations": { "org.example.nonce": uuid::Uuid::now_v7().to_string() },
    }))
    .expect("a manifest serialises")
}

impl Registry {
    pub async fn start() -> Self {
        let name = format!("push/{}", uuid::Uuid::now_v7().simple());
        Self::declaring(name.clone(), &name).await
    }

    /// A registry whose one repository is a remote of `upstream`.
    pub async fn mirroring(upstream: &str) -> Self {
        let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
        Self::declaring(name.clone(), &format!("{name}={upstream}")).await
    }

    async fn declaring(name: String, declaration: &str) -> Self {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        let repositories = PostgresRepositories::new(pool.clone());
        let declared: RepositoryDeclaration = declaration.parse().expect("a valid declaration");
        declare_repositories(&repositories, &[declared])
            .await
            .expect("the repository is declared");
        let store = std::sync::Arc::new(MemoryStore::recording_into(pool.clone()));
        let manifests = PostgresManifests::new(pool.clone());
        let router = router(Oci::new(
            repositories,
            manifests,
            store.clone(),
            HttpUpstream::new(),
        ));
        Self {
            name,
            router,
            store,
            pool,
        }
    }

    pub async fn send(
        &self,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).expect("a request"))
            .await
            .expect("a response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body")
            .to_vec();
        Response {
            status,
            headers,
            body,
        }
    }

    /// Starts an upload and returns where to send its bytes.
    pub async fn start_upload(&self) -> String {
        let uri = format!("/v2/{}/blobs/uploads/", self.name);
        let response = self.send(Method::POST, &uri, &[], Vec::new()).await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
        response.header("location").expect("a location").to_owned()
    }

    pub async fn stored_blob(&self, size: usize) -> (String, Vec<u8>) {
        let (digest, content) = blob(size);
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store
            .put(&parsed, content.as_slice())
            .await
            .expect("the blob is stored");
        (digest, content)
    }

    pub async fn holds_blob(&self, digest: &str) -> bool {
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store.exists(&parsed).await.expect("the store answers")
    }

    /// A manifest over a config and a layer this registry holds, and its digest.
    pub async fn image_manifest(&self) -> (Vec<u8>, String) {
        let (config, _) = self.stored_blob(64).await;
        let (layer, _) = self.stored_blob(512).await;
        let manifest = image_manifest(&config, &[&layer]);
        let digest = blob_digest(&manifest);
        (manifest, digest)
    }

    /// The `artefact.ingested` events recorded for a digest.
    pub async fn ingested(&self, digest: &str) -> Vec<serde_json::Value> {
        sqlx::query_scalar(
            "SELECT payload FROM outbox WHERE topic = 'artefact.ingested' AND payload->>'digest' = $1",
        )
        .bind(digest)
        .fetch_all(&self.pool)
        .await
        .expect("the outbox is readable")
    }

    /// Pushes a fresh manifest under `tag` and returns its bytes and digest.
    pub async fn pushed_manifest(&self, tag: &str) -> (Vec<u8>, String) {
        let (manifest, digest) = self.image_manifest().await;
        let uri = format!("/v2/{}/manifests/{tag}", self.name);
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                manifest.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (manifest, digest)
    }

    /// The tag list, with `query` appended as written.
    pub async fn tag_list(&self, query: &str) -> Response {
        let uri = format!("/v2/{}/tags/list{query}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// The empty JSON object, stored as the blob artifact manifests use for their config.
    pub async fn empty_config(&self) -> String {
        let digest = blob_digest(b"{}");
        let parsed: Digest = digest.parse().expect("a valid digest");
        self.store
            .put(&parsed, b"{}".as_slice())
            .await
            .expect("the blob is stored");
        digest
    }

    /// Pushes a referrer to `subject` by digest and returns its bytes and digest.
    pub async fn pushed_referrer(
        &self,
        subject: &[u8],
        subject_digest: &str,
        artifact_type: &str,
    ) -> (Vec<u8>, String) {
        let config = self.empty_config().await;
        let referrer = referrer_manifest(subject, subject_digest, artifact_type, &config);
        let digest = blob_digest(&referrer);
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                referrer.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (referrer, digest)
    }

    /// The referrers of `subject`, with `query` appended as written.
    pub async fn referrers(&self, subject: &str, query: &str) -> Response {
        let uri = format!("/v2/{}/referrers/{subject}{query}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// The manifests port over the registry's database.
    pub fn manifests(&self) -> PostgresManifests {
        PostgresManifests::new(self.pool.clone())
    }

    pub fn repository(&self) -> RepositoryName {
        self.name.parse().expect("a valid repository name")
    }

    /// Pushes a manifest over `layer` and a fresh config under `tag`; returns its bytes and digest.
    pub async fn pushed_manifest_over(&self, layer: &str, tag: &str) -> (Vec<u8>, String) {
        let (config, _) = self.stored_blob(64).await;
        let manifest = image_manifest(&config, &[layer]);
        let digest = blob_digest(&manifest);
        let uri = format!("/v2/{}/manifests/{tag}", self.name);
        let response = self
            .send(
                Method::PUT,
                &uri,
                &[("content-type", OCI_MANIFEST)],
                manifest.clone(),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
        (manifest, digest)
    }

    pub async fn deleted_manifest(&self, digest: &str) {
        let uri = format!("/v2/{}/manifests/{digest}", self.name);
        let response = self.send(Method::DELETE, &uri, &[], Vec::new()).await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
    }

    pub async fn reference_count(&self, digest: &str) -> Option<i64> {
        sqlx::query_scalar("SELECT reference_count FROM blob WHERE digest = $1")
            .bind(digest)
            .fetch_optional(&self.pool)
            .await
            .expect("the blob table is readable")
    }

    pub async fn is_unreferenced(&self, digest: &str) -> bool {
        sqlx::query_scalar("SELECT unreferenced_since IS NOT NULL FROM blob WHERE digest = $1")
            .bind(digest)
            .fetch_one(&self.pool)
            .await
            .expect("the blob is recorded")
    }

    pub async fn mark_being_collected(&self, digest: &str) {
        sqlx::query("UPDATE blob SET is_deleting = true WHERE digest = $1")
            .bind(digest)
            .execute(&self.pool)
            .await
            .expect("the blob is recorded");
    }

    /// Serves this registry on a local port, as an upstream.
    pub async fn serve(&self) -> Served {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let address = listener.local_addr().expect("a bound address");
        let router = self.router.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the upstream serves");
        });
        Served { address, task }
    }

    /// A manifest by tag or digest, read through this registry's repository.
    pub async fn manifest(&self, reference: &str) -> Response {
        let uri = format!("/v2/{}/manifests/{reference}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// A manifest by tag or digest, read through an image below this registry's repository.
    pub async fn manifest_below(&self, path: &str, reference: &str) -> Response {
        let uri = format!("/v2/{}/{path}/manifests/{reference}", self.name);
        self.send(Method::GET, &uri, &[], Vec::new()).await
    }

    /// The (cached, upstream) digests recorded for `tag`, waiting for the background check to record one.
    pub async fn divergences_eventually(&self, tag: &str) -> Vec<(String, String)> {
        for _ in 0..50 {
            let recorded: Vec<(String, String)> = sqlx::query_as(
                "SELECT cached.digest, divergence.upstream_digest
                 FROM upstream_divergence divergence
                 JOIN repository ON repository.id = divergence.repository_id
                 JOIN artefact cached ON cached.id = divergence.cached_artefact_id
                 WHERE repository.name = $1 AND divergence.tag = $2",
            )
            .bind(&self.name)
            .bind(tag)
            .fetch_all(&self.pool)
            .await
            .expect("the divergences are readable");
            if !recorded.is_empty() {
                return recorded;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Vec::new()
    }
}
