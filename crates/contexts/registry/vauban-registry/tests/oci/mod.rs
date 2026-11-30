//! A registry over a real database and an in-memory store, and a client to talk to it.

mod memory_store;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_registry::application::declare_repositories;
use vauban_registry::domain::RepositoryName;
use vauban_registry::infrastructure::http::{Oci, router};
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::contract::{BlobStore, Digest};

use memory_store::MemoryStore;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

pub struct Registry {
    pub name: String,
    router: Router,
    store: std::sync::Arc<MemoryStore>,
}

pub struct Response {
    pub status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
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

impl Registry {
    pub async fn start() -> Self {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
        let pool = PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts");
        let repositories = PostgresRepositories::new(pool);
        let name = format!("push/{}", uuid::Uuid::now_v7().simple());
        let declared: RepositoryName = name.parse().expect("a valid repository name");
        declare_repositories(&repositories, &[declared])
            .await
            .expect("the repository is declared");
        let store = std::sync::Arc::new(MemoryStore::default());
        let router = router(Oci::new(repositories, store.clone()));
        Self {
            name,
            router,
            store,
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
}
