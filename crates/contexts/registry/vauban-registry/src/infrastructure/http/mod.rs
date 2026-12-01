//! The OCI distribution protocol at `/v2`, verbatim (VADR-021).

mod blobs;
mod error;
mod manifests;
mod referrers;
mod remote;
mod route;
mod tags;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use futures_util::TryStreamExt;
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use vauban_storage::contract::{BlobStore, BlobUploads};

use self::error::OciError;
use self::route::Endpoint;
use vauban_identity_contract::PrincipalId;

use crate::application::port::{
    Access, AuditTrail, Manifests, ReadAccess, Repositories, RepositoriesError,
};
use crate::domain::{Repository, RepositoryKind, RepositoryName, ResolutionOrder};
use crate::infrastructure::upstream::HttpUpstream;

/// The protocol's state, as every request shares it.
type Shared<R, M, S, T, G> = Arc<Oci<R, M, S, T, G>>;

/// What the protocol answers from: the declared repositories, their manifests and the blobs,
/// the trail it accounts to, and who may read what.
pub struct Oci<R, M, S, T, G> {
    repositories: R,
    manifests: M,
    store: Arc<S>,
    upstream: HttpUpstream,
    trail: T,
    reads: G,
}

impl<R, M, S, T, G> Oci<R, M, S, T, G> {
    pub fn new(
        repositories: R,
        manifests: M,
        store: Arc<S>,
        upstream: HttpUpstream,
        trail: T,
        reads: G,
    ) -> Self {
        Self {
            repositories,
            manifests,
            store,
            upstream,
            trail,
            reads,
        }
    }
}

impl<R: Repositories, M, S, T, G> Oci<R, M, S, T, G> {
    /// The repository a request names, if configuration declared it.
    async fn declared(&self, name: &str) -> Result<Repository, OciError> {
        let name: RepositoryName = name.parse().map_err(|_| OciError::NameInvalid)?;
        match self.repositories.find(&name).await {
            Ok(Some(repository)) => Ok(repository),
            Ok(None) => self.below_a_declared(name).await,
            Err(error) => {
                tracing::error!(%error, "the repositories failed a request");
                Err(OciError::Unavailable)
            }
        }
    }

    /// An image below a declared remote, as the repository it becomes on its first pull, or
    /// below a declared virtual repository, over the same path below each of its members.
    async fn below_a_declared(&self, name: RepositoryName) -> Result<Repository, OciError> {
        let text = name.to_string();
        let mut ancestors = text
            .match_indices('/')
            .map(|(at, _)| at)
            .collect::<Vec<_>>();
        ancestors.reverse();
        for at in ancestors {
            let ancestor: RepositoryName = text[..at].parse().map_err(|_| OciError::NameInvalid)?;
            let found = self.repositories.find(&ancestor).await.map_err(|error| {
                tracing::error!(%error, "the repositories failed a request");
                OciError::Unavailable
            })?;
            let Some(found) = found else {
                continue;
            };
            let path = &text[at + 1..];
            return match found.kind() {
                RepositoryKind::Local => Err(OciError::NameUnknown),
                RepositoryKind::Remote => {
                    let upstream = found
                        .upstream()
                        .expect("a remote repository has an upstream");
                    Ok(
                        Repository::remote(name, found.ecosystem(), upstream.below(path))
                            .below(&found),
                    )
                }
                RepositoryKind::Virtual => {
                    let members = found
                        .members()
                        .iter()
                        .map(|member| format!("{member}/{path}").parse())
                        .collect::<Result<_, _>>()
                        .map_err(|_| OciError::NameInvalid)?;
                    Ok(Repository::virtual_over(name, found.ecosystem(), members).below(&found))
                }
            };
        }
        Err(OciError::NameUnknown)
    }

    /// The repositories a virtual repository's members name, in the order it resolves through.
    async fn resolution_order(&self, group: &Repository) -> Result<ResolutionOrder, OciError> {
        let mut candidates = Vec::new();
        for member in group.members() {
            match self.declared(&member.to_string()).await {
                Ok(candidate) => candidates.push(candidate),
                Err(OciError::NameUnknown) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(ResolutionOrder::new(candidates))
    }

    /// Keeps a repository first met below a remote, once something is pulled into it.
    async fn keep(&self, repository: &Repository) -> Result<(), OciError> {
        match self.repositories.create(repository).await {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => Ok(()),
            Err(error) => {
                tracing::error!(%error, "the repositories failed a request");
                Err(OciError::Unavailable)
            }
        }
    }

    /// The repository a request reads from: declared, and readable by whoever asks. Until registry
    /// tokens (4.3), every request asks as the anonymous principal.
    async fn readable(&self, name: &str) -> Result<Repository, OciError>
    where
        G: ReadAccess,
    {
        let repository = self.declared(name).await?;
        self.may_read(&repository).await?;
        Ok(repository)
    }

    async fn may_read(&self, repository: &Repository) -> Result<(), OciError>
    where
        G: ReadAccess,
    {
        match self.reads.to(PrincipalId::ANONYMOUS, repository).await {
            Access::Granted => Ok(()),
            Access::Refused => Err(OciError::Unauthorized),
            Access::Undecidable => {
                tracing::error!(
                    repository = %repository.name(),
                    "authorisation could not answer; the pull is served"
                );
                Ok(())
            }
        }
    }

    /// The repository a request pushes to: declared, and hosting what is pushed to it.
    async fn declared_local(&self, name: &str) -> Result<Repository, OciError> {
        let repository = self.declared(name).await?;
        match repository.kind() {
            RepositoryKind::Local => Ok(repository),
            RepositoryKind::Remote | RepositoryKind::Virtual => Err(OciError::Unsupported),
        }
    }
}

pub fn router<R, M, S, T, G>(oci: Oci<R, M, S, T, G>) -> Router
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail + 'static,
    G: ReadAccess + 'static,
{
    Router::new()
        .route("/v2/", get(version_check))
        .route("/v2/{*path}", any(dispatch::<R, M, S, T, G>))
        .with_state(Arc::new(oci))
}

async fn version_check() -> impl IntoResponse {
    (
        [("docker-distribution-api-version", "registry/2.0")],
        Json(serde_json::json!({})),
    )
}

async fn dispatch<R, M, S, T, G>(
    State(oci): State<Shared<R, M, S, T, G>>,
    method: Method,
    Path(path): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail + 'static,
    G: ReadAccess + 'static,
{
    let Some(endpoint) = route::endpoint(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let answer = match (endpoint, method) {
        (Endpoint::Uploads { name }, Method::POST) => blobs::start(&oci, name, &query, body).await,
        (Endpoint::Upload { name, upload }, Method::PATCH) => {
            blobs::append(&oci, name, upload, &headers, body).await
        }
        (Endpoint::Upload { name, upload }, Method::PUT) => {
            blobs::close(&oci, name, upload, &query, body).await
        }
        (Endpoint::Upload { name, upload }, Method::GET) => {
            blobs::progress(&oci, name, upload).await
        }
        (Endpoint::Upload { name, upload }, Method::DELETE) => {
            blobs::cancel(&oci, name, upload).await
        }
        (Endpoint::Blob { name, digest }, Method::HEAD) => blobs::exists(&oci, name, digest).await,
        (Endpoint::Blob { name, digest }, Method::GET) => blobs::fetch(&oci, name, digest).await,
        (Endpoint::Manifest { name, reference }, Method::GET) => {
            let answer = manifests::get(&oci, name, reference).await;
            if answer.is_ok() {
                remote::watch_tag(oci.clone(), name.to_owned(), reference.to_owned());
            }
            answer
        }
        (Endpoint::Manifest { name, reference }, Method::HEAD) => {
            manifests::head(&oci, name, reference).await
        }
        (Endpoint::Manifest { name, reference }, Method::DELETE) => {
            manifests::delete(&oci, name, reference).await
        }
        (Endpoint::Tags { name }, Method::GET) => tags::list(&oci, name, &query).await,
        (Endpoint::Referrers { name, subject }, Method::GET) => {
            referrers::list(&oci, name, subject, &query).await
        }
        (Endpoint::Manifest { name, reference }, Method::PUT) => {
            manifests::put(&oci, name, reference, &headers, body).await
        }
        _ => Err(OciError::Unsupported),
    };
    answer.unwrap_or_else(IntoResponse::into_response)
}

/// A request body as the byte stream the blob store reads.
fn content(body: Body) -> impl AsyncRead + Unpin + Send {
    StreamReader::new(body.into_data_stream().map_err(std::io::Error::other))
}
