//! The OCI distribution protocol at `/v2`, verbatim.

mod artefacts;
mod blobs;
mod ecosystem;
mod enforcement;
mod error;
mod listed_image;
mod manifests;
mod promotion_preview;
mod promotions;
mod referrers;
mod remote;
mod repositories;
mod room;
mod route;
mod tags;

pub use artefacts::{
    ARTEFACT, ARTEFACTS, ArtefactsApi, artefacts_router, openapi as artefacts_openapi,
};
pub use enforcement::{
    EnforcementApi, openapi as repository_enforcement_openapi, repository_enforcement_router,
};
pub use promotion_preview::{
    ArtefactPromotionApi, PROMOTION_PREVIEW, PROMOTION_TARGETS, artefact_promotion_router,
    openapi as promotion_preview_openapi,
};
pub use promotions::{Promotions, openapi, promotions_router};
pub use repositories::{
    REPOSITORIES, RepositoriesApi, openapi as repositories_openapi, repositories_router,
};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use futures_util::TryStreamExt;
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use vauban_ecosystem::contract::Ecosystem;
use vauban_policy_contract::{Enforcement, PullDecision};
use vauban_public_origin::PublicOrigin;
use vauban_storage::contract::{BlobStore, BlobUploads, Digest};

use self::error::OciError;
use self::route::Endpoint;
use vauban_identity_contract::{Action, Caller, PrincipalId};

use crate::application::PulledManifests;
use crate::application::port::{
    Access, Asking, AuditTrail, Manifests, Repositories, RepositoriesError, RepositoryAccess,
};
use crate::domain::{Repository, RepositoryKind, RepositoryName, ResolutionOrder};
use crate::infrastructure::upstream::HttpUpstream;

/// What a request does with a repository.
#[derive(Debug, Clone, Copy)]
pub(super) enum Use {
    Read,
    Write,
}

impl Use {
    fn action(self) -> Action {
        match self {
            Self::Read => Action::Read,
            Self::Write => Action::Write,
        }
    }
}

/// Who a request is, and where its client is sent to sign in.
pub(super) struct Who {
    asking: Asking,
    realm: String,
}

impl Who {
    /// The caller acting; only a request that was decided as someone is one.
    fn caller(&self) -> Caller {
        match &self.asking {
            Asking::As(caller) => caller.clone(),
            Asking::Nobody | Asking::Undecidable => Caller::anonymous(),
        }
    }

    fn principal(&self) -> PrincipalId {
        self.caller().principal()
    }

    fn challenge(&self, repository: &Repository, is_read: bool) -> OciError {
        let actions = if is_read { "pull" } else { "pull,push" };
        OciError::Unauthorized(format!(
            "Bearer realm=\"{}\",service=\"{SERVICE}\",scope=\"repository:{}:{actions}\"",
            self.realm,
            repository.name()
        ))
    }
}

/// The name the token endpoint and its challenges give this registry.
const SERVICE: &str = "vauban";

/// Where a client is sent for a bearer token: this install, where `origin` says the request
/// from `peer` reached it.
fn realm(origin: &PublicOrigin, peer: Peer, headers: &HeaderMap) -> String {
    let peer = peer.ok().map(|ConnectInfo(peer)| peer.ip());
    format!("{}/v2/token", origin.reached_by(peer, headers))
}

/// The address a request arrived from, when the server was run to record it.
type Peer = Result<ConnectInfo<SocketAddr>, ExtensionRejection>;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// The protocol's state, as every request shares it.
type Shared<R, M, S, T, G, E> = Arc<Oci<R, M, S, T, G, E>>;

/// What the protocol answers from: the declared repositories, their manifests and the blobs,
/// the trail it accounts to, who may read what, and the policy a repository may enforce.
pub struct Oci<R, M, S, T, G, E = Unenforced> {
    repositories: R,
    manifests: M,
    store: Arc<S>,
    upstream: HttpUpstream,
    trail: T,
    access: G,
    enforcement: E,
    pulled: Arc<PulledManifests>,
    /// Where people reach Vauban, under which a refusal's denial has its page.
    public_url: Option<String>,
    /// Where a client reached this install, as its token realm is addressed.
    origin: PublicOrigin,
}

impl<R, M, S, T, G, E> Oci<R, M, S, T, G, E> {
    /// The same protocol, sending clients for a token where `origin` says they reached it.
    pub fn reached_through(self, origin: PublicOrigin) -> Self {
        Self { origin, ..self }
    }

    /// The same protocol, printing each refusal's address under `public_url`.
    pub fn addressing_denials_at(self, public_url: &str) -> Self {
        Self {
            public_url: Some(public_url.trim_end_matches('/').to_owned()),
            ..self
        }
    }

    /// The page of the denial under `reference`, where people reach Vauban.
    fn denial_address(&self, reference: &str) -> Option<String> {
        let public_url = self.public_url.as_ref()?;
        Some(format!("{public_url}/supply/denials/{reference}"))
    }
}

impl<R, M, S, T, G> Oci<R, M, S, T, G> {
    pub fn new(
        repositories: R,
        manifests: M,
        store: Arc<S>,
        upstream: HttpUpstream,
        trail: T,
        access: G,
    ) -> Self {
        Self {
            repositories,
            manifests,
            store,
            upstream,
            trail,
            access,
            enforcement: Unenforced,
            pulled: Arc::default(),
            public_url: None,
            origin: PublicOrigin::default(),
        }
    }

    /// The same protocol, holding what it serves in `pulled` until a flush writes it.
    pub fn recording_pulls_in(self, pulled: Arc<PulledManifests>) -> Self {
        Self { pulled, ..self }
    }

    /// The same protocol, asking `enforcement` about pulls from repositories that enforce policy.
    pub fn enforcing<E: Enforcement>(self, enforcement: E) -> Oci<R, M, S, T, G, E> {
        Oci {
            repositories: self.repositories,
            manifests: self.manifests,
            store: self.store,
            upstream: self.upstream,
            trail: self.trail,
            access: self.access,
            enforcement,
            pulled: self.pulled,
            public_url: self.public_url,
            origin: self.origin,
        }
    }
}

/// No policy to ask: every pull is served, as before enforcement is wired.
pub struct Unenforced;

impl Enforcement for Unenforced {
    async fn on_pull(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl vauban_policy_contract::PushTime,
    ) -> PullDecision {
        PullDecision::Serve
    }
}

impl<R: Repositories, M, S, T, G, E> Oci<R, M, S, T, G, E> {
    /// The OCI repository a request names, if configuration declared it.
    async fn declared(&self, name: &str) -> Result<Repository, OciError> {
        let name: RepositoryName = name.parse().map_err(|_| OciError::NameInvalid)?;
        let repository = match self.repositories.find(&name).await {
            Ok(Some(repository)) => repository,
            Ok(None) => self.below_a_declared(name).await?,
            Err(error) => {
                tracing::error!(%error, "the repositories failed a request");
                return Err(OciError::Unavailable);
            }
        };
        match repository.ecosystem() {
            Ecosystem::Oci => Ok(repository),
            Ecosystem::Npm | Ecosystem::Maven => Err(OciError::NameUnknown),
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

    /// The repository a request reads from: declared, and readable by whoever asks.
    async fn readable(&self, name: &str, who: &Who) -> Result<Repository, OciError>
    where
        G: RepositoryAccess,
        E: Enforcement,
    {
        let repository = self.declared(name).await?;
        self.may(&repository, Use::Read, who).await?;
        Ok(repository)
    }

    /// The repository a request pushes to: declared, local, in service, and writable by
    /// whoever asks.
    async fn writable(&self, name: &str, who: &Who) -> Result<Repository, OciError>
    where
        G: RepositoryAccess,
        E: Enforcement,
    {
        let repository = self.declared_local(name).await?;
        self.may(&repository, Use::Write, who).await?;
        in_service(&repository)?;
        Ok(repository)
    }

    /// Whether whoever asks may put `repository` to `intended` use. Without a credential, a
    /// refusal asks for one; with one, it is a denial. Nothing is served when nobody can answer.
    async fn may(&self, repository: &Repository, intended: Use, who: &Who) -> Result<(), OciError>
    where
        G: RepositoryAccess,
        E: Enforcement,
    {
        let is_read = matches!(intended, Use::Read);
        let caller = match &who.asking {
            Asking::As(caller) => caller,
            Asking::Nobody => return Err(who.challenge(repository, is_read)),
            Asking::Undecidable => return Err(undecidable(repository)),
        };
        match self
            .access
            .decide(caller, intended.action(), repository)
            .await
        {
            Access::Granted => Ok(()),
            Access::Undecidable => Err(undecidable(repository)),
            Access::Refused if caller.principal() == PrincipalId::ANONYMOUS => {
                Err(who.challenge(repository, is_read))
            }
            Access::Refused => Err(OciError::Denied),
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

/// The prefix the OCI distribution protocol answers under, and no other ecosystem may.
pub const PREFIX: &str = "/v2";

pub fn router<R, M, S, T, G, E>(oci: Oci<R, M, S, T, G, E>) -> Router
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    S: BlobStore + BlobUploads + 'static,
    T: AuditTrail + 'static,
    G: RepositoryAccess + 'static,
    E: Enforcement + 'static,
{
    Router::new()
        .route("/v2/", get(version_check::<R, M, S, T, G, E>))
        .route("/v2/{*path}", any(dispatch::<R, M, S, T, G, E>))
        .with_state(Arc::new(oci))
}

/// A refusal of a request on `repository` whose access authorisation could not decide.
fn undecidable(repository: &Repository) -> OciError {
    tracing::error!(
        repository = %repository.name(),
        "authorisation could not answer; the request is refused"
    );
    OciError::AccessUndecidable
}

/// The distribution base: answered once the client holds a bearer token, anonymous or not, so a
/// client that holds none is sent for one.
async fn version_check<R, M, S, T, G: RepositoryAccess, E: Enforcement>(
    State(oci): State<Shared<R, M, S, T, G, E>>,
    peer: Peer,
    headers: HeaderMap,
) -> Response {
    let asking = match bearer(&headers) {
        None => Asking::Nobody,
        Some(token) => oci.access.caller(Some(token)).await,
    };
    if asking == Asking::Nobody {
        let challenge = format!(
            "Bearer realm=\"{}\",service=\"{SERVICE}\"",
            realm(&oci.origin, peer, &headers)
        );
        return OciError::Unauthorized(challenge).into_response();
    }
    (
        [("docker-distribution-api-version", "registry/2.0")],
        Json(serde_json::json!({})),
    )
        .into_response()
}

async fn dispatch<R, M, S, T, G, E>(
    State(oci): State<Shared<R, M, S, T, G, E>>,
    peer: Peer,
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
    G: RepositoryAccess + 'static,
    E: Enforcement + 'static,
{
    let Some(endpoint) = route::endpoint(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let who = Who {
        asking: oci.access.caller(bearer(&headers)).await,
        realm: realm(&oci.origin, peer, &headers),
    };
    let who = &who;
    let answer = match (endpoint, method) {
        (Endpoint::Uploads { name }, Method::POST) => {
            blobs::start(&oci, who, name, &query, body).await
        }
        (Endpoint::Upload { name, upload }, Method::PATCH) => {
            blobs::append(&oci, who, name, upload, &headers, body).await
        }
        (Endpoint::Upload { name, upload }, Method::PUT) => {
            blobs::close(&oci, who, name, upload, &query, body).await
        }
        (Endpoint::Upload { name, upload }, Method::GET) => {
            blobs::progress(&oci, who, name, upload).await
        }
        (Endpoint::Upload { name, upload }, Method::DELETE) => {
            blobs::cancel(&oci, who, name, upload).await
        }
        (Endpoint::Blob { name, digest }, Method::HEAD) => {
            blobs::exists(&oci, who, name, digest).await
        }
        (Endpoint::Blob { name, digest }, Method::GET) => {
            blobs::fetch(&oci, who, name, digest).await
        }
        (Endpoint::Manifest { name, reference }, Method::GET) => {
            let answer = manifests::get(&oci, who, name, reference).await;
            if answer.is_ok() {
                remote::watch_tag(oci.clone(), name.to_owned(), reference.to_owned());
            }
            answer
        }
        (Endpoint::Manifest { name, reference }, Method::HEAD) => {
            manifests::head(&oci, who, name, reference).await
        }
        (Endpoint::Manifest { name, reference }, Method::DELETE) => {
            manifests::delete(&oci, who, name, reference).await
        }
        (Endpoint::Tags { name }, Method::GET) => tags::list(&oci, who, name, &query).await,
        (Endpoint::Referrers { name, subject }, Method::GET) => {
            referrers::list(&oci, who, name, subject, &query).await
        }
        (Endpoint::Manifest { name, reference }, Method::PUT) => {
            manifests::put(&oci, who, name, reference, &headers, body).await
        }
        _ => Err(OciError::Unsupported),
    };
    answer.unwrap_or_else(IntoResponse::into_response)
}

/// A request body as the byte stream the blob store reads.
fn content(body: Body) -> impl AsyncRead + Unpin + Send {
    StreamReader::new(body.into_data_stream().map_err(std::io::Error::other))
}

/// Refuses a write into a repository no longer declared: it is kept read-only.
fn in_service(repository: &Repository) -> Result<(), OciError> {
    match repository.is_retired() {
        true => Err(OciError::Retired),
        false => Ok(()),
    }
}
