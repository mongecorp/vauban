//! A Maven repository at `/maven/<repository>`, its files addressed by Maven's repository layout.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

use super::maven_deploy::deploy;
use super::maven_download::download;
use crate::application::addressed_maven;
use crate::application::port::{MavenDeployments, MavenDownloads, MavenRepositories};

pub const PREFIX: &str = "/maven";

/// The methods a Maven repository answers.
const ANSWERED: &str = "GET, HEAD, PUT";

/// What the protocol answers from: who a token names, the Maven repositories they may read, and
/// where files are deployed and downloaded.
pub struct Maven<I, R, D, L> {
    identity: I,
    repositories: R,
    deployments: D,
    downloads: L,
}

impl<I, R, D, L> Maven<I, R, D, L> {
    pub fn new(identity: I, repositories: R, deployments: D, downloads: L) -> Self {
        Self {
            identity,
            repositories,
            deployments,
            downloads,
        }
    }
}

pub fn router<I, R, D, L>(maven: Maven<I, R, D, L>) -> Router
where
    I: Identity + 'static,
    R: MavenRepositories + 'static,
    D: MavenDeployments + 'static,
    L: MavenDownloads + 'static,
{
    Router::new()
        .route("/maven/{*path}", any(answer::<I, R, D, L>))
        .with_state(Arc::new(maven))
}

async fn answer<I: Identity, R: MavenRepositories, D: MavenDeployments, L: MavenDownloads>(
    State(maven): State<Arc<Maven<I, R, D, L>>>,
    method: Method,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(path): Path<String>,
    body: Body,
) -> Response {
    if ![Method::GET, Method::HEAD, Method::PUT].contains(&method) {
        return not_allowed();
    }
    let caller = match caller(&maven.identity, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return unauthorized(),
        Err(error) => {
            tracing::error!(%error, "identity failed a Maven request");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable");
        }
    };
    let addressed = match addressed_maven(&maven.repositories, &caller, &path).await {
        Ok(addressed) => addressed,
        Err(error) => {
            tracing::error!(%error, "the Maven repositories failed a request");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable");
        }
    };
    let Some(addressed) = addressed else {
        return match caller.principal() == PrincipalId::ANONYMOUS {
            true => unauthorized(),
            false => not_found(),
        };
    };
    if has_encoded_slash(uri.path()) {
        return malformed();
    }
    if method == Method::PUT {
        return deploy(
            &maven.deployments,
            &caller,
            &addressed.repository,
            addressed.request,
            body,
        )
        .await;
    }
    download(
        &maven.downloads,
        &caller,
        &addressed.repository,
        addressed.request,
        method == Method::HEAD,
    )
    .await
}

pub(super) fn malformed() -> Response {
    plain(
        StatusCode::BAD_REQUEST,
        "Not a path of Maven's repository layout",
    )
}

/// The caller a request's bearer token names, anonymous without one; none for a token that
/// names nobody.
async fn caller(
    identity: &impl Identity,
    headers: &HeaderMap,
) -> Result<Option<Caller>, IdentityError> {
    match bearer(headers) {
        Some(bearer) => identity.resolve(bearer).await,
        None => Ok(Some(Caller::anonymous())),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Whether a segment hides a `/` the decoded path would split it at.
fn has_encoded_slash(raw: &str) -> bool {
    raw.to_ascii_lowercase().contains("%2f")
}

pub(super) fn plain(status: StatusCode, message: &str) -> Response {
    (status, format!("{message}\n")).into_response()
}

pub(super) fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "Not found")
}

pub(super) fn unauthorized() -> Response {
    let mut response = plain(StatusCode::UNAUTHORIZED, "Unauthorized");
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn not_allowed() -> Response {
    let mut response = plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(ANSWERED));
    response
}
