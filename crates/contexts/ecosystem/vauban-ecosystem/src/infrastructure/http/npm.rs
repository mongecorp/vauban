//! The npm registry protocol at `/npm/<repository>`, as the npm client speaks it.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::json;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

use crate::application::addressed;
use crate::application::port::{NpmPackages, NpmRepositories, NpmRepository, PublishRefused};
use crate::domain::Publication;

pub const PREFIX: &str = "/npm";

/// The largest publication accepted: a 64 MiB tarball in base64, with its metadata.
pub const MAX_PUBLICATION_BYTES: usize = 64 * 1024 * 1024 / 3 * 4 + 1024 * 1024;

const PING: &str = "-/ping";

/// What the protocol answers from: who a token names, the npm repositories they may read, and
/// where what they publish is kept.
pub struct Npm<I, R, P> {
    identity: I,
    repositories: R,
    packages: P,
}

impl<I, R, P> Npm<I, R, P> {
    pub fn new(identity: I, repositories: R, packages: P) -> Self {
        Self {
            identity,
            repositories,
            packages,
        }
    }
}

pub fn router<I, R, P>(npm: Npm<I, R, P>) -> Router
where
    I: Identity + 'static,
    R: NpmRepositories + 'static,
    P: NpmPackages + 'static,
{
    Router::new()
        .route("/npm/{*path}", any(answer::<I, R, P>))
        .with_state(Arc::new(npm))
}

async fn answer<I: Identity, R: NpmRepositories, P: NpmPackages>(
    State(npm): State<Arc<Npm<I, R, P>>>,
    method: Method,
    headers: HeaderMap,
    Path(path): Path<String>,
    body: Body,
) -> Response {
    let caller = match caller(&npm.identity, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return unauthorized(),
        Err(error) => {
            tracing::error!(%error, "identity failed an npm request");
            return unavailable();
        }
    };
    let addressed = match addressed(&npm.repositories, &caller, &path).await {
        Ok(addressed) => addressed,
        Err(error) => {
            tracing::error!(%error, "the npm repositories failed a request");
            return unavailable();
        }
    };
    let Some(addressed) = addressed else {
        return match is_anonymous(&caller) {
            true => unauthorized(),
            false => not_found(),
        };
    };
    match (method, addressed.request) {
        (Method::GET, PING) => Json(json!({})).into_response(),
        (Method::PUT, package) if is_unscoped_package(package) => {
            publish(&npm.packages, &caller, &addressed.repository, package, body).await
        }
        _ => not_found(),
    }
}

/// Keeps the version a publication carries, once its tarball matches its integrity.
async fn publish(
    packages: &impl NpmPackages,
    caller: &Caller,
    repository: &NpmRepository,
    package: &str,
    body: Body,
) -> Response {
    let Ok(document) = to_bytes(body, MAX_PUBLICATION_BYTES).await else {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The publication is too large",
        );
    };
    let publication = match Publication::read(package, &document) {
        Ok(publication) => publication,
        Err(invalid) => return error(StatusCode::BAD_REQUEST, &invalid.to_string()),
    };
    let version = publication.version.clone();
    match packages.publish(caller, repository, publication).await {
        Ok(()) => (StatusCode::CREATED, Json(json!({}))).into_response(),
        Err(PublishRefused::NotPermitted) if is_anonymous(caller) => unauthorized(),
        Err(PublishRefused::VersionTaken) => error(
            StatusCode::FORBIDDEN,
            &format!("You cannot publish over the previously published versions: {version}."),
        ),
        Err(PublishRefused::Unavailable(error)) => {
            tracing::error!(%error, "the npm packages failed a publication");
            unavailable()
        }
        Err(refused) => error(StatusCode::FORBIDDEN, &refused.to_string()),
    }
}

/// An unscoped package name, which is one path segment; scoped names are not published yet.
fn is_unscoped_package(request: &str) -> bool {
    !request.is_empty() && !request.contains('/') && !request.starts_with(['@', '-', '.'])
}

fn is_anonymous(caller: &Caller) -> bool {
    caller.principal() == PrincipalId::ANONYMOUS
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

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "Not found")
}

fn unauthorized() -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "Unauthorized");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Bearer"),
    );
    response
}

fn unavailable() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable")
}
