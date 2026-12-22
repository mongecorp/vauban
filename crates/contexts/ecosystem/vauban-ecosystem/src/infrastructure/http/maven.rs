//! A Maven repository at `/maven/<repository>`, its files addressed by Maven's repository layout.

use std::sync::Arc;

use axum::Router;
use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

use crate::application::addressed_maven;
use crate::application::port::MavenRepositories;
use crate::domain::MavenPath;

pub const PREFIX: &str = "/maven";

/// The methods a Maven repository answers.
const READING: &str = "GET, HEAD";

/// What the protocol answers from: who a token names, and the Maven repositories they may read.
pub struct Maven<I, R> {
    identity: I,
    repositories: R,
}

impl<I, R> Maven<I, R> {
    pub fn new(identity: I, repositories: R) -> Self {
        Self {
            identity,
            repositories,
        }
    }
}

pub fn router<I, R>(maven: Maven<I, R>) -> Router
where
    I: Identity + 'static,
    R: MavenRepositories + 'static,
{
    Router::new()
        .route("/maven/{*path}", any(answer::<I, R>))
        .with_state(Arc::new(maven))
}

async fn answer<I: Identity, R: MavenRepositories>(
    State(maven): State<Arc<Maven<I, R>>>,
    method: Method,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(path): Path<String>,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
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
    if has_encoded_slash(uri.path()) || addressed.request.parse::<MavenPath>().is_err() {
        return plain(
            StatusCode::BAD_REQUEST,
            "Not a path of Maven's repository layout",
        );
    }
    not_found()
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

fn plain(status: StatusCode, message: &str) -> Response {
    (status, format!("{message}\n")).into_response()
}

fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "Not found")
}

fn unauthorized() -> Response {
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
        .insert(header::ALLOW, HeaderValue::from_static(READING));
    response
}
