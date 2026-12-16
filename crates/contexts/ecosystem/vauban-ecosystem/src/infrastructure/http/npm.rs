//! The npm registry protocol at `/npm/<repository>`, as the npm client speaks it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::json;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

use crate::application::addressed;
use crate::application::port::NpmRepositories;

pub const PREFIX: &str = "/npm";

const PING: &str = "-/ping";

/// What the protocol answers from: who a token names, and the npm repositories they may read.
pub struct Npm<I, R> {
    identity: I,
    repositories: R,
}

impl<I, R> Npm<I, R> {
    pub fn new(identity: I, repositories: R) -> Self {
        Self {
            identity,
            repositories,
        }
    }
}

pub fn router<I, R>(npm: Npm<I, R>) -> Router
where
    I: Identity + 'static,
    R: NpmRepositories + 'static,
{
    Router::new()
        .route("/npm/{*path}", any(answer::<I, R>))
        .with_state(Arc::new(npm))
}

async fn answer<I: Identity, R: NpmRepositories>(
    State(npm): State<Arc<Npm<I, R>>>,
    method: Method,
    headers: HeaderMap,
    Path(path): Path<String>,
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
    match addressed {
        Some(addressed) if method == Method::GET && addressed.request == PING => {
            Json(json!({})).into_response()
        }
        Some(_) => not_found(),
        None if caller.principal() == PrincipalId::ANONYMOUS => unauthorized(),
        None => not_found(),
    }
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
