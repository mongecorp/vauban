//! The Cargo registry protocol at `/cargo/<repository>`, as Cargo speaks it over a sparse index.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use sha2::{Digest, Sha256};
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};
use vauban_public_origin::PublicOrigin;
use vauban_telemetry::RefusedOnPurpose;

use crate::application::addressed_cargo;
use crate::application::port::{
    CargoIndex, CargoRepositories, CargoRepositoriesUnavailable, CargoRepository,
    CratesUnavailable, FoundCargoRepository,
};
use crate::contract::CrateName;

pub const PREFIX: &str = "/cargo";

/// Where an index says what its registry is, which Cargo reads before any crate.
const CONFIG: &str = "config.json";

/// The page where a principal makes a token, which `cargo login` is pointed at.
const TOKENS: &str = "/tokens";

/// What the protocol answers from: who a token names, the Cargo repositories they may read, and
/// the index of each.
pub struct Cargo<I, R, X> {
    identity: I,
    repositories: R,
    index: X,
    /// Where a client reached this install, as the crates it is pointed at are addressed.
    origin: PublicOrigin,
}

impl<I, R, X> Cargo<I, R, X> {
    pub fn new(identity: I, repositories: R, index: X, origin: PublicOrigin) -> Self {
        Self {
            identity,
            repositories,
            index,
            origin,
        }
    }
}

pub fn router<I, R, X>(cargo: Cargo<I, R, X>) -> Router
where
    I: Identity + 'static,
    R: CargoRepositories + 'static,
    X: CargoIndex + 'static,
{
    Router::new()
        .route("/cargo/{*path}", get(answer::<I, R, X>))
        .with_state(Arc::new(cargo))
}

async fn answer<I: Identity, R: CargoRepositories, X: CargoIndex>(
    State(cargo): State<Arc<Cargo<I, R, X>>>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let peer = peer.ok().map(|ConnectInfo(peer)| peer.ip());
    let origin = cargo.origin.reached_by(peer, &headers);
    let caller = match caller(&cargo.identity, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return unauthorized(&origin),
        Err(error) => {
            tracing::error!(%error, "identity failed a Cargo request");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let addressed = match addressed_cargo(&cargo.repositories, &caller, &path).await {
        Ok(Some(addressed)) => addressed,
        Ok(None) if caller.principal() == PrincipalId::ANONYMOUS => return unauthorized(&origin),
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return unavailable(&error),
    };
    if addressed.request == CONFIG {
        return config(&cargo.repositories, addressed.repository, &origin).await;
    }
    let Some(crate_name) = CrateName::filed_at(addressed.request) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let read = cargo
        .index
        .index_file(&caller, &addressed.repository, &crate_name)
        .await;
    match read {
        Ok(Some(content)) => index_file(content, &headers),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(failed) => crates_failed(&failed),
    }
}

/// Where the repository's crates are, and whether Cargo sends its token with every request: it
/// does unless anyone may read the repository.
async fn config(
    repositories: &impl CargoRepositories,
    repository: CargoRepository,
    origin: &str,
) -> Response {
    let name = &repository.name;
    let is_token_required = match repositories.find(&Caller::anonymous(), name).await {
        Ok(found) => !matches!(found, Some(FoundCargoRepository::Readable(_))),
        Err(error) => return unavailable(&error),
    };
    Json(json!({
        "dl": format!("{origin}{PREFIX}/{name}/api/v1/crates"),
        "auth-required": is_token_required,
    }))
    .into_response()
}

/// The index file `content`, unless the client already holds it.
fn index_file(content: Bytes, headers: &HeaderMap) -> Response {
    let entity_tag = format!("\"{}\"", STANDARD.encode(Sha256::digest(&content)));
    let is_held = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|held| held.to_str().ok())
        .is_some_and(|held| held.trim_start_matches("W/") == entity_tag);
    let entity_tag = [(header::ETAG, entity_tag)];
    if is_held {
        return (StatusCode::NOT_MODIFIED, entity_tag).into_response();
    }
    let plain = [(header::CONTENT_TYPE, "text/plain")];
    (entity_tag, plain, content).into_response()
}

/// A bad gateway where an upstream failed the read, unavailable with its wait where it limits
/// requests, and unavailable where Vauban failed.
fn crates_failed(failed: &CratesUnavailable) -> Response {
    match failed {
        CratesUnavailable::UpstreamFailed(_) => {
            tracing::error!(%failed, "a Cargo request failed");
            StatusCode::BAD_GATEWAY.into_response()
        }
        CratesUnavailable::UpstreamLimited { retry_after } => {
            tracing::warn!(%failed, "a Cargo request failed");
            undecided(*retry_after)
        }
        CratesUnavailable::Unavailable(_) => {
            tracing::error!(%failed, "a Cargo request failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Unavailable on purpose, asked again after `retry_after`.
fn undecided(retry_after: Option<Duration>) -> Response {
    let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
    response.extensions_mut().insert(RefusedOnPurpose);
    if let Some(retry_after) = retry_after {
        let seconds = header::HeaderValue::from(retry_after.as_secs());
        response.headers_mut().insert(header::RETRY_AFTER, seconds);
    }
    response
}

/// Who the token Cargo sends names, anonymous when it sends none; none for a token that is not
/// live. Cargo sends it alone, without a scheme.
async fn caller(
    identity: &impl Identity,
    headers: &HeaderMap,
) -> Result<Option<Caller>, IdentityError> {
    match headers.get(header::AUTHORIZATION) {
        Some(token) => match token.to_str() {
            Ok(token) => identity.resolve(token).await,
            Err(_) => Ok(None),
        },
        None => Ok(Some(Caller::anonymous())),
    }
}

fn unauthorized(origin: &str) -> Response {
    let login = format!("Cargo login_url=\"{origin}{TOKENS}\"");
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, login)],
    )
        .into_response()
}

fn unavailable(error: &CargoRepositoriesUnavailable) -> Response {
    tracing::error!(%error, "the Cargo repositories failed a request");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}
