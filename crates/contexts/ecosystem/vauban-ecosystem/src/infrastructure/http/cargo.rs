//! The Cargo registry protocol at `/cargo/<repository>`, as Cargo speaks it over a sparse index.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};
use vauban_public_origin::PublicOrigin;

use crate::application::addressed_cargo;
use crate::application::port::{
    CargoRepositories, CargoRepositoriesUnavailable, CargoRepository, FoundCargoRepository,
};

pub const PREFIX: &str = "/cargo";

/// Where an index says what its registry is, which Cargo reads before any crate.
const CONFIG: &str = "config.json";

/// The page where a principal makes a token, which `cargo login` is pointed at.
const TOKENS: &str = "/tokens";

/// What the protocol answers from: who a token names, and the Cargo repositories they may read.
pub struct Cargo<I, R> {
    identity: I,
    repositories: R,
    /// Where a client reached this install, as the crates it is pointed at are addressed.
    origin: PublicOrigin,
}

impl<I, R> Cargo<I, R> {
    pub fn new(identity: I, repositories: R, origin: PublicOrigin) -> Self {
        Self {
            identity,
            repositories,
            origin,
        }
    }
}

pub fn router<I: Identity + 'static, R: CargoRepositories + 'static>(cargo: Cargo<I, R>) -> Router {
    Router::new()
        .route("/cargo/{*path}", get(answer::<I, R>))
        .with_state(Arc::new(cargo))
}

async fn answer<I: Identity, R: CargoRepositories>(
    State(cargo): State<Arc<Cargo<I, R>>>,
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
    match addressed.request {
        CONFIG => config(&cargo.repositories, addressed.repository, &origin).await,
        _ => StatusCode::NOT_FOUND.into_response(),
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
