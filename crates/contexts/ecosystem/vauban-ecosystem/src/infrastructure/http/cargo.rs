//! The Cargo registry protocol at `/cargo/<repository>`, as Cargo speaks it over a sparse index.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use vauban_identity_contract::Caller;
use vauban_public_origin::PublicOrigin;

use crate::application::addressed_cargo;
use crate::application::port::CargoRepositories;

pub const PREFIX: &str = "/cargo";

/// Where an index says what its registry is, which Cargo reads before any crate.
const CONFIG: &str = "config.json";

/// What the protocol answers from: the Cargo repositories the caller may read.
pub struct Cargo<R> {
    repositories: R,
    /// Where a client reached this install, as the crates it is pointed at are addressed.
    origin: PublicOrigin,
}

impl<R> Cargo<R> {
    pub fn new(repositories: R, origin: PublicOrigin) -> Self {
        Self {
            repositories,
            origin,
        }
    }
}

pub fn router<R: CargoRepositories + 'static>(cargo: Cargo<R>) -> Router {
    Router::new()
        .route("/cargo/{*path}", get(answer::<R>))
        .with_state(Arc::new(cargo))
}

async fn answer<R: CargoRepositories>(
    State(cargo): State<Arc<Cargo<R>>>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let addressed = match addressed_cargo(&cargo.repositories, &Caller::anonymous(), &path).await {
        Ok(Some(addressed)) => addressed,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!(%error, "the Cargo repositories failed a request");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    if addressed.request != CONFIG {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = peer.ok().map(|ConnectInfo(peer)| peer.ip());
    let origin = cargo.origin.reached_by(peer, &headers);
    let repository = addressed.repository.name;
    Json(json!({ "dl": format!("{origin}{PREFIX}/{repository}/api/v1/crates") })).into_response()
}
