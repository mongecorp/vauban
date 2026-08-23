use std::path::Path;

use axum::Json;
use axum::Router;
use serde::Serialize;
use tower_http::services::{ServeDir, ServeFile};
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Vauban",
        description = "Supply chain and registry. OCI, npm and Maven, with policy enforced \
                       at promotion and on the pull path.",
        license(name = "EUPL-1.2", identifier = "EUPL-1.2")
    ),
    tags(
        (name = "operations", description = "Liveness, readiness and build identity.")
    )
)]
struct ApiDoc;

#[derive(Serialize, ToSchema)]
pub struct Health {
    /// `ok` when the process is serving. Readiness is a separate route.
    #[schema(example = "ok")]
    pub status: &'static str,
    #[schema(example = "0.1.0")]
    pub version: &'static str,
}

/// Liveness.
#[utoipa::path(
    get,
    path = "/health",
    tag = "operations",
    responses((status = 200, description = "The process is serving", body = Health))
)]
async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

pub fn api() -> (Router, utoipa::openapi::OpenApi) {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .split_for_parts()
}

pub fn openapi() -> utoipa::openapi::OpenApi {
    api().1
}

pub fn router() -> Router {
    api().0
}

/// Unknown paths fall back to `index.html`; a missing directory serves the API alone.
pub fn router_with_ui(static_dir: Option<&Path>) -> Router {
    let router = router();

    match static_dir.filter(|dir| dir.is_dir()) {
        Some(dir) => {
            let index = dir.join("index.html");
            router.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)))
        }
        None => router,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_appears_in_the_specification() {
        let (_, spec) = api();
        assert!(
            spec.paths.paths.contains_key("/health"),
            "handlers registered through OpenApiRouter must appear in the spec"
        );
    }
}
