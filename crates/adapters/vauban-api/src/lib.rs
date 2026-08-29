use std::path::Path;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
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

type Document = Bytes;

const REFERENCE_PATH: &str = "/reference";
const DOCUMENT_PATH: &str = "/openapi.json";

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

/// The OpenAPI document.
#[utoipa::path(
    get,
    path = DOCUMENT_PATH,
    tag = "operations",
    responses((status = 200, description = "The OpenAPI document", body = Object))
)]
async fn openapi_document(State(document): State<Document>) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], document)
}

/// The Scalar viewer and the bundle it loads, both served from this binary.
fn reference() -> Router {
    let configuration = serde_json::json!({
        "url": DOCUMENT_PATH,
        "withDefaultFonts": false,
        "agent": { "disabled": true },
        "mcp": { "disabled": true },
        "showOperationId": true,
        "showDeveloperTools": "never"
    });

    scalar_api_reference::axum::router(REFERENCE_PATH, &configuration)
}

pub fn api() -> (Router, utoipa::openapi::OpenApi) {
    let (router, spec) = OpenApiRouter::<Document>::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .routes(routes!(openapi_document))
        .split_for_parts();

    let document = spec.to_json().expect("the document serialises");

    (
        router.with_state(Bytes::from(document)).merge(reference()),
        spec,
    )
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
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    use super::*;

    async fn get(path: &str) -> (StatusCode, Option<String>, String) {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().expect("header").to_owned());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");

        (
            status,
            content_type,
            String::from_utf8_lossy(&body).into_owned(),
        )
    }

    #[tokio::test]
    async fn the_specification_is_served_over_http() {
        let (status, content_type, body) = get("/openapi.json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/json"));

        let served: utoipa::openapi::OpenApi =
            serde_json::from_str(&body).expect("a document a viewer can parse");
        assert_eq!(
            served.paths.paths.keys().collect::<Vec<_>>(),
            openapi().paths.paths.keys().collect::<Vec<_>>(),
            "the served document is the document the handlers describe"
        );
    }

    #[tokio::test]
    async fn the_reference_reaches_no_network_to_render() {
        let (status, content_type, body) = get("/reference").await;

        assert_eq!(status, StatusCode::OK);
        assert!(
            content_type.unwrap_or_default().starts_with("text/html"),
            "the reference is a page"
        );
        assert!(
            !body.contains("cdn.jsdelivr.net"),
            "an airgapped Vauban cannot reach a CDN: {body}"
        );
    }

    #[tokio::test]
    async fn the_reference_bundle_comes_out_of_the_binary() {
        let (status, content_type, _) = get("/reference/scalar.js").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/javascript"));
    }

    #[test]
    fn every_route_appears_in_the_specification() {
        let (_, spec) = api();
        assert!(
            spec.paths.paths.contains_key("/health"),
            "handlers registered through OpenApiRouter must appear in the spec"
        );
    }
}
