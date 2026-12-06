use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{MatchedPath, Request, State};
use axum::http::header;
use axum::response::IntoResponse;
use serde::Serialize;
use tower_http::trace::TraceLayer;
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use vauban_telemetry::Sample;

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

const REFERENCE_PATH: &str = "/api/reference";
const DOCUMENT_PATH: &str = "/api/openapi.json";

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

/// Two contexts naming one component and describing it differently.
#[derive(Debug, thiserror::Error)]
#[error("two contexts describe the component `{0}` differently")]
pub struct ComponentClash(String);

/// Merges `other` into `document`, refusing a component it names with another schema.
/// A schema as the wire sees it, without the annotations that only illustrate a context's own
/// routes.
fn wire_shape(schema: &impl Serialize) -> serde_json::Value {
    unannotated(serde_json::to_value(schema).expect("a schema serialises"))
}

const ANNOTATIONS: [&str; 3] = ["description", "example", "examples"];

fn unannotated(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(fields) => fields
            .into_iter()
            .filter(|(key, _)| !ANNOTATIONS.contains(&key.as_str()))
            .map(|(key, field)| match field {
                serde_json::Value::Object(properties) if key == "properties" => {
                    let properties = properties
                        .into_iter()
                        .map(|(name, property)| (name, unannotated(property)))
                        .collect();
                    (key, serde_json::Value::Object(properties))
                }
                field => (key, unannotated(field)),
            })
            .collect(),
        serde_json::Value::Array(items) => items.into_iter().map(unannotated).collect(),
        other => other,
    }
}

fn merge(
    document: &mut utoipa::openapi::OpenApi,
    other: utoipa::openapi::OpenApi,
) -> Result<(), ComponentClash> {
    if let (Some(held), Some(offered)) = (&document.components, &other.components) {
        for (name, schema) in &offered.schemas {
            let is_alike = held
                .schemas
                .get(name)
                .is_none_or(|kept| wire_shape(kept) == wire_shape(schema));
            if !is_alike {
                return Err(ComponentClash(name.clone()));
            }
        }
    }
    document.merge(other);
    Ok(())
}

/// The operations routes, and the document describing them together with what the contexts
/// answer under `/api`.
pub fn api(
    contexts: impl IntoIterator<Item = utoipa::openapi::OpenApi>,
) -> Result<(Router, utoipa::openapi::OpenApi), ComponentClash> {
    let (router, mut spec) = OpenApiRouter::<Document>::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .routes(routes!(openapi_document))
        .split_for_parts();
    for context in contexts {
        merge(&mut spec, context)?;
    }

    let document = spec.to_json().expect("the document serialises");

    Ok((
        router.with_state(Bytes::from(document)).merge(reference()),
        spec,
    ))
}

/// One span per request, named by its method and the route it matched, never the path it asked for.
pub fn request_spans(router: Router) -> Router {
    router.layer(
        TraceLayer::new_for_http().make_span_with(|request: &Request<_>| {
            let route = request
                .extensions()
                .get::<MatchedPath>()
                .map_or("unmatched", MatchedPath::as_str);
            tracing::info_span!("request", method = %request.method(), route)
        }),
    )
}

/// The Prometheus scrape target, rendering what `read` returns at each scrape.
pub fn metrics<F>(read: F) -> Router
where
    F: Fn() -> Vec<Sample> + Clone + Send + Sync + 'static,
{
    let scrape = move || {
        let text = vauban_telemetry::prometheus_text(&read());
        async move { ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text) }
    };
    Router::new().route("/metrics", axum::routing::get(scrape))
}

pub fn openapi(
    contexts: impl IntoIterator<Item = utoipa::openapi::OpenApi>,
) -> Result<utoipa::openapi::OpenApi, ComponentClash> {
    Ok(api(contexts)?.1)
}

pub fn router(
    contexts: impl IntoIterator<Item = utoipa::openapi::OpenApi>,
) -> Result<Router, ComponentClash> {
    Ok(api(contexts)?.0)
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    use super::*;

    async fn get(path: &str) -> (StatusCode, Option<String>, String) {
        let response = router([utoipa::openapi::OpenApi::default()])
            .expect("one context merges")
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
        let (status, content_type, body) = get("/api/openapi.json").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/json"));

        let served: utoipa::openapi::OpenApi =
            serde_json::from_str(&body).expect("a document a viewer can parse");
        assert_eq!(
            served.paths.paths.keys().collect::<Vec<_>>(),
            openapi([utoipa::openapi::OpenApi::default()])
                .expect("one context merges")
                .paths
                .paths
                .keys()
                .collect::<Vec<_>>(),
            "the served document is the document the handlers describe"
        );
    }

    /// A context's route, as its own document describes it.
    #[utoipa::path(get, path = "/api/example", responses((status = 200)))]
    #[allow(dead_code)]
    fn example() {}

    #[derive(OpenApi)]
    #[openapi(paths(example))]
    struct ContextDocument;

    #[test]
    fn the_document_describes_what_the_contexts_answer_alongside_the_operations() {
        let paths = openapi([ContextDocument::openapi()])
            .expect("one context merges")
            .paths
            .paths;

        assert!(paths.contains_key("/api/example"));
        assert!(paths.contains_key("/health"));
    }

    #[tokio::test]
    async fn the_reference_reaches_no_network_to_render() {
        let (status, content_type, body) = get("/api/reference").await;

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
        let (status, content_type, _) = get("/api/reference/scalar.js").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/javascript"));
    }

    #[tokio::test]
    async fn vaubans_own_surfaces_are_not_served_outside_the_api_prefix() {
        let (status, _, _) = get("/openapi.json").await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn serves_its_samples_to_prometheus_at_metrics() {
        let read = || {
            vec![Sample {
                name: "vauban_example_total",
                help: "An example.",
                kind: vauban_telemetry::Kind::Counter,
                value: 2.0,
                labels: Vec::new(),
            }]
        };
        let response = metrics(read)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.to_str().expect("header")),
            Some("text/plain; version=0.0.4")
        );
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&body).contains("vauban_example_total 2\n"));
    }

    #[test]
    fn every_route_appears_in_the_specification() {
        let (_, spec) = api([utoipa::openapi::OpenApi::default()]).expect("one context merges");
        assert!(
            spec.paths.paths.contains_key("/health"),
            "handlers registered through OpenApiRouter must appear in the spec"
        );
    }

    /// Every field of every span opened, as `name=value`.
    #[derive(Clone, Default)]
    struct SpanFields(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl tracing::field::Visit for SpanFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .lock()
                .expect("no test thread panics holding the fields")
                .push(format!("{}={value:?}", field.name()));
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for SpanFields {
        fn on_new_span(
            &self,
            attributes: &tracing::span::Attributes<'_>,
            _: &tracing::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            attributes.record(&mut self.clone());
        }
    }

    #[tokio::test]
    async fn a_request_span_names_the_route_never_the_path_asked_for() {
        use tracing_subscriber::layer::SubscriberExt;
        let fields = SpanFields::default();
        let _subscriber =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(fields.clone()));
        let routes = Router::new().route("/things/{name}", axum::routing::get(|| async { "" }));

        request_spans(routes)
            .oneshot(
                Request::builder()
                    .uri("/things/alice-secret")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        let recorded = fields.0.lock().expect("fields").join(" ");
        assert!(recorded.contains("route=\"/things/{name}\""), "{recorded}");
        assert!(!recorded.contains("alice-secret"), "{recorded}");
    }

    fn describing(component: &str, field: &str) -> utoipa::openapi::OpenApi {
        use utoipa::openapi::schema::{ObjectBuilder, Type};
        let schema =
            ObjectBuilder::new().property(field, ObjectBuilder::new().schema_type(Type::String));
        utoipa::openapi::OpenApiBuilder::new()
            .components(Some(
                utoipa::openapi::ComponentsBuilder::new()
                    .schema(component, schema)
                    .build(),
            ))
            .build()
    }

    fn describing_by_example(
        component: &str,
        field: &str,
        example: &str,
    ) -> utoipa::openapi::OpenApi {
        use utoipa::openapi::schema::{ObjectBuilder, Type};
        let schema = ObjectBuilder::new().property(
            field,
            ObjectBuilder::new()
                .schema_type(Type::String)
                .examples([serde_json::json!(example)]),
        );
        utoipa::openapi::OpenApiBuilder::new()
            .components(Some(
                utoipa::openapi::ComponentsBuilder::new()
                    .schema(component, schema)
                    .build(),
            ))
            .build()
    }

    fn prose(component: &str, description: &str) -> utoipa::openapi::OpenApi {
        use utoipa::openapi::schema::{ObjectBuilder, Type};
        let schema = ObjectBuilder::new()
            .description(Some(description))
            .property("detail", ObjectBuilder::new().schema_type(Type::String));
        utoipa::openapi::OpenApiBuilder::new()
            .components(Some(
                utoipa::openapi::ComponentsBuilder::new()
                    .schema(component, schema)
                    .build(),
            ))
            .build()
    }

    #[test]
    fn contexts_describing_a_component_alike_but_for_its_examples_share_it() {
        let merged = openapi([
            describing_by_example("Affordance", "href", "/api/session"),
            describing_by_example("Affordance", "href", "/api/lineage"),
        ]);

        assert!(merged.is_ok());
    }

    #[test]
    fn contexts_describing_a_component_alike_but_for_its_prose_share_it() {
        let merged = openapi([
            prose("Problem", "An RFC 9457 problem."),
            prose("Problem", "What went wrong."),
        ]);

        assert!(merged.is_ok());
    }

    #[test]
    fn a_field_named_description_is_compared_as_any_field() {
        let merged = openapi([
            describing("Problem", "description"),
            describing("Problem", "detail"),
        ]);

        assert!(merged.is_err());
    }

    #[test]
    fn contexts_describing_a_component_alike_share_it() {
        let document = openapi([
            describing("Problem", "detail"),
            describing("Problem", "detail"),
        ])
        .expect("alike components merge");

        assert_eq!(
            document
                .components
                .expect("components")
                .schemas
                .keys()
                .filter(|name| *name == "Problem")
                .count(),
            1
        );
    }

    #[test]
    fn contexts_describing_a_component_differently_are_refused_by_its_name() {
        let refused = openapi([
            describing("Problem", "detail"),
            describing("Problem", "title"),
        ]);

        assert_eq!(
            refused.err().map(|clash| clash.to_string()),
            Some("two contexts describe the component `Problem` differently".to_owned())
        );
    }
}
