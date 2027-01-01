use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware;
use axum::response::IntoResponse;
use serde::Serialize;
use tower_http::trace::TraceLayer;
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use vauban_telemetry::Sample;

mod administration;
mod answers;
mod frame;
mod getting_started;
mod home;
mod inert;
mod malformed;
mod overview;
mod protocols;
mod repository_answers;
mod unreadable;

pub use answers::{Answers, counting_answers};
pub use frame::{
    Attention, FRAME, FrameMode, FrameState, FrameStateUnavailable, FrameView, GettingStarted,
    GettingStartedSteps, frame_router,
};
pub use getting_started::{GETTING_STARTED, GettingStartedView, getting_started_router};
pub use home::{HomeOffers, offering_home_router};
pub use overview::{
    CHANGES_WINDOW, OVERVIEW, OverviewState, OverviewStateUnavailable, OverviewView,
    PlatformChanges, PlatformHealth, overview_router,
};
pub use protocols::{ProtocolRoutes, SharedPrefix, protocols};
pub use repository_answers::CountedRepository;

pub use administration::{
    AdministrationUndecidable, AuthorisedAdministration, InstallAdministration,
};

#[derive(OpenApi)]
#[openapi(
    paths(
        home,
        frame::read,
        getting_started::read,
        overview::read
    ),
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

const HOME_PATH: &str = "/api";

/// A transition the server offers: the request that takes it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

impl Affordance {
    pub fn get(href: impl Into<String>) -> Self {
        Self {
            method: "GET",
            href: href.into(),
        }
    }

    pub fn post(href: impl Into<String>) -> Self {
        Self {
            method: "POST",
            href: href.into(),
        }
    }
}

/// A transition to any one of a kind of resource: its `href` is an RFC 6570 URI template the
/// client expands, and nothing else.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AffordanceTemplate {
    #[schema(example = "GET")]
    pub method: &'static str,
    #[schema(example = "/api/denials/{reference}")]
    pub href: &'static str,
}

impl AffordanceTemplate {
    pub fn get(href: &'static str) -> Self {
        Self {
            method: "GET",
            href,
        }
    }
}

/// What this install offers the caller under `/api`: the entry to Vauban's own APIs, so a client
/// never builds a URL.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct ApiHome {
    pub affordances: HomeAffordances,
}

/// One entry per resource this install serves; absent where it serves none.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HomeAffordances {
    /// Every advisory kept, found in an artefact or not, the last modified first, a page at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisories: Option<Affordance>,
    /// Which advisory feeds the install syncs, and how fresh each is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_feeds: Option<Affordance>,
    /// The artefacts the caller may read, a page at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artefacts: Option<Affordance>,
    /// The audit record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<Affordance>,
    /// The findings register: each advisory found, most widespread first, a page at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Affordance>,
    /// What the read cache did over the last day.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_signals: Option<Affordance>,
    /// What the frame shows around every screen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<Affordance>,
    /// Each Get started step, done once the install's state shows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub getting_started: Option<Affordance>,
    /// Accepting an invitation, by the secret its link carries: offered to a signed-out visitor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitation_acceptances: Option<Affordance>,
    /// The invitations not yet accepted, and inviting a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitations: Option<Affordance>,
    /// Every setting naming a destination Vauban connects to, and where each leads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_destinations: Option<Affordance>,
    /// Naming whom a reset link is for, by the secret it carries: offered to a signed-out visitor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_reset_lookups: Option<Affordance>,
    /// Using a reset link, by the secret it carries: offered to a signed-out visitor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_reset_uses: Option<Affordance>,
    /// The reset links waiting to be used, and issuing one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_resets: Option<Affordance>,
    /// How the platform is working today.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overview: Option<Affordance>,
    /// The policy in force, and changing it over the version read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Affordance>,
    /// Previewing what a draft policy would refuse, sent as text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_previews: Option<Affordance>,
    /// The install's principals, a page at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principals: Option<Affordance>,
    /// The declared repositories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repositories: Option<Affordance>,
    /// Whether the install requires a second factor of every local principal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_factor_policy: Option<Affordance>,
    /// The service accounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_accounts: Option<Affordance>,
    /// Whether sign-up is open, and the requests waiting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_up_requests: Option<Affordance>,
    /// The waiver register.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waivers: Option<Affordance>,
    /// One artefact, by its digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artefact: Option<AffordanceTemplate>,
    /// What an advisory affects across the install, by a CVE, a GHSA or a feed's own id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected: Option<AffordanceTemplate>,
    /// One denial, by the reference a refusal names: the address a CLI error prints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial: Option<AffordanceTemplate>,
    /// What one advisory set changed, by its version: where a verdict's "as of" leads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_set: Option<AffordanceTemplate>,
    /// The verdict a pull of a reference, a tag or a digest, from one repository would meet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<AffordanceTemplate>,
    /// Whom one repository trusts to sign, by its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_trust: Option<AffordanceTemplate>,
}

const REFERENCE_PATH: &str = "/api/reference";
const DOCUMENT_PATH: &str = "/api/openapi.json";

#[derive(Serialize, ToSchema)]
pub struct Health {
    /// `ok` when the process is serving. Readiness is a separate route.
    #[schema(example = "ok")]
    pub status: &'static str,
}

/// Liveness.
#[utoipa::path(
    get,
    path = "/health",
    tag = "operations",
    responses((status = 200, description = "The process is serving", body = Health))
)]
async fn health() -> Json<Health> {
    Json(Health { status: "ok" })
}

/// The entry to Vauban's own APIs.
#[utoipa::path(
    get,
    path = HOME_PATH,
    tag = "operations",
    responses((status = 200, description = "What this install offers the caller", body = ApiHome))
)]
async fn home(State(home): State<ApiHome>) -> Json<ApiHome> {
    Json(home)
}

/// The home route, answering what the composition root says this install serves.
pub fn home_router(served: ApiHome) -> Router {
    Router::new()
        .route(HOME_PATH, axum::routing::get(home))
        .with_state(served)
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

/// The operations routes, and the document describing them together with what the contexts
/// answer under `/api`.
pub fn api(contexts: utoipa::openapi::OpenApi) -> (Router, utoipa::openapi::OpenApi) {
    let (router, own) = OpenApiRouter::<Document>::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .routes(routes!(openapi_document))
        .split_for_parts();
    let mut spec = vauban_openapi::fold([own, contexts])
        .expect("no context defines a schema differently from the API's own or declares one of its operation ids");
    malformed::declare_malformed(&mut spec);

    let document = spec.to_json().expect("the document serialises");

    (
        router.with_state(Bytes::from(document)).merge(reference()),
        spec,
    )
}

/// Every route Vauban serves, with what applies to all of them.
pub fn assembled(router: Router) -> Router {
    request_spans(
        router
            .layer(middleware::from_fn(malformed::malformed_as_problem))
            .layer(middleware::from_fn(
                vauban_same_origin::refuse_another_origin,
            ))
            .layer(middleware::from_fn(inert::run_nothing_served)),
    )
}

/// One span per request, named by its method and the route it matched, never the path it asked for.
fn request_spans(router: Router) -> Router {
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
        let answer = exposed(&read());
        async move { answer }
    };
    Router::new().route("/metrics", axum::routing::get(scrape))
}

/// The same, adding to what `read` returns what `read_as` does for the bearer a scrape presents.
pub fn metrics_by_reader<F, A, S>(read: F, read_as: A) -> Router
where
    F: Fn() -> Vec<Sample> + Clone + Send + Sync + 'static,
    A: Fn(String) -> S + Clone + Send + Sync + 'static,
    S: Future<Output = Vec<Sample>> + Send + 'static,
{
    let scrape = move |headers: HeaderMap| async move {
        let mut samples = read();
        if let Some(bearer) = bearer(&headers) {
            samples.extend(read_as(bearer).await);
        }
        exposed(&samples)
    };
    Router::new().route("/metrics", axum::routing::get(scrape))
}

fn exposed(samples: &[Sample]) -> impl IntoResponse + use<> {
    let text = vauban_telemetry::prometheus_text(samples);
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text)
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let presented = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    presented.strip_prefix("Bearer ").map(str::to_owned)
}

pub fn openapi(contexts: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {
    api(contexts).1
}

pub fn router(contexts: utoipa::openapi::OpenApi) -> Router {
    api(contexts).0
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    use super::*;

    async fn get(path: &str) -> (StatusCode, Option<String>, String) {
        let response = router(utoipa::openapi::OpenApi::default())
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
            openapi(utoipa::openapi::OpenApi::default())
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
        let paths = openapi(ContextDocument::openapi()).paths.paths;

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

    async fn served_as(path: &str, content_type: &'static str) -> HeaderMap {
        let page = move || async move { ([(header::CONTENT_TYPE, content_type)], "<script/>") };
        let pushed = Router::new().route("/v2/{*path}", axum::routing::get(page));
        assembled(pushed.merge(reference()))
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
            .headers()
            .clone()
    }

    #[tokio::test]
    async fn a_browser_runs_nothing_an_artefact_holds_whatever_type_it_was_pushed_as() {
        let headers = served_as("/v2/app/manifests/page", "text/html").await;

        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; frame-ancestors 'none'; sandbox"
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[tokio::test]
    async fn the_reference_still_runs_its_viewer() {
        let headers = served_as("/api/reference", "text/html").await;

        assert!(!headers.contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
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
        let (_, spec) = api(utoipa::openapi::OpenApi::default());
        assert!(
            spec.paths.paths.contains_key("/health"),
            "handlers registered through OpenApiRouter must appear in the spec"
        );
    }

    /// One `request` span's fields, as `name=value`.
    #[derive(Clone, Default)]
    struct SpanFields(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl SpanFields {
        fn joined(&self) -> String {
            self.0
                .lock()
                .expect("no test thread panics holding the fields")
                .join(" ")
        }
    }

    impl tracing::field::Visit for SpanFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .lock()
                .expect("no test thread panics holding the fields")
                .push(format!("{}={value:?}", field.name()));
        }
    }

    /// Every `request` span this test binary opens, captured by its one global subscriber.
    #[derive(Clone, Default)]
    struct RequestSpans(std::sync::Arc<std::sync::Mutex<Vec<SpanFields>>>);

    impl RequestSpans {
        fn installed() -> &'static Self {
            use tracing_subscriber::layer::SubscriberExt;
            static INSTALLED: std::sync::OnceLock<RequestSpans> = std::sync::OnceLock::new();
            INSTALLED.get_or_init(|| {
                let spans = Self::default();
                tracing::subscriber::set_global_default(
                    tracing_subscriber::registry().with(spans.clone()),
                )
                .expect("no other test of this binary sets the global subscriber");
                spans
            })
        }

        fn of_route(&self, route: &str) -> String {
            let field = format!("route={route:?}");
            self.0
                .lock()
                .expect("no test thread panics holding the spans")
                .iter()
                .map(SpanFields::joined)
                .find(|fields| fields.split(' ').any(|recorded| recorded == field))
                .unwrap_or_default()
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RequestSpans {
        fn on_new_span(
            &self,
            attributes: &tracing::span::Attributes<'_>,
            _: &tracing::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attributes.metadata().name() != "request" {
                return;
            }
            let fields = SpanFields::default();
            attributes.record(&mut fields.clone());
            self.0
                .lock()
                .expect("no test thread panics holding the spans")
                .push(fields);
        }
    }

    #[tokio::test]
    async fn a_request_span_names_the_route_never_the_path_asked_for() {
        let spans = RequestSpans::installed();
        let routes = Router::new().route("/things/{name}", axum::routing::get(|| async { "" }));
        tracing::callsite::rebuild_interest_cache();

        request_spans(routes)
            .oneshot(
                Request::builder()
                    .uri("/things/alice-secret")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        let recorded = spans.of_route("/things/{name}");
        assert!(recorded.contains("route=\"/things/{name}\""), "{recorded}");
        assert!(!recorded.contains("alice-secret"), "{recorded}");
    }
}
