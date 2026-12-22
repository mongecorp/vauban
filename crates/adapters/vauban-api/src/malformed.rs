//! A request `/api` cannot read, refused as a problem like every other refusal, never in the
//! framework's plain text; and the API document declaring that refusal.

use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use utoipa::openapi::path::{Operation, PathItem};
use utoipa::openapi::{ContentBuilder, OpenApi, Ref, RefOr, ResponseBuilder};

use crate::unreadable::unreadable;

/// How much of the framework's refusal is read to say what was malformed.
const SAID_AT_MOST: usize = 4096;

/// Rewrites the framework's plain-text refusal of a request under `/api` it could not read as a
/// problem; leaves every other response, and every route outside `/api`, as it is.
pub(crate) async fn malformed_as_problem(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api");
    let response = next.run(request).await;
    if !is_api || !is_plain_refusal(&response) {
        return response;
    }
    let status = response.status();
    let said = to_bytes(response.into_body(), SAID_AT_MOST)
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    malformed(status, &said)
}

fn is_plain_refusal(response: &Response) -> bool {
    response.status().is_client_error()
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain"))
}

fn malformed(status: StatusCode, said: &str) -> Response {
    let body = serde_json::json!({
        "type": "urn:vauban:problem:request-malformed",
        "detail": unreadable(status, said),
        "status": status.as_u16(),
    });
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        body.to_string(),
    )
        .into_response()
}

const UNREADABLE: &str = "The request is malformed: a parameter or the body cannot be read";
const TOO_LARGE: &str = "The request is malformed: its body is too large";
const NOT_JSON: &str = "The request is malformed: its body is not sent as `application/json`";
const MISSHAPEN: &str = "The request is malformed: its body lacks a field, or mistypes one";

/// Declares, on every operation under `/api` that reads a parameter or a body, the problems a
/// malformed one is refused with; an operation that declares its own keeps it.
pub(crate) fn declare_malformed(document: &mut OpenApi) {
    for (path, item) in document.paths.paths.iter_mut() {
        if !path.starts_with("/api") {
            continue;
        }
        for operation in operations_of(item) {
            for (status, description) in refusals_of(operation) {
                operation
                    .responses
                    .responses
                    .entry(status.to_owned())
                    .or_insert_with(|| refused(description));
            }
        }
    }
}

fn refusals_of(operation: &Operation) -> Vec<(&'static str, &'static str)> {
    let reads_a_parameter = operation
        .parameters
        .as_ref()
        .is_some_and(|read| !read.is_empty());
    match &operation.request_body {
        Some(RefOr::T(body)) if body.content.contains_key("application/json") => vec![
            ("400", UNREADABLE),
            ("413", TOO_LARGE),
            ("415", NOT_JSON),
            ("422", MISSHAPEN),
        ],
        Some(_) => vec![("400", UNREADABLE), ("413", TOO_LARGE)],
        None if reads_a_parameter => vec![("400", UNREADABLE)],
        None => vec![],
    }
}

fn operations_of(item: &mut PathItem) -> impl Iterator<Item = &mut Operation> {
    [
        item.get.as_mut(),
        item.put.as_mut(),
        item.post.as_mut(),
        item.delete.as_mut(),
        item.patch.as_mut(),
    ]
    .into_iter()
    .flatten()
}

fn refused(description: &str) -> RefOr<utoipa::openapi::Response> {
    RefOr::T(
        ResponseBuilder::new()
            .description(description)
            .content(
                "application/problem+json",
                ContentBuilder::new()
                    .schema(Some(Ref::from_schema_name("Problem")))
                    .build(),
            )
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::{Json, Path, Query};
    use axum::http::{Request, StatusCode, header};
    use axum::routing::{get, post};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::assembled;

    #[derive(Deserialize)]
    struct Asked {
        #[allow(dead_code)]
        repository: String,
    }

    async fn asked(Query(_): Query<Asked>) -> &'static str {
        "answered"
    }

    async fn versioned(Path(_): Path<i64>) -> &'static str {
        "answered"
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Kept {
        days: u32,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Sent {
        name: String,
        retention: Kept,
    }

    async fn sent(Json(_): Json<Sent>) -> &'static str {
        "answered"
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Paged {
        limit: u32,
    }

    async fn paged(Query(_): Query<Paged>) -> &'static str {
        "answered"
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Placed {
        repository: String,
        version: i64,
    }

    async fn placed(Path(_): Path<Placed>) -> &'static str {
        "answered"
    }

    fn served() -> Router {
        assembled(
            Router::new()
                .route("/api/example", get(asked))
                .route("/api/sets/{version}", get(versioned))
                .route("/api/sent", post(sent))
                .route("/api/paged", get(paged))
                .route("/api/placed/{repository}/{version}", get(placed))
                .route("/v2/example", get(asked)),
        )
    }

    async fn get_at(uri: &str) -> (StatusCode, Option<String>, Vec<u8>) {
        let response = served()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, content_type, body.to_vec())
    }

    #[tokio::test]
    async fn refuses_a_query_missing_a_parameter_as_a_problem_that_says_which() {
        let (status, content_type, body) = get_at("/api/example").await;
        let problem: Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(
            (
                status,
                content_type.as_deref(),
                &problem["type"],
                &problem["status"]
            ),
            (
                StatusCode::BAD_REQUEST,
                Some("application/problem+json"),
                &json!("urn:vauban:problem:request-malformed"),
                &json!(400)
            )
        );
        assert_eq!(
            problem["detail"],
            json!("The query lacks the parameter `repository`.")
        );
    }

    #[tokio::test]
    async fn refuses_a_path_parameter_it_cannot_parse_as_a_problem() {
        let (status, content_type, _) = get_at("/api/sets/x").await;

        assert_eq!(
            (status, content_type.as_deref()),
            (StatusCode::BAD_REQUEST, Some("application/problem+json"))
        );
    }

    /// The status and the detail a request is refused with.
    async fn refusal_of(request: Request<Body>) -> (u16, String) {
        let response = served().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let problem: Value = serde_json::from_slice(&body).unwrap();
        (status, problem["detail"].as_str().unwrap().to_owned())
    }

    async fn refusal_at(uri: &str) -> (u16, String) {
        refusal_of(Request::get(uri).body(Body::empty()).unwrap()).await
    }

    async fn refusal_of_json(body: impl Into<Body>) -> (u16, String) {
        let request = Request::post("/api/sent")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.into())
            .unwrap();
        refusal_of(request).await
    }

    #[tokio::test]
    async fn says_a_body_is_not_json() {
        assert_eq!(
            refusal_of_json("{\"name\": ").await,
            (400, "The request body is not valid JSON.".to_owned())
        );
    }

    #[tokio::test]
    async fn names_the_field_a_body_lacks() {
        assert_eq!(
            refusal_of_json(r#"{"retention": {"days": 3}}"#).await,
            (422, "The request body lacks the field `name`.".to_owned())
        );
    }

    #[tokio::test]
    async fn names_the_nested_field_a_body_lacks_by_where_it_belongs() {
        assert_eq!(
            refusal_of_json(r#"{"name": "app", "retention": {}}"#).await,
            (
                422,
                "The request body lacks the field `retention.days`.".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn names_the_field_a_body_mistypes() {
        assert_eq!(
            refusal_of_json(r#"{"name": "app", "retention": {"days": "three"}}"#).await,
            (
                422,
                "The field `retention.days` of the request body cannot be read.".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn names_no_field_of_a_body_of_another_shape() {
        assert_eq!(
            refusal_of_json("[]").await,
            (422, "The request body cannot be read.".to_owned())
        );
    }

    #[tokio::test]
    async fn asks_for_json_when_a_body_is_not_sent_as_it() {
        let request = Request::post("/api/sent")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from("{}"))
            .unwrap();

        assert_eq!(
            refusal_of(request).await,
            (
                415,
                "Send the request body with `Content-Type: application/json`.".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn says_a_body_is_too_large() {
        let too_large = format!(r#"{{"name": "{}"}}"#, "a".repeat(3 * 1024 * 1024));

        assert_eq!(
            refusal_of_json(too_large).await,
            (413, "The request body is too large.".to_owned())
        );
    }

    #[tokio::test]
    async fn names_the_query_parameter_it_cannot_read() {
        assert_eq!(
            refusal_at("/api/paged?limit=many").await,
            (
                400,
                "The parameter `limit` of the query cannot be read.".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn names_the_path_parameter_it_cannot_read() {
        assert_eq!(
            refusal_at("/api/placed/app/latest").await,
            (
                400,
                "The parameter `version` of the address cannot be read.".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn says_the_address_cannot_be_read_when_its_only_parameter_has_no_name() {
        assert_eq!(
            refusal_at("/api/sets/x").await,
            (400, "The address cannot be read.".to_owned())
        );
    }

    #[tokio::test]
    async fn leaves_a_refusal_outside_the_api_as_its_protocol_gives_it() {
        let (_, content_type, _) = get_at("/v2/example").await;

        assert_eq!(content_type.as_deref(), Some("text/plain; charset=utf-8"));
    }

    #[tokio::test]
    async fn leaves_a_request_it_can_read_as_answered() {
        let (status, _, body) = get_at("/api/example?repository=team/app").await;

        assert_eq!((status, body), (StatusCode::OK, b"answered".to_vec()));
    }

    #[derive(Deserialize, utoipa::IntoParams)]
    #[allow(dead_code)]
    struct Named {
        repository: String,
    }

    /// A context's operation that reads a parameter.
    #[utoipa::path(get, path = "/api/example", params(Named), responses((status = 200)))]
    #[allow(dead_code)]
    fn example() {}

    /// A context's operation that already declares its own 400.
    #[utoipa::path(
        get,
        path = "/api/declared",
        params(Named),
        responses((status = 200), (status = 400, description = "Its own words"))
    )]
    #[allow(dead_code)]
    fn declared() {}

    #[derive(utoipa::OpenApi)]
    #[openapi(paths(example, declared, sending))]
    struct Context;

    fn responses_of(path: &str) -> Value {
        responses_to(path, "get")
    }

    fn responses_to(path: &str, method: &str) -> Value {
        let document = crate::openapi(<Context as utoipa::OpenApi>::openapi());
        serde_json::to_value(&document).unwrap()["paths"][path][method]["responses"].clone()
    }

    #[test]
    fn declares_the_malformed_refusal_on_an_api_operation_that_reads_parameters() {
        let responses = responses_of("/api/example");

        assert_eq!(
            responses["400"]["content"]["application/problem+json"]["schema"],
            json!({ "$ref": "#/components/schemas/Problem" })
        );
    }

    /// A context's operation that reads a JSON body.
    #[utoipa::path(
        post,
        path = "/api/example",
        request_body(content = String, content_type = "application/json"),
        responses((status = 200), (status = 422, description = "Its own words"))
    )]
    #[allow(dead_code)]
    fn sending() {}

    #[test]
    fn declares_how_a_body_that_cannot_be_read_is_refused() {
        let responses = responses_to("/api/example", "post");

        assert_eq!(
            [
                &responses["400"]["description"],
                &responses["413"]["description"],
                &responses["415"]["description"],
                &responses["422"]["description"],
            ],
            [
                "The request is malformed: a parameter or the body cannot be read",
                "The request is malformed: its body is too large",
                "The request is malformed: its body is not sent as `application/json`",
                "Its own words",
            ]
        );
    }

    #[test]
    fn keeps_the_400_an_operation_declares_itself() {
        let responses = responses_of("/api/declared");

        assert_eq!(responses["400"]["description"], json!("Its own words"));
    }

    #[test]
    fn declares_nothing_more_on_an_operation_that_reads_no_parameter() {
        let responses = responses_of("/health");

        assert_eq!(responses.get("400"), None);
    }
}
