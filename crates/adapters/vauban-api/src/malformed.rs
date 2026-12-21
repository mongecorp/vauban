//! A request `/api` cannot read, refused as a problem like every other refusal, never in the
//! framework's plain text; and the API document declaring that refusal.

use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use utoipa::openapi::path::{Operation, PathItem};
use utoipa::openapi::{ContentBuilder, OpenApi, Ref, RefOr, ResponseBuilder};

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
        "detail": format!("The request is malformed: {said}"),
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

/// Declares, on every operation under `/api` that reads a parameter or a body, the problem a
/// malformed one is refused with; an operation that declares its own 400 keeps it.
pub(crate) fn declare_malformed(document: &mut OpenApi) {
    for (path, item) in document.paths.paths.iter_mut() {
        if !path.starts_with("/api") {
            continue;
        }
        for operation in operations_of(item) {
            let reads_input = operation
                .parameters
                .as_ref()
                .is_some_and(|read| !read.is_empty())
                || operation.request_body.is_some();
            if reads_input {
                operation
                    .responses
                    .responses
                    .entry("400".to_owned())
                    .or_insert_with(malformed_response);
            }
        }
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

fn malformed_response() -> RefOr<utoipa::openapi::Response> {
    RefOr::T(
        ResponseBuilder::new()
            .description("The request is malformed: a parameter or the body cannot be read")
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
    use axum::extract::{Path, Query};
    use axum::http::{Request, StatusCode, header};
    use axum::routing::get;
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

    fn served() -> Router {
        assembled(
            Router::new()
                .route("/api/example", get(asked))
                .route("/api/sets/{version}", get(versioned))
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
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("missing field `repository`"),
            "{problem}"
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
    #[openapi(paths(example, declared))]
    struct Context;

    fn responses_of(path: &str) -> Value {
        let document = crate::openapi(<Context as utoipa::OpenApi>::openapi());
        serde_json::to_value(&document).unwrap()["paths"][path]["get"]["responses"].clone()
    }

    #[test]
    fn declares_the_malformed_refusal_on_an_api_operation_that_reads_parameters() {
        let responses = responses_of("/api/example");

        assert_eq!(
            responses["400"]["content"]["application/problem+json"]["schema"],
            json!({ "$ref": "#/components/schemas/Problem" })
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
