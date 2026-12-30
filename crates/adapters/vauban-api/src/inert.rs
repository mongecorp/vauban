use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

use super::REFERENCE_PATH;

/// Keeps a browser from running what an answer holds, an artefact's content above all; only the
/// reference is a page of Vauban's own.
pub(super) async fn run_nothing_served(request: Request, next: Next) -> Response {
    let is_reference = request.uri().path().starts_with(REFERENCE_PATH);
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !is_reference {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; sandbox"),
        );
    }
    response
}
