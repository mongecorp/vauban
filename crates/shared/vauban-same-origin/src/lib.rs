use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

const REFUSAL: &str = r#"{"type":"urn:vauban:problem:another-origin","detail":"This request did not come from Vauban's own pages.","status":403}"#;

/// Refuses an unsafe `/api/` request a browser could have sent from another origin with the
/// cookie attached; a request carrying its own credential in `Authorization` is not a browser's.
pub async fn refuse_another_origin(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let is_safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let carries_its_own_credential = request.headers().contains_key(header::AUTHORIZATION);
    if !is_api || is_safe || carries_its_own_credential || is_same_origin(request.headers()) {
        return next.run(request).await;
    }
    (
        StatusCode::FORBIDDEN,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        REFUSAL,
    )
        .into_response()
}

fn is_same_origin(headers: &HeaderMap) -> bool {
    if headers.contains_key("sec-fetch-site") {
        return only(headers, "sec-fetch-site") == Some("same-origin");
    }
    let host = only(headers, header::HOST.as_str());
    let origin_host = only(headers, header::ORIGIN.as_str())
        .and_then(|origin| origin.split_once("://"))
        .map(|(_, host)| host);
    matches!((origin_host, host), (Some(origin), Some(host)) if origin == host)
}

/// The header's value when it is sent exactly once; repeated, it says nothing to rely on.
fn only<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

#[cfg(test)]
mod tests;
