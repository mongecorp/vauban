//! Where a client reached this install, as the addresses Vauban hands it are written.

use axum::http::{HeaderMap, header};

/// The scheme and host the client reached, as its proxy and its `Host` header say.
pub fn reached_origin(headers: &HeaderMap) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("http");
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("localhost");
    format!("{scheme}://{host}")
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn is_the_host_the_client_reached_over_http() {
        assert_eq!(
            reached_origin(&headers(&[("host", "vauban.example:8080")])),
            "http://vauban.example:8080"
        );
    }

    #[test]
    fn takes_the_scheme_its_proxy_forwarded() {
        assert_eq!(
            reached_origin(&headers(&[
                ("host", "vauban.example"),
                ("x-forwarded-proto", "https")
            ])),
            "https://vauban.example"
        );
    }

    #[test]
    fn is_localhost_when_the_client_named_no_host() {
        assert_eq!(reached_origin(&HeaderMap::new()), "http://localhost");
    }
}
