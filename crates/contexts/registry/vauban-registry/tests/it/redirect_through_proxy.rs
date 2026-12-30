//! A redirect to another origin works behind a proxy, and goes nowhere it may not go.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use vauban_registry::domain::Upstream;
use vauban_registry::infrastructure::outbound_proxy::OutboundProxy;
use vauban_registry::infrastructure::upstream::{HttpUpstream, UpstreamError};

const MANIFEST: &str = r#"{"schemaVersion":2}"#;

/// Where `router` answers, on a private address.
async fn listening(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    tokio::spawn(async move { axum::serve(listener, router).await });
    address
}

/// A proxy on a private address, answering every request it forwards with a manifest; its port.
async fn a_proxy() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let port = listener.local_addr().expect("a bound address").port();
    let router = Router::new().fallback(|| async {
        (
            [(
                header::CONTENT_TYPE,
                "application/vnd.oci.image.manifest.v1+json",
            )],
            MANIFEST,
        )
    });
    tokio::spawn(async move { axum::serve(listener, router).await });
    port
}

/// An upstream that redirects every request to `location`.
async fn redirecting_to(location: String) -> Upstream {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    let router = Router::new().fallback(move || {
        let location = location.clone();
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, location)],
            )
        }
    });
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{address}").parse().expect("an upstream")
}

/// Going out through the proxy at `localhost:port`, but to the upstreams themselves directly.
fn through_the_proxy_at(port: u16) -> HttpUpstream {
    let proxy = format!("http://localhost:{port}")
        .parse()
        .expect("a proxy URL");
    HttpUpstream::new().through(Some(OutboundProxy::new(proxy, "127.0.0.1")))
}

async fn asked(upstream: &HttpUpstream, at: &Upstream) -> Result<Option<Vec<u8>>, UpstreamError> {
    let manifest = upstream.manifest(at, "library/app", "v1").await?;
    Ok(manifest.map(|manifest| manifest.bytes))
}

#[tokio::test]
async fn follows_a_redirect_to_another_origin_through_a_proxy_on_a_private_address() {
    let proxy = a_proxy().await;
    let upstream = redirecting_to("http://blobs.example/library/app".to_owned()).await;

    let answered = asked(&through_the_proxy_at(proxy), &upstream).await;

    assert_eq!(
        answered.expect("the redirect is followed through the proxy"),
        Some(MANIFEST.as_bytes().to_vec())
    );
}

#[tokio::test]
async fn refuses_a_redirect_whose_target_is_the_proxy_itself() {
    let proxy = a_proxy().await;
    let upstream = redirecting_to(format!("http://localhost:{proxy}/admin")).await;

    let answered = asked(&through_the_proxy_at(proxy), &upstream).await;

    assert!(
        matches!(answered, Err(UpstreamError::RedirectRefused)),
        "{answered:?}"
    );
}

#[tokio::test]
async fn refuses_a_redirect_to_a_private_address_reached_without_the_proxy() {
    let proxy = a_proxy().await;
    let upstream = redirecting_to("http://127.0.0.1:1/library/app".to_owned()).await;

    let answered = asked(&through_the_proxy_at(proxy), &upstream).await;

    assert!(
        matches!(answered, Err(UpstreamError::RedirectRefused)),
        "{answered:?}"
    );
}

#[tokio::test]
async fn without_a_proxy_a_redirect_to_a_name_of_a_private_address_is_refused() {
    let proxy = a_proxy().await;
    let upstream = redirecting_to(format!("http://localhost:{proxy}/library/app")).await;

    let answered = asked(&HttpUpstream::new().through(None), &upstream).await;

    assert!(answered.is_err(), "{answered:?}");
}

/// An upstream that sends every client to `realm` for a token, and serves whoever holds one.
fn sending_for_a_token_to(realm: String) -> Router {
    Router::new().fallback(move |headers: HeaderMap| {
        let challenge = format!(r#"Bearer realm="{realm}",service="registry""#);
        async move {
            if headers.contains_key(header::AUTHORIZATION) {
                return MANIFEST.into_response();
            }
            (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, challenge)],
            )
                .into_response()
        }
    })
}

/// A token service on a private address, and how many times it was asked.
async fn a_token_service() -> (String, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = asked.clone();
    let router = Router::new().fallback(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        async { r#"{"token":"granted"}"# }
    });
    (format!("http://{}/token", listening(router).await), asked)
}

#[tokio::test]
async fn asks_no_token_at_a_private_address_a_public_upstream_names() {
    let (realm, times_asked) = a_token_service().await;
    let public = listening(sending_for_a_token_to(realm)).await;
    let upstream = "http://registry.example".parse().expect("an upstream");

    let answered = asked(&through_the_proxy_at(public.port()), &upstream).await;

    assert!(
        matches!(answered, Err(UpstreamError::RealmRefused)),
        "{answered:?}"
    );
    assert_eq!(times_asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn asks_a_token_at_the_private_address_a_private_upstream_names() {
    let (realm, times_asked) = a_token_service().await;
    let private = listening(sending_for_a_token_to(realm)).await;
    let upstream = format!("http://{private}").parse().expect("an upstream");

    let answered = asked(&HttpUpstream::new().through(None), &upstream).await;

    assert!(answered.is_ok(), "{answered:?}");
    assert_eq!(times_asked.load(Ordering::SeqCst), 1);
}
