//! Where a client without a token is sent for one: the install's public address, or where the
//! client reached it as far as its proxy is trusted to say.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::Registry;
use vauban_public_origin::PublicOrigin;

const HOST: (&str, &str) = ("host", "registry.example");
const OVER_HTTPS: (&str, &str) = ("x-forwarded-proto", "https");
const PROXY: &str = "10.1.2.3";
const STRANGER: &str = "203.0.113.7";

fn behind_proxies(public_url: Option<&str>) -> PublicOrigin {
    PublicOrigin::new(public_url, "10.0.0.0/8".parse().expect("a proxy block"))
}

async fn realm_sent_to(registry: Registry) -> Option<String> {
    let answer = registry
        .send(Method::GET, "/v2/", &[HOST, OVER_HTTPS], Vec::new())
        .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    answer.header("www-authenticate").map(str::to_owned)
}

#[tokio::test]
async fn sends_a_client_to_the_install_s_public_address_when_it_has_one() {
    let registry = Registry::start()
        .await
        .reached_through(behind_proxies(Some("https://vauban.example.org")))
        .arriving_from(STRANGER);

    assert_eq!(
        realm_sent_to(registry).await.as_deref(),
        Some("Bearer realm=\"https://vauban.example.org/v2/token\",service=\"vauban\"")
    );
}

#[tokio::test]
async fn ignores_the_scheme_forwarded_by_a_peer_it_does_not_trust() {
    let registry = Registry::start()
        .await
        .reached_through(behind_proxies(None))
        .arriving_from(STRANGER);

    assert_eq!(
        realm_sent_to(registry).await.as_deref(),
        Some("Bearer realm=\"http://registry.example/v2/token\",service=\"vauban\"")
    );
}

#[tokio::test]
async fn takes_the_scheme_a_trusted_proxy_forwarded() {
    let registry = Registry::start()
        .await
        .reached_through(behind_proxies(None))
        .arriving_from(PROXY);

    assert_eq!(
        realm_sent_to(registry).await.as_deref(),
        Some("Bearer realm=\"https://registry.example/v2/token\",service=\"vauban\"")
    );
}
