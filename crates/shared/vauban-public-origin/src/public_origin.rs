use std::net::IpAddr;

use axum::http::{HeaderMap, header};

use crate::TrustedProxies;

/// Where clients reach this install: its public address when it has one, otherwise where each
/// request says, as far as its proxy is trusted to say it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicOrigin {
    public_url: Option<String>,
    proxies: TrustedProxies,
}

impl PublicOrigin {
    pub fn new(public_url: Option<&str>, proxies: TrustedProxies) -> Self {
        Self {
            public_url: public_url.map(|url| url.trim_end_matches('/').to_owned()),
            proxies,
        }
    }

    /// The install's public address, where people reach its pages; none when it has none.
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// The scheme and host a request from `peer` reached; an unknown peer is trusted with
    /// nothing it forwards.
    pub fn reached_by(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> String {
        if let Some(public_url) = &self.public_url {
            return public_url.clone();
        }
        let forwarded = || {
            headers
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok())
                .and_then(|schemes| schemes.split(',').next())
                .map(str::trim)
                .filter(|scheme| matches!(*scheme, "http" | "https"))
        };
        let scheme = match peer.is_some_and(|peer| self.proxies.trusts(peer)) {
            true => forwarded().unwrap_or("http"),
            false => "http",
        };
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("localhost");
        format!("{scheme}://{host}")
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    const PROXY: &str = "10.1.2.3";
    const STRANGER: &str = "203.0.113.7";

    fn proxies() -> TrustedProxies {
        "10.0.0.0/8".parse().unwrap()
    }

    fn forwarded_over_https() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("registry.example"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers
    }

    fn peer(address: &str) -> Option<IpAddr> {
        Some(address.parse().unwrap())
    }

    #[test]
    fn is_the_public_address_when_the_install_has_one() {
        let origin = PublicOrigin::new(Some("https://vauban.example.org/"), proxies());

        assert_eq!(
            origin.reached_by(peer(STRANGER), &forwarded_over_https()),
            "https://vauban.example.org"
        );
    }

    #[test]
    fn takes_the_scheme_a_trusted_proxy_forwarded() {
        let origin = PublicOrigin::new(None, proxies());

        assert_eq!(
            origin.reached_by(peer(PROXY), &forwarded_over_https()),
            "https://registry.example"
        );
    }

    #[test]
    fn ignores_the_scheme_a_peer_it_does_not_trust_forwarded() {
        let origin = PublicOrigin::new(None, proxies());

        assert_eq!(
            origin.reached_by(peer(STRANGER), &forwarded_over_https()),
            "http://registry.example"
        );
    }

    #[test]
    fn ignores_the_scheme_forwarded_by_a_peer_it_does_not_know() {
        let origin = PublicOrigin::new(None, proxies());

        assert_eq!(
            origin.reached_by(None, &forwarded_over_https()),
            "http://registry.example"
        );
    }

    #[test]
    fn takes_the_first_scheme_a_chain_of_trusted_proxies_forwarded() {
        let mut headers = forwarded_over_https();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));

        assert_eq!(
            PublicOrigin::new(None, proxies()).reached_by(peer(PROXY), &headers),
            "https://registry.example"
        );
    }

    #[test]
    fn takes_http_for_a_forwarded_scheme_that_is_neither_http_nor_https() {
        let mut headers = forwarded_over_https();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("gopher"));

        assert_eq!(
            PublicOrigin::new(None, proxies()).reached_by(peer(PROXY), &headers),
            "http://registry.example"
        );
    }

    #[test]
    fn names_the_install_s_public_address_without_its_trailing_slash() {
        let origin = PublicOrigin::new(Some("https://vauban.example.org/"), proxies());

        assert_eq!(origin.public_url(), Some("https://vauban.example.org"));
    }

    #[test]
    fn names_no_public_address_for_an_install_without_one() {
        assert_eq!(PublicOrigin::default().public_url(), None);
    }

    #[test]
    fn is_localhost_when_the_client_named_no_host() {
        assert_eq!(
            PublicOrigin::default().reached_by(None, &HeaderMap::new()),
            "http://localhost"
        );
    }
}
