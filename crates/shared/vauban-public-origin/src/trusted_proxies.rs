use std::net::IpAddr;
use std::str::FromStr;

use axum::http::HeaderMap;

/// The proxies whose `X-Forwarded-For` is believed, as addresses or CIDR blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not an address or a CIDR block")]
pub struct InvalidTrustedProxy(String);

impl FromStr for TrustedProxies {
    type Err = InvalidTrustedProxy;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| block(entry).ok_or_else(|| InvalidTrustedProxy(entry.to_owned())))
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl TrustedProxies {
    pub(crate) fn trusts(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.0
            .iter()
            .any(|(network, prefix)| contains(*network, *prefix, address))
    }

    /// The client a request came from: the peer, unless it is a trusted proxy, in which case
    /// the nearest address `X-Forwarded-For` names that is not one.
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        let hops = headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|value| value.to_str().unwrap_or("").split(','))
            .map(str::trim)
            .collect::<Vec<_>>();
        for hop in hops.into_iter().rev() {
            if !self.trusts(client) {
                break;
            }
            let Ok(forwarded) = hop.parse::<IpAddr>() else {
                break;
            };
            client = forwarded.to_canonical();
        }
        client
    }
}

fn block(entry: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address.parse::<IpAddr>().ok()?, prefix.parse::<u8>().ok()?),
        None => {
            let address = entry.parse::<IpAddr>().ok()?.to_canonical();
            (address, width(address))
        }
    };
    let address = address.to_canonical();
    (prefix <= width(address)).then_some((address, prefix))
}

fn width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    let keep = |bits: u32, value: u128| value.checked_shr(bits - u32::from(prefix)).unwrap_or(0);
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            keep(32, u128::from(u32::from(network))) == keep(32, u128::from(u32::from(address)))
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            keep(128, u128::from(network)) == keep(128, u128::from(address))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn forwarded(chain: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_str(chain).unwrap());
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn with_no_proxy_trusted_the_peer_is_the_client_whatever_it_claims() {
        let proxies = TrustedProxies::default();
        assert_eq!(
            proxies.client(ip("203.0.113.9"), &forwarded("10.0.0.1")),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn behind_a_trusted_proxy_the_client_is_the_address_it_forwarded() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &forwarded("198.51.100.7")),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn an_address_the_client_wrote_itself_is_never_believed() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &forwarded("1.2.3.4, 198.51.100.7")),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn a_chain_of_trusted_proxies_is_walked_from_the_nearest() {
        let proxies: TrustedProxies = "10.42.0.0/16,192.0.2.10".parse().unwrap();
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &forwarded("198.51.100.7, 192.0.2.10")),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn a_trusted_proxy_that_forwards_nothing_is_the_client() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &HeaderMap::new()),
            ip("10.42.3.4")
        );
    }

    #[test]
    fn an_unreadable_forwarded_entry_stops_the_walk_at_the_last_trusted_hop() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &forwarded("198.51.100.7, garbage")),
            ip("10.42.3.4")
        );
    }

    #[test]
    fn every_forwarding_header_counts_in_order() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        let mut headers = forwarded("1.2.3.4");
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(
            proxies.client(ip("10.42.3.4"), &headers),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn accepts_addresses_blocks_and_ipv6_and_refuses_anything_else() {
        assert!(
            "10.0.0.1, 10.42.0.0/16 , fd00::/8"
                .parse::<TrustedProxies>()
                .is_ok()
        );
        assert!("".parse::<TrustedProxies>().is_ok());
        for bad in [
            "10.0.0.0/33",
            "fd00::/129",
            "gateway",
            "10.0.0.0/",
            "::ffff:10.0.0.0/104",
        ] {
            assert!(bad.parse::<TrustedProxies>().is_err(), "{bad}");
        }
    }

    #[test]
    fn an_ipv4_peer_mapped_into_ipv6_is_matched_as_ipv4() {
        let proxies: TrustedProxies = "10.42.0.0/16".parse().unwrap();
        assert_eq!(
            proxies.client(ip("::ffff:10.42.3.4"), &forwarded("198.51.100.7")),
            ip("198.51.100.7")
        );
    }
}
