//! Whether an address is one a remote repository may follow an upstream's redirect to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Neither loopback, link-local, private nor unspecified, an IPv4 address mapped into IPv6
/// judged as itself.
pub(super) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(address),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    !(address.is_loopback()
        || address.is_link_local()
        || address.is_private()
        || address.is_unspecified()
        || address.is_broadcast())
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    let is_unique_local = first & 0xfe00 == 0xfc00;
    let is_link_local = first & 0xffc0 == 0xfe80;
    !(address.is_loopback() || address.is_unspecified() || is_unique_local || is_link_local)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_public_address_may_be_followed() {
        assert!(is_public(address("104.16.99.52")));
        assert!(is_public(address("2606:4700::6810:6334")));
    }

    #[test]
    fn no_loopback_address_may_be_followed() {
        assert!(!is_public(address("127.0.0.1")));
        assert!(!is_public(address("::1")));
    }

    #[test]
    fn no_link_local_address_may_be_followed() {
        assert!(!is_public(address("169.254.169.254")));
        assert!(!is_public(address("fe80::1")));
    }

    #[test]
    fn no_private_address_may_be_followed() {
        assert!(!is_public(address("10.0.0.1")));
        assert!(!is_public(address("172.16.0.1")));
        assert!(!is_public(address("192.168.1.1")));
        assert!(!is_public(address("fd00::1")));
    }

    #[test]
    fn no_unspecified_address_may_be_followed() {
        assert!(!is_public(address("0.0.0.0")));
        assert!(!is_public(address("::")));
    }

    #[test]
    fn no_private_address_mapped_into_ipv6_may_be_followed() {
        assert!(!is_public(address("::ffff:10.0.0.1")));
    }
}
