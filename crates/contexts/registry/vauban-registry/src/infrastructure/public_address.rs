//! Whether an address is one a remote repository may follow an upstream's redirect to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv4 ranges no upstream is reached through: this network, private, shared, loopback,
/// link-local, protocol assignments, documentation, benchmarking, multicast and reserved.
const NOT_PUBLIC_V4: [(Ipv4Addr, u32); 14] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The IPv6 ranges no upstream is reached through: unspecified, loopback, unique-local,
/// link-local, site-local, multicast and documentation.
const NOT_PUBLIC_V6: [(Ipv6Addr, u32); 7] = [
    (Ipv6Addr::UNSPECIFIED, 128),
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
];

/// In none of the ranges an upstream is never reached through; an IPv4 address an IPv6 one
/// carries judged as itself.
pub(super) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => match embedded_v4(address) {
            Some(carried) => is_public_v4(carried),
            None => is_public_v6(address),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let bits = u32::from(address);
    !NOT_PUBLIC_V4.iter().any(|(network, prefix)| {
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        bits & mask == u32::from(*network) & mask
    })
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let bits = u128::from(address);
    !NOT_PUBLIC_V6.iter().any(|(network, prefix)| {
        let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
        bits & mask == u128::from(*network) & mask
    })
}

/// The IPv4 address `address` carries: mapped, translated by NAT64, within 6to4, or the
/// deprecated IPv4-compatible form other than the unspecified and loopback addresses.
fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = address.segments();
    let bits = u128::from(address);
    if let Some(mapped) = address.to_ipv4_mapped() {
        return Some(mapped);
    }
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::from(bits as u32));
    }
    if segments[0] == 0x2002 {
        return Some(Ipv4Addr::from(
            (u32::from(segments[1]) << 16) | u32::from(segments[2]),
        ));
    }
    let is_compatible = bits >> 32 == 0 && bits > 1;
    is_compatible.then(|| Ipv4Addr::from(bits as u32))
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

    #[test]
    fn no_shared_address_may_be_followed() {
        assert!(!is_public(address("100.64.0.1")));
        assert!(!is_public(address("100.100.100.200")));
    }

    #[test]
    fn no_address_of_this_network_may_be_followed() {
        assert!(!is_public(address("0.1.2.3")));
    }

    #[test]
    fn no_protocol_assignment_may_be_followed() {
        assert!(!is_public(address("192.0.0.8")));
    }

    #[test]
    fn no_benchmarking_address_may_be_followed() {
        assert!(!is_public(address("198.18.0.1")));
        assert!(!is_public(address("198.19.255.254")));
    }

    #[test]
    fn no_multicast_address_may_be_followed() {
        assert!(!is_public(address("224.0.0.1")));
        assert!(!is_public(address("ff02::1")));
    }

    #[test]
    fn no_reserved_address_may_be_followed() {
        assert!(!is_public(address("240.0.0.1")));
        assert!(!is_public(address("255.255.255.255")));
    }

    #[test]
    fn no_documentation_address_may_be_followed() {
        assert!(!is_public(address("192.0.2.1")));
        assert!(!is_public(address("198.51.100.1")));
        assert!(!is_public(address("203.0.113.1")));
        assert!(!is_public(address("2001:db8::1")));
    }

    #[test]
    fn no_site_local_address_may_be_followed() {
        assert!(!is_public(address("fec0::1")));
    }

    #[test]
    fn no_private_address_translated_into_nat64_may_be_followed() {
        assert!(!is_public(address("64:ff9b::a00:1")));
    }

    #[test]
    fn no_private_address_within_6to4_may_be_followed() {
        assert!(!is_public(address("2002:a00:1::1")));
    }

    #[test]
    fn no_private_address_compatible_with_ipv6_may_be_followed() {
        assert!(!is_public(address("::10.0.0.1")));
    }

    #[test]
    fn a_public_address_within_6to4_may_be_followed() {
        assert!(is_public(address("2002:6810:6334::1")));
    }
}
