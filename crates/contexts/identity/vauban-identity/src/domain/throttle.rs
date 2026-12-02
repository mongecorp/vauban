use core::net::IpAddr;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// How many sign-in attempts a key is allowed before each further one waits, and how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottlePolicy {
    pub allowance: u32,
    /// Attempts older than this, with none since, are forgotten.
    pub quiet_period: Duration,
    pub first_delay: Duration,
    pub longest_delay: Duration,
}

/// What one name may be tried with, from anywhere.
pub const NAME_POLICY: ThrottlePolicy = ThrottlePolicy {
    allowance: 5,
    quiet_period: Duration::from_secs(24 * 60 * 60),
    first_delay: Duration::from_secs(30),
    longest_delay: Duration::from_secs(15 * 60),
};

/// What one client address may try, whatever the names: a spray across many of them.
pub const ADDRESS_POLICY: ThrottlePolicy = ThrottlePolicy {
    allowance: 50,
    ..NAME_POLICY
};

/// What one client address may file as sign-up requests: three a day (VADR-030).
pub const SIGN_UP_POLICY: ThrottlePolicy = ThrottlePolicy {
    allowance: 3,
    quiet_period: Duration::from_secs(24 * 60 * 60),
    first_delay: Duration::from_secs(24 * 60 * 60),
    longest_delay: Duration::from_secs(24 * 60 * 60),
};

impl ThrottlePolicy {
    /// The wait that follows the `attempts`-th attempt since the key went quiet, if any.
    pub fn delay_after(&self, attempts: u32) -> Option<Duration> {
        let beyond = attempts.checked_sub(self.allowance)?.checked_sub(1)?;
        let doubled = self
            .first_delay
            .checked_mul(2_u32.checked_pow(beyond).unwrap_or(u32::MAX))
            .unwrap_or(self.longest_delay);
        Some(doubled.min(self.longest_delay))
    }
}

/// What a throttle counts against: a hash, so a password typed into the name field is never kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThrottleKey(pub [u8; 32]);

impl ThrottleKey {
    pub fn for_name(name: &str) -> Self {
        Self::of(b"name", name.as_bytes())
    }

    /// An IPv6 client counts by its /64, the block one subscriber is given.
    pub fn for_address(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(v4) => Self::of(b"ipv4", &v4.octets()),
            IpAddr::V6(v6) => Self::of(b"ipv6", &v6.octets()[..8]),
        }
    }

    /// The sign-up requests a client files, counted apart from its sign-in attempts.
    pub fn for_sign_up_from(address: IpAddr) -> Self {
        let address = Self::for_address(address);
        Self::of(b"sign-up", &address.0)
    }

    /// The second steps a principal is tried with, counted apart from its name's sign-ins.
    pub fn for_second_step_of(principal: uuid::Uuid) -> Self {
        Self::of(b"second-step", principal.as_bytes())
    }

    fn of(kind: &[u8], value: &[u8]) -> Self {
        let mut hash = Sha256::new();
        hash.update(kind);
        hash.update([0]);
        hash.update(value);
        Self(hash.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_client_files_three_sign_up_requests_then_waits_a_day() {
        assert_eq!(SIGN_UP_POLICY.delay_after(3), None);
        assert_eq!(SIGN_UP_POLICY.delay_after(4), Some(24 * 60 * 60 * SECOND));
    }

    #[test]
    fn a_name_is_tried_five_times_before_anything_waits() {
        assert_eq!(NAME_POLICY.delay_after(5), None);
        assert_eq!(NAME_POLICY.delay_after(6), Some(30 * SECOND));
    }

    #[test]
    fn each_further_attempt_doubles_the_wait_up_to_fifteen_minutes() {
        assert_eq!(NAME_POLICY.delay_after(7), Some(60 * SECOND));
        assert_eq!(NAME_POLICY.delay_after(10), Some(480 * SECOND));
        assert_eq!(NAME_POLICY.delay_after(11), Some(900 * SECOND));
        assert_eq!(NAME_POLICY.delay_after(u32::MAX), Some(900 * SECOND));
    }

    #[test]
    fn an_address_is_allowed_fifty_attempts_across_every_name() {
        assert_eq!(ADDRESS_POLICY.delay_after(50), None);
        assert_eq!(ADDRESS_POLICY.delay_after(51), Some(30 * SECOND));
    }

    #[test]
    fn a_name_and_an_address_never_share_a_count() {
        assert_ne!(
            ThrottleKey::for_name("10.0.0.1"),
            ThrottleKey::for_address("10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn the_key_does_not_carry_what_was_typed() {
        let key = ThrottleKey::for_name("hunter2");
        assert!(!key.0.windows(7).any(|window| window == b"hunter2"));
    }

    #[test]
    fn every_address_of_one_ipv6_slash_64_counts_as_one_client() {
        assert_eq!(
            ThrottleKey::for_address("2001:db8:1:2::1".parse().unwrap()),
            ThrottleKey::for_address("2001:db8:1:2:ffff::9".parse().unwrap())
        );
        assert_ne!(
            ThrottleKey::for_address("2001:db8:1:2::1".parse().unwrap()),
            ThrottleKey::for_address("2001:db8:1:3::1".parse().unwrap())
        );
    }

    #[test]
    fn an_ipv4_address_mapped_into_ipv6_counts_as_itself() {
        assert_eq!(
            ThrottleKey::for_address("::ffff:10.0.0.1".parse().unwrap()),
            ThrottleKey::for_address("10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn two_ipv4_addresses_count_apart() {
        assert_ne!(
            ThrottleKey::for_address("10.0.0.1".parse().unwrap()),
            ThrottleKey::for_address("10.0.0.2".parse().unwrap())
        );
    }
}
