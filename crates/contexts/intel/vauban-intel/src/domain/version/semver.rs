//! SemVer 2.0.0 precedence, as npm and Cargo order versions. Build metadata never participates.

use std::cmp::Ordering;

use super::{VersionOrdering, compare_digits};

pub struct SemVer;

impl VersionOrdering for SemVer {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        let (left_core, left_prerelease) = split(left);
        let (right_core, right_prerelease) = split(right);
        compare_core(left_core, right_core)
            .then_with(|| compare_prerelease(left_prerelease, right_prerelease))
    }

    /// SemVer 2.0.0's grammar, with the leading `v` npm accepts.
    fn follows_the_rules(&self, version: &str) -> bool {
        let version = version.strip_prefix('v').unwrap_or(version);
        let (version, build) = match version.split_once('+') {
            Some((version, build)) => (version, Some(build)),
            None => (version, None),
        };
        let (core, prerelease) = match version.split_once('-') {
            Some((core, prerelease)) => (core, Some(prerelease)),
            None => (version, None),
        };
        core.split('.').count() == 3
            && core.split('.').all(is_numeric_identifier)
            && prerelease.is_none_or(|prerelease| {
                prerelease.split('.').all(|identifier| {
                    is_numeric_identifier(identifier)
                        || (is_alphanumeric_identifier(identifier)
                            && !identifier.bytes().all(|c| c.is_ascii_digit()))
                })
            })
            && build.is_none_or(|build| build.split('.').all(is_alphanumeric_identifier))
    }
}

/// Digits, without a leading zero.
fn is_numeric_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier.bytes().all(|c| c.is_ascii_digit())
        && (identifier == "0" || !identifier.starts_with('0'))
}

fn is_alphanumeric_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn split(version: &str) -> (&str, Option<&str>) {
    let version = version.trim().trim_start_matches(['v', '=']);
    let version = version
        .split_once('+')
        .map_or(version, |(version, _build)| version);
    match version.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (version, None),
    }
}

fn compare_core(left: &str, right: &str) -> Ordering {
    let mut left = left.split('.');
    let mut right = right.split('.');
    for _ in 0..3 {
        let left_part = left.next().unwrap_or("0").as_bytes();
        let right_part = right.next().unwrap_or("0").as_bytes();
        let ordering = compare_digits(left_part, right_part);
        if ordering.is_ne() {
            return ordering;
        }
    }
    Ordering::Equal
}

/// A version without a prerelease outranks one with it; identifiers compare left to right.
fn compare_prerelease(left: Option<&str>, right: Option<&str>) -> Ordering {
    let (left, right) = match (left, right) {
        (None, None) => return Ordering::Equal,
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(left), Some(right)) => (left, right),
    };
    let mut left = left.split('.');
    let mut right = right.split('.');
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(left_identifier), Some(right_identifier)) => {
                let ordering = compare_identifier(left_identifier, right_identifier);
                if ordering.is_ne() {
                    return ordering;
                }
            }
        }
    }
}

/// Numeric identifiers compare numerically and always rank below alphanumeric ones.
fn compare_identifier(left: &str, right: &str) -> Ordering {
    let is_numeric =
        |identifier: &str| !identifier.is_empty() && identifier.bytes().all(|c| c.is_ascii_digit());
    match (is_numeric(left), is_numeric(right)) {
        (true, true) => compare_digits(left.as_bytes(), right.as_bytes()),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => left.cmp(right),
    }
}
