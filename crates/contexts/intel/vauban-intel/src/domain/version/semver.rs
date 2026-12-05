//! SemVer 2.0.0 precedence, as npm orders versions. Build metadata never participates.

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
