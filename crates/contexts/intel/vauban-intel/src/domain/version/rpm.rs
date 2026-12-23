//! rpmvercmp over `[epoch:]version[-release]`, as RPM itself orders them.

use std::cmp::Ordering;

use super::{VersionOrdering, compare_digits};

pub struct Rpm;

impl VersionOrdering for Rpm {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        let (left_epoch, left_version, left_release) = split(left);
        let (right_epoch, right_version, right_release) = split(right);
        rpmvercmp(left_epoch, right_epoch)
            .then_with(|| rpmvercmp(left_version, right_version))
            .then_with(|| compare_release(left_release, right_release))
    }

    /// A numeric epoch, and a version and release that are each one field of the characters
    /// RPM packaging allows.
    fn follows_the_rules(&self, version: &str) -> bool {
        let (epoch, rest) = match version.split_once(':') {
            Some((epoch, rest)) => (Some(epoch), rest),
            None => (None, version),
        };
        let (version, release) = match rest.split_once('-') {
            Some((version, release)) => (version, Some(release)),
            None => (rest, None),
        };
        epoch.is_none_or(|epoch| !epoch.is_empty() && epoch.bytes().all(|c| c.is_ascii_digit()))
            && is_field(version)
            && release.is_none_or(is_field)
    }
}

fn is_field(field: &str) -> bool {
    !field.is_empty()
        && field
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+~^".contains(&c))
}

/// A version that states a release, even an empty one, sorts after one that does not.
fn compare_release(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => rpmvercmp(left, right),
        (left, right) => left.is_some().cmp(&right.is_some()),
    }
}

fn split(version: &str) -> (&str, &str, Option<&str>) {
    let (epoch, rest) = version.split_once(':').unwrap_or(("0", version));
    match rest.rsplit_once('-') {
        Some((version, release)) => (epoch, version, Some(release)),
        None => (epoch, rest, None),
    }
}

fn is_separator(character: u8) -> bool {
    !character.is_ascii_alphanumeric() && character != b'~' && character != b'^'
}

fn rpmvercmp(left: &str, right: &str) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    let (mut left, mut right) = (left.as_bytes(), right.as_bytes());
    loop {
        left = skip_separators(left);
        right = skip_separators(right);

        match (left.first(), right.first()) {
            (Some(b'~'), Some(b'~')) => {
                (left, right) = (&left[1..], &right[1..]);
                continue;
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            _ => {}
        }
        match (left.first(), right.first()) {
            (Some(b'^'), Some(b'^')) => {
                (left, right) = (&left[1..], &right[1..]);
                continue;
            }
            (Some(b'^'), None) => return Ordering::Greater,
            (None, Some(b'^')) => return Ordering::Less,
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            _ => {}
        }
        let (Some(&first), Some(_)) = (left.first(), right.first()) else {
            break;
        };

        let is_numeric = first.is_ascii_digit();
        let (left_segment, left_rest) = take_segment(left, is_numeric);
        let (right_segment, right_rest) = take_segment(right, is_numeric);
        if right_segment.is_empty() {
            return if is_numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let ordering = if is_numeric {
            compare_digits(left_segment, right_segment)
        } else {
            left_segment.cmp(right_segment)
        };
        if ordering.is_ne() {
            return ordering;
        }
        (left, right) = (left_rest, right_rest);
    }
    left.len().cmp(&right.len())
}

fn skip_separators(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&c| !is_separator(c))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn take_segment(bytes: &[u8], is_numeric: bool) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|c| {
            if is_numeric {
                !c.is_ascii_digit()
            } else {
                !c.is_ascii_alphabetic()
            }
        })
        .unwrap_or(bytes.len());
    bytes.split_at(end)
}
