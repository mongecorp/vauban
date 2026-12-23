//! Debian Policy §5.6.12: `[epoch:]upstream[-revision]`, compared field by field.

use std::cmp::Ordering;

use super::{VersionOrdering, compare_digits};

pub struct Dpkg;

impl VersionOrdering for Dpkg {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        let (left_epoch, left_upstream, left_revision) = split(left);
        let (right_epoch, right_upstream, right_revision) = split(right);
        left_epoch
            .cmp(&right_epoch)
            .then_with(|| compare_fragment(left_upstream, right_upstream))
            .then_with(|| compare_fragment(left_revision, right_revision))
    }

    /// An epoch dpkg can hold, an upstream version starting with a digit, and only the
    /// characters the policy allows in each part.
    fn follows_the_rules(&self, version: &str) -> bool {
        let (epoch, rest) = match version.split_once(':') {
            Some((epoch, rest)) => (Some(epoch), rest),
            None => (None, version),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((upstream, revision)) => (upstream, Some(revision)),
            None => (rest, None),
        };
        epoch.is_none_or(is_epoch)
            && upstream.starts_with(|c: char| c.is_ascii_digit())
            && upstream
                .bytes()
                .all(|c| is_revision_character(c) || c == b'-')
            && revision.is_none_or(|revision| {
                !revision.is_empty() && revision.bytes().all(is_revision_character)
            })
    }
}

/// Digits only, no larger than dpkg's `int`.
fn is_epoch(epoch: &str) -> bool {
    epoch.bytes().all(|c| c.is_ascii_digit()) && epoch.parse::<i32>().is_ok()
}

fn is_revision_character(character: u8) -> bool {
    character.is_ascii_alphanumeric() || b".+~".contains(&character)
}

fn split(version: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match version.split_once(':') {
        Some((epoch, rest)) => (epoch.parse().unwrap_or(0), rest),
        None => (0, version),
    };
    match rest.rsplit_once('-') {
        Some((upstream, revision)) => (epoch, upstream, revision),
        None => (epoch, rest, ""),
    }
}

/// `~` sorts before everything, even the end of the string; letters sort before non-letters.
fn character_weight(character: Option<u8>) -> i32 {
    match character {
        Some(b'~') => -1,
        None => 0,
        Some(letter) if letter.is_ascii_alphabetic() => i32::from(letter),
        Some(other) => i32::from(other) + 256,
    }
}

fn compare_fragment(left: &str, right: &str) -> Ordering {
    let (mut left, mut right) = (left.as_bytes(), right.as_bytes());
    while !left.is_empty() || !right.is_empty() {
        while left.first().is_some_and(|c| !c.is_ascii_digit())
            || right.first().is_some_and(|c| !c.is_ascii_digit())
        {
            let left_char = left.first().copied().filter(|c| !c.is_ascii_digit());
            let right_char = right.first().copied().filter(|c| !c.is_ascii_digit());
            let ordering = character_weight(left_char).cmp(&character_weight(right_char));
            if ordering.is_ne() {
                return ordering;
            }
            left = &left[usize::from(left_char.is_some())..];
            right = &right[usize::from(right_char.is_some())..];
        }
        let (left_number, left_rest) = take_digits(left);
        let (right_number, right_rest) = take_digits(right);
        let ordering = compare_digits(left_number, right_number);
        if ordering.is_ne() {
            return ordering;
        }
        (left, right) = (left_rest, right_rest);
    }
    Ordering::Equal
}

fn take_digits(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|c| !c.is_ascii_digit())
        .unwrap_or(bytes.len());
    bytes.split_at(end)
}
