//! Debian Policy §5.6.12: `[epoch:]upstream[-revision]`, compared field by field.

use std::cmp::Ordering;

pub fn compare(left: &str, right: &str) -> Ordering {
    let (left_epoch, left_upstream, left_revision) = split(left);
    let (right_epoch, right_upstream, right_revision) = split(right);
    left_epoch
        .cmp(&right_epoch)
        .then_with(|| compare_fragment(left_upstream, right_upstream))
        .then_with(|| compare_fragment(left_revision, right_revision))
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

pub(super) fn compare_digits(left: &[u8], right: &[u8]) -> Ordering {
    let left = trim_leading_zeros(left);
    let right = trim_leading_zeros(right);
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn trim_leading_zeros(digits: &[u8]) -> &[u8] {
    let start = digits
        .iter()
        .position(|&c| c != b'0')
        .unwrap_or(digits.len());
    &digits[start..]
}
