use std::fmt;
use std::str::FromStr;

/// The longest dist-tag name this registry keeps, in characters.
const MAX_TAG_CHARS: usize = 128;

/// A dist-tag's name, as npm allows it: never one that could be read as a version or a range.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TagName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTagName {
    #[error("Tag name must not be a valid SemVer range: {0}")]
    SemverRange(String),
    #[error("`{0}` is not a tag name npm allows")]
    Malformed(String),
    #[error("a tag name is at most 128 characters: {0}")]
    TooLong(String),
}

impl TagName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TagName {
    type Err = InvalidTagName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() {
            return Err(InvalidTagName::Malformed(text.to_owned()));
        }
        if text.chars().count() > MAX_TAG_CHARS {
            return Err(InvalidTagName::TooLong(text.to_owned()));
        }
        if is_semver_range(text) {
            return Err(InvalidTagName::SemverRange(text.to_owned()));
        }
        let is_url_safe = text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._~".contains(character));
        match is_url_safe {
            true => Ok(Self(text.to_owned())),
            false => Err(InvalidTagName::Malformed(text.to_owned())),
        }
    }
}

/// Whether `text` reads as a SemVer range: comparator sets joined by `||`.
fn is_semver_range(text: &str) -> bool {
    text.split("||").all(|set| is_comparator_set(set.trim()))
}

/// A hyphen range `a - b`, or comparators separated by spaces.
pub(super) fn is_comparator_set(set: &str) -> bool {
    if let Some((low, high)) = set.split_once(" - ") {
        return is_partial_version(low.trim()) && is_partial_version(high.trim());
    }
    !set.is_empty() && set.split_whitespace().all(is_comparator)
}

/// An optional operator, then a version some of whose parts may be wildcards.
fn is_comparator(comparator: &str) -> bool {
    let version = ["^", "~", ">=", "<=", ">", "<", "="]
        .iter()
        .find_map(|operator| comparator.strip_prefix(operator))
        .unwrap_or(comparator);
    is_partial_version(version)
}

/// `[v]major[.minor[.patch]][-prerelease][+build]`, each number a wildcard or digits.
fn is_partial_version(version: &str) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    let is_number = |part: &&str| {
        matches!(*part, "x" | "X" | "*")
            || (!part.is_empty() && part.chars().all(|character| character.is_ascii_digit()))
    };
    (1..=3).contains(&parts.len()) && parts.iter().all(is_number)
}

impl fmt::Display for TagName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_tag_npm_allows() {
        for text in ["latest", "next", "beta-2", "v-next"] {
            assert_eq!(
                text.parse::<TagName>().map(|tag| tag.to_string()),
                Ok(text.to_owned())
            );
        }
    }

    #[test]
    fn refuses_a_dist_tag_longer_than_128_characters() {
        let long = "t".repeat(129);

        assert_eq!(
            long.parse::<TagName>(),
            Err(InvalidTagName::TooLong(long.clone()))
        );
    }

    #[test]
    fn names_a_dist_tag_of_128_characters() {
        assert!("t".repeat(128).parse::<TagName>().is_ok());
    }

    #[test]
    fn refuses_a_version_as_a_tag_name_as_npm_does() {
        assert_eq!(
            "1.0.0".parse::<TagName>(),
            Err(InvalidTagName::SemverRange("1.0.0".to_owned()))
        );
    }

    #[test]
    fn refuses_a_range_as_a_tag_name_as_npm_does() {
        for text in [
            "^1",
            "~1.2",
            ">=1.0.0",
            "1.x",
            "*",
            "1.0.0 - 2.0.0",
            "^1 || ^2",
            "v1",
        ] {
            assert_eq!(
                text.parse::<TagName>(),
                Err(InvalidTagName::SemverRange(text.to_owned())),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_a_tag_name_shaped_like_a_path_or_empty() {
        for text in ["", "a/b", "a b", "%2e"] {
            assert!(
                matches!(text.parse::<TagName>(), Err(InvalidTagName::Malformed(_))),
                "{text:?}"
            );
        }
    }
}
