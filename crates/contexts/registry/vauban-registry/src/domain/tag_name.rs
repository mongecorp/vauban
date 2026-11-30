use std::fmt;
use std::str::FromStr;

/// A tag: a mutable name for a manifest, as the OCI distribution specification constrains it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TagName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a tag the OCI distribution specification allows")]
pub struct InvalidTagName(String);

impl FromStr for TagName {
    type Err = InvalidTagName;

    /// `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut characters = text.chars();
        let is_valid = characters
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric() || first == '_')
            && characters.all(|rest| rest.is_ascii_alphanumeric() || "._-".contains(rest))
            && text.len() <= 128;
        if !is_valid {
            return Err(InvalidTagName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for TagName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_accepted(text: &str) -> bool {
        text.parse::<TagName>().is_ok()
    }

    #[test]
    fn accepts_the_tags_clients_push() {
        assert!(is_accepted("latest"));
        assert!(is_accepted("v1.2.3"));
        assert!(is_accepted("1.0-rc_1"));
        assert!(is_accepted("_internal"));
    }

    #[test]
    fn refuses_an_empty_tag() {
        assert!(!is_accepted(""));
    }

    #[test]
    fn refuses_a_tag_that_starts_with_a_period_or_a_dash() {
        assert!(!is_accepted(".hidden"));
        assert!(!is_accepted("-rc"));
    }

    #[test]
    fn refuses_a_tag_longer_than_128_characters() {
        assert!(is_accepted(&"a".repeat(128)));
        assert!(!is_accepted(&"a".repeat(129)));
    }

    #[test]
    fn refuses_characters_outside_the_specification() {
        assert!(!is_accepted("v1/2"));
        assert!(!is_accepted("sha256:abc"));
        assert!(!is_accepted("my tag"));
    }
}
