use std::fmt;
use std::str::FromStr;

/// A repository's path-like name, as the OCI distribution specification constrains it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepositoryName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a repository name the OCI distribution specification allows")]
pub struct InvalidRepositoryName(String);

impl FromStr for RepositoryName {
    type Err = InvalidRepositoryName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !text.split('/').all(is_path_component) {
            return Err(InvalidRepositoryName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }
}

/// `[a-z0-9]+` runs joined by `.`, `_`, `__` or any number of `-`.
fn is_path_component(component: &str) -> bool {
    let runs: Vec<&[u8]> = component
        .as_bytes()
        .chunk_by(|left, right| is_alphanumeric(*left) == is_alphanumeric(*right))
        .collect();
    let (Some(first), Some(last)) = (runs.first(), runs.last()) else {
        return false;
    };
    is_alphanumeric(first[0])
        && is_alphanumeric(last[0])
        && runs
            .iter()
            .all(|run| is_alphanumeric(run[0]) || is_separator(run))
}

fn is_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_separator(run: &[u8]) -> bool {
    matches!(run, b"." | b"_" | b"__") || run.iter().all(|byte| *byte == b'-')
}

impl fmt::Display for RepositoryName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_accepted(text: &str) -> bool {
        text.parse::<RepositoryName>().is_ok()
    }

    #[test]
    fn accepts_a_single_component_name() {
        assert!(is_accepted("nginx"));
    }

    #[test]
    fn accepts_a_nested_name() {
        assert!(is_accepted("library/nginx"));
        assert!(is_accepted("platform/team-a/api.gateway"));
    }

    #[test]
    fn accepts_every_separator_the_specification_allows() {
        assert!(is_accepted("a.b"));
        assert!(is_accepted("a_b"));
        assert!(is_accepted("a__b"));
        assert!(is_accepted("a-b"));
        assert!(is_accepted("a---b"));
    }

    #[test]
    fn refuses_an_empty_name() {
        assert!(!is_accepted(""));
    }

    #[test]
    fn refuses_uppercase_letters() {
        assert!(!is_accepted("Library/nginx"));
    }

    #[test]
    fn refuses_a_component_that_starts_or_ends_with_a_separator() {
        assert!(!is_accepted("-nginx"));
        assert!(!is_accepted("nginx."));
        assert!(!is_accepted("library/_nginx"));
    }

    #[test]
    fn refuses_an_empty_component() {
        assert!(!is_accepted("/nginx"));
        assert!(!is_accepted("library//nginx"));
        assert!(!is_accepted("library/"));
    }

    #[test]
    fn refuses_separators_the_specification_does_not_allow() {
        assert!(!is_accepted("a___b"));
        assert!(!is_accepted("a..b"));
        assert!(!is_accepted("a.-b"));
        assert!(!is_accepted("a_-b"));
    }

    #[test]
    fn refuses_characters_outside_the_specification() {
        assert!(!is_accepted("my nginx"));
        assert!(!is_accepted("nginx:latest"));
        assert!(!is_accepted("nginx@sha256"));
    }

    #[test]
    fn reads_back_as_written() {
        let name: RepositoryName = "library/nginx".parse().unwrap();
        assert_eq!(name.to_string(), "library/nginx");
    }
}
