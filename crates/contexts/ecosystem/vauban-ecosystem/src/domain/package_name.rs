use std::fmt;
use std::str::FromStr;

/// The longest name npm accepts, its scope included.
const LONGEST: usize = 214;

/// An npm package's name, `name` or `@scope/name`, as npm's naming rules allow it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageName {
    scope: Option<String>,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a package name npm allows")]
pub struct InvalidPackageName(pub String);

impl PackageName {
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// The name without its scope, as a tarball's file name carries it.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl FromStr for PackageName {
    type Err = InvalidPackageName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidPackageName(text.to_owned());
        if text.len() > LONGEST {
            return Err(invalid());
        }
        let (scope, name) = match text.strip_prefix('@') {
            Some(scoped) => {
                let (scope, name) = scoped.split_once('/').ok_or_else(invalid)?;
                (Some(scope), name)
            }
            None => (None, text),
        };
        let is_allowed = scope.is_none_or(is_allowed_part) && is_allowed_part(name);
        match is_allowed {
            true => Ok(Self {
                scope: scope.map(str::to_owned),
                name: name.to_owned(),
            }),
            false => Err(invalid()),
        }
    }
}

/// Lowercase and URL-safe, starting with neither `.` nor `_`.
fn is_allowed_part(part: &str) -> bool {
    let is_url_safe = |character: char| {
        character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || matches!(character, '-' | '.' | '_' | '~')
    };
    !part.is_empty() && !part.starts_with(['.', '_']) && part.chars().all(is_url_safe)
}

impl fmt::Display for PackageName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scope {
            Some(scope) => write!(formatter, "@{scope}/{}", self.name),
            None => formatter.write_str(&self.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(text: &str) -> PackageName {
        text.parse().expect("a package name")
    }

    #[test]
    fn reads_an_unscoped_name() {
        let name = named("left-pad");

        assert_eq!((name.scope(), name.name()), (None, "left-pad"));
    }

    #[test]
    fn reads_a_scoped_name_with_its_scope() {
        let name = named("@team/left-pad");

        assert_eq!((name.scope(), name.name()), (Some("team"), "left-pad"));
    }

    #[test]
    fn writes_a_name_back_as_npm_spells_it() {
        assert_eq!(
            (
                named("@team/left-pad").to_string(),
                named("left-pad").to_string()
            ),
            ("@team/left-pad".to_owned(), "left-pad".to_owned())
        );
    }

    #[test]
    fn refuses_a_name_npm_does_not_allow() {
        for text in [
            "",
            "Left-Pad",
            ".hidden",
            "_private",
            "left pad",
            "@team",
            "@team/",
            "@/left-pad",
            "@team/left-pad/extra",
            "left-pad/extra",
            "-/ping",
        ] {
            assert!(text.parse::<PackageName>().is_err(), "{text:?} was allowed");
        }
    }

    #[test]
    fn refuses_a_name_longer_than_npm_allows() {
        assert!("a".repeat(LONGEST + 1).parse::<PackageName>().is_err());
        assert!("a".repeat(LONGEST).parse::<PackageName>().is_ok());
    }
}
