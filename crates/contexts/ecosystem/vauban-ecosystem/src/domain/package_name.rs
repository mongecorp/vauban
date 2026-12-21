use std::fmt;
use std::str::FromStr;

/// Names npm keeps from every new package.
const RESERVED: [&str; 2] = ["node_modules", "favicon.ico"];

/// Node 22 LTS's `builtinModules` reachable without the `node:` prefix: npm keeps their names
/// from a new unscoped package.
const CORE_MODULES: [&str; 42] = [
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// The longest name npm accepts for a new package, its scope included.
const LONGEST: usize = 214;

/// An npm package's name, `name` or `@scope/name`, as npm still serves it.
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

    /// The same name, if npm allows it for a new package: lowercase and URL-safe, starting with
    /// neither `.` nor `_`, at most 214 characters, and none npm reserves.
    pub fn for_publication(self) -> Result<Self, InvalidPackageName> {
        let is_reserved = RESERVED.contains(&self.name.as_str())
            || (self.scope.is_none() && CORE_MODULES.contains(&self.name.as_str()));
        let is_allowed = !is_reserved
            && self.to_string().len() <= LONGEST
            && self.scope.as_deref().is_none_or(is_new_part)
            && is_new_part(&self.name);
        match is_allowed {
            true => Ok(self),
            false => Err(InvalidPackageName(self.to_string())),
        }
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
        let (scope, name) = match text.strip_prefix('@') {
            Some(scoped) => {
                let (scope, name) = scoped.split_once('/').ok_or_else(invalid)?;
                (Some(scope), name)
            }
            None => (None, text),
        };
        let is_allowed = scope.is_none_or(is_served_part) && is_served_part(name);
        match is_allowed {
            true => Ok(Self {
                scope: scope.map(str::to_owned),
                name: name.to_owned(),
            }),
            false => Err(invalid()),
        }
    }
}

/// A name part npm still serves: one non-empty path segment, not a traversal, printable.
fn is_served_part(part: &str) -> bool {
    !part.is_empty()
        && !matches!(part, "." | "..")
        && part
            .chars()
            .all(|character| character.is_ascii_graphic() && character != '/')
}

/// Lowercase and URL-safe, starting with neither `.` nor `_`.
fn is_new_part(part: &str) -> bool {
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
    fn reads_a_legacy_name_npm_still_serves() {
        assert_eq!(named("JSONStream").name(), "JSONStream");
    }

    #[test]
    fn reads_no_name_shaped_like_a_path() {
        for text in [
            "",
            "@team",
            "@team/",
            "@/left-pad",
            "@team/left-pad/extra",
            "left-pad/extra",
            "-/ping",
            "..",
            "@team/..",
            "left pad",
        ] {
            assert!(text.parse::<PackageName>().is_err(), "{text:?} was read");
        }
    }

    #[test]
    fn publishes_a_name_npm_allows_for_a_new_package() {
        assert!(named("@team/left-pad").for_publication().is_ok());
    }

    #[test]
    fn publishes_no_name_npm_refuses_for_a_new_package() {
        for text in ["JSONStream", ".hidden", "_private", "@Team/left-pad"] {
            assert!(
                named(text).for_publication().is_err(),
                "{text:?} was published"
            );
        }
    }

    #[test]
    fn publishes_no_name_npm_reserves() {
        for text in [
            "node_modules",
            "favicon.ico",
            "http",
            "fs",
            "worker_threads",
        ] {
            assert!(
                named(text).for_publication().is_err(),
                "{text:?} was published"
            );
        }
    }

    #[test]
    fn publishes_a_core_module_s_name_under_a_scope() {
        assert!(named("@team/http").for_publication().is_ok());
    }

    #[test]
    fn publishes_no_name_longer_than_npm_allows() {
        assert!(named(&"a".repeat(LONGEST + 1)).for_publication().is_err());
        assert!(named(&"a".repeat(LONGEST)).for_publication().is_ok());
    }
}
